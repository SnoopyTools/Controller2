//
//  SDDecrypt.m
//  controller
//
//  See SDDecrypt.h. Mach-O parsing and the IPA (zip) writer are ported from
//  SnoopDecrypt (same author). The only new part is where the decrypted bytes
//  come from: instead of mremap_encrypted locally, we attach RemoteCall to the
//  launched target app and read its in-memory, already-decrypted __TEXT.
//

#import "SDDecrypt.h"
#import <UIKit/UIKit.h>
#import <mach-o/dyld.h>
#import <sys/stat.h>
#import <sys/mman.h>
#import <dirent.h>
#import <fcntl.h>
#import <unistd.h>
#import <errno.h>
#import <limits.h>
#import <zlib.h>

#import "darksword.h"       // ds_is_ready
#import "utils.h"           // crashproc
#import "RemoteCall.h"      // RemoteCall
#import "vm.h"              // vmmapiterateentries

// ------------------------------------------------------------------ //
// Logging                                                            //
// ------------------------------------------------------------------ //

static SDDecryptLog g_log;
static SDDecryptProgress g_progress;
static int g_done, g_total;

static void sd_out(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    if (g_log) g_log(s, NO);
}
static void sd_err(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    if (g_log) g_log(s, YES);
}
static void sd_phase(int phase) { if (g_progress) g_progress(phase, g_done, g_total); }

// ------------------------------------------------------------------ //
// Path & file helpers (ported from sd_engine.c)                      //
// ------------------------------------------------------------------ //

static int sd_join(char *out, size_t n, const char *a, const char *b) {
    int r = snprintf(out, n, "%s/%s", a, b);
    return (r < 0 || (size_t)r >= n) ? -1 : 0;
}

static int sd_mkdir_p(const char *path) {
    char tmp[PATH_MAX];
    if (snprintf(tmp, sizeof tmp, "%s", path) >= (int)sizeof tmp) return -1;
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') { *p = 0; if (mkdir(tmp, 0755) && errno != EEXIST) return -1; *p = '/'; }
    }
    if (mkdir(tmp, 0755) && errno != EEXIST) return -1;
    return 0;
}

static int sd_rm_tree(const char *path) {
    struct stat st;
    if (lstat(path, &st)) return errno == ENOENT ? 0 : -1;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (!d) return -1;
        struct dirent *e; char child[PATH_MAX];
        while ((e = readdir(d))) {
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            if (sd_join(child, sizeof child, path, e->d_name) == 0) sd_rm_tree(child);
        }
        closedir(d);
        return rmdir(path);
    }
    return unlink(path);
}

static int sd_copy_file(const char *src, const char *dst, mode_t mode) {
    int in = open(src, O_RDONLY);
    if (in < 0) return -1;
    int out = open(dst, O_WRONLY | O_CREAT | O_TRUNC, mode & 0777);
    if (out < 0) { close(in); return -1; }
    static char buf[1 << 20];
    ssize_t n; int rc = 0;
    while ((n = read(in, buf, sizeof buf)) > 0) {
        char *p = buf;
        while (n > 0) { ssize_t w = write(out, p, (size_t)n); if (w <= 0) { rc = -1; break; } p += w; n -= w; }
        if (rc) break;
    }
    if (n < 0) rc = -1;
    close(in);
    if (close(out)) rc = -1;
    return rc;
}

static int sd_copy_tree(const char *src, const char *dst) {
    struct stat st;
    if (lstat(src, &st)) return -1;
    if (S_ISLNK(st.st_mode)) {
        char target[PATH_MAX];
        ssize_t n = readlink(src, target, sizeof target - 1);
        if (n < 0) return -1;
        target[n] = 0;
        return symlink(target, dst);
    }
    if (S_ISDIR(st.st_mode)) {
        if (mkdir(dst, 0755) && errno != EEXIST) return -1;
        DIR *d = opendir(src);
        if (!d) return -1;
        struct dirent *e; char s[PATH_MAX], t[PATH_MAX]; int rc = 0;
        while ((e = readdir(d))) {
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            if (sd_join(s, sizeof s, src, e->d_name) || sd_join(t, sizeof t, dst, e->d_name)) { rc = -1; break; }
            if (sd_copy_tree(s, t)) { sd_err(@"copy failed: %s (%s)", s, strerror(errno)); rc = -1; break; }
        }
        closedir(d);
        return rc;
    }
    if (S_ISREG(st.st_mode)) return sd_copy_file(src, dst, st.st_mode);
    return 0;
}

// ------------------------------------------------------------------ //
// Mach-O parsing (ported from sd_engine.c)                           //
// ------------------------------------------------------------------ //

#define MH_MAGIC32   0xfeedfaceu
#define MH_MAGIC64   0xfeedfacfu
#define FAT_MAGIC32  0xcafebabeu
#define FAT_MAGIC64  0xcafebabfu
#define LC_ENC32     0x21u
#define LC_ENC64     0x2cu
#define SD_MAX_SLICES 16

static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static void     wr32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static uint32_t rbe32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}
static uint64_t rbe64(const uint8_t *p) { return (uint64_t)rbe32(p) << 32 | rbe32(p + 4); }

typedef struct { uint64_t off, size; } SDSlice;

typedef struct {
    int found;
    uint64_t cmd_off;
    uint32_t cryptoff, cryptsize, cryptid;
    uint32_t cputype, cpusubtype;
} SDEnc;

static int sd_list_slices(const uint8_t *m, size_t len, SDSlice *out, int max) {
    if (len < 32) return 0;
    uint32_t be = rbe32(m);
    if (be == FAT_MAGIC32 || be == FAT_MAGIC64) {
        uint32_t n = rbe32(m + 4);
        if (n == 0 || n > (uint32_t)max) return 0;
        size_t esz = be == FAT_MAGIC32 ? 20 : 32;
        if (8 + (uint64_t)n * esz > len) return 0;
        for (uint32_t i = 0; i < n; i++) {
            const uint8_t *a = m + 8 + i * esz;
            uint64_t off = be == FAT_MAGIC32 ? rbe32(a + 8)  : rbe64(a + 8);
            uint64_t sz  = be == FAT_MAGIC32 ? rbe32(a + 12) : rbe64(a + 16);
            if (off + sz > len || off + sz < off) return -1;
            out[i].off = off; out[i].size = sz;
        }
        return (int)n;
    }
    uint32_t le = rd32(m);
    if (le == MH_MAGIC64 || le == MH_MAGIC32) { out[0].off = 0; out[0].size = len; return 1; }
    return 0;
}

static int sd_slice_enc(const uint8_t *m, SDSlice s, SDEnc *e) {
    memset(e, 0, sizeof *e);
    if (s.size < 32) return -1;
    const uint8_t *h = m + s.off;
    uint32_t magic = rd32(h);
    size_t hsz;
    if (magic == MH_MAGIC64) hsz = 32;
    else if (magic == MH_MAGIC32) hsz = 28;
    else return -1;
    e->cputype = rd32(h + 4);
    e->cpusubtype = rd32(h + 8);
    uint32_t ncmds = rd32(h + 16), sizeofcmds = rd32(h + 20);
    uint64_t end = hsz + (uint64_t)sizeofcmds;
    if (end > s.size) return -1;
    uint64_t p = hsz;
    for (uint32_t i = 0; i < ncmds; i++) {
        if (p + 8 > end) return -1;
        uint32_t cmd = rd32(h + p), csz = rd32(h + p + 4);
        if (csz < 8 || p + csz > end) return -1;
        if ((cmd == LC_ENC32 || cmd == LC_ENC64) && csz >= 20) {
            e->found = 1;
            e->cmd_off = s.off + p;
            e->cryptoff = rd32(h + p + 8);
            e->cryptsize = rd32(h + p + 12);
            e->cryptid = rd32(h + p + 16);
            if ((uint64_t)e->cryptoff + e->cryptsize > s.size) return -1;
            return 0;
        }
        p += csz;
    }
    return 0;
}

static const char *sd_cpu_name(uint32_t t, uint32_t st) {
    if (t == 0x0100000c) return (st & 0xff) == 2 ? "arm64e" : "arm64";
    if (t == 12) return "armv7";
    return "cpu?";
}

static int sd_is_macho(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    uint8_t b[4]; ssize_t n = read(fd, b, 4); close(fd);
    if (n != 4) return 0;
    uint32_t le = rd32(b), be = rbe32(b);
    return le == MH_MAGIC64 || le == MH_MAGIC32 || be == FAT_MAGIC32 || be == FAT_MAGIC64;
}

// ------------------------------------------------------------------ //
// ZIP (IPA) writer (ported from sd_engine.c)                         //
// ------------------------------------------------------------------ //

typedef struct {
    char *name;
    uint32_t crc, ext;
    uint64_t csize, usize, off;
    uint16_t method, dtime, ddate;
} ZEntry;

typedef struct { FILE *f; ZEntry *e; size_t n, cap; int level; } Zip;

static void w16(FILE *f, uint16_t v) { uint8_t b[2] = { v & 0xff, v >> 8 }; fwrite(b, 1, 2, f); }
static void w32(FILE *f, uint32_t v) { uint8_t b[4] = { v, v >> 8, v >> 16, v >> 24 }; fwrite(b, 1, 4, f); }
static void w64(FILE *f, uint64_t v) { w32(f, (uint32_t)v); w32(f, (uint32_t)(v >> 32)); }

static void sd_dos_time(time_t t, uint16_t *dtime, uint16_t *ddate) {
    struct tm tm; localtime_r(&t, &tm);
    if (tm.tm_year < 80) { *dtime = 0; *ddate = (1 << 5) | 1; return; }
    *dtime = (uint16_t)(tm.tm_hour << 11 | tm.tm_min << 5 | tm.tm_sec / 2);
    *ddate = (uint16_t)((tm.tm_year - 80) << 9 | (tm.tm_mon + 1) << 5 | tm.tm_mday);
}

static int zip_write_data(Zip *z, FILE *in, ZEntry *ent) {
    static unsigned char ibuf[1 << 18], obuf[1 << 18];
    uLong crc = crc32(0L, Z_NULL, 0);
    uint64_t usize = 0, csize = 0; size_t n;
    if (ent->method == 0) {
        while ((n = fread(ibuf, 1, sizeof ibuf, in)) > 0) {
            crc = crc32(crc, ibuf, (uInt)n);
            if (fwrite(ibuf, 1, n, z->f) != n) return -1;
            usize += n;
        }
        csize = usize;
    } else {
        z_stream zs; memset(&zs, 0, sizeof zs);
        if (deflateInit2(&zs, z->level, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY) != Z_OK) return -1;
        int flush;
        do {
            n = fread(ibuf, 1, sizeof ibuf, in);
            if (ferror(in)) { deflateEnd(&zs); return -1; }
            flush = feof(in) ? Z_FINISH : Z_NO_FLUSH;
            crc = crc32(crc, ibuf, (uInt)n);
            usize += n;
            zs.next_in = ibuf; zs.avail_in = (uInt)n;
            do {
                zs.next_out = obuf; zs.avail_out = sizeof obuf;
                deflate(&zs, flush);
                size_t have = sizeof obuf - zs.avail_out;
                if (fwrite(obuf, 1, have, z->f) != have) { deflateEnd(&zs); return -1; }
                csize += have;
            } while (zs.avail_out == 0);
        } while (flush != Z_FINISH);
        deflateEnd(&zs);
    }
    ent->crc = (uint32_t)crc; ent->usize = usize; ent->csize = csize;
    return 0;
}

static int zip_add(Zip *z, const char *path, const char *name, const struct stat *st) {
    ZEntry ent; memset(&ent, 0, sizeof ent);
    int isdir = S_ISDIR(st->st_mode), islnk = S_ISLNK(st->st_mode);
    size_t nlen = strlen(name);
    ent.name = malloc(nlen + 2);
    if (!ent.name) return -1;
    memcpy(ent.name, name, nlen + 1);
    if (isdir && (nlen == 0 || name[nlen - 1] != '/')) { ent.name[nlen++] = '/'; ent.name[nlen] = 0; }
    ent.off = (uint64_t)ftello(z->f);
    ent.ext = ((uint32_t)st->st_mode & 0xffff) << 16;
    ent.method = (isdir || islnk || z->level == 0) ? 0 : 8;
    sd_dos_time(st->st_mtime, &ent.dtime, &ent.ddate);
    if (ent.off > 0xffffffffULL) { sd_err(@"IPA would exceed 4 GB"); free(ent.name); return -1; }

    w32(z->f, 0x04034b50); w16(z->f, 20); w16(z->f, 0x0800); w16(z->f, ent.method);
    w16(z->f, ent.dtime); w16(z->f, ent.ddate);
    w32(z->f, 0); w32(z->f, 0); w32(z->f, 0);
    w16(z->f, (uint16_t)nlen); w16(z->f, 0);
    fwrite(ent.name, 1, nlen, z->f);

    if (islnk) {
        char target[PATH_MAX];
        ssize_t n = readlink(path, target, sizeof target);
        if (n < 0) { free(ent.name); return -1; }
        ent.crc = (uint32_t)crc32(crc32(0L, Z_NULL, 0), (const Bytef *)target, (uInt)n);
        ent.usize = ent.csize = (uint64_t)n;
        fwrite(target, 1, (size_t)n, z->f);
    } else if (!isdir) {
        FILE *in = fopen(path, "rb");
        if (!in) { free(ent.name); return -1; }
        int rc = zip_write_data(z, in, &ent);
        fclose(in);
        if (rc) { free(ent.name); return -1; }
    }
    if (ent.usize > 0xffffffffULL || ent.csize > 0xffffffffULL) {
        sd_err(@"%s is over 4 GB", name); free(ent.name); return -1;
    }
    off_t end = ftello(z->f);
    fseeko(z->f, (off_t)ent.off + 14, SEEK_SET);
    w32(z->f, ent.crc); w32(z->f, (uint32_t)ent.csize); w32(z->f, (uint32_t)ent.usize);
    fseeko(z->f, end, SEEK_SET);

    if (z->n == z->cap) {
        size_t cap = z->cap ? z->cap * 2 : 1024;
        ZEntry *ne = realloc(z->e, cap * sizeof *ne);
        if (!ne) { free(ent.name); return -1; }
        z->e = ne; z->cap = cap;
    }
    z->e[z->n++] = ent;
    g_done++;
    if ((g_done & 31) == 0 || g_done == g_total) sd_phase(2);
    return 0;
}

static int zip_tree(Zip *z, const char *path, const char *name) {
    struct stat st;
    if (lstat(path, &st)) return -1;
    if (zip_add(z, path, name, &st)) return -1;
    if (!S_ISDIR(st.st_mode)) return 0;
    DIR *d = opendir(path);
    if (!d) return -1;
    struct dirent *e; char cp[PATH_MAX], cn[PATH_MAX]; int rc = 0;
    while ((e = readdir(d))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        if (sd_join(cp, sizeof cp, path, e->d_name) || sd_join(cn, sizeof cn, name, e->d_name)) { rc = -1; break; }
        if (zip_tree(z, cp, cn)) { rc = -1; break; }
    }
    closedir(d);
    return rc;
}

static int zip_finish(Zip *z) {
    uint64_t cd_off = (uint64_t)ftello(z->f);
    for (size_t i = 0; i < z->n; i++) {
        ZEntry *e = &z->e[i];
        size_t nlen = strlen(e->name);
        w32(z->f, 0x02014b50); w16(z->f, 0x0314); w16(z->f, 20); w16(z->f, 0x0800);
        w16(z->f, e->method); w16(z->f, e->dtime); w16(z->f, e->ddate);
        w32(z->f, e->crc); w32(z->f, (uint32_t)e->csize); w32(z->f, (uint32_t)e->usize);
        w16(z->f, (uint16_t)nlen); w16(z->f, 0); w16(z->f, 0); w16(z->f, 0); w16(z->f, 0);
        w32(z->f, e->ext); w32(z->f, (uint32_t)e->off);
        fwrite(e->name, 1, nlen, z->f);
    }
    uint64_t cd_end = (uint64_t)ftello(z->f);
    uint64_t cd_size = cd_end - cd_off;
    int need64 = z->n > 0xffff || cd_off > 0xffffffffULL || cd_size > 0xffffffffULL;
    if (need64) {
        w32(z->f, 0x06064b50); w64(z->f, 44); w16(z->f, 0x0314); w16(z->f, 45);
        w32(z->f, 0); w32(z->f, 0); w64(z->f, z->n); w64(z->f, z->n);
        w64(z->f, cd_size); w64(z->f, cd_off);
        w32(z->f, 0x07064b50); w32(z->f, 0); w64(z->f, cd_end); w32(z->f, 1);
    }
    uint16_t cnt = z->n > 0xffff ? 0xffff : (uint16_t)z->n;
    w32(z->f, 0x06054b50); w16(z->f, 0); w16(z->f, 0); w16(z->f, cnt); w16(z->f, cnt);
    w32(z->f, cd_size > 0xffffffffULL ? 0xffffffffu : (uint32_t)cd_size);
    w32(z->f, cd_off > 0xffffffffULL ? 0xffffffffu : (uint32_t)cd_off);
    w16(z->f, 0);
    for (size_t i = 0; i < z->n; i++) free(z->e[i].name);
    free(z->e);
    return ferror(z->f) ? -1 : 0;
}

static int sd_count_entries(const char *path) {
    struct stat st;
    if (lstat(path, &st)) return 0;
    int n = 1;
    if (!S_ISDIR(st.st_mode)) return n;
    DIR *d = opendir(path);
    if (!d) return n;
    struct dirent *e; char c[PATH_MAX];
    while ((e = readdir(d))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        if (sd_join(c, sizeof c, path, e->d_name) == 0) n += sd_count_entries(c);
    }
    closedir(d);
    return n;
}

// ------------------------------------------------------------------ //
// Find the target's loaded Mach-O images by walking its VM map        //
// ------------------------------------------------------------------ //
//
// The toolbox's remote function-call (thread hijack) path is unreliable, so we
// don't use it. Instead we walk the target's vm_map through the kernel (read
// only) to find each loaded image, then read headers/bytes with remoteRead,
// which maps the target's pages via shared memory (no injection).
//
// Returned dict: key -> @{ @"base", @"ct", @"cst" }. Key is the CFBundleExecutable
// for the main binary (MH_EXECUTE), or the dylib's install-name last component
// for frameworks/dylibs (MH_DYLIB).

#define SD_LC_ENCRYPTION_INFO_64 0x2Cu
#define SD_LC_ID_DYLIB           0x0Du
#define SD_MH_EXECUTE            0x2u

static NSDictionary *sd_find_images(RemoteCall *rc, NSString *execName) {
    NSMutableDictionary *map = [NSMutableDictionary dictionary];
    uint64_t proc = procbyname(execName.UTF8String);
    if (!proc) { sd_err(@"couldn't find %@'s process for the memory walk", execName); return map; }
    uint64_t task = taskbyproc(proc);
    uint64_t vmmap = task ? task_get_vm_map(task) : 0;
    if (!vmmap) { sd_err(@"couldn't get %@'s memory map", execName); return map; }

    __block int machoCount = 0, encCount = 0, readOK = 0;
    vmmapiterateentries(vmmap, ^(uint64_t start, uint64_t end, uint64_t entry, BOOL *stop) {
        (void)entry;
        uint64_t len = end - start;
        if (len < 32) return;
        if (len > 0x4000) len = 0x4000;
        uint8_t hdr[0x4000];
        if (![rc remoteRead:start to:hdr size:len]) return;
        readOK++;
        if (rd32(hdr) != MH_MAGIC64) return;
        machoCount++;
        uint32_t cputype = rd32(hdr + 4), cpusub = rd32(hdr + 8);
        uint32_t filetype = rd32(hdr + 12), ncmds = rd32(hdr + 16);
        uint64_t p = 32;
        NSString *installName = nil;
        BOOL enc = NO;
        for (uint32_t i = 0; i < ncmds && p + 8 <= len; i++) {
            uint32_t cmd = rd32(hdr + p), csz = rd32(hdr + p + 4);
            if (csz < 8 || p + csz > len) break;
            if (cmd == SD_LC_ENCRYPTION_INFO_64 && csz >= 20) {
                if (rd32(hdr + p + 16) != 0) enc = YES;         // cryptid
            } else if (cmd == SD_LC_ID_DYLIB && csz > 24) {
                uint32_t nameoff = rd32(hdr + p + 8);
                if (nameoff >= 8 && p + nameoff < len) {
                    const char *s = (const char *)(hdr + p + nameoff);
                    size_t maxs = (size_t)(len - (p + nameoff));
                    installName = [[NSString alloc] initWithBytes:s length:strnlen(s, maxs)
                                                         encoding:NSUTF8StringEncoding];
                }
            }
            p += csz;
        }
        if (!enc) return;
        encCount++;
        NSDictionary *rec = @{ @"base": @(start), @"ct": @(cputype), @"cst": @(cpusub) };
        if (filetype == SD_MH_EXECUTE) map[execName] = rec;
        else if (installName.length) map[installName.lastPathComponent] = rec;
    });

    if (readOK == 0) sd_err(@"couldn't read %@'s memory (shared-memory mapping failed)", execName);
    else sd_out(@"memory map: %d Mach-O images, %d encrypted", machoCount, encCount);
    return map;
}

// ------------------------------------------------------------------ //
// Decrypt one file in the copied bundle, in place                    //
// ------------------------------------------------------------------ //

static void sd_decrypt_file(const char *copied, NSString *relKey, NSDictionary *img,
                            RemoteCall *rc, int *decrypted, int *plain, int *failed) {
    if (!sd_is_macho(copied)) return;

    int fd = open(copied, O_RDWR);
    if (fd < 0) { sd_err(@"can't open %@", relKey); (*failed)++; return; }
    struct stat st;
    if (fstat(fd, &st) || st.st_size < 32) { close(fd); return; }
    uint8_t *m = mmap(NULL, (size_t)st.st_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED) { close(fd); sd_err(@"mmap failed for %@", relKey); (*failed)++; return; }

    SDSlice sl[SD_MAX_SLICES];
    int ns = sd_list_slices(m, (size_t)st.st_size, sl, SD_MAX_SLICES);
    if (ns <= 0) { munmap(m, (size_t)st.st_size); close(fd); return; }

    uint64_t base = [img[@"base"] unsignedLongLongValue];
    uint32_t ict = [img[@"ct"] unsignedIntValue];
    uint32_t icst = [img[@"cst"] unsignedIntValue];

    int touched = 0;
    for (int i = 0; i < ns; i++) {
        SDEnc e;
        if (sd_slice_enc(m, sl[i], &e)) continue;
        if (!e.found || e.cryptid == 0) continue;
        // Only the slice matching the running process's arch is in memory.
        if (e.cputype != ict || (e.cpusubtype & 0xff) != (icst & 0xff)) continue;

        uint64_t src = base + e.cryptoff;
        uint8_t *dst = m + sl[i].off + e.cryptoff;
        uint32_t left = e.cryptsize, off = 0;
        int ok = 1;
        while (left) {
            uint32_t chunk = left > (1u << 20) ? (1u << 20) : left;
            if (![rc remoteRead:src + off to:dst + off size:chunk]) { ok = 0; break; }
            off += chunk; left -= chunk;
        }
        if (!ok) {
            sd_err(@"FAILED %@ [%s]: remote read error", relKey, sd_cpu_name(e.cputype, e.cpusubtype));
            (*failed)++;
            continue;
        }
        wr32(m + e.cmd_off + 16, 0);   // cryptid = 0
        touched = 1;
        sd_out(@"decrypted %@ [%s]", relKey, sd_cpu_name(e.cputype, e.cpusubtype));
    }
    msync(m, (size_t)st.st_size, MS_SYNC);
    munmap(m, (size_t)st.st_size);
    close(fd);

    if (touched) (*decrypted)++;
    else (*plain)++;
    g_done++;
    sd_phase(1);
}

// Recursively collect encrypted machos (relative key -> copied path).
static void sd_collect(const char *copiedRoot, const char *dir, NSString *rel,
                       NSMutableDictionary *out) {
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *e; char child[PATH_MAX];
    while ((e = readdir(d))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        if (sd_join(child, sizeof child, dir, e->d_name)) continue;
        NSString *crel = rel.length ? [rel stringByAppendingPathComponent:@(e->d_name)] : @(e->d_name);
        struct stat st;
        if (lstat(child, &st)) continue;
        if (S_ISDIR(st.st_mode)) sd_collect(copiedRoot, child, crel, out);
        else if (S_ISREG(st.st_mode) && sd_is_macho(child)) out[crel] = @(child);
    }
    closedir(d);
}

// ------------------------------------------------------------------ //
// App listing                                                        //
// ------------------------------------------------------------------ //

static id sd_default_workspace(void) {
    Class ws = NSClassFromString(@"LSApplicationWorkspace");
    if (!ws) return nil;
    SEL sel = NSSelectorFromString(@"defaultWorkspace");
    if (![ws respondsToSelector:sel]) return nil;
    #pragma clang diagnostic push
    #pragma clang diagnostic ignored "-Warc-performSelector-leaks"
    return [ws performSelector:sel];
    #pragma clang diagnostic pop
}

// Safe performSelector returning an object, nil if unsupported.
static id sd_call0(id obj, NSString *name) {
    if (!obj) return nil;
    SEL s = NSSelectorFromString(name);
    if (![obj respondsToSelector:s]) return nil;
    #pragma clang diagnostic push
    #pragma clang diagnostic ignored "-Warc-performSelector-leaks"
    return [obj performSelector:s];
    #pragma clang diagnostic pop
}

static NSString *sd_str(id v) { return [v isKindOfClass:[NSString class]] ? v : nil; }

// Fallback: enumerate installed .app bundles directly (needs the exploit's
// filesystem access). Adds any not already present (keyed by bundle id).
static void sd_scan_bundle_dir(NSMutableArray *out, NSMutableSet *seen) {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *root = @"/var/containers/Bundle/Application";
    NSArray *uuids = [fm contentsOfDirectoryAtPath:root error:nil];
    for (NSString *uuid in uuids) {
        if ([uuid hasPrefix:@"."]) continue;
        NSString *dir = [root stringByAppendingPathComponent:uuid];
        for (NSString *item in [fm contentsOfDirectoryAtPath:dir error:nil]) {
            if (![item.pathExtension isEqualToString:@"app"]) continue;
            NSString *path = [dir stringByAppendingPathComponent:item];
            NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:
                                  [path stringByAppendingPathComponent:@"Info.plist"]];
            if (!info) continue;
            NSString *bid = sd_str(info[@"CFBundleIdentifier"]);
            if (!bid || [seen containsObject:bid]) continue;
            NSString *name = sd_str(info[@"CFBundleDisplayName"])
                           ?: sd_str(info[@"CFBundleName"])
                           ?: item.stringByDeletingPathExtension;
            [seen addObject:bid];
            [out addObject:@{ @"name": name, @"bundleID": bid, @"path": path }];
        }
    }
}

NSArray<NSDictionary *> *SDListUserApps(void) {
    NSMutableArray *result = [NSMutableArray array];
    NSMutableSet *seen = [NSMutableSet set];

    // Primary: LSApplicationWorkspace (via performSelector, not KVC — on iOS 18
    // KVC on these proxies often returns nil and silently drops every app).
    id workspace = sd_default_workspace();
    if (workspace) {
        id apps = sd_call0(workspace, @"allApplications");
        if (![apps isKindOfClass:[NSArray class]] || [apps count] == 0)
            apps = sd_call0(workspace, @"allInstalledApplications");
        if ([apps isKindOfClass:[NSArray class]]) {
            for (id proxy in (NSArray *)apps) {
                NSString *type = sd_str(sd_call0(proxy, @"applicationType"));
                if ([type isEqualToString:@"System"] || [type isEqualToString:@"Internal"]) continue;
                NSString *bid = sd_str(sd_call0(proxy, @"applicationIdentifier"))
                              ?: sd_str(sd_call0(proxy, @"bundleIdentifier"));
                id urlObj = sd_call0(proxy, @"bundleURL");
                NSString *path = [urlObj isKindOfClass:[NSURL class]] ? [(NSURL *)urlObj path] : nil;
                NSString *name = sd_str(sd_call0(proxy, @"localizedName"));
                if (!bid || !path || [seen containsObject:bid]) continue;
                [seen addObject:bid];
                [result addObject:@{ @"name": name ?: bid, @"bundleID": bid, @"path": path }];
            }
        }
    }

    // Fallback / supplement: direct filesystem scan.
    sd_scan_bundle_dir(result, seen);

    [result sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        return [a[@"name"] localizedCaseInsensitiveCompare:b[@"name"]];
    }];
    return result;
}

// ------------------------------------------------------------------ //
// Launch + attach                                                    //
// ------------------------------------------------------------------ //

static void sd_launch_app(NSString *bundleID) {
    id workspace = sd_default_workspace();
    if (!workspace) return;
    SEL sel = NSSelectorFromString(@"openApplicationWithBundleID:");
    if ([workspace respondsToSelector:sel]) {
        #pragma clang diagnostic push
        #pragma clang diagnostic ignored "-Warc-performSelector-leaks"
        [workspace performSelector:sel withObject:bundleID];
        #pragma clang diagnostic pop
    }
}

static RemoteCall *sd_attach(NSString *execName) {
    const char *nm = execName.UTF8String;
    for (int i = 0; i < 60; i++) {   // ~30s
        if (procbyname(nm)) {        // only try once the target is actually running
            for (int bypass = 0; bypass < 2; bypass++) {
                RemoteCall *rc = [[RemoteCall alloc] initWithProcess:execName
                                                  useMigFilterBypass:(bypass == 1)];
                // Reads use shared-memory page mapping, not function calls, so a
                // non-nil instance is enough — we validate by reading memory next.
                if (rc) return rc;
            }
        }
        usleep(500 * 1000);
    }
    return nil;
}

// ------------------------------------------------------------------ //
// Public entry                                                       //
// ------------------------------------------------------------------ //

NSString *SDDecryptApp(NSString *bundlePath, NSString *bundleID, NSString *outDir,
                       int *decrypted, int *failed,
                       SDDecryptLog logcb, SDDecryptProgress progresscb) {
    g_log = logcb; g_progress = progresscb; g_done = g_total = 0;
    if (decrypted) *decrypted = 0;
    if (failed) *failed = 0;

    @autoreleasepool {
        if (!ds_is_ready()) { sd_err(@"Kernel exploit is not ready. Run it first."); return nil; }

        NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:
                              [bundlePath stringByAppendingPathComponent:@"Info.plist"]];
        NSString *execName = info[@"CFBundleExecutable"];
        NSString *appName = bundlePath.lastPathComponent;      // App.app
        if (!execName) { sd_err(@"no CFBundleExecutable in Info.plist"); return nil; }
        NSString *ver = info[@"CFBundleShortVersionString"] ?: @"unknown";
        NSString *safeBID = [[bundleID componentsSeparatedByCharactersInSet:
                              [[NSCharacterSet alphanumericCharacterSet] invertedSet]]
                             componentsJoinedByString:@"_"];

        if (sd_mkdir_p(outDir.fileSystemRepresentation)) { sd_err(@"can't create %@", outDir); return nil; }
        NSString *work = [outDir stringByAppendingPathComponent:
                          [NSString stringWithFormat:@".work-%d", getpid()]];
        NSString *payload = [work stringByAppendingPathComponent:@"Payload"];
        NSString *dstApp = [payload stringByAppendingPathComponent:appName];
        NSString *ipa = [outDir stringByAppendingPathComponent:
                         [NSString stringWithFormat:@"%@_%@_decrypted.ipa", safeBID, ver]];
        NSString *part = [ipa stringByAppendingString:@".part"];

        sd_rm_tree(work.fileSystemRepresentation);
        if (sd_mkdir_p(payload.fileSystemRepresentation)) { sd_err(@"can't create work folder"); return nil; }

        // 1. copy bundle
        sd_out(@"Copying %@…", appName);
        sd_phase(0);
        if (sd_copy_tree(bundlePath.fileSystemRepresentation, dstApp.fileSystemRepresentation)) {
            sd_err(@"copying the app failed"); sd_rm_tree(work.fileSystemRepresentation); return nil;
        }

        // 2. launch + attach
        sd_out(@"Launching %@…", execName);
        sd_launch_app(bundleID);
        RemoteCall *rc = sd_attach(execName);
        if (!rc) {
            if (procbyname(execName.UTF8String))
                sd_err(@"%@ is running but attach failed — it may be too hardened to inject into.", execName);
            else
                sd_err(@"%@ didn't come up. Keep it and controller open, don't lock the screen, and try again.", execName);
            sd_rm_tree(work.fileSystemRepresentation);
            return nil;
        }

        NSDictionary *images = sd_find_images(rc, execName);
        if (images.count == 0) {
            sd_err(@"found no encrypted binaries in %@'s memory — nothing to decrypt.", execName);
            sd_rm_tree(work.fileSystemRepresentation);
            return nil;
        }

        // 3. decrypt each encrypted macho that is loaded in the target
        sd_out(@"Decrypting binaries…");
        NSMutableDictionary *machos = [NSMutableDictionary dictionary];
        sd_collect(dstApp.fileSystemRepresentation, dstApp.fileSystemRepresentation, @"", machos);
        g_done = 0; g_total = (int)machos.count; sd_phase(1);

        int dec = 0, plain = 0, fail = 0, skipped = 0;
        for (NSString *rel in machos) {
            // Main binary matches by exec name; frameworks/dylibs by file name.
            NSString *key = [rel isEqualToString:execName] ? execName : rel.lastPathComponent;
            NSDictionary *img = images[key];
            if (!img) { skipped++; g_done++; sd_phase(1); continue; }  // not loaded (e.g. appex)
            const char *cp = [machos[rel] fileSystemRepresentation];
            sd_decrypt_file(cp, rel, img, rc, &dec, &plain, &fail);
        }
        if (skipped) sd_out(@"%d binaries not loaded in the app process, left as-is (e.g. extensions)", skipped);

        crashproc(execName.UTF8String);   // close the app we launched for reading

        // 4. pack IPA
        sd_out(@"Packing IPA…");
        g_done = 0; g_total = sd_count_entries(payload.fileSystemRepresentation); sd_phase(2);
        Zip z; memset(&z, 0, sizeof z); z.level = 6;
        z.f = fopen(part.fileSystemRepresentation, "wb");
        int zrc = -1;
        if (z.f) {
            char saved[PATH_MAX];
            if (getcwd(saved, sizeof saved) && chdir(work.fileSystemRepresentation) == 0) {
                zrc = zip_tree(&z, "Payload", "Payload");
                if (zrc == 0) zrc = zip_finish(&z);
                if (chdir(saved)) {}
            }
            if (fclose(z.f)) zrc = -1;
        }

        NSString *outPath = nil;
        if (zrc == 0 && rename(part.fileSystemRepresentation, ipa.fileSystemRepresentation) == 0) {
            outPath = ipa;
        } else {
            sd_err(@"writing the IPA failed: %s", strerror(errno));
            unlink(part.fileSystemRepresentation);
        }
        sd_rm_tree(work.fileSystemRepresentation);

        if (decrypted) *decrypted = dec;
        if (failed) *failed = fail;
        sd_out(@"%d binaries: %d decrypted, %d not encrypted, %d failed",
               (int)machos.count, dec, plain, fail);
        if (outPath) sd_out(@"Done: %@", outPath);
        return outPath;
    }
}
