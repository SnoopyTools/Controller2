//
//  SDDecrypt.m
//  controller
//
//  App Decrypt: copies the bundle, decrypts the main executable by reading its
//  __TEXT out of the running process through the kernel (Lara's tested decrypt
//  engine, kexploit/decrypt.m — no injection), and repacks an IPA.
//

#import "SDDecrypt.h"
#import <UIKit/UIKit.h>
#import <sys/stat.h>
#import <dirent.h>
#import <fcntl.h>
#import <unistd.h>
#import <errno.h>
#import <limits.h>
#import <zlib.h>

#import "darksword.h"   // ds_is_ready
#import "decrypt.h"     // decrypt_app, set_log_callback, set_progress_callback

// ------------------------------------------------------------------ //
// Logging / progress                                                 //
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

// decrypt.m routes its logs/progress through these C trampolines.
static void sd_dc_log(const char *m) { if (m) sd_out(@"%s", m); }
static void sd_dc_prog(double p) { g_done = (int)(p * 100); g_total = 100; sd_phase(1); }

// ------------------------------------------------------------------ //
// Path & file helpers                                                //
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
// ZIP (IPA) writer: deflate or store, ZIP64 end records               //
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
            NSString *exec = sd_str(info[@"CFBundleExecutable"]);
            if (!bid || !exec || [seen containsObject:bid]) continue;
            NSString *name = sd_str(info[@"CFBundleDisplayName"])
                           ?: sd_str(info[@"CFBundleName"])
                           ?: item.stringByDeletingPathExtension;
            [seen addObject:bid];
            [out addObject:@{ @"name": name, @"bundleID": bid, @"path": path, @"exec": exec }];
        }
    }
}

NSArray<NSDictionary *> *SDListUserApps(void) {
    NSMutableArray *result = [NSMutableArray array];
    NSMutableSet *seen = [NSMutableSet set];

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
                NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:
                                      [path stringByAppendingPathComponent:@"Info.plist"]];
                NSString *exec = sd_str(info[@"CFBundleExecutable"]);
                if (!exec) continue;
                [seen addObject:bid];
                [result addObject:@{ @"name": name ?: bid, @"bundleID": bid, @"path": path, @"exec": exec }];
            }
        }
    }

    sd_scan_bundle_dir(result, seen);

    [result sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        return [a[@"name"] localizedCaseInsensitiveCompare:b[@"name"]];
    }];
    return result;
}

// ------------------------------------------------------------------ //
// Public entry — app must already be running (launched by the UI)     //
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
        g_done = g_total = 0; sd_phase(0);
        if (sd_copy_tree(bundlePath.fileSystemRepresentation, dstApp.fileSystemRepresentation)) {
            sd_err(@"copying the app failed"); sd_rm_tree(work.fileSystemRepresentation); return nil;
        }

        // 2. decrypt the main executable in place (reads the running process's
        //    memory via the kernel; the app must already be running).
        sd_out(@"Decrypting %@…", execName);
        g_done = 0; g_total = 100; sd_phase(1);
        NSString *mainBin = [dstApp stringByAppendingPathComponent:execName];
        set_log_callback(sd_dc_log);
        set_progress_callback(sd_dc_prog);
        int r = decrypt_app(dstApp.fileSystemRepresentation, execName.UTF8String, mainBin.fileSystemRepresentation);
        set_log_callback(NULL);
        set_progress_callback(NULL);
        if (r != 0) {
            sd_err(@"decryption failed — make sure %@ is open and the sandbox escape has been run.", execName);
            sd_rm_tree(work.fileSystemRepresentation);
            if (failed) *failed = 1;
            return nil;
        }
        if (decrypted) *decrypted = 1;
        sd_out(@"decrypted %@", execName);

        // 3. pack IPA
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

        if (outPath) sd_out(@"Done: %@", outPath);
        return outPath;
    }
}
