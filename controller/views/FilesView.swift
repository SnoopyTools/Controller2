//
//  FilesView.swift
//  controller
//
//  The app's main screen: a filesystem browser. With the sandbox escape /
//  self-root active (granted automatically at launch) the standard file APIs
//  reach the whole device, so this behaves like a lightweight, modern Filza.
//

import SwiftUI
import UIKit

// MARK: - Model

private enum FileKind {
    case folder, image, archive, binary, text, audio, video, plist, code, other

    static func of(path: String, isDir: Bool) -> FileKind {
        if isDir { return .folder }
        switch (path as NSString).pathExtension.lowercased() {
        case "png", "jpg", "jpeg", "gif", "heic", "webp", "tiff", "bmp", "icns": return .image
        case "zip", "ipa", "deb", "tar", "gz", "7z", "rar", "xz", "bz2": return .archive
        case "dylib", "framework", "a", "o", "so", "bin": return .binary
        case "txt", "log", "md", "csv", "cfg", "conf", "ini", "yml", "yaml", "json": return .text
        case "mp3", "wav", "aac", "m4a", "caf", "flac", "aiff": return .audio
        case "mp4", "mov", "m4v", "avi", "mkv", "ts": return .video
        case "plist", "strings", "entitlements": return .plist
        case "swift", "m", "mm", "h", "c", "cpp", "sh", "py", "js", "html", "css": return .code
        default: return .other
        }
    }

    var symbol: String {
        switch self {
        case .folder:  return "folder.fill"
        case .image:   return "photo.fill"
        case .archive: return "doc.zipper"
        case .binary:  return "gearshape.2.fill"
        case .text:    return "doc.text.fill"
        case .audio:   return "music.note"
        case .video:   return "film.fill"
        case .plist:   return "list.bullet.rectangle.fill"
        case .code:    return "chevron.left.forwardslash.chevron.right"
        case .other:   return "doc.fill"
        }
    }

    var tint: Color {
        switch self {
        case .folder:  return .purple
        case .image:   return .green
        case .archive: return .orange
        case .binary:  return .red
        case .text:    return .blue
        case .audio:   return .pink
        case .video:   return .indigo
        case .plist:   return .teal
        case .code:    return .cyan
        case .other:   return Color(white: 0.6)
        }
    }
}

private struct FSItem: Identifiable {
    let id: String          // full path
    let name: String
    let path: String
    let isDir: Bool
    let size: Int64
    let modified: Date?
    let kind: FileKind
    let symlink: Bool
    var display: String? = nil   // resolved app name for UUID containers
}

// MARK: - Listing helpers

private enum FS {
    static func list(_ dir: String, resolveNames: Bool = true) -> [FSItem] {
        let fm = FileManager.default
        guard let names = try? fm.contentsOfDirectory(atPath: dir) else { return [] }
        var items: [FSItem] = []
        for name in names {
            let full = (dir as NSString).appendingPathComponent(name)
            var isDirObjC: ObjCBool = false
            _ = fm.fileExists(atPath: full, isDirectory: &isDirObjC)
            let attrs = try? fm.attributesOfItem(atPath: full)
            let size = (attrs?[.size] as? NSNumber)?.int64Value ?? 0
            let mod = attrs?[.modificationDate] as? Date
            let isSym = (attrs?[.type] as? FileAttributeType) == .typeSymbolicLink
            let isDir = isDirObjC.boolValue
            let display = (resolveNames && isDir && isUUID(name)) ? resolveAppName(full) : nil
            items.append(FSItem(id: full, name: name, path: full,
                                isDir: isDir, size: size, modified: mod,
                                kind: FileKind.of(path: full, isDir: isDir),
                                symlink: isSym, display: display))
        }
        return items.sorted {
            if $0.isDir != $1.isDir { return $0.isDir && !$1.isDir }
            let a = $0.display ?? $0.name, b = $1.display ?? $1.name
            return a.localizedCaseInsensitiveCompare(b) == .orderedAscending
        }
    }

    /// 8-4-4-4-12 hex, i.e. an app/data container folder name.
    static func isUUID(_ s: String) -> Bool {
        s.count == 36 && UUID(uuidString: s) != nil
    }

    /// Resolve a UUID container folder to a human-readable app name.
    /// Bundle container -> the .app's CFBundleDisplayName/CFBundleName.
    /// Data container  -> the bundle id from the container metadata plist.
    static func resolveAppName(_ dir: String) -> String? {
        let fm = FileManager.default
        if let kids = try? fm.contentsOfDirectory(atPath: dir),
           let app = kids.first(where: { ($0 as NSString).pathExtension == "app" }) {
            let info = dir + "/" + app + "/Info.plist"
            if let d = NSDictionary(contentsOfFile: info) {
                if let n = d["CFBundleDisplayName"] as? String, !n.isEmpty { return n }
                if let n = d["CFBundleName"] as? String, !n.isEmpty { return n }
            }
            return (app as NSString).deletingPathExtension
        }
        let meta = dir + "/.com.apple.mobile_container_manager.metadata.plist"
        if let d = NSDictionary(contentsOfFile: meta),
           let bid = d["MCMMetadataIdentifier"] as? String, !bid.isEmpty {
            // Prefer a friendly name from the matching bundle; fall back to the id.
            return bundleDisplayName(forBundleID: bid) ?? bid
        }
        return nil
    }

    // Bundle-id -> display-name map, built once by scanning the app bundles.
    private static let cacheLock = NSLock()
    private static var bundleNames: [String: String]?

    static func bundleDisplayName(forBundleID bid: String) -> String? {
        cacheLock.lock(); defer { cacheLock.unlock() }
        if bundleNames == nil { bundleNames = scanBundleNames() }
        return bundleNames?[bid]
    }

    private static func scanBundleNames() -> [String: String] {
        var map: [String: String] = [:]
        let fm = FileManager.default
        let root = "/var/containers/Bundle/Application"
        guard let uuids = try? fm.contentsOfDirectory(atPath: root) else { return map }
        for u in uuids {
            let dir = root + "/" + u
            guard let kids = try? fm.contentsOfDirectory(atPath: dir),
                  let app = kids.first(where: { ($0 as NSString).pathExtension == "app" }),
                  let d = NSDictionary(contentsOfFile: dir + "/" + app + "/Info.plist"),
                  let bid = d["CFBundleIdentifier"] as? String else { continue }
            let name = (d["CFBundleDisplayName"] as? String)
                ?? (d["CFBundleName"] as? String)
                ?? (app as NSString).deletingPathExtension
            map[bid] = name
        }
        return map
    }

    static func sizeString(_ bytes: Int64) -> String {
        ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file)
    }

    static func dateString(_ date: Date?) -> String {
        guard let date else { return "" }
        let f = DateFormatter()
        f.dateStyle = .short
        f.timeStyle = .short
        return f.string(from: date)
    }
}

// MARK: - Palette

private enum Pal {
    static let bg = Color.black
    static let card = Color(white: 0.11)
    static let cardHi = Color(white: 0.15)
    static let stroke = Color.white.opacity(0.07)
    static let accent = Color.purple
}

// MARK: - Tab root

struct FilesView: View {
    @EnvironmentObject private var mgr: controllermgr
    @AppStorage("accentTheme") private var accentRaw = "purple"

    var body: some View {
        NavigationStack {
            DirectoryView(path: "/", title: "iFilez", isRoot: true)
                .environmentObject(mgr)
        }
        .tint(AccentTheme.color(for: accentRaw))
    }
}

// MARK: - Directory

private struct DirectoryView: View {
    @EnvironmentObject private var mgr: controllermgr
    let path: String
    let title: String
    var isRoot: Bool = false

    @State private var items: [FSItem] = []
    @State private var search = ""
    @State private var loaded = false

    @State private var renaming: FSItem?
    @State private var renameText = ""
    @State private var newFolder = false
    @State private var newFolderName = ""
    @State private var pendingDelete: FSItem?
    @State private var shareURL: URL?
    @State private var showSettings = false

    @AppStorage("accentTheme") private var accentRaw = "purple"
    @AppStorage("resolveAppNames") private var resolveAppNames = true
    private var accent: Color { AccentTheme.color(for: accentRaw) }

    private let shortcuts: [(String, String, String, Color)] = [
        ("Root", "/", "externaldrive.fill", .purple),
        ("var", "/var", "shippingbox.fill", .blue),
        ("Apps", "/var/containers/Bundle/Application", "app.badge.fill", .green),
        ("Mobile", "/var/mobile", "person.crop.circle.fill", .orange),
        ("Docs", "/var/mobile/Documents", "doc.on.doc.fill", .teal),
        ("tmp", "/tmp", "clock.arrow.circlepath", .pink)
    ]

    var filtered: [FSItem] {
        guard !search.isEmpty else { return items }
        return items.filter {
            $0.name.localizedCaseInsensitiveContains(search) ||
            ($0.display?.localizedCaseInsensitiveContains(search) ?? false)
        }
    }

    var body: some View {
        ScrollView {
            LazyVStack(spacing: 10) {
                if isRoot { shortcutsStrip }

                pathBar

                if filtered.isEmpty {
                    emptyState
                } else {
                    ForEach(filtered) { item in
                        rowCard(item)
                    }
                }
            }
            .padding(.horizontal, 14)
            .padding(.top, 6)
            .padding(.bottom, 32)
        }
        .background(Pal.bg.ignoresSafeArea())
        .scrollDismissesKeyboard(.immediately)
        .searchable(text: $search, placement: .navigationBarDrawer(displayMode: .always),
                    prompt: "Search this folder")
        .refreshable { reload() }
        .navigationTitle(title)
        .navigationBarTitleDisplayMode(isRoot ? .large : .inline)
        .toolbar {
            if isRoot {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button { showSettings = true } label: {
                        Image(systemName: "gearshape.fill")
                    }
                }
                ToolbarItem(placement: .navigationBarLeading) { rootStatusChip }
                ToolbarItem(placement: .navigationBarTrailing) {
                    NavigationLink {
                        AppDecryptView().environmentObject(mgr)
                    } label: {
                        Image(systemName: "lock.open.fill")
                    }
                }
            }
            ToolbarItem(placement: .navigationBarTrailing) {
                Button { newFolderName = ""; newFolder = true } label: {
                    Image(systemName: "folder.badge.plus")
                }
            }
        }
        .sheet(isPresented: $showSettings) {
            AppSettingsView().environmentObject(mgr)
        }
        .onChange(of: resolveAppNames) { _, _ in reload() }
        .onAppear { if !loaded { reload() } }
        .alert("New Folder", isPresented: $newFolder) {
            TextField("Name", text: $newFolderName)
            Button("Create") { createFolder() }
            Button("Cancel", role: .cancel) {}
        }
        .alert("Rename", isPresented: Binding(get: { renaming != nil },
                                              set: { if !$0 { renaming = nil } })) {
            TextField("Name", text: $renameText)
            Button("Rename") { commitRename() }
            Button("Cancel", role: .cancel) { renaming = nil }
        }
        .alert("Delete \(pendingDelete?.name ?? "")?",
               isPresented: Binding(get: { pendingDelete != nil },
                                    set: { if !$0 { pendingDelete = nil } })) {
            Button("Delete", role: .destructive) { commitDelete() }
            Button("Cancel", role: .cancel) { pendingDelete = nil }
        } message: {
            Text("This can't be undone.")
        }
        .sheet(isPresented: Binding(get: { shareURL != nil },
                                    set: { if !$0 { shareURL = nil } })) {
            if let u = shareURL { ShareSheet(url: u) }
        }
    }

    // MARK: Pieces

    private var shortcutsStrip: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 10) {
                ForEach(shortcuts, id: \.1) { sc in
                    NavigationLink {
                        DirectoryView(path: sc.1, title: sc.0).environmentObject(mgr)
                    } label: {
                        VStack(spacing: 7) {
                            Image(systemName: sc.2)
                                .font(.system(size: 19))
                                .foregroundColor(sc.3)
                                .frame(width: 52, height: 52)
                                .background(sc.3.opacity(0.16))
                                .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                            Text(sc.0).font(.caption2).foregroundColor(.gray)
                        }
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.vertical, 4)
        }
    }

    private var pathBar: some View {
        HStack(spacing: 8) {
            Image(systemName: "folder")
                .font(.caption2).foregroundColor(accent)
            Text(path).font(.system(.caption, design: .monospaced))
                .foregroundColor(.gray).lineLimit(1).truncationMode(.head)
            Spacer()
            if !items.isEmpty {
                Text("\(items.count)")
                    .font(.caption2).foregroundColor(.gray)
                    .padding(.horizontal, 8).padding(.vertical, 3)
                    .background(Capsule().fill(Pal.cardHi))
            }
        }
        .padding(.horizontal, 12).padding(.vertical, 9)
        .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(Pal.card))
    }

    private var emptyState: some View {
        VStack(spacing: 10) {
            Image(systemName: loaded ? (search.isEmpty ? "folder" : "magnifyingglass") : "hourglass")
                .font(.system(size: 30)).foregroundColor(.gray.opacity(0.5))
            Text(loaded ? (search.isEmpty ? "Empty folder" : "No matches") : "Loading…")
                .font(.footnote).foregroundColor(.gray)
        }
        .frame(maxWidth: .infinity).padding(.vertical, 50)
    }

    @ViewBuilder
    private func rowCard(_ item: FSItem) -> some View {
        Group {
            if item.isDir {
                NavigationLink {
                    DirectoryView(path: item.path, title: item.name).environmentObject(mgr)
                } label: { rowContent(item) }
            } else {
                NavigationLink {
                    FileDetailView(item: item).environmentObject(mgr)
                } label: { rowContent(item) }
            }
        }
        .buttonStyle(.plain)
        .contextMenu {
            if !item.isDir {
                Button { shareURL = URL(fileURLWithPath: item.path) } label: {
                    Label("Share", systemImage: "square.and.arrow.up")
                }
            }
            Button { UIPasteboard.general.string = item.path } label: {
                Label("Copy Path", systemImage: "doc.on.clipboard")
            }
            Button { renameText = item.name; renaming = item } label: {
                Label("Rename", systemImage: "pencil")
            }
            Button(role: .destructive) { pendingDelete = item } label: {
                Label("Delete", systemImage: "trash")
            }
        }
    }

    private func rowContent(_ item: FSItem) -> some View {
        let isApp = item.display != nil
        let sym = isApp ? "app.badge.fill" : item.kind.symbol
        let tint = isApp ? accent : item.kind.tint
        return HStack(spacing: 13) {
            Image(systemName: sym)
                .font(.system(size: 18))
                .foregroundColor(tint)
                .frame(width: 44, height: 44)
                .background(tint.opacity(0.16))
                .clipShape(RoundedRectangle(cornerRadius: 11, style: .continuous))
                .overlay(alignment: .bottomTrailing) {
                    if item.symlink {
                        Image(systemName: "arrowshape.turn.up.right.fill")
                            .font(.system(size: 8)).foregroundColor(.white)
                            .padding(3).background(Circle().fill(Color.black.opacity(0.7)))
                            .offset(x: 3, y: 3)
                    }
                }
            VStack(alignment: .leading, spacing: 3) {
                Text(item.display ?? item.name).font(.body).foregroundColor(.white)
                    .lineLimit(1).truncationMode(.middle)
                Text(subtitle(item)).font(.caption2).foregroundColor(.gray)
                    .lineLimit(1).truncationMode(.middle)
            }
            Spacer(minLength: 6)
            Image(systemName: item.isDir ? "chevron.right" : "ellipsis")
                .font(.caption).foregroundColor(.gray.opacity(0.5))
        }
        .padding(11)
        .background(RoundedRectangle(cornerRadius: 14, style: .continuous).fill(Pal.card)
            .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).strokeBorder(Pal.stroke, lineWidth: 1)))
        .contentShape(Rectangle())
    }

    private var rootStatusChip: some View {
        let (text, color, icon): (String, Color, String) = {
            if mgr.sbxready { return ("root", .green, "checkmark.shield.fill") }
            if mgr.dsrunning || mgr.vfsrunning || mgr.sbxrunning { return ("rooting…", .orange, "hourglass") }
            if mgr.dsfailed || mgr.sbxfailed { return ("no root", .red, "xmark.shield.fill") }
            return ("idle", .gray, "shield")
        }()
        return HStack(spacing: 5) {
            Image(systemName: icon).font(.caption2)
            Text(text).font(.caption2.weight(.semibold))
        }
        .foregroundColor(color)
        .padding(.horizontal, 9).padding(.vertical, 5)
        .background(Capsule().fill(color.opacity(0.15)))
    }

    private func subtitle(_ item: FSItem) -> String {
        // For a resolved app/data container, show the UUID so it's still identifiable.
        if item.display != nil { return item.name }
        let d = FS.dateString(item.modified)
        if item.isDir { return d.isEmpty ? "Folder" : "Folder · \(d)" }
        let s = FS.sizeString(item.size)
        return d.isEmpty ? s : "\(s) · \(d)"
    }

    // MARK: Actions

    private func reload() {
        let p = path
        let resolve = resolveAppNames
        DispatchQueue.global(qos: .userInitiated).async {
            let result = FS.list(p, resolveNames: resolve)
            DispatchQueue.main.async {
                items = result
                loaded = true
            }
        }
    }

    private func createFolder() {
        let name = newFolderName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { return }
        let dest = (path as NSString).appendingPathComponent(name)
        try? FileManager.default.createDirectory(atPath: dest, withIntermediateDirectories: false)
        reload()
    }

    private func commitRename() {
        guard let item = renaming else { return }
        let name = renameText.trimmingCharacters(in: .whitespacesAndNewlines)
        renaming = nil
        guard !name.isEmpty, name != item.name else { return }
        let dest = (path as NSString).appendingPathComponent(name)
        try? FileManager.default.moveItem(atPath: item.path, toPath: dest)
        reload()
    }

    private func commitDelete() {
        guard let item = pendingDelete else { return }
        pendingDelete = nil
        try? FileManager.default.removeItem(atPath: item.path)
        reload()
    }
}

// MARK: - File detail / preview

private struct FileDetailView: View {
    @EnvironmentObject private var mgr: controllermgr
    let item: FSItem

    @AppStorage("accentTheme") private var accentRaw = "purple"
    private var accent: Color { AccentTheme.color(for: accentRaw) }

    @State private var showShare = false
    @State private var textBody: String?
    @State private var image: UIImage?
    @State private var tooBig = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack(spacing: 14) {
                    Image(systemName: item.kind.symbol)
                        .font(.system(size: 26)).foregroundColor(item.kind.tint)
                        .frame(width: 58, height: 58)
                        .background(item.kind.tint.opacity(0.16))
                        .clipShape(RoundedRectangle(cornerRadius: 15, style: .continuous))
                    VStack(alignment: .leading, spacing: 3) {
                        Text(item.name).font(.headline).foregroundColor(.white).lineLimit(2)
                        Text(FS.sizeString(item.size)).font(.caption).foregroundColor(.gray)
                    }
                    Spacer()
                }

                VStack(spacing: 0) {
                    infoRow("Path", item.path, mono: true)
                    Divider().overlay(Pal.stroke)
                    infoRow("Modified", FS.dateString(item.modified).isEmpty ? "—" : FS.dateString(item.modified))
                    Divider().overlay(Pal.stroke)
                    infoRow("Type", (item.path as NSString).pathExtension.isEmpty
                            ? "—" : (item.path as NSString).pathExtension.uppercased())
                }
                .padding(13)
                .background(RoundedRectangle(cornerRadius: 14, style: .continuous).fill(Pal.card))

                Button { showShare = true } label: {
                    Label("Share", systemImage: "square.and.arrow.up")
                        .frame(maxWidth: .infinity).padding()
                        .background(accent).foregroundColor(.white)
                        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                }
                .sheet(isPresented: $showShare) {
                    ShareSheet(url: URL(fileURLWithPath: item.path))
                }

                if let image {
                    Text("PREVIEW").font(.caption2).foregroundColor(.gray)
                    Image(uiImage: image).resizable().scaledToFit()
                        .frame(maxWidth: .infinity)
                        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                } else if let textBody {
                    Text("PREVIEW").font(.caption2).foregroundColor(.gray)
                    Text(textBody)
                        .font(.system(.caption2, design: .monospaced)).foregroundColor(.white.opacity(0.85))
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(11)
                        .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(Pal.card))
                } else if tooBig {
                    Text("No inline preview (large or binary file). Use Share to open it elsewhere.")
                        .font(.caption).foregroundColor(.gray)
                }
            }
            .padding()
        }
        .background(Pal.bg.ignoresSafeArea())
        .navigationTitle(item.name)
        .navigationBarTitleDisplayMode(.inline)
        .onAppear(perform: loadPreview)
    }

    private func infoRow(_ label: String, _ value: String, mono: Bool = false) -> some View {
        HStack(alignment: .top) {
            Text(label).font(.caption).foregroundColor(.gray).frame(width: 72, alignment: .leading)
            Text(value)
                .font(mono ? .system(.caption2, design: .monospaced) : .caption)
                .foregroundColor(.white.opacity(0.9))
                .frame(maxWidth: .infinity, alignment: .leading)
                .textSelection(.enabled)
        }
        .padding(.vertical, 6)
    }

    private func loadPreview() {
        let limit: Int64 = 2_000_000
        if item.kind == .image, item.size < 20_000_000,
           let img = UIImage(contentsOfFile: item.path) {
            image = img; return
        }
        if (item.kind == .text || item.kind == .code || item.kind == .plist),
           item.size < limit,
           let data = FileManager.default.contents(atPath: item.path),
           let str = String(data: data, encoding: .utf8) {
            textBody = str; return
        }
        tooBig = true
    }
}
