//
//  FilesView.swift
//  controller
//
//  A filesystem browser. With the sandbox escape active the standard file
//  APIs reach the whole device, so this behaves like a lightweight Filza:
//  roam anywhere, inspect/preview files, share them out, and do basic
//  housekeeping (rename / new folder / delete).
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
        case .other:   return .gray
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
}

// MARK: - Listing helpers

private enum FS {
    static func list(_ dir: String) -> [FSItem] {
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
            items.append(FSItem(id: full, name: name, path: full,
                                isDir: isDir, size: size, modified: mod,
                                kind: FileKind.of(path: full, isDir: isDir),
                                symlink: isSym))
        }
        // folders first, then alphabetical (case-insensitive)
        return items.sorted {
            if $0.isDir != $1.isDir { return $0.isDir && !$1.isDir }
            return $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending
        }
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

// MARK: - Tab root

struct FilesView: View {
    @EnvironmentObject private var mgr: controllermgr

    var body: some View {
        NavigationStack {
            DirectoryView(path: "/", title: "Files", isRoot: true)
                .environmentObject(mgr)
        }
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

    // sheets / alerts
    @State private var renaming: FSItem?
    @State private var renameText = ""
    @State private var newFolder = false
    @State private var newFolderName = ""
    @State private var pendingDelete: FSItem?
    @State private var shareURL: URL?

    private let shortcuts: [(String, String, String)] = [
        ("Root", "/", "externaldrive.fill"),
        ("var", "/var", "shippingbox.fill"),
        ("Apps", "/var/containers/Bundle/Application", "app.badge.fill"),
        ("Mobile", "/var/mobile", "person.crop.circle.fill"),
        ("Documents", "/var/mobile/Documents", "doc.on.doc.fill"),
        ("tmp", "/tmp", "clock.arrow.circlepath")
    ]

    var filtered: [FSItem] {
        guard !search.isEmpty else { return items }
        return items.filter { $0.name.localizedCaseInsensitiveContains(search) }
    }

    var body: some View {
        List {
            if isRoot {
                Section("Shortcuts") {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 12) {
                            ForEach(shortcuts, id: \.1) { sc in
                                NavigationLink {
                                    DirectoryView(path: sc.1, title: sc.0).environmentObject(mgr)
                                } label: {
                                    VStack(spacing: 6) {
                                        Image(systemName: sc.2)
                                            .font(.title3)
                                            .frame(width: 46, height: 46)
                                            .background(Color.purple.opacity(0.18))
                                            .foregroundColor(.purple)
                                            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                                        Text(sc.0).font(.caption2).foregroundColor(.secondary)
                                    }
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .padding(.vertical, 4)
                    }
                    .listRowInsets(EdgeInsets(top: 6, leading: 12, bottom: 6, trailing: 12))
                }
            }

            Section {
                if filtered.isEmpty {
                    Text(loaded ? (search.isEmpty ? "Empty folder" : "No matches")
                                : "Loading…")
                        .font(.caption).foregroundColor(.secondary)
                } else {
                    ForEach(filtered) { item in
                        row(item)
                    }
                }
            } header: {
                HStack {
                    Text(pathBreadcrumb).lineLimit(1).truncationMode(.head)
                    Spacer()
                    if !items.isEmpty { Text("\(items.count)") }
                }
                .font(.caption2)
            }
        }
        .listStyle(.insetGrouped)
        .searchable(text: $search, prompt: "Search this folder")
        .refreshable { reload() }
        .navigationTitle(title)
        .navigationBarTitleDisplayMode(isRoot ? .large : .inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button { newFolderName = ""; newFolder = true } label: {
                    Image(systemName: "folder.badge.plus")
                }
            }
        }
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

    // MARK: Row

    @ViewBuilder
    private func row(_ item: FSItem) -> some View {
        Group {
            if item.isDir {
                NavigationLink {
                    DirectoryView(path: item.path, title: item.name).environmentObject(mgr)
                } label: { rowLabel(item) }
            } else {
                NavigationLink {
                    FileDetailView(item: item).environmentObject(mgr)
                } label: { rowLabel(item) }
            }
        }
        .contextMenu {
            if !item.isDir {
                Button { shareURL = URL(fileURLWithPath: item.path) } label: {
                    Label("Share", systemImage: "square.and.arrow.up")
                }
            }
            Button {
                UIPasteboard.general.string = item.path
            } label: { Label("Copy Path", systemImage: "doc.on.clipboard") }
            Button {
                renameText = item.name; renaming = item
            } label: { Label("Rename", systemImage: "pencil") }
            Button(role: .destructive) { pendingDelete = item } label: {
                Label("Delete", systemImage: "trash")
            }
        }
        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
            Button(role: .destructive) { pendingDelete = item } label: {
                Label("Delete", systemImage: "trash")
            }
            if !item.isDir {
                Button { shareURL = URL(fileURLWithPath: item.path) } label: {
                    Label("Share", systemImage: "square.and.arrow.up")
                }.tint(.purple)
            }
        }
    }

    @ViewBuilder
    private func rowLabel(_ item: FSItem) -> some View {
        HStack(spacing: 12) {
            Image(systemName: item.kind.symbol)
                .font(.system(size: 17))
                .foregroundColor(item.kind.tint)
                .frame(width: 38, height: 38)
                .background(item.kind.tint.opacity(0.15))
                .clipShape(RoundedRectangle(cornerRadius: 9, style: .continuous))
                .overlay(alignment: .bottomTrailing) {
                    if item.symlink {
                        Image(systemName: "arrowshape.turn.up.right.fill")
                            .font(.system(size: 8))
                            .foregroundColor(.white)
                            .padding(2)
                            .background(Circle().fill(Color.black.opacity(0.6)))
                            .offset(x: 2, y: 2)
                    }
                }
            VStack(alignment: .leading, spacing: 2) {
                Text(item.name).font(.body).lineLimit(1).truncationMode(.middle)
                Text(subtitle(item)).font(.caption2).foregroundColor(.secondary)
            }
        }
        .padding(.vertical, 2)
    }

    private func subtitle(_ item: FSItem) -> String {
        if item.isDir {
            return FS.dateString(item.modified).isEmpty ? "Folder" : "Folder · \(FS.dateString(item.modified))"
        }
        let s = FS.sizeString(item.size)
        let d = FS.dateString(item.modified)
        return d.isEmpty ? s : "\(s) · \(d)"
    }

    private var pathBreadcrumb: String { path }

    // MARK: Actions

    private func reload() {
        items = FS.list(path)
        loaded = true
    }

    private func createFolder() {
        let name = newFolderName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { return }
        let dest = (path as NSString).appendingPathComponent(name)
        try? FileManager.default.createDirectory(atPath: dest,
                                                 withIntermediateDirectories: false)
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

    @State private var showShare = false
    @State private var textBody: String?
    @State private var image: UIImage?
    @State private var tooBig = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                // header
                HStack(spacing: 14) {
                    Image(systemName: item.kind.symbol)
                        .font(.system(size: 26))
                        .foregroundColor(item.kind.tint)
                        .frame(width: 56, height: 56)
                        .background(item.kind.tint.opacity(0.15))
                        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                    VStack(alignment: .leading, spacing: 3) {
                        Text(item.name).font(.headline).lineLimit(2)
                        Text(FS.sizeString(item.size)).font(.caption).foregroundColor(.secondary)
                    }
                    Spacer()
                }

                // info card
                VStack(spacing: 0) {
                    infoRow("Path", item.path, mono: true)
                    Divider().opacity(0.3)
                    infoRow("Modified", FS.dateString(item.modified).isEmpty ? "—" : FS.dateString(item.modified))
                    Divider().opacity(0.3)
                    infoRow("Type", (item.path as NSString).pathExtension.isEmpty
                            ? "—" : (item.path as NSString).pathExtension.uppercased())
                }
                .padding(12)
                .background(Color.secondary.opacity(0.1))
                .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))

                Button { showShare = true } label: {
                    Label("Share", systemImage: "square.and.arrow.up")
                        .frame(maxWidth: .infinity).padding()
                        .background(Color.purple).foregroundColor(.white)
                        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                }
                .sheet(isPresented: $showShare) {
                    ShareSheet(url: URL(fileURLWithPath: item.path))
                }

                // preview
                if let image {
                    Text("Preview").font(.caption).foregroundColor(.secondary)
                    Image(uiImage: image)
                        .resizable().scaledToFit()
                        .frame(maxWidth: .infinity)
                        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                } else if let textBody {
                    Text("Preview").font(.caption).foregroundColor(.secondary)
                    Text(textBody)
                        .font(.system(.caption2, design: .monospaced))
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(10)
                        .background(Color.secondary.opacity(0.1))
                        .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                } else if tooBig {
                    Text("No inline preview (file is large or binary). Use Share to open it elsewhere.")
                        .font(.caption).foregroundColor(.secondary)
                }
            }
            .padding()
        }
        .navigationTitle(item.name)
        .navigationBarTitleDisplayMode(.inline)
        .onAppear(perform: loadPreview)
    }

    @ViewBuilder
    private func infoRow(_ label: String, _ value: String, mono: Bool = false) -> some View {
        HStack(alignment: .top) {
            Text(label).font(.caption).foregroundColor(.secondary).frame(width: 72, alignment: .leading)
            Text(value)
                .font(mono ? .system(.caption2, design: .monospaced) : .caption)
                .frame(maxWidth: .infinity, alignment: .leading)
                .textSelection(.enabled)
        }
        .padding(.vertical, 6)
    }

    private func loadPreview() {
        // limit inline preview to keep memory sane
        let limit: Int64 = 2_000_000
        if item.kind == .image, item.size < 20_000_000,
           let img = UIImage(contentsOfFile: item.path) {
            image = img
            return
        }
        if (item.kind == .text || item.kind == .code || item.kind == .plist),
           item.size < limit,
           let data = FileManager.default.contents(atPath: item.path),
           let str = String(data: data, encoding: .utf8) {
            textBody = str
            return
        }
        tooBig = true
    }
}
