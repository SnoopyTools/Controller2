//
//  AppDecryptView.swift
//  controller
//
//  Lists installed App Store apps and decrypts the selected one into an IPA.
//  Mirrors Lara's flow: needs the sandbox escape, launches the app, and finishes
//  the decrypt when you switch back to controller (reading the still-running
//  app's memory through the kernel).
//

import SwiftUI
import UIKit

struct DecryptApp: Identifiable {
    let id: String        // bundle id
    let name: String
    let bundleID: String
    let path: String
    let executable: String
}

struct AppDecryptView: View {
    @EnvironmentObject private var mgr: controllermgr
    @Environment(\.dismiss) private var dismiss
    var onOpenPath: ((String) -> Void)? = nil
    @State private var apps: [DecryptApp] = []
    @State private var search = ""

    var filtered: [DecryptApp] {
        if search.isEmpty { return apps }
        return apps.filter {
            $0.name.localizedCaseInsensitiveContains(search) ||
            $0.bundleID.localizedCaseInsensitiveContains(search)
        }
    }

    var ready: Bool { mgr.dsready && mgr.sbxready }

    var body: some View {
        NavigationStack {
            List {
                if !ready {
                    Section {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Not ready").font(.headline)
                            Text(!mgr.dsready
                                 ? "Run the exploit first (Settings → Run exploit now)."
                                 : "Sandbox escape not ready yet.")
                                .font(.caption).foregroundColor(.secondary)
                        }.padding(.vertical, 4)
                    }
                }
                if filtered.isEmpty {
                    Section {
                        Text(ready ? "No apps found. Pull down to refresh." : "Waiting…")
                            .font(.caption).foregroundColor(.secondary)
                    }
                } else {
                    Section {
                        ForEach(filtered) { app in
                            NavigationLink {
                                AppDecryptDetailView(app: app, onOpenPath: onOpenPath).environmentObject(mgr)
                            } label: {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(app.name).font(.body)
                                    Text(app.bundleID).font(.caption).foregroundColor(.secondary)
                                }
                            }
                            .disabled(!ready)
                        }
                    } header: {
                        Text("\(filtered.count) apps")
                    }
                }
            }
            .searchable(text: $search, prompt: "Search name or bundle ID")
            .refreshable { load() }
            .navigationTitle("App Decrypt")
            .navigationBarTitleDisplayMode(.large)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) { Button("Done") { dismiss() } }
            }
            .onAppear(perform: load)
        }
    }

    func load() {
        let raw = SDListUserApps()
        apps = raw.compactMap { dict in
            guard let bid = dict["bundleID"] as? String,
                  let path = dict["path"] as? String,
                  let exec = dict["exec"] as? String else { return nil }
            let name = (dict["name"] as? String) ?? bid
            return DecryptApp(id: bid, name: name, bundleID: bid, path: path, executable: exec)
        }
    }
}

struct AppDecryptDetailView: View {
    @EnvironmentObject private var mgr: controllermgr
    let app: DecryptApp
    var onOpenPath: ((String) -> Void)? = nil

    @State private var running = false
    @State private var pending = false
    @State private var phase = ""
    @State private var fraction: Double = 0
    @State private var logText = ""
    @State private var ipaPath: String?
    @State private var showShare = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(app.name).font(.title2.bold())
                    Text(app.bundleID).font(.caption).foregroundColor(.secondary)
                }

                if onOpenPath != nil {
                    Button {
                        onOpenPath?(app.path)
                    } label: {
                        Label("Open folder in Files", systemImage: "folder")
                            .frame(maxWidth: .infinity).padding()
                            .background(Color.secondary.opacity(0.2)).cornerRadius(12)
                    }
                }

                Button(action: start) {
                    Text(running ? "Working…" : (ipaPath == nil ? "Decrypt to IPA" : "Decrypt again"))
                        .frame(maxWidth: .infinity)
                        .padding()
                        .background(mgr.dsready && mgr.sbxready && !running ? Color.purple : Color.gray.opacity(0.4))
                        .foregroundColor(.white)
                        .cornerRadius(12)
                }
                .disabled(!(mgr.dsready && mgr.sbxready) || running)

                if let ipa = ipaPath {
                    Button {
                        showShare = true
                    } label: {
                        Label("Share IPA", systemImage: "square.and.arrow.up")
                            .frame(maxWidth: .infinity).padding()
                            .background(Color.secondary.opacity(0.2)).cornerRadius(12)
                    }
                    .sheet(isPresented: $showShare) { ShareSheet(url: URL(fileURLWithPath: ipa)) }
                }

                if running || fraction > 0 {
                    ProgressView(value: fraction) { Text(phase).font(.caption) }
                        .tint(.purple)
                }

                if !logText.isEmpty {
                    Text(logText)
                        .font(.system(.caption2, design: .monospaced))
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(10)
                        .background(Color.secondary.opacity(0.12))
                        .cornerRadius(10)
                }
            }
            .padding()
        }
        .navigationTitle(app.name)
        .navigationBarTitleDisplayMode(.inline)
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.didBecomeActiveNotification)) { _ in
            guard pending else { return }
            pending = false
            let pid = find_process_pid(app.executable)
            if pid > 0 {
                runDecrypt()
            } else {
                running = false
                append("\(app.name) isn't running. Open it, then come back and tap Decrypt again.")
                phase = "App not running"
            }
        }
    }

    func append(_ line: String) {
        logText += (logText.isEmpty ? "" : "\n") + line
    }

    func start() {
        guard mgr.dsready else { append("Run the kernel exploit first."); return }
        guard mgr.sbxready else { append("Sandbox escape not ready yet."); return }
        running = true
        logText = ""
        fraction = 0
        ipaPath = nil
        phase = "Launching \(app.name)…"
        append("Opening \(app.name) — when it appears, switch back here and it'll finish automatically.")
        _ = launch_app(app.bundleID)
        pending = true
    }

    func runDecrypt() {
        let phaseNames = ["Copying app…", "Decrypting…", "Packing IPA…"]
        mgr.decryptApp(bundlePath: app.path, bundleID: app.bundleID,
            log: { line, _ in append(line) },
            progress: { ph, done, total in
                phase = ph >= 0 && ph < phaseNames.count ? phaseNames[ph] : "Working…"
                if total > 0 {
                    let base = ph == 0 ? 0.0 : (ph == 1 ? 0.1 : 0.7)
                    let span = ph == 0 ? 0.1 : (ph == 1 ? 0.6 : 0.3)
                    fraction = base + span * Double(done) / Double(total)
                }
            },
            completion: { ipa, _, _ in
                running = false
                ipaPath = ipa
                fraction = ipa == nil ? 0 : 1
                phase = ipa == nil ? "Failed — check the log" : "Done"
            })
    }
}

// ShareSheet is defined in LogsView.swift.
