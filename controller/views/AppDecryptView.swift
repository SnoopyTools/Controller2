//
//  AppDecryptView.swift
//  controller
//
//  Lists your installed App Store apps and decrypts the selected one into an
//  IPA (in Documents/Decrypted) using the kernel exploit already in this app.
//

import SwiftUI
import UIKit

struct DecryptApp: Identifiable {
    let id: String        // bundle id
    let name: String
    let bundleID: String
    let path: String
}

struct AppDecryptView: View {
    @EnvironmentObject private var mgr: controllermgr
    @State private var apps: [DecryptApp] = []
    @State private var search = ""

    var filtered: [DecryptApp] {
        if search.isEmpty { return apps }
        return apps.filter {
            $0.name.localizedCaseInsensitiveContains(search) ||
            $0.bundleID.localizedCaseInsensitiveContains(search)
        }
    }

    var body: some View {
        List {
            if !mgr.dsready {
                Section {
                    RequiresKernelBanner(feature: "App Decrypt")
                        .listRowInsets(EdgeInsets())
                        .listRowBackground(Color.clear)
                }
            }
            if filtered.isEmpty {
                Section {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("No apps found").font(.headline)
                        Text(mgr.dsready
                             ? "Pull down to refresh. If it stays empty, the app list couldn't be read."
                             : "Run the kernel exploit first, then pull down to refresh.")
                            .font(.caption).foregroundColor(.secondary)
                    }
                    .padding(.vertical, 6)
                }
            } else {
                Section {
                    ForEach(filtered) { app in
                        NavigationLink {
                            AppDecryptDetailView(app: app).environmentObject(mgr)
                        } label: {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(app.name).font(.body)
                                Text(app.bundleID).font(.caption).foregroundColor(.secondary)
                            }
                        }
                        .disabled(!mgr.dsready)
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
        .onAppear(perform: load)
    }

    func load() {
        let raw = SDListUserApps()
        apps = raw.compactMap { dict in
            guard let bid = dict["bundleID"] as? String,
                  let path = dict["path"] as? String else { return nil }
            let name = (dict["name"] as? String) ?? bid
            return DecryptApp(id: bid, name: name, bundleID: bid, path: path)
        }
    }
}

struct AppDecryptDetailView: View {
    @EnvironmentObject private var mgr: controllermgr
    let app: DecryptApp

    @State private var running = false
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

                Button(action: start) {
                    Text(running ? "Decrypting…" : (ipaPath == nil ? "Decrypt to IPA" : "Decrypt again"))
                        .frame(maxWidth: .infinity)
                        .padding()
                        .background(mgr.dsready && !running ? Color.purple : Color.gray.opacity(0.4))
                        .foregroundColor(.white)
                        .cornerRadius(12)
                }
                .disabled(!mgr.dsready || running)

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
    }

    // Uses the shared ShareSheet defined in LogsView.swift.

    func append(_ line: String) {
        logText += (logText.isEmpty ? "" : "\n") + line
    }

    func start() {
        running = true
        logText = ""
        fraction = 0
        ipaPath = nil
        let phaseNames = ["Copying app…", "Decrypting binaries…", "Packing IPA…"]
        mgr.decryptApp(bundlePath: app.path, bundleID: app.bundleID,
            log: { line, _ in append(line) },
            progress: { ph, done, total in
                phase = ph >= 0 && ph < phaseNames.count ? phaseNames[ph] : "Working…"
                if total > 0 {
                    let base = ph == 0 ? 0.0 : (ph == 1 ? 0.15 : 0.55)
                    let span = ph == 0 ? 0.15 : (ph == 1 ? 0.40 : 0.45)
                    fraction = base + span * Double(done) / Double(total)
                }
            },
            completion: { ipa, dec, _ in
                running = false
                ipaPath = ipa
                fraction = ipa == nil ? 0 : 1
                phase = ipa == nil ? "Failed — check the log" : "Done — \(dec) binaries decrypted"
            })
    }
}

