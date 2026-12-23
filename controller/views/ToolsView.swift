//
//  ToolsView.swift
//  controller
//

import SwiftUI

struct ToolsView: View {
    @EnvironmentObject private var mgr: controllermgr

    var body: some View {
        NavigationStack {
            List {
                Section("Apps") {
                    NavigationLink {
                        AppDecryptView().environmentObject(mgr)
                    } label: {
                        Label("App Decrypt", systemImage: "lock.open.fill")
                    }
                }
            }
            .navigationTitle("Tools")
            .navigationBarTitleDisplayMode(.large)
        }
    }
}
