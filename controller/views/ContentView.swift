//
//  ContentView.swift
//  controller
//

import SwiftUI

struct ContentView: View {
    @EnvironmentObject private var mgr: controllermgr
    @State private var didAutoSelfRoot = false

    var body: some View {
        // The app now opens straight into the file browser. The exploit chain
        // is kicked off at launch (see controller.swift); as soon as the
        // sandbox escape succeeds we grant ourselves root automatically — the
        // job the old Home/Root tabs used to do by hand.
        FilesView()
            .environmentObject(mgr)
            .onChange(of: mgr.sbxready) { _, ready in
                guard ready, !didAutoSelfRoot else { return }
                didAutoSelfRoot = true
                mgr.grantSelfRoot { _ in }
            }
    }
}
