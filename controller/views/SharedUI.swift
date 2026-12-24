//
//  SharedUI.swift
//  controller
//
//  Small shared UI pieces used across tabs. (Previously lived in
//  IPAInstallerView.swift, which has been removed.)
//

import SwiftUI

/// Lightweight record for an app controller installed. Used by controllermgr.
struct InstalledApp: Identifiable {
    let id = UUID()
    let name: String
    let bundleID: String
    let version: String
    let iconURL: URL?
}

/// Banner shown by feature views when the kernel exploit hasn't been run yet.
struct RequiresKernelBanner: View {
    let feature: String
    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: "lock.shield.fill").foregroundColor(.orange).font(.title3)
            VStack(alignment: .leading, spacing: 2) {
                Text("\(feature) requires kernel access")
                    .font(.subheadline).fontWeight(.semibold).foregroundColor(.white)
                Text("Run the exploit from the Home tab first.")
                    .font(.caption).foregroundColor(.gray)
            }
        }
        .padding(16)
        .background(RoundedRectangle(cornerRadius: 14).fill(Color.orange.opacity(0.1))
            .overlay(RoundedRectangle(cornerRadius: 14).strokeBorder(Color.orange.opacity(0.3), lineWidth: 1)))
    }
}
