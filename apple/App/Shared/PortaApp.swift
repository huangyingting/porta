import SwiftUI
#if os(iOS)
import UIKit
#else
import AppKit
#endif

/// The system clipboard's text.
enum Pasteboard {
    static var string: String? {
        get {
            #if os(iOS)
            return UIPasteboard.general.string
            #else
            return NSPasteboard.general.string(forType: .string)
            #endif
        }
        set {
            #if os(iOS)
            UIPasteboard.general.string = newValue
            #else
            NSPasteboard.general.clearContents()
            if let newValue {
                NSPasteboard.general.setString(newValue, forType: .string)
            }
            #endif
        }
    }
}

@main
struct PortaApp: App {
    @StateObject private var store = ProfileStore()

    var body: some Scene {
        WindowGroup(id: "main") {
            ContentView()
                .environmentObject(store)
                // porta://profile links from the downloads page's profile QR.
                .onOpenURL { store.openSetupLink($0.absoluteString) }
                #if os(macOS)
                .frame(minWidth: 420, idealWidth: 460, minHeight: 640, idealHeight: 760)
                #endif
        }
        #if os(macOS)
        .windowResizability(.contentMinSize)
        #endif

        #if os(macOS)
        MenuBarExtra {
            PortaMenuBarContent()
                .environmentObject(store)
        } label: {
            Image(systemName: menuBarSymbol)
        }
        #endif
    }

    #if os(macOS)
    private var menuBarSymbol: String {
        guard let active = store.profiles.first(where: { $0.id == store.activeProfileID }) else {
            return "shield"
        }
        switch store.status(of: active) {
        case .connected: return "lock.shield.fill"
        case .connecting, .reasserting, .disconnecting: return "shield.lefthalf.filled"
        default: return "shield"
        }
    }
    #endif
}

#if os(macOS)
private struct PortaMenuBarContent: View {
    @EnvironmentObject private var store: ProfileStore
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        let active = store.profiles.first { $0.id == store.activeProfileID }
        let target = active ?? store.profiles.first
        let status = active.map { store.status(of: $0) } ?? .disconnected

        Text(active.map { "\(Messages.state(status)) · \($0.name)" } ?? Messages.state(status))
            .font(.headline)
        if status == .connected, let info = store.report?.info {
            Text("\(Messages.transportBadge(info)) · ↓ \(Messages.rate(store.downloadRate)) · ↑ \(Messages.rate(store.uploadRate))")
                .font(.caption)
        }
        Divider()
        if let target {
            if ProfileStore.isActive(status) {
                Button("Disconnect") {
                    Task { await store.disconnect(target) }
                }
            } else {
                Button("Connect \(target.name)") {
                    Task { await store.connect(target) }
                }
            }
            Divider()
        }
        Button("Open Porta") {
            openWindow(id: "main")
            NSApp.activate(ignoringOtherApps: true)
        }
        Button("Quit Porta") {
            NSApp.terminate(nil)
        }
    }
}
#endif
