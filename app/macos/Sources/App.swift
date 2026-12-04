import ServiceManagement
import SwiftUI

@main
struct WormdriveApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate

    var body: some Scene {
        MenuBarExtra {
            Panel(daemon: delegate.daemon)
        } label: {
            Image(nsImage: Glyph.menuBar(badge: badge))
                .accessibilityLabel("Wormdrive")
        }
        .menuBarExtraStyle(.window)
    }

    private var badge: Glyph.Badge {
        let d = delegate.daemon
        if d.known && !d.status.running { return .stopped }
        if d.status.alerts.contains(where: { $0.kind != "update" }) { return .attention }
        return .none
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    let daemon = Daemon()
    private var notifier: Notifier?
    private var window: NSWindow?

    func applicationDidFinishLaunching(_: Notification) {
        let env = ProcessInfo.processInfo.environment
        let n = Notifier(daemon)
        notifier = n
        daemon.onStatus = { n.update($0) }
        daemon.watch()
        // Opening the app is how to get syncing back after quitting it.
        Task { await daemon.start() }
        // Once: turning it off later sticks. Not for a separate test instance.
        if env["WORMDRIVE_DATA_DIR"] == nil, !UserDefaults.standard.bool(forKey: "loginItemSet") {
            UserDefaults.standard.set(true, forKey: "loginItemSet")
            try? SMAppService.mainApp.register()
        }
        if env["WORMDRIVE_WINDOW"] != nil { showWindow() }
    }

    /// Opened again while running (the Dock, Spotlight): make sure it's syncing.
    func applicationShouldHandleReopen(_: NSApplication, hasVisibleWindows: Bool) -> Bool {
        if !daemon.status.running { Task { await daemon.start() } }
        showWindow()
        return false
    }

    func applicationWillTerminate(_: Notification) { daemon.close() }

    /// The panel in a window: menu bar items can be hidden behind the notch.
    private func showWindow() {
        if window == nil {
            let w = NSWindow(contentViewController: NSHostingController(rootView: Panel(daemon: daemon)))
            w.title = "Wormdrive"
            w.styleMask = [.titled, .closable]
            w.isReleasedWhenClosed = false
            w.center()
            window = w
        }
        NSApp.activate()
        window?.makeKeyAndOrderFront(nil)
    }
}
