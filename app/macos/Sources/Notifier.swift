import AppKit
import UserNotifications

/// Turns the daemon's alerts into notifications: each once, for as long as it lasts.
@MainActor
final class Notifier: NSObject, UNUserNotificationCenterDelegate {
    private let daemon: Daemon
    private let center = UNUserNotificationCenter.current()
    private let defaults = UserDefaults.standard
    private var downSince: Date?
    private var saidDown = false

    init(_ daemon: Daemon) {
        self.daemon = daemon
        super.init()
        center.delegate = self
        let show = UNNotificationAction(identifier: "show", title: "Show in Finder")
        center.setNotificationCategories([
            UNNotificationCategory(
                identifier: "held",
                actions: [
                    UNNotificationAction(identifier: "allow", title: "Sync It"),
                    UNNotificationAction(identifier: "ignore", title: "Ignore It"),
                ],
                intentIdentifiers: []),
            UNNotificationCategory(identifier: "other", actions: [show], intentIdentifiers: []),
        ])
        Task {
            do { _ = try await center.requestAuthorization(options: [.alert, .sound]) } catch {
                NSLog("Wormdrive: notifications: %@", error.localizedDescription)
            }
            await daemon.checkNotifications()
        }
    }

    func update(_ s: Status) {
        watchForTrouble(s)
        // Until every folder is scanned the list is incomplete.
        guard s.ready, !daemon.notificationsOff else { return }
        let seen = Set(defaults.stringArray(forKey: "notified") ?? [])
        let now = Set(s.alerts.map(\.id))
        let new = s.alerts.filter { !seen.contains($0.id) }
        if new.count > 3 {
            post(id: "many", title: "\(new.count) things need your attention",
                 body: "Open Wormdrive in the menu bar to see them.", kind: "many", path: "")
        } else {
            for a in new { post(id: a.id, title: a.title, body: a.body, kind: a.kind, path: a.path) }
        }
        if now != seen {
            defaults.set(Array(now), forKey: "notified")
            center.removeDeliveredNotifications(withIdentifiers: Array(seen.subtracting(now)))
        }
    }

    /// The daemon restarts by itself after a crash; say something only if that doesn't help.
    private func watchForTrouble(_ s: Status) {
        if s.running || s.error == nil {
            downSince = nil
            saidDown = false
            return
        }
        guard downSince == nil else { return }
        let since = Date()
        downSince = since
        Task {
            try? await Task.sleep(for: .seconds(30))
            guard downSince == since, !saidDown, let why = daemon.status.error else { return }
            saidDown = true
            post(id: "down", title: "Wormdrive isn't syncing", body: why, kind: "many", path: "")
        }
    }

    private func post(id: String, title: String, body: String, kind: String, path: String) {
        let c = UNMutableNotificationContent()
        c.title = title
        c.body = body
        c.userInfo = ["path": path]
        if !path.isEmpty { c.categoryIdentifier = kind == "held" ? "held" : "other" }
        center.add(UNNotificationRequest(identifier: id, content: c, trigger: nil))
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter, willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions { [.banner, .list] }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse
    ) async {
        let path = response.notification.request.content.userInfo["path"] as? String ?? ""
        let action = response.actionIdentifier
        guard !path.isEmpty, action != UNNotificationDismissActionIdentifier else { return }
        await MainActor.run {
            if action == "allow" || action == "ignore" {
                Task { await daemon.act(action, path) }
            } else {
                reveal(path)
            }
        }
    }
}

@MainActor func reveal(_ path: String) {
    NSWorkspace.shared.activateFileViewerSelecting([URL(filePath: path)])
}
