import AppKit
import Observation
import UserNotifications

/// The background daemon, as seen through the `worm` command next to this app.
@MainActor @Observable
final class Daemon {
    private(set) var status = Status()
    /// The first status has arrived.
    private(set) var known = false
    /// Being started or stopped.
    private(set) var busy = false
    /// What went wrong with the last thing the user asked for.
    var problem: String?
    private(set) var notificationsOff = true
    /// A code another device can use now.
    private(set) var pairing: Pairing?
    @ObservationIgnored var onStatus: (Status) -> Void = { _ in }
    @ObservationIgnored private var watcher: Process?

    nonisolated static let worm = Bundle.main.bundleURL.appending(path: "Contents/MacOS/worm")

    func watch() {
        Task {
            while !Task.isCancelled {
                await follow()
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }

    private func follow() async {
        let p = Process()
        p.executableURL = Self.worm
        p.arguments = ["status", "--json", "--watch"]
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return }
        watcher = p
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        for await line in out.lines {
            if let s = try? decoder.decode(Status.self, from: Data(line.utf8)) {
                if s != status { status = s }
                known = true
                onStatus(s)
            }
        }
    }

    func checkNotifications() async {
        let s = await UNUserNotificationCenter.current().notificationSettings()
        let off = s.authorizationStatus != .authorized
        // Just turned on: show what has been waiting.
        if notificationsOff && !off {
            notificationsOff = false
            onStatus(status)
        }
        notificationsOff = off
    }

    func pair() { pairing = Pairing() }

    func endPairing() {
        pairing?.cancel()
        pairing = nil
    }

    /// Stop following the daemon (the app is quitting).
    func close() {
        endPairing()
        watcher?.terminate()
    }

    func start() async {
        busy = true
        await act("start")
        busy = false
    }

    /// Did it stop?
    func stop() async -> Bool {
        busy = true
        let ok = await act("stop")
        busy = false
        return ok
    }

    /// Run `worm`; on failure, show what it said.
    @discardableResult
    func act(_ args: String...) async -> Bool {
        let (ok, text) = await Self.run(args)
        problem = ok ? nil : text
        return ok
    }

    nonisolated static func run(_ args: [String]) async -> (Bool, String) {
        await withCheckedContinuation { done in
            DispatchQueue.global().async {
                let p = Process()
                p.executableURL = worm
                p.arguments = args
                let out = Pipe()
                p.standardOutput = out
                p.standardError = out
                p.standardInput = FileHandle.nullDevice
                do { try p.run() } catch {
                    done.resume(returning: (false, error.localizedDescription))
                    return
                }
                let data = out.fileHandleForReading.readDataToEndOfFile()
                p.waitUntilExit()
                var text = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
                if text.hasPrefix("worm: ") { text.removeFirst(6) }
                done.resume(returning: (p.terminationStatus == 0, text))
            }
        }
    }

    func addFolder() async {
        NSApp.activate()
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.canCreateDirectories = true
        panel.prompt = "Sync"
        panel.message = "Choose a folder to keep in sync with your other devices."
        guard panel.runModal() == .OK, let url = panel.url else { return }
        await act("folder", "create", url.path)
    }
}
