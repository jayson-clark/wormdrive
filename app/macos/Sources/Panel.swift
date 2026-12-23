import ServiceManagement
import SwiftUI

struct Panel: View {
    let daemon: Daemon
    @State private var page = Page.main

    enum Page { case main, join }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if let pairing = daemon.pairing {
                PairPage(pairing: pairing) { daemon.endPairing() }
            } else if page == .join {
                JoinPage(page: $page)
            } else {
                MainPage(daemon: daemon, page: $page)
            }
        }
        .frame(width: 340)
    }
}

private struct MainPage: View {
    let daemon: Daemon
    @Binding var page: Panel.Page

    private var status: Status { daemon.status }

    var body: some View {
        // Each time the panel opens: they may have been turned on since.
        header.padding(14)
            .onReceive(NotificationCenter.default.publisher(for: NSWindow.didBecomeKeyNotification)) { _ in
                Task { await daemon.checkNotifications() }
            }
        Divider()
        if let p = daemon.problem {
            Text(p).font(.callout).foregroundStyle(.red).textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.horizontal, 14).padding(.top, 10)
        }
        if status.running {
            if status.folders.isEmpty { welcome } else { content }
        } else if daemon.known && !daemon.busy {
            stopped
        }
        Divider()
        footer.padding(.horizontal, 14).padding(.vertical, 10)
    }

    private var header: some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 1) {
                Text("Wormdrive").font(.headline)
                Text(summary).font(.subheadline).foregroundStyle(.secondary)
            }
            Spacer()
            if daemon.busy || (status.running && status.syncing) {
                ProgressView().controlSize(.small)
            }
        }
    }

    private var summary: String {
        if !daemon.known { return "Connecting…" }
        if daemon.busy { return status.running ? "Stopping…" : "Starting…" }
        if !status.running { return "Not syncing" }
        if status.folders.isEmpty { return "No folders yet" }
        if status.pending > 0 { return "Syncing \(status.pending.formatted()) changes" }
        if status.syncing { return "Syncing" }
        if status.folders.contains(where: { $0.state == "error" }) { return "Some folders aren't syncing" }
        if !status.peers.isEmpty && !status.peers.contains(where: \.connected) { return "No other device is online" }
        return "Up to date"
    }

    private var stopped: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(status.error ?? "Changes here and on your other devices won't sync until you start it again.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Button("Start Syncing") { Task { await daemon.start() } }.buttonStyle(.borderedProminent)
        }
        .padding(14)
    }

    private var welcome: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Sync a folder from this Mac, or join one that another device already syncs.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            HStack {
                Button("Choose Folder…") { Task { await daemon.addFolder() } }.buttonStyle(.borderedProminent)
                Button("Join a Device…") { page = .join }
            }
        }
        .padding(14)
    }

    private var content: some View {
        // A menu bar panel can't grow past the screen: long lists are cut, with a count.
        VStack(alignment: .leading, spacing: 14) {
            if !status.alerts.isEmpty {
                section("Needs attention") {
                    ForEach(status.alerts.prefix(3)) { AlertRow(alert: $0, daemon: daemon) }
                    more(status.alerts.count - 3)
                }
            }
            section("Folders") {
                ForEach(status.folders.prefix(6)) { FolderRow(folder: $0) }
                more(status.folders.count - 6)
            }
            section("Devices") {
                if status.peers.isEmpty {
                    Text("Only this Mac so far.").font(.callout).foregroundStyle(.secondary)
                }
                ForEach(status.peers.prefix(6)) { PeerRow(peer: $0) }
                more(status.peers.count - 6)
            }
            if !recent.isEmpty {
                section("Latest changes") {
                    ForEach(recent, id: \.0) { RecentRow(full: $0.0, change: $0.1) }
                }
            }
        }
        .padding(14)
    }

    private var recent: [(String, Status.Recent)] {
        status.folders.flatMap { f in f.recent.map { ("\(f.path)/\($0.path)", $0) } }
            .sorted { $0.1.atMs > $1.1.atMs }.prefix(4).map { $0 }
    }

    private func section(_ title: String, @ViewBuilder _ rows: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.subheadline.weight(.semibold)).foregroundStyle(.secondary)
            rows()
        }
    }

    @ViewBuilder private func more(_ n: Int) -> some View {
        if n > 0 { Text("and \(n) more").font(.callout).foregroundStyle(.secondary) }
    }

    private var footer: some View {
        HStack {
            if status.running && !status.folders.isEmpty {
                Button("Add Folder…") { Task { await daemon.addFolder() } }
                Button("Add Device…") { daemon.pair() }
            }
            Spacer()
            Menu {
                Button("Join Another Device…") { page = .join }
                if daemon.notificationsOff {
                    Button("Turn On Notifications…") {
                        NSWorkspace.shared.open(
                            URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension")!)
                    }
                }
                Button("Show Log") { reveal(NSHomeDirectory() + "/Library/Logs/wormdrive.log") }
                Toggle("Open at Login", isOn: Binding(
                    get: { SMAppService.mainApp.status == .enabled },
                    set: { on in
                        do {
                            if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
                        } catch { daemon.problem = error.localizedDescription }
                    }))
                Divider()
                Button("Quit and Stop Syncing") {
                    Task {
                        // Otherwise it says why, and goes on.
                        if await daemon.stop() { NSApp.terminate(nil) }
                    }
                }
            } label: {
                Image(systemName: "ellipsis.circle").accessibilityLabel("More")
            }
            .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
        }
    }
}

private struct AlertRow: View {
    let alert: Status.Alert
    let daemon: Daemon

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
            VStack(alignment: .leading, spacing: 4) {
                Text(alert.title).lineLimit(2).truncationMode(.middle)
                Text(alert.body).font(.callout).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                HStack {
                    if alert.kind == "held" {
                        Button("Sync It") { Task { await daemon.act("allow", alert.path) } }
                        Button("Ignore It") { Task { await daemon.act("ignore", alert.path) } }
                    } else if !alert.path.isEmpty {
                        Button("Show in Finder") { reveal(alert.path) }
                    }
                }
                .controlSize(.small)
            }
        }
    }
}

private struct FolderRow: View {
    let folder: Status.Folder

    var body: some View {
        Button { reveal(folder.path) } label: {
            HStack(spacing: 8) {
                Image(systemName: folder.blind ? "lock.fill" : "folder.fill")
                    .foregroundStyle(.tint).frame(width: 18)
                Text(folder.name).lineLimit(1).truncationMode(.middle)
                Spacer()
                Text(state).font(.callout).foregroundStyle(folder.state == "error" ? .red : .secondary)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help(folder.path)
    }

    private var state: String {
        switch folder.state {
        case "starting": "Scanning"
        case "syncing": folder.pending > 0 ? "\(folder.pending.formatted()) to go" : "Syncing"
        case "error": "Not syncing"
        default: "Up to date"
        }
    }
}

private struct PeerRow: View {
    let peer: Status.Peer

    var body: some View {
        HStack(spacing: 8) {
            Circle().fill(peer.connected ? AnyShapeStyle(.green) : AnyShapeStyle(.quaternary))
                .frame(width: 8, height: 8).frame(width: 18)
            Text(peer.name).lineLimit(1)
            Spacer()
            Text(detail).font(.callout).foregroundStyle(.secondary).monospacedDigit()
        }
        .help(peer.addr ?? "")
    }

    private var detail: String {
        guard peer.connected else { return "Offline" }
        let route = switch peer.route {
        case "lan": "Local network"
        case "tailnet": "Tailscale"
        case "relay": "Relay"
        default: "Internet"
        }
        guard let ms = peer.rttMs else { return route }
        return "\(route), \(ms < 1 ? "<1" : String(Int(ms.rounded()))) ms"
    }
}

private struct RecentRow: View {
    let full: String
    let change: Status.Recent

    var body: some View {
        Button { reveal(full) } label: {
            HStack(spacing: 8) {
                Image(systemName: change.from == nil ? "arrow.up" : "arrow.down")
                    .foregroundStyle(.secondary).frame(width: 18)
                    .accessibilityLabel(change.from.map { "From \($0)" } ?? "From this Mac")
                Text((change.path as NSString).lastPathComponent)
                    .strikethrough(change.what == "deleted").lineLimit(1).truncationMode(.middle)
                Spacer()
                Text(Date(timeIntervalSince1970: Double(change.atMs) / 1000), style: .time)
                    .font(.callout).foregroundStyle(.secondary)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help("\(change.path)\n\(change.what) \(change.from.map { "on \($0)" } ?? "here")")
    }
}
