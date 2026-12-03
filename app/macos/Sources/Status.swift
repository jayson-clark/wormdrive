import Foundation

/// What `worm status --json` prints (crates/wormdrive-core/src/control.rs).
struct Status: Codable, Equatable {
    var running = false
    var ready = false
    var error: String?
    var device = ""
    var folders: [Folder] = []
    var peers: [Peer] = []
    var alerts: [Alert] = []

    struct Folder: Codable, Equatable, Identifiable {
        var id: String
        var name: String
        var path: String
        var blind: Bool
        var state: String
        var error: String?
        var pending: Int
        var recent: [Recent]
    }

    struct Recent: Codable, Equatable {
        var path: String
        var what: String
        var from: String?
        var atMs: Int64
    }

    struct Peer: Codable, Equatable, Identifiable {
        var id: String
        var name: String
        var blind: Bool
        var connected: Bool
        var route: String?
        var addr: String?
        var rttMs: Double?
    }

    struct Alert: Codable, Equatable, Identifiable {
        var id: String
        var kind: String
        var title: String
        var body: String
        var path: String
    }

    var syncing: Bool { folders.contains { $0.state == "syncing" || $0.state == "starting" } }
    var pending: Int { folders.reduce(0) { $0 + $1.pending } }
}
