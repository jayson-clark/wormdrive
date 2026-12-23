//! The daemon's control socket (docs/internals/service.md): what `worm` and the menu
//! bar app use to see and steer a running `wormdrived`.
//!
//! One JSON request per connection, one line; the answer is JSON lines. `status`
//! answers once, `watch` answers now and again whenever something changes, `stop` and
//! `reload` answer before they take effect.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::config::{ConfigError, data_dir};

/// Longest socket path that works everywhere (macOS allows 103 bytes).
const MAX_SOCKET_PATH: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    Status,
    Watch,
    /// Stop, and stay stopped until started again (or the next login).
    Stop,
    /// Start over with the current config (and binary).
    Reload,
    /// `worm` changed a folder's members or held directories in its index: look again.
    Refresh,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Status {
    pub running: bool,
    /// Every folder has finished its first scan, so `alerts` is complete.
    pub ready: bool,
    pub version: String,
    pub pid: u32,
    /// When it started: another time after a restart, which keeps the pid.
    pub started_ns: i64,
    pub device: String,
    pub device_id: String,
    /// The port to listen on was taken, so it's another one.
    pub other_port: Option<String>,
    /// Why the daemon isn't running, if its last run ended with an error.
    pub error: Option<String>,
    pub folders: Vec<FolderStatus>,
    pub peers: Vec<PeerStatus>,
    /// What needs the user's attention.
    pub alerts: Vec<Alert>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FolderState {
    /// Not scanned yet.
    #[default]
    Starting,
    Syncing,
    UpToDate,
    /// See `error`.
    Error,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FolderStatus {
    pub id: String,
    pub name: String,
    pub path: String,
    pub blind: bool,
    pub state: FolderState,
    pub error: Option<String>,
    /// Paths with changes from other devices still to be applied.
    pub pending: u64,
    pub held: Vec<HeldDir>,
    pub conflicts: Vec<String>,
    pub diverged: Vec<Diverged>,
    pub collisions: Vec<String>,
    /// Paths that can't be read, or whose names can't be synced, and why.
    pub problems: Vec<String>,
    /// Files synced although git ignores them (`.env`): for a day after the first ones.
    pub rescued: Vec<String>,
    /// Latest changes, newest first.
    pub recent: Vec<Recent>,
}

/// A directory the big-directory guard holds back.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HeldDir {
    pub path: String,
    pub files: u64,
    pub bytes: u64,
}

/// A repository with refs kept from the other side of a conflict.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Diverged {
    /// The repository, relative to the folder (`.` for the folder itself).
    pub repo: String,
    pub refs: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Recent {
    pub path: String,
    /// "added", "modified", "deleted", …
    pub what: String,
    /// The device it came from; None for a change made here.
    pub from: Option<String>,
    pub at_ms: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PeerStatus {
    pub id: String,
    pub name: String,
    pub blind: bool,
    pub connected: bool,
    /// "lan", "tailnet", "direct" or "relay".
    pub route: Option<String>,
    /// The address in use.
    pub addr: Option<String>,
    pub rtt_ms: Option<f64>,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    /// Stable for as long as the problem lasts, so it's notified once.
    pub id: String,
    /// "held", "conflict", "diverged", "collision", "rescued", "folder" or "update".
    pub kind: String,
    pub title: String,
    pub body: String,
    /// The path it's about (absolute). Empty for an update.
    pub path: String,
}

impl FolderStatus {
    pub fn alerts(&self) -> Vec<Alert> {
        let abs = |rel: &str| {
            if rel == "." { self.path.clone() } else { format!("{}/{rel}", self.path) }
        };
        let alert = |kind: &str, key: &str, path: String, title: String, body: String| Alert {
            id: format!("{kind}:{}:{key}", self.id),
            kind: kind.into(),
            title,
            body,
            path,
        };
        let mut out = Vec::new();
        if let Some(e) = &self.error {
            out.push(alert("folder", e, self.path.clone(), format!("{} isn't syncing", self.name), e.clone()));
        }
        for h in &self.held {
            out.push(alert(
                "held",
                &h.path,
                abs(&h.path),
                format!("Sync {}/?", h.path),
                format!(
                    "It suddenly gained {} files ({}), so it's on hold. Sync it, or ignore it?",
                    h.files,
                    human_bytes(h.bytes)
                ),
            ));
        }
        for c in &self.conflicts {
            let original = c.split(".conflict-").next().unwrap_or(c);
            out.push(alert(
                "conflict",
                c,
                abs(c),
                format!("Conflict in {original}"),
                "It changed on two devices at once. The other version is kept next to it; delete it once resolved."
                    .into(),
            ));
        }
        for d in &self.diverged {
            let repo = if d.repo == "." { &self.name } else { &d.repo };
            for r in &d.refs {
                out.push(alert(
                    "diverged",
                    &format!("{}:{r}", d.repo),
                    abs(&d.repo),
                    format!("{repo} has diverging git history"),
                    format!("The other side is kept. When ready: git merge {}", r.trim_start_matches("refs/")),
                ));
            }
        }
        for c in &self.collisions {
            out.push(alert(
                "collision",
                c,
                abs(c),
                format!("Can't write {c}"),
                "A name differing only in case is already there. Rename one of them.".into(),
            ));
        }
        if !self.rescued.is_empty() {
            let shown = self.rescued.iter().take(4).map(String::as_str).collect::<Vec<_>>().join(", ");
            let more = if self.rescued.len() > 4 { ", …" } else { "" };
            out.push(alert(
                "rescued",
                "",
                self.path.clone(),
                format!("Syncing files that git ignores in {}", self.name),
                format!("{shown}{more}. They stay end-to-end encrypted. To keep one out: worm ignore <path>"),
            ));
        }
        out
    }
}

/// `4.2 ms`, `120 ms`.
pub fn human_ms(d: std::time::Duration) -> String {
    let ms = d.as_secs_f64() * 1000.0;
    if ms < 10.0 { format!("{ms:.1} ms") } else { format!("{ms:.0} ms") }
}

/// "512 bytes", "1.4 MB": powers of 1000, as macOS shows sizes.
pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 4] = ["KB", "MB", "GB", "TB"];
    if n < 1000 {
        return format!("{n} bytes");
    }
    let mut v = n as f64 / 1000.0;
    let mut u = 0;
    while v >= 1000.0 && u < UNITS.len() - 1 {
        v /= 1000.0;
        u += 1;
    }
    if v < 10.0 { format!("{v:.1} {}", UNITS[u]) } else { format!("{v:.0} {}", UNITS[u]) }
}

/// `<data dir>/control.sock`. When that's too long for a socket address, a private
/// directory under /tmp, named after the data dir.
pub fn socket_path() -> Result<PathBuf, ConfigError> {
    let dir = data_dir()?;
    let p = dir.join("control.sock");
    if p.as_os_str().len() <= MAX_SOCKET_PATH {
        return Ok(p);
    }
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };
    let hash = blake3::hash(dir.as_os_str().as_encoded_bytes()).to_hex();
    Ok(PathBuf::from(format!("/tmp/wormdrive-{uid}")).join(format!("{}.sock", &hash[..16])))
}

/// Where the daemon leaves the error that ended its last run.
pub fn last_error_path() -> Result<PathBuf, ConfigError> {
    Ok(data_dir()?.join("last-error"))
}

/// A connection to the daemon, or None if it isn't running.
pub struct Client {
    reader: BufReader<UnixStream>,
}

impl Client {
    /// Connect and send a request.
    pub fn send(req: Request) -> Option<Client> {
        let mut s = UnixStream::connect(socket_path().ok()?).ok()?;
        if req != Request::Watch {
            s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        }
        let mut line = serde_json::to_string(&req).ok()?;
        line.push('\n');
        s.write_all(line.as_bytes()).ok()?;
        Some(Client { reader: BufReader::new(s) })
    }

    /// The next status, or None once the daemon is gone.
    pub fn next_status(&mut self) -> Option<Status> {
        let mut line = String::new();
        match self.reader.read_line(&mut line) {
            Ok(n) if n > 0 => serde_json::from_str(&line).ok(),
            _ => None,
        }
    }
}

/// The running daemon's status.
pub fn status() -> Option<Status> {
    Client::send(Request::Status)?.next_status()
}

/// The status to show when there's no daemon.
pub fn offline() -> Status {
    let error = last_error_path().ok().and_then(|p| std::fs::read_to_string(p).ok());
    Status { error: error.map(|e| e.trim().to_string()).filter(|e| !e.is_empty()), ..Status::default() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alerts_are_stable_and_absolute() {
        let f = FolderStatus {
            id: "ab".into(),
            name: "code".into(),
            path: "/home/me/code".into(),
            held: vec![HeldDir { path: "app/.cxx".into(), files: 12_408, bytes: 1_300_000_000 }],
            conflicts: vec!["src/main.rs.conflict-laptop-20261201-2204-3fa91c".into()],
            diverged: vec![Diverged { repo: ".".into(), refs: vec!["refs/wormdrive/conflicts/x/heads/main".into()] }],
            ..FolderStatus::default()
        };
        let a = f.alerts();
        assert_eq!(a.len(), 3);
        assert_eq!(a[0].id, "held:ab:app/.cxx");
        assert_eq!(a[0].path, "/home/me/code/app/.cxx");
        assert!(a[0].body.contains("1.3 GB"), "{}", a[0].body);
        assert_eq!(a[1].title, "Conflict in src/main.rs");
        assert_eq!(a[2].path, "/home/me/code");
        assert!(a[2].body.ends_with("git merge wormdrive/conflicts/x/heads/main"));
    }

    #[test]
    fn requests_are_plain_json() {
        assert_eq!(serde_json::to_string(&Request::Stop).unwrap(), r#"{"cmd":"stop"}"#);
        assert_eq!(serde_json::from_str::<Request>(r#"{"cmd":"watch"}"#).unwrap(), Request::Watch);
    }
}
