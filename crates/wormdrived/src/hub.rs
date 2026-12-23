//! What the daemon tells the outside world: each folder's latest status, and the
//! control socket that serves it (`wormdrive_core::control`).
//!
//! Folder threads put a snapshot here when something changed; nothing is computed for
//! clients that aren't there.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::sync::mpsc::UnboundedSender;
use wormdrive_core::control::{self, Alert, FolderState, FolderStatus, PeerStatus, Request, Status};
use wormdrive_core::ids::parse_hex;
use wormdrive_core::wire::Role;
use wormdrive_core::{DeviceId, FolderId, update};
use wormdrive_net::{Access, Net};

use crate::folder::Ev;

/// How often a watcher's connection details (path, round-trip time) are refreshed.
const REFRESH: Duration = Duration::from_secs(5);
/// Changes closer together than this are sent as one.
const COALESCE: Duration = Duration::from_millis(200);

#[derive(Default)]
struct State {
    /// The config has been read: `folders` is complete.
    loaded: bool,
    device: String,
    device_id: String,
    folders: BTreeMap<String, FolderStatus>,
    net: Option<(Net, Arc<Access>, DeviceId)>,
    threads: Vec<Sender<Ev>>,
    /// A newer release than this one.
    update: Option<String>,
    /// Counts changes, for watchers.
    version: u64,
}

pub struct Hub {
    state: Mutex<State>,
    changed: Condvar,
    requests: UnboundedSender<Request>,
    started_ns: i64,
}

impl Hub {
    /// `requests` gets the `stop` and `reload` requests.
    pub fn new(requests: UnboundedSender<Request>) -> Arc<Hub> {
        let started_ns = wormdrive_core::now_ns();
        Arc::new(Hub { state: Mutex::default(), changed: Condvar::new(), requests, started_ns })
    }

    fn update(&self, f: impl FnOnce(&mut State)) {
        let mut s = self.state.lock().expect("hub");
        f(&mut s);
        s.version += 1;
        self.changed.notify_all();
    }

    pub fn set_device(&self, name: &str, id: &DeviceId) {
        self.update(|s| {
            s.device = name.to_string();
            s.device_id = id.to_hex();
        });
    }

    /// Look for a newer release, now and every day.
    pub fn check_for_updates(self: Arc<Self>) {
        let _ = std::thread::Builder::new().name("update".into()).spawn(move || {
            loop {
                if let Some(v) = update::latest().filter(|v| update::newer(v, update::VERSION)) {
                    self.update(|s| s.update = Some(v));
                }
                std::thread::sleep(Duration::from_secs(24 * 3600));
            }
        });
    }

    /// The config has been read, and these are the folders' threads.
    pub fn set_loaded(&self, threads: Vec<Sender<Ev>>) {
        self.update(|s| {
            s.threads = threads;
            s.loaded = true;
        });
    }

    /// Start over: read the config and open the folders again.
    pub fn reload(&self) {
        let _ = self.requests.send(Request::Reload);
    }

    fn wait_loaded(&self) {
        let s = self.state.lock().expect("hub");
        let _ = self.changed.wait_timeout_while(s, Duration::from_secs(30), |s| !s.loaded).expect("hub");
    }

    pub fn set_net(&self, net: Net, access: Arc<Access>, me: DeviceId) {
        self.update(|s| s.net = Some((net, access, me)));
    }

    /// A peer connected or went away.
    pub fn touch(&self) {
        self.update(|_| {});
    }

    pub fn set_folder(&self, f: FolderStatus) {
        let same = self.state.lock().expect("hub").folders.get(&f.id) == Some(&f);
        if !same {
            self.update(|s| {
                s.folders.insert(f.id.clone(), f);
            });
        }
    }

    pub fn status(&self) -> Status {
        let (mut st, net) = {
            let s = self.state.lock().expect("hub");
            let folders: Vec<FolderStatus> = s.folders.values().cloned().collect();
            let st = Status {
                running: true,
                ready: folders.iter().all(|f| f.state != FolderState::Starting),
                version: env!("CARGO_PKG_VERSION").into(),
                started_ns: self.started_ns,
                pid: std::process::id(),
                device: s.device.clone(),
                device_id: s.device_id.clone(),
                alerts: folders
                    .iter()
                    .flat_map(FolderStatus::alerts)
                    .chain(s.update.as_deref().map(update_alert))
                    .collect(),
                folders,
                ..Status::default()
            };
            (st, s.net.clone())
        };
        if let Some((net, access, me)) = net {
            st.other_port = net.other_port().map(|(want, port)| {
                format!("UDP port {want} is taken, so this device listens on {port}. A firewall rule or an address with port {want} doesn't lead here")
            });
            st.peers = peers(&net, &access, me, &st.folders);
        }
        st
    }

    /// Wait for a change after `version` (or [`REFRESH`]); returns the new version.
    fn wait(&self, version: u64) -> u64 {
        let s = self.state.lock().expect("hub");
        let (s, _) = self.changed.wait_timeout_while(s, REFRESH, |s| s.version == version).expect("hub");
        s.version
    }
}

fn update_alert(version: &str) -> Alert {
    Alert {
        id: format!("update:{version}"),
        kind: "update".into(),
        title: format!("Wormdrive {version} is available"),
        body: "Run `worm update` in a terminal to install it.".into(),
        path: String::new(),
    }
}

fn peers(net: &Net, access: &Access, me: DeviceId, folders: &[FolderStatus]) -> Vec<PeerStatus> {
    let ids: Vec<_> = folders.iter().filter_map(|f| parse_hex::<16>(&f.id).ok().map(FolderId)).collect();
    access
        .devices()
        .into_iter()
        .filter(|(d, _)| *d != me)
        .map(|(d, name)| {
            let s = net.peer_stats(&d);
            let (route, addr) = s.as_ref().and_then(|s| s.route.clone()).unzip();
            PeerStatus {
                id: d.to_hex(),
                name,
                blind: ids.iter().any(|f| access.role(f, &d) == Some(Role::Blind)),
                connected: s.is_some(),
                route: route.map(str::to_string),
                addr,
                rtt_ms: s.as_ref().and_then(|s| s.rtt).map(|r| (r.as_secs_f64() * 10_000.0).round() / 10.0),
                bytes_in: s.as_ref().map(|s| s.chunk_bytes_in).unwrap_or(0),
                bytes_out: s.as_ref().map(|s| s.chunk_bytes_out).unwrap_or(0),
            }
        })
        .collect()
}

/// Listen on the control socket. The caller holds the data dir's lock, so a socket
/// file that's already there is left over.
pub fn serve(hub: Arc<Hub>) -> Result<()> {
    let path = control::socket_path()?;
    let dir = path.parent().context("socket path")?;
    if dir != wormdrive_core::config::data_dir()? {
        private_dir(dir)?;
    }
    let _ = std::fs::remove_file(&path);
    let l = UnixListener::bind(&path).with_context(|| format!("listening on {}", path.display()))?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    std::thread::Builder::new().name("control".into()).spawn(move || {
        for s in l.incoming() {
            let Ok(s) = s else {
                // Too many open files, say: that won't pass by asking again at once.
                std::thread::sleep(Duration::from_millis(200));
                continue;
            };
            let hub = hub.clone();
            let _ = std::thread::Builder::new().name("control-client".into()).spawn(move || client(&hub, s));
        }
    })?;
    Ok(())
}

/// /tmp is shared: use the directory only if it's ours alone.
fn private_dir(dir: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let _ = std::fs::DirBuilder::new().mode(0o700).create(dir);
    let md = std::fs::symlink_metadata(dir)?;
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };
    if !md.is_dir() || md.uid() != uid || md.mode() & 0o077 != 0 {
        bail!("{} isn't a private directory of ours", dir.display());
    }
    Ok(())
}

fn client(hub: &Hub, s: UnixStream) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
    let mut line = String::new();
    let Ok(read) = s.try_clone() else { return };
    if BufReader::new(read).read_line(&mut line).is_err() {
        return;
    }
    let Ok(req) = serde_json::from_str::<Request>(&line) else { return };
    let mut s = s;
    let mut send = |st: &Status| {
        let mut b = serde_json::to_vec(st).unwrap_or_default();
        b.push(b'\n');
        s.write_all(&b).is_ok()
    };
    match req {
        Request::Status => {
            hub.wait_loaded();
            send(&hub.status());
        }
        Request::Refresh => {
            hub.wait_loaded();
            for t in &hub.state.lock().expect("hub").threads {
                let _ = t.send(Ev::Refresh);
            }
            send(&hub.status());
        }
        Request::Stop | Request::Reload => {
            send(&hub.status());
            let _ = hub.requests.send(req);
        }
        Request::Watch => {
            hub.wait_loaded();
            let mut version = 0;
            let mut last = Status::default();
            let mut quiet = 0;
            loop {
                let now = hub.status();
                quiet += 1;
                // An unchanged status is repeated now and then, to notice clients
                // that went away.
                if now != last || quiet >= 12 {
                    if !send(&now) {
                        return;
                    }
                    last = now;
                    quiet = 0;
                }
                version = hub.wait(version);
                std::thread::sleep(COALESCE);
            }
        }
    }
}

/// Desktop notifications on Linux (`notify-send`). On macOS the menu bar app does it.
#[cfg(target_os = "linux")]
pub fn notify(hub: Arc<Hub>) {
    use std::collections::BTreeSet;
    use std::process::{Command, Stdio};

    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
        return;
    }
    let Ok(path) = wormdrive_core::config::data_dir().map(|d| d.join("notified")) else { return };
    let _ = std::thread::Builder::new().name("notify".into()).spawn(move || {
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let mut seen: BTreeSet<String> = text.lines().map(String::from).collect();
        let mut version = 0;
        loop {
            let st = hub.status();
            if st.ready {
                let now: BTreeSet<String> = st.alerts.iter().map(|a| a.id.clone()).collect();
                let new: Vec<_> = st.alerts.iter().filter(|a| !seen.contains(&a.id)).collect();
                let send = |title: &str, body: &str| {
                    let mut c = Command::new("notify-send");
                    c.args(["--app-name=wormdrive", "--", title, body]);
                    let _ = c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
                };
                if new.len() > 3 {
                    send(&format!("{} things need attention", new.len()), "Run `worm status` to see them.");
                } else {
                    for a in new {
                        let hint = if a.kind == "held" {
                            format!("\nworm allow '{0}'\nworm ignore '{0}'", a.path)
                        } else {
                            String::new()
                        };
                        send(&a.title, &format!("{}{hint}", a.body));
                    }
                }
                if now != seen {
                    let _ = std::fs::write(&path, now.iter().map(|s| format!("{s}\n")).collect::<String>());
                    seen = now;
                }
            }
            version = hub.wait(version);
            std::thread::sleep(Duration::from_secs(1));
        }
    });
}

#[cfg(not(target_os = "linux"))]
pub fn notify(_: Arc<Hub>) {}
