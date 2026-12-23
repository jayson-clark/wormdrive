//! `wormdrived`: the wormdrive daemon. Syncs every folder in the config with every
//! configured peer, in the foreground, logging what it does.
//!
//! Peers are the members of our folders (docs/internals/security.md, "Membership"), added by `worm
//! pair` / `worm join`; the `[[peer]]` entries in the config are only an address
//! book. Records are sealed and signed (M4). `worm pair` and `worm device remove`
//! write into the folder's index, and each folder thread picks the change up within
//! a couple of seconds. Changes to the config take a reload over the control socket
//! ([`hub`], docs/internals/service.md): the process finishes what it's doing and starts itself again.
//!
//! Folders this device is a blind peer for (M5, `worm join --blind`) run a
//! [`blind::BlindActor`] instead: sealed log and sealed chunks only, no keys.
//! `wormdrived --blind` runs only those, and refuses to start if a folder here
//! holds keys, for a VPS that should never see plaintext.

mod blind;
mod fetch;
mod folder;
mod guard;
mod hub;
mod log;
mod open;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use wormdrive_chunk::{ChunkId, ChunkKey};
use wormdrive_core::config::{self, Config, FolderConfig, LearnedAddrs, NetMode};
use wormdrive_core::control::{self, FolderState, FolderStatus, Request};
use wormdrive_core::{DeviceId, FolderId};
use wormdrive_crypto::{DeviceKey, FolderKeys, keystore};
use wormdrive_index::Index;
use wormdrive_net::tailscale::{self, Tailnet};
use wormdrive_net::{Access, ChunkSource, Net, NetConfig, NetEvent, PeerConfig};
use wormdrive_sync::apply::read_chunk;

use crate::blind::{BlindStore, SharedStore};
use crate::folder::{Ev, FolderOpts};
use crate::guard::GuardConfig;
use crate::hub::Hub;
use crate::log::Log;
use crate::open::{Opened, Retry, Shared, Skip, folder_status, open, ready};

/// How often to ask Tailscale for its view of the tailnet.
const TAILNET_EVERY: Duration = Duration::from_secs(30);

/// Tailnet machines to try for a member with no known address.
const TAILNET_GUESSES: usize = 32;

/// A folder's keys, replaced when a new epoch's key arrives.
pub type SharedKeys = Arc<RwLock<Arc<FolderKeys>>>;

struct Served {
    root: PathBuf,
    trash: PathBuf,
    key: ChunkKey,
    ro: Arc<Mutex<Index>>,
    bytes: Arc<AtomicU64>,
}

/// Serves chunks from each folder's working tree (or trash), through a read-only
/// index; and, for folders we're a blind peer for, sealed ones from the packs.
struct Chunks {
    trusted: HashMap<FolderId, Served>,
    blind: HashMap<FolderId, SharedStore>,
}

impl ChunkSource for Chunks {
    fn get_sealed(&self, folder: &FolderId, id: &ChunkId) -> Option<Vec<u8>> {
        let mut st = self.blind.get(folder)?.lock().ok()?;
        let BlindStore { idx, packs } = &mut *st;
        packs.get(idx, id)
    }

    fn put_sealed(&self, folder: &FolderId, chunks: Vec<(ChunkId, Vec<u8>)>) -> u32 {
        let Some(store) = self.blind.get(folder) else { return 0 };
        let Ok(mut st) = store.lock() else { return 0 };
        let BlindStore { idx, packs } = &mut *st;
        match packs.put(idx, chunks, wormdrive_core::now_ns()) {
            Ok(n) => n,
            Err(e) => {
                wormdrive_core::report(&format!("wormdrived: storing sealed chunks: {e}"));
                0
            }
        }
    }

    fn get(&self, folder: &FolderId, id: &ChunkId) -> Option<Vec<u8>> {
        let s = self.trusted.get(folder)?;
        let data = read_chunk(&s.root, &s.trash, &s.ro, &s.key, id);
        if let Some(d) = &data {
            s.bytes.fetch_add(d.len() as u64, Ordering::Relaxed);
        }
        data
    }
}

/// How often to see whether a folder that couldn't be read at startup (an unmounted
/// disk, a permission not granted yet) can be read now.
const RETRY_FOLDERS: Duration = Duration::from_secs(15);

/// The same for one whose index, keys or watcher failed.
const RETRY_FAILED: Duration = Duration::from_secs(30);

/// Exit status when a service was told to terminate by anything but `worm stop` or
/// the service manager: launchd and systemd start it again.
const TERMINATED: i32 = 143;

const USAGE: &str = "usage: wormdrived [-v|--verbose] [--blind] [--service] [--log <file>]";

struct Args {
    verbose: bool,
    blind_only: bool,
    /// Run by launchd or systemd (`worm start`).
    service: bool,
    log: Option<PathBuf>,
}

/// Why the daemon is stopping.
enum End {
    /// `worm stop`, Ctrl-C.
    Stop,
    Terminated,
    Reload,
}

fn parse_args() -> Result<Option<Args>> {
    let mut a = Args { verbose: false, blind_only: false, service: false, log: None };
    let mut it = std::env::args_os().skip(1);
    while let Some(arg) = it.next() {
        match arg.to_str() {
            Some("-h" | "--help") => return Ok(None),
            Some("-v" | "--verbose") => a.verbose = true,
            Some("--blind") => a.blind_only = true,
            Some("--service") => a.service = true,
            Some("--log") => a.log = Some(it.next().context("--log needs a file")?.into()),
            _ => bail!("unknown argument {}\n{USAGE}", arg.display()),
        }
    }
    Ok(Some(a))
}

fn main() {
    let args = match parse_args() {
        Ok(Some(a)) => a,
        Ok(None) => {
            println!(
                "{USAGE}\n\nSyncs the folders in {} with the configured peers. `worm start` runs it in the \
                 background.\n\n  \
                 --blind     run only the folders this device is a blind peer for; refuse to start if it holds keys\n  \
                 --service   run by launchd or systemd (set by `worm start`)\n  \
                 --log       write the log to a file",
                config::config_path().map(|p| p.display().to_string()).unwrap_or_default()
            );
            return;
        }
        Err(e) => {
            wormdrive_core::report(&format!("wormdrived: {e:#}"));
            std::process::exit(2);
        }
    };
    if let Some(path) = &args.log
        && let Err(e) = log::to_file(path, true)
    {
        wormdrive_core::report(&format!("wormdrived: can't log to {}: {e}", path.display()));
    }
    // `RUST_LOG=iroh=debug` etc. for transport-level debugging.
    if std::env::var_os("RUST_LOG").is_some() {
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_writer(std::io::stderr)
            .init();
    }
    // A folder whose thread is gone would look fine and not sync. The service manager
    // starts us again.
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |p| {
        report(p);
        if let Ok(path) = control::last_error_path() {
            let _ = std::fs::write(path, format!("{p}\n"));
        }
        std::process::abort();
    }));
    // Before anything can replace the binary: a reload starts whatever is there then.
    let exe = std::env::current_exe();
    // One daemon per data directory. Held until the process ends (or replaces itself).
    let _lock = match lock() {
        Ok(l) => l,
        Err(e) => {
            wormdrive_core::report(&format!("wormdrived: {e:#}"));
            std::process::exit(1);
        }
    };
    let last_error = control::last_error_path().ok();
    // Written by an earlier run that a crash followed: no longer what's wrong.
    if let Some(p) = &last_error {
        let _ = std::fs::remove_file(p);
    }
    raise_file_limit();
    let end = run(&args);
    if let Some(p) = &last_error {
        let _ = match &end {
            Err(e) => std::fs::write(p, format!("{e:#}\n")),
            Ok(_) => std::fs::remove_file(p),
        };
    }
    match end {
        Ok(End::Reload) => {
            use std::os::unix::process::CommandExt;
            let err = match exe {
                Ok(exe) => std::process::Command::new(exe).args(std::env::args_os().skip(1)).env(RELOADED, "1").exec(),
                Err(e) => e,
            };
            let why = format!("can't start again: {err}");
            if let Some(p) = &last_error {
                let _ = std::fs::write(p, format!("{why}\n"));
            }
            wormdrive_core::report(&format!("wormdrived: {why}"));
            std::process::exit(1);
        }
        Ok(End::Terminated) if args.service => std::process::exit(TERMINATED),
        Ok(_) => {}
        Err(e) => {
            wormdrive_core::report(&format!("wormdrived: {e:#}"));
            std::process::exit(1);
        }
    }
}

/// Files this process may have open: what the system allows, not the low limit programs
/// start with (256 under launchd, 1,024 under systemd). A first sync writes a hundred
/// files at a time in each folder.
fn raise_file_limit() {
    /// macOS refuses more than this (`OPEN_MAX`), also when it says there's no limit.
    const MOST: libc::rlim_t = 10_240;
    // SAFETY: both calls only use `l`.
    unsafe {
        let mut l: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) == 0 && l.rlim_cur < l.rlim_max.min(MOST) {
            l.rlim_cur = l.rlim_max.min(MOST);
            libc::setrlimit(libc::RLIMIT_NOFILE, &l);
        }
    }
}

/// Set when a daemon replaces itself.
const RELOADED: &str = "WORMDRIVE_RELOADED";
/// How long that one waits for its own lock. A program (git) that was being started right
/// then has a copy of it for a moment.
const RELOAD_WAIT: Duration = Duration::from_secs(10);

fn lock() -> Result<std::fs::File> {
    let dir = config::data_dir()?;
    config::private_dir(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let path = dir.join("daemon.lock");
    let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&path)?;
    let until = std::env::var_os(RELOADED).map(|_| Instant::now() + RELOAD_WAIT);
    loop {
        match f.try_lock() {
            Ok(()) => return Ok(f),
            Err(std::fs::TryLockError::WouldBlock) if until.is_some_and(|u| Instant::now() < u) => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(std::fs::TryLockError::WouldBlock) => bail!("already running (`worm status`, `worm stop`)"),
            Err(std::fs::TryLockError::Error(e)) => return Err(e).context(format!("locking {}", path.display())),
        }
    }
}

/// The devices to stay connected to: every member of our folders, at the addresses
/// in the config's address book and the ones they told us about.
pub struct PeerBook {
    pub access: Arc<Access>,
    net: Net,
    rt: tokio::runtime::Handle,
    me: DeviceId,
    cfg_path: PathBuf,
    mode: NetMode,
    learned: Mutex<LearnedAddrs>,
    tailnet: Mutex<Option<Tailnet>>,
}

impl PeerBook {
    /// Re-read the address book and the membership lists, and tell the network.
    pub fn refresh(&self) {
        let peers = {
            let learned = self.learned.lock().expect("learned addrs");
            let tailnet = self.tailnet.lock().expect("tailnet");
            peer_list(&self.access, self.me, &self.cfg_path, &learned, tailnet.as_ref(), self.mode)
        };
        let _guard = self.rt.enter();
        self.net.set_peers(peers);
    }

    /// A peer told us where it can be reached (its `Hello`): keep it for next time.
    pub fn learn(&self, peer: &DeviceId, name: &str, addrs: Vec<String>) {
        let changed = {
            let mut l = self.learned.lock().expect("learned addrs");
            let changed = l.set(peer, name, addrs);
            if changed && let Err(e) = l.save() {
                wormdrive_core::report(&format!("wormdrived: saving learned addresses: {e}"));
            }
            changed
        };
        if changed {
            self.refresh();
        }
    }
}

/// Every member of our folders, with the addresses to try: the config's address
/// book first, then what the device advertised. Tailnet addresses of machines
/// Tailscale says are offline are left out (docs/internals/networking.md, "Automatic Tailscale
/// integration"); in tailnet-only mode, only tailnet addresses are kept. A member
/// with no address at all gets guesses: the online tailnet machines.
fn peer_list(
    access: &Access,
    me: DeviceId,
    cfg_path: &std::path::Path,
    learned: &LearnedAddrs,
    tailnet: Option<&Tailnet>,
    mode: NetMode,
) -> Vec<PeerConfig> {
    let book = Config::load(cfg_path).map(|c| c.peers).unwrap_or_default();
    access
        .devices()
        .into_iter()
        .filter(|(d, _)| *d != me)
        .map(|(id, name)| {
            let mut addrs: Vec<String> =
                book.iter().filter(|p| p.device_id().ok() == Some(id)).flat_map(|p| p.addrs.iter().cloned()).collect();
            for a in learned.addrs_of(&id) {
                if addrs.contains(&a) {
                    continue;
                }
                let on_tailnet = tailnet.and_then(|t| t.online(&a));
                if on_tailnet == Some(false) || (mode == NetMode::TailnetOnly && on_tailnet.is_none()) {
                    continue;
                }
                addrs.push(a);
            }
            // Tailnet discovery: a member we have no address for may be any online
            // machine on the tailnet, at the default port. The QUIC handshake is
            // with its key, so a wrong guess fails harmlessly.
            if addrs.is_empty()
                && mode != NetMode::LanOnly
                && let Some(t) = tailnet
            {
                addrs.extend(
                    t.peers
                        .iter()
                        .filter(|p| p.online)
                        .filter_map(|p| p.ips.iter().find(|i| i.is_ipv4()))
                        .take(TAILNET_GUESSES)
                        .map(|ip| std::net::SocketAddr::new(*ip, wormdrive_net::DEFAULT_PORT).to_string()),
                );
            }
            PeerConfig { id, name, addrs }
        })
        .collect()
}

/// What we tell peers in `Hello`: tailnet addresses (and the MagicDNS name), then
/// LAN addresses (not in tailnet-only mode).
fn advertised(port: u16, tailnet: Option<&Tailnet>, mode: NetMode) -> Vec<String> {
    let mut out = tailnet.map(|t| t.addrs(port)).unwrap_or_default();
    if mode != NetMode::TailnetOnly {
        for ip in wormdrive_net::local_ips() {
            if !Tailnet::is_tailnet_ip(&ip) {
                out.push(std::net::SocketAddr::new(ip, port).to_string());
            }
        }
    }
    out
}

fn run(args: &Args) -> Result<End> {
    let &Args { verbose, .. } = args;
    let log = Log::new(args.service);
    let (requests, mut requested) = tokio::sync::mpsc::unbounded_channel();
    let hub = Hub::new(requests);
    // Before the config is read, so a change to it either is in what we read or finds us
    // here to reload.
    if let Err(e) = hub::serve(hub.clone()) {
        log.line(&format!("wormdrived: no control socket, so `worm status` and the app can't see this: {e:#}"));
    }
    let cfg_path = config::config_path()?;
    let cfg = Config::load(&cfg_path)?;
    let blind_only = args.blind_only || cfg.device.blind_only;
    let secret = keystore::device_secret()?;
    let signer = DeviceKey::from_secret(&secret);
    let me = signer.id();
    log.line(&format!("wormdrived: device {} ({me})", cfg.device.name));

    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    // How systemd, launchd and `kill` ask us to stop. Like Ctrl-C, it lets an apply
    // under way finish, so no repository is left with our `index.lock`. Set up before
    // anything is applied.
    let mut term = {
        use tokio::signal::unix::{SignalKind, signal};
        let _rt = rt.enter();
        signal(SignalKind::terminate())?
    };
    hub.set_device(&cfg.device.name, &me);
    let access = Arc::new(Access::new(me));
    let mode = cfg.net_mode()?;
    let mut routes: HashMap<FolderId, Sender<Ev>> = HashMap::new();
    let mut served = HashMap::new();
    let mut blind_stores: HashMap<FolderId, SharedStore> = HashMap::new();
    let mut folders = Vec::new();
    let mut blind_folders = Vec::new();

    if blind_only && let Some(f) = cfg.folders.iter().find(|f| !f.blind) {
        bail!(
            "{} is a trusted folder here (this device holds its keys), but it's set to be a blind peer only, which \
             must hold no keys. Remove the folder (`worm folder remove`), or run without --blind and `blind_only`",
            f.path.display()
        );
    }
    if blind_only && let Some(id) = keystore::folders_with_keys()?.first() {
        bail!(
            "this device still has the keys of folder {}, but it's set to be a blind peer only, which must hold no \
             keys. Delete them with `worm folder remove --purge {}`, or run without --blind and `blind_only`",
            &id[..8],
            &id[..8]
        );
    }
    // Folders that couldn't be opened don't stop the others: look again later.
    let mut skipped: Vec<(FolderConfig, Retry)> = Vec::new();
    for f in &cfg.folders {
        match open(f, &cfg, &signer) {
            Err(Skip { why, retry }) => {
                log.line(&format!("wormdrived: skipping {}: {why}", f.path.display()));
                hub.set_folder(FolderStatus { state: FolderState::Error, error: Some(why), ..folder_status(f) });
                skipped.push((f.clone(), retry));
                continue;
            }
            Ok(Opened::Blind(b)) => {
                access.set_folder(b.id, b.log.members().entries());
                blind_stores.insert(b.id, b.store.clone());
                routes.insert(b.id, b.tx.clone());
                blind_folders.push(b);
            }
            Ok(Opened::Trusted(o)) => {
                access.set_folder(o.id, o.replica.members().entries());
                served.insert(
                    o.id,
                    Served {
                        root: o.root.clone(),
                        trash: o.dir.join("trash"),
                        key: o.keys.chunk_key(),
                        ro: o.ro.clone(),
                        bytes: o.served.clone(),
                    },
                );
                routes.insert(o.id, o.tx.clone());
                folders.push(o);
            }
        }
        hub.set_folder(folder_status(f));
    }

    hub.set_loaded(routes.values().cloned().collect());
    hub::notify(hub.clone());
    if cfg.device.update_check && mode == NetMode::Default {
        hub.clone().check_for_updates();
    }
    let retry = |f: &(FolderConfig, Retry)| match f {
        (_, Retry::Never) => false,
        (f, Retry::Ready) => ready(f).is_ok(),
        (f, Retry::Open) => open(f, &cfg, &signer).is_ok(),
    };
    let retry = |how: Retry| skipped.iter().any(|f| f.1 == how && retry(f));
    let idle = folders.is_empty() && blind_folders.is_empty();
    if idle {
        if skipped.is_empty() {
            log.line("no folders to sync yet; add one with `worm folder create <dir>` or `worm join`");
        }
        return Ok(wait(&rt, args, &mut term, &mut requested, &retry));
    }
    let tailnet = if mode == NetMode::LanOnly { None } else { tailscale::status() };
    match (&tailnet, mode) {
        (Some(t), _) => log.line(&format!(
            "tailscale: on the tailnet as {} ({})",
            t.dns_name,
            t.ips.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", ")
        )),
        (None, NetMode::TailnetOnly) => bail!("network mode is tailnet-only, but Tailscale isn't running here"),
        (None, _) => {}
    }
    let learned = LearnedAddrs::load();
    let peers = peer_list(&access, me, &cfg_path, &learned, tailnet.as_ref(), mode);
    let n_peers = peers.len();
    let net_cfg = NetConfig {
        secret,
        name: cfg.device.name.clone(),
        port: cfg.device.port,
        peers,
        mode,
        relays: cfg.network.relays.clone(),
        mdns: cfg.device.mdns,
        tailnet_ips: tailnet.as_ref().map(|t| t.ips.clone()).unwrap_or_default(),
    };
    let routes = Arc::new(routes);
    let r2 = routes.clone();
    let h2 = hub.clone();
    let chunks = Arc::new(Chunks { trusted: served, blind: blind_stores });
    let net = rt.block_on(Net::start(net_cfg, access.clone(), chunks, move |ev| {
        let targets: Vec<FolderId> = match &ev {
            NetEvent::Folder { folder, .. } => vec![*folder],
            NetEvent::Connected { folders, .. } => folders.clone(),
            NetEvent::Disconnected { .. } => r2.keys().copied().collect(),
        };
        if !matches!(ev, NetEvent::Folder { .. }) {
            h2.touch();
        }
        for f in targets {
            if let Some(tx) = r2.get(&f) {
                let _ = tx.send(Ev::Net(ev.clone()));
            }
        }
    }))?;
    net.set_advertised(advertised(net.port(), tailnet.as_ref(), mode));
    hub.set_net(net.clone(), access.clone(), me);
    log.line(&format!(
        "listening on {} ({} mode{}); {} other member device(s)",
        net.bound().iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", "),
        mode.as_str(),
        if cfg.network.relays.is_empty() || mode != NetMode::Default { String::new() } else { ", own relays".into() },
        n_peers
    ));
    if let Some(note) = kit_note(&cfg) {
        log.line(&note);
    }
    let book = Arc::new(PeerBook {
        access: access.clone(),
        net: net.clone(),
        rt: rt.handle().clone(),
        me,
        cfg_path,
        mode,
        learned: Mutex::new(learned),
        tailnet: Mutex::new(tailnet),
    });
    if mode != NetMode::LanOnly {
        rt.spawn(watch_tailnet(book.clone()));
    }

    let shared = Shared {
        log: log.clone(),
        hub: hub.clone(),
        net: net.clone(),
        rt: rt.handle().clone(),
        book,
        signer: signer.clone(),
        opts: FolderOpts {
            verbose,
            guard: GuardConfig {
                window: Duration::from_secs(cfg.guard.window_secs.max(1)),
                max_files: cfg.guard.files,
                max_bytes: cfg.guard.mb.saturating_mul(1024 * 1024),
            },
            trash_days: cfg.device.trash_days,
        },
    };
    let mut watchers = Vec::new();
    let mut threads = Vec::new();
    for b in blind_folders {
        threads.push(b.start(&shared)?);
    }
    for f in folders {
        let (thread, watcher) = f.start(&shared)?;
        threads.push(thread);
        watchers.push(watcher);
    }

    let end = wait(&rt, args, &mut term, &mut requested, &retry);
    log.line("shutting down");
    drop(watchers);
    for tx in routes.values() {
        let _ = tx.send(Ev::Stop);
    }
    for t in threads {
        let _ = t.join();
    }
    rt.block_on(net.shutdown());
    // Whatever still runs (a name lookup) isn't worth waiting for.
    drop(net);
    rt.shutdown_timeout(Duration::from_secs(2));
    Ok(end)
}

/// Tailscale comes and goes, and peers go on and offline: check now and then.
async fn watch_tailnet(book: Arc<PeerBook>) {
    loop {
        tokio::time::sleep(TAILNET_EVERY).await;
        let Ok(now) = tokio::task::spawn_blocking(tailscale::status).await else { continue };
        let changed = {
            let mut t = book.tailnet.lock().expect("tailnet");
            let changed = *t != now;
            t.clone_from(&now);
            changed
        };
        if changed {
            book.net.set_advertised(advertised(book.net.port(), now.as_ref(), book.mode));
            book.refresh();
        }
    }
}

/// Is there a recovery kit, with every key?
fn kit_note(cfg: &Config) -> Option<String> {
    let trusted = cfg.folders.iter().filter(|f| !f.blind);
    let keys: Vec<(FolderId, usize)> = trusted
        .filter_map(|f| f.folder_id().ok())
        .filter_map(|id| Some((id, keystore::load_folder_keys(&id).ok()?.len())))
        .collect();
    if keys.is_empty() {
        return None;
    }
    let what = match wormdrive_crypto::recovery::kit_lacks(&keys) {
        None => "no recovery kit yet".to_string(),
        Some(l) if l.is_empty() => return None,
        Some(l) => {
            let ids: Vec<String> = l.iter().map(|id| id.to_hex()[..8].to_string()).collect();
            format!("the last recovery kit doesn't have the newest keys of {}", ids.join(", "))
        }
    };
    Some(format!(
        "note: {what}. If every device holding a folder's keys were lost, nothing could decrypt it. Run `worm \
         recovery-kit` and keep the phrase on paper"
    ))
}

/// Run until something says to stop or start over.
fn wait(
    rt: &tokio::runtime::Runtime,
    args: &Args,
    term: &mut tokio::signal::unix::Signal,
    requested: &mut tokio::sync::mpsc::UnboundedReceiver<Request>,
    retry: &dyn Fn(Retry) -> bool,
) -> End {
    rt.block_on(async {
        let mut if_ready = tokio::time::interval(RETRY_FOLDERS);
        let mut if_opens = tokio::time::interval_at(tokio::time::Instant::now() + RETRY_FAILED, RETRY_FAILED);
        let mut hourly = tokio::time::interval(Duration::from_secs(3600));
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => return End::Stop,
                _ = term.recv() => return End::Terminated,
                Some(r) = requested.recv() => return if r == Request::Stop { End::Stop } else { End::Reload },
                _ = if_ready.tick() => if retry(Retry::Ready) { return End::Reload },
                _ = if_opens.tick() => if retry(Retry::Open) { return End::Reload },
                _ = hourly.tick() => {
                    if let Some(p) = &args.log {
                        let _ = log::to_file(p, false);
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_low_file_limit_is_raised() {
        let get = || {
            let mut l = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            // SAFETY: only writes `l`.
            assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) }, 0);
            l
        };
        let low = libc::rlimit { rlim_cur: 200, ..get() };
        // SAFETY: only reads `low`.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &low) }, 0);
        super::raise_file_limit();
        assert_eq!(get().rlim_cur, low.rlim_max.min(10_240));
    }
}
