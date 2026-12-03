//! `wormdrived`: the wormdrive daemon. Syncs every folder in the config with every
//! configured peer, in the foreground, logging what it does.
//!
//! Peers are the members of our folders (docs/06, "Membership"), added by `worm
//! pair` / `worm join`; the `[[peer]]` entries in the config are only an address
//! book. Records are sealed and signed (M4). `worm pair` and `worm device remove`
//! write into the folder's index, and each folder thread picks the change up within
//! a couple of seconds. Changes to the config take a reload over the control socket
//! ([`hub`], docs/09): the process finishes what it's doing and starts itself again.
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

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use wormdrive_chunk::{ChunkId, ChunkKey};
use wormdrive_core::config::{self, Config};
use wormdrive_core::config::{FolderConfig, LearnedAddrs, NetMode};
use wormdrive_core::control::{self, FolderState, FolderStatus, Request};
use wormdrive_core::{DeviceId, FolderId};
use wormdrive_crypto::{DeviceKey, FolderKeys};
use wormdrive_ignore::{GitMode, IgnoreConfig, IgnoreEngine, IgnoreTree};
use wormdrive_index::Index;
use wormdrive_net::tailscale::{self, Tailnet};
use wormdrive_net::{Access, ChunkSource, Net, NetConfig, NetEvent, PeerConfig};
use wormdrive_scan::LiveScanner;
use wormdrive_sync::apply::{Applier, read_chunk};
use wormdrive_sync::packs::PackStore;
use wormdrive_sync::replica::Crypto;
use wormdrive_sync::{BlindLog, Folder, Replica};
use wormdrive_watch::{WatchConfig, Watcher};

use crate::blind::{BlindActor, BlindStore, SharedStore};
use crate::fetch::Fetcher;
use crate::folder::{ChannelSink, Ev, FolderActor, FolderOpts, InlineCache, StageCtx};
use crate::guard::GuardConfig;
use crate::hub::Hub;
use crate::log::Log;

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
                eprintln!("wormdrived: storing sealed chunks: {e}");
                0
            }
        }
    }

    fn get(&self, folder: &FolderId, id: &ChunkId) -> Option<Vec<u8>> {
        let s = self.trusted.get(folder)?;
        let data = {
            let idx = s.ro.lock().ok()?;
            read_chunk(&s.root, &s.trash, &idx, &s.key, id)
        };
        if let Some(d) = &data {
            s.bytes.fetch_add(d.len() as u64, Ordering::Relaxed);
        }
        data
    }
}

/// How often to see whether a folder that couldn't be read at startup (an unmounted
/// disk, a permission not granted yet) can be read now.
const RETRY_FOLDERS: Duration = Duration::from_secs(15);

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
            eprintln!("wormdrived: {e:#}");
            std::process::exit(2);
        }
    };
    if let Some(path) = &args.log
        && let Err(e) = log::to_file(path, true)
    {
        eprintln!("wormdrived: can't log to {}: {e}", path.display());
    }
    // `RUST_LOG=iroh=debug` etc. for transport-level debugging.
    if std::env::var_os("RUST_LOG").is_some() {
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_writer(std::io::stderr)
            .init();
    }
    // Before anything can replace the binary: a reload starts whatever is there then.
    let exe = std::env::current_exe();
    // One daemon per data directory. Held until the process ends (or replaces itself).
    let _lock = match lock() {
        Ok(l) => l,
        Err(e) => {
            eprintln!("wormdrived: {e:#}");
            std::process::exit(1);
        }
    };
    let last_error = control::last_error_path().ok();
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
                Ok(exe) => std::process::Command::new(exe).args(std::env::args_os().skip(1)).exec(),
                Err(e) => e,
            };
            eprintln!("wormdrived: can't start again: {err}");
            std::process::exit(1);
        }
        Ok(End::Terminated) if args.service => std::process::exit(TERMINATED),
        Ok(_) => {}
        Err(e) => {
            eprintln!("wormdrived: {e:#}");
            std::process::exit(1);
        }
    }
}

fn lock() -> Result<std::fs::File> {
    let dir = config::data_dir()?;
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let path = dir.join("daemon.lock");
    let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&path)?;
    match f.try_lock() {
        Ok(()) => Ok(f),
        Err(std::fs::TryLockError::WouldBlock) => bail!("already running (`worm status`, `worm stop`)"),
        Err(std::fs::TryLockError::Error(e)) => Err(e).with_context(|| format!("locking {}", path.display())),
    }
}

/// Can the folder's files be listed? If not, why, in words for the user.
fn readable(path: &std::path::Path) -> Result<()> {
    match std::fs::read_dir(path).and_then(|mut d| d.next().transpose()) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            bail!("{} isn't there. If it's on another disk, connect it", path.display())
        }
        Err(e) if cfg!(target_os = "macos") && e.kind() == std::io::ErrorKind::PermissionDenied => bail!(
            "macOS doesn't let wormdrive read {}. Allow it in System Settings → Privacy & Security → Files & Folders",
            path.display()
        ),
        Err(e) => bail!("can't read {}: {e}", path.display()),
    }
}

fn folder_status(f: &FolderConfig) -> FolderStatus {
    let name = f.path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| f.id[..8].into());
    FolderStatus {
        id: f.id.clone(),
        name: if f.blind { format!("blind-{}", &f.id[..8]) } else { name },
        path: f.path.display().to_string(),
        blind: f.blind,
        ..FolderStatus::default()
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
    tailnet: Arc<Mutex<Option<Tailnet>>>,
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
                eprintln!("wormdrived: saving learned addresses: {e}");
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
/// Tailscale says are offline are left out (docs/05, "Automatic Tailscale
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
    let &Args { verbose, blind_only, .. } = args;
    let cfg_path = config::config_path()?;
    let cfg = Config::load(&cfg_path)?;
    let secret = config::device_secret()?;
    let signer = DeviceKey::from_secret(&secret);
    let me = signer.id();
    let log = Log::new(args.service);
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
    let (requests, mut requested) = tokio::sync::mpsc::unbounded_channel();
    let hub = Hub::new(requests);
    hub.set_device(&cfg.device.name, &me);
    let access = Arc::new(Access::new(me));
    let mode = cfg.net_mode()?;
    let mut routes: HashMap<FolderId, Sender<Ev>> = HashMap::new();
    let mut served = HashMap::new();
    let mut blind_stores: HashMap<FolderId, SharedStore> = HashMap::new();
    let mut starts = Vec::new();
    let mut blind_starts = Vec::new();

    if blind_only && let Some(f) = cfg.folders.iter().find(|f| !f.blind) {
        bail!(
            "--blind: {} is a trusted folder here (this device holds its keys). A blind peer must hold no keys: \
             remove the folder (`worm folder remove`) or run without --blind",
            f.path.display()
        );
    }
    // Folders that couldn't be read: look again later.
    let mut unreadable: Vec<PathBuf> = Vec::new();
    let skip = |f: &FolderConfig, why: String| {
        log.line(&format!("wormdrived: skipping {}: {why}", f.path.display()));
        hub.set_folder(FolderStatus { state: FolderState::Error, error: Some(why), ..folder_status(f) });
    };
    for f in &cfg.folders {
        let id = f.folder_id()?;
        let folder_root = match f.root_device() {
            Ok(r) => r,
            Err(e) => {
                skip(f, e.to_string());
                continue;
            }
        };
        if !f.blind
            && let Err(e) = readable(&f.path)
        {
            skip(f, e.to_string());
            unreadable.push(f.path.clone());
            continue;
        }
        if f.blind {
            let dir = config::folder_dir(&id)?;
            std::fs::create_dir_all(&dir)?;
            let index_path = dir.join("index.db");
            let mut idx = Index::open(&index_path).with_context(|| format!("opening {}", index_path.display()))?;
            let blog = BlindLog::open(&mut idx, id, folder_root, me)?;
            if blog.members().role(&me) != Some(wormdrive_core::wire::Role::Blind) {
                skip(f, "this device isn't a blind member of it".into());
                continue;
            }
            access.set_folder(id, 0, blog.members().entries().map(|m| (m.device, m.role, m.name.clone())));
            let packs = PackStore::open(&dir.join("packs"))?;
            let store: SharedStore = Arc::new(Mutex::new(BlindStore { idx, packs }));
            blind_stores.insert(id, store.clone());
            let (tx, rx) = std::sync::mpsc::channel();
            routes.insert(id, tx);
            hub.set_folder(FolderStatus { state: FolderState::UpToDate, ..folder_status(f) });
            blind_starts.push((id, blog, store, rx));
            continue;
        }
        let keys = Arc::new(
            FolderKeys::new(id, &config::load_folder_keys(&id)?)
                .with_context(|| format!("keys of folder {}", f.path.display()))?,
        );
        let key = keys.chunk_key();
        let root = std::fs::canonicalize(&f.path).with_context(|| format!("folder {}", f.path.display()))?;
        let dir = config::folder_dir(&id)?;
        std::fs::create_dir_all(&dir)?;
        let index_path = dir.join("index.db");
        let mut index = Index::open(&index_path).with_context(|| format!("opening {}", index_path.display()))?;
        let crypto = Crypto { keys: keys.clone(), signer: signer.clone(), root: folder_root };
        let replica = Replica::open(&mut index, crypto, &cfg.device.name)?;
        if !replica.members().is_trusted(&me) {
            skip(f, "this device isn't in the folder's membership list. Pair again with `worm join`".into());
            continue;
        }
        access.set_folder(
            id,
            keys.current_epoch(),
            replica.members().entries().map(|m| (m.device, m.role, m.name.clone())),
        );
        let ro = Arc::new(Mutex::new(Index::open_readonly(&index_path)?));
        let served_bytes = Arc::new(AtomicU64::new(0));
        served.insert(
            id,
            Served {
                root: root.clone(),
                trash: dir.join("trash"),
                key: key.clone(),
                ro: ro.clone(),
                bytes: served_bytes.clone(),
            },
        );
        let (tx, rx) = std::sync::mpsc::channel();
        routes.insert(id, tx.clone());
        hub.set_folder(folder_status(f));
        starts.push((f.clone(), id, keys, root, dir, index, replica, ro, served_bytes, tx, rx));
    }

    if let Err(e) = hub::serve(hub.clone()) {
        log.line(&format!("wormdrived: no control socket, so `worm status` and the app can't see this: {e:#}"));
    }
    hub::notify(hub.clone());
    let idle = starts.is_empty() && blind_starts.is_empty();
    if idle {
        log.line("no folders to sync yet; add one with `worm folder create <dir>` or `worm join`");
        return Ok(wait(&rt, args, &mut term, &mut requested, &unreadable));
    }
    let tailnet = tailscale::status();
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
    if !starts.is_empty() && !config::data_dir()?.join("recovery-kit-made").exists() {
        log.line(
            "note: no recovery kit yet. If every device holding these folders' keys were lost, nothing could \
             decrypt them. Run `worm recovery-kit` and keep the phrase on paper",
        );
    }
    let tailnet = Arc::new(Mutex::new(tailnet));
    let book = Arc::new(PeerBook {
        access: access.clone(),
        net: net.clone(),
        rt: rt.handle().clone(),
        me,
        cfg_path,
        mode,
        learned: Mutex::new(learned),
        tailnet: tailnet.clone(),
    });
    // Tailscale comes and goes, and peers go on and offline: check now and then.
    {
        let (book, net, tailnet) = (book.clone(), net.clone(), tailnet.clone());
        rt.spawn(async move {
            loop {
                tokio::time::sleep(TAILNET_EVERY).await;
                let Ok(now) = tokio::task::spawn_blocking(tailscale::status).await else { continue };
                let changed = {
                    let mut t = tailnet.lock().expect("tailnet");
                    let changed = *t != now;
                    *t = now;
                    changed
                };
                if changed {
                    let t = tailnet.lock().expect("tailnet").clone();
                    net.set_advertised(advertised(net.port(), t.as_ref(), mode));
                    book.refresh();
                }
            }
        });
    }

    let mut watchers = Vec::new();
    let mut threads = Vec::new();
    let opts = FolderOpts {
        verbose,
        guard: GuardConfig {
            window: Duration::from_secs(cfg.guard.window_secs.max(1)),
            max_files: cfg.guard.files,
            max_bytes: cfg.guard.mb.saturating_mul(1024 * 1024),
        },
        trash_days: cfg.device.trash_days,
    };
    for (id, blog, store, rx) in blind_starts {
        let label = format!("blind-{}", &id.to_hex()[..8]);
        let (n, b) = store.lock().expect("blind store").idx.sealed_stats().unwrap_or_default();
        log.line(&format!(
            "{label}: blind peer for folder {} ({} members; {} sealed chunks, {})",
            &id.to_hex()[..8],
            blog.members().len(),
            n,
            crate::log::bytes(b)
        ));
        let actor =
            BlindActor::new(label.clone(), Folder::new(blog), store, net.clone(), log.clone(), book.clone(), verbose);
        threads.push(std::thread::Builder::new().name(label).spawn(move || actor.run(rx))?);
    }
    for (f, id, keys, root, dir, index, replica, ro, served_bytes, tx, rx) in starts {
        let key = keys.chunk_key();
        let label =
            root.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| id.to_hex()[..8].into());
        let git = f.git_sync()?;
        let rules =
            IgnoreConfig { git_mode: if git { GitMode::Sync } else { GitMode::Ignore }, ..IgnoreConfig::default() };
        let engine = Arc::new(IgnoreEngine::new(&root, rules));
        let tree = Arc::new(IgnoreTree::new(engine));
        let applier = Arc::new(Applier::new(tree.clone(), dir.join("trash")));
        let shared_keys: SharedKeys = Arc::new(RwLock::new(keys));
        let scanner = LiveScanner::new(tree.clone(), index, key.clone());
        let ctx = Arc::new(StageCtx {
            root: root.clone(),
            trash: dir.join("trash"),
            key: key.clone(),
            ro,
            applier: applier.clone(),
            fetcher: Fetcher::new(id, shared_keys.clone(), net.clone(), rt.handle().clone()),
            inline: Mutex::new(InlineCache::default()),
            served: served_bytes,
            keys: shared_keys,
            signer: signer.clone(),
            pushed: AtomicU64::new(0),
        });
        let actor = FolderActor::new(
            label.clone(),
            scanner,
            Folder::new(replica),
            applier.clone(),
            ctx,
            net.clone(),
            rt.handle().clone(),
            tx.clone(),
            log.clone(),
            opts,
            book.clone(),
            (hub.clone(), folder_status(&f)),
        );
        log.line(&format!(
            "{label}: syncing {} (folder {}){}{}",
            root.display(),
            &id.to_hex()[..8],
            if applier.case_insensitive() { ", case-insensitive filesystem" } else { "" },
            if git { "" } else { ", .git not synced" }
        ));
        threads.push(std::thread::Builder::new().name(format!("folder-{label}")).spawn(move || actor.run(rx))?);
        let watcher = Watcher::start(tree, ChannelSink { tx }, WatchConfig::default())
            .with_context(|| format!("watching {}", root.display()))?;
        watchers.push(watcher);
    }

    let end = wait(&rt, args, &mut term, &mut requested, &unreadable);
    log.line("shutting down");
    drop(watchers);
    for tx in routes.values() {
        let _ = tx.send(Ev::Stop);
    }
    for t in threads {
        let _ = t.join();
    }
    rt.block_on(net.shutdown());
    Ok(end)
}

/// Run until something says to stop or start over.
fn wait(
    rt: &tokio::runtime::Runtime,
    args: &Args,
    term: &mut tokio::signal::unix::Signal,
    requested: &mut tokio::sync::mpsc::UnboundedReceiver<Request>,
    unreadable: &[PathBuf],
) -> End {
    rt.block_on(async {
        let mut retry = tokio::time::interval(RETRY_FOLDERS);
        let mut hourly = tokio::time::interval(Duration::from_secs(3600));
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => return End::Stop,
                _ = term.recv() => return End::Terminated,
                Some(r) = requested.recv() => return if r == Request::Stop { End::Stop } else { End::Reload },
                _ = retry.tick(), if !unreadable.is_empty() => {
                    if unreadable.iter().any(|p| readable(p).is_ok()) {
                        return End::Reload;
                    }
                }
                _ = hourly.tick() => {
                    if let Some(p) = &args.log {
                        let _ = log::to_file(p, false);
                    }
                }
            }
        }
    })
}
