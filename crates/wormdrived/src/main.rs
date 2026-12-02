//! `wormdrived`: the wormdrive daemon. Syncs every folder in the config with every
//! configured peer, in the foreground, logging what it does.
//!
//! Peers are the members of our folders (docs/06, "Membership"), added by `worm
//! pair` / `worm join`; the `[[peer]]` entries in the config are only an address
//! book. Records are sealed and signed (M4). There's no control socket yet: `worm
//! pair` writes new members into the folder's index, and each folder thread picks
//! them up within a couple of seconds.

mod fetch;
mod folder;
mod guard;
mod log;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use wormdrive_chunk::{ChunkId, ChunkKey};
use wormdrive_core::config::{self, Config};
use wormdrive_core::{DeviceId, FolderId};
use wormdrive_crypto::{DeviceKey, FolderKeys};
use wormdrive_ignore::{GitMode, IgnoreConfig, IgnoreEngine, IgnoreTree};
use wormdrive_index::Index;
use wormdrive_net::{Access, ChunkSource, Net, NetConfig, NetEvent, PeerConfig};
use wormdrive_scan::LiveScanner;
use wormdrive_sync::apply::{Applier, read_chunk};
use wormdrive_sync::replica::Crypto;
use wormdrive_sync::{Folder, Replica};
use wormdrive_watch::{WatchConfig, Watcher};

use crate::fetch::Fetcher;
use crate::folder::{ChannelSink, Ev, FolderActor, FolderOpts, InlineCache, StageCtx};
use crate::guard::GuardConfig;
use crate::log::Log;

struct Served {
    root: PathBuf,
    trash: PathBuf,
    key: ChunkKey,
    ro: Arc<Mutex<Index>>,
    bytes: Arc<AtomicU64>,
}

/// Serves chunks from each folder's working tree (or trash), through a read-only
/// index.
struct Chunks(HashMap<FolderId, Served>);

impl ChunkSource for Chunks {
    fn get(&self, folder: &FolderId, id: &ChunkId) -> Option<Vec<u8>> {
        let s = self.0.get(folder)?;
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

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "usage: wormdrived [-v|--verbose]\n\nSyncs the folders in {} with the configured peers.",
            config::config_path().map(|p| p.display().to_string()).unwrap_or_default()
        );
        return;
    }
    let verbose = args.iter().any(|a| a == "-v" || a == "--verbose");
    // `RUST_LOG=iroh=debug` etc. for transport-level debugging.
    if std::env::var_os("RUST_LOG").is_some() {
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_writer(std::io::stderr)
            .init();
    }
    if let Err(e) = run(verbose) {
        eprintln!("wormdrived: {e:#}");
        std::process::exit(1);
    }
}

/// The devices to stay connected to: every member of our folders, at the addresses
/// in the config's address book.
pub struct PeerBook {
    pub access: Arc<Access>,
    net: Net,
    rt: tokio::runtime::Handle,
    me: DeviceId,
    cfg_path: PathBuf,
}

impl PeerBook {
    /// Re-read the address book and the membership lists, and tell the network.
    pub fn refresh(&self) {
        let peers = peer_list(&self.access, self.me, &self.cfg_path);
        let _guard = self.rt.enter();
        self.net.set_peers(peers);
    }
}

fn peer_list(access: &Access, me: DeviceId, cfg_path: &std::path::Path) -> Vec<PeerConfig> {
    let book = Config::load(cfg_path).map(|c| c.peers).unwrap_or_default();
    access
        .devices()
        .into_iter()
        .filter(|(d, _)| *d != me)
        .map(|(id, name)| {
            let addrs =
                book.iter().filter(|p| p.device_id().ok() == Some(id)).flat_map(|p| p.addrs.iter().cloned()).collect();
            PeerConfig { id, name, addrs }
        })
        .collect()
}

/// Is there a git repo at or (shallowly) below `root`?
fn repo_inside(root: &std::path::Path) -> bool {
    if root.join(".git").is_dir() {
        return true;
    }
    std::fs::read_dir(root).map(|rd| rd.flatten().any(|e| e.path().join(".git").is_dir())).unwrap_or(false)
}

fn run(verbose: bool) -> Result<()> {
    let cfg_path = config::config_path()?;
    let cfg = Config::load(&cfg_path)?;
    if cfg.folders.is_empty() {
        bail!("no folders in {}; add one with `worm folder create <dir>`", cfg_path.display());
    }
    let secret = config::device_secret()?;
    let signer = DeviceKey::from_secret(&secret);
    let me = signer.id();
    let log = Log::new();
    log.line(&format!("wormdrived: device {} ({me})", cfg.device.name));

    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let access = Arc::new(Access::default());
    let mut routes: HashMap<FolderId, Sender<Ev>> = HashMap::new();
    let mut served = HashMap::new();
    let mut starts = Vec::new();

    for f in &cfg.folders {
        let id = f.folder_id()?;
        let folder_root = match f.root_device() {
            Ok(r) => r,
            Err(e) => {
                log.line(&format!("wormdrived: skipping {}: {e}", f.path.display()));
                continue;
            }
        };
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
            log.line(&format!(
                "wormdrived: skipping {}: this device isn't in the folder's membership list (index {}). Pair again \
                 with `worm join`",
                f.path.display(),
                index_path.display()
            ));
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
        starts.push((f.clone(), id, key, root, dir, index, replica, ro, served_bytes, tx, rx));
    }

    if starts.is_empty() {
        bail!("no folders to sync");
    }
    let peers = peer_list(&access, me, &cfg_path);
    let n_peers = peers.len();
    let net_cfg = NetConfig {
        secret,
        name: cfg.device.name.clone(),
        port: cfg.device.port,
        peers,
        internet: cfg.device.internet,
        mdns: cfg.device.mdns,
    };
    let routes = Arc::new(routes);
    let r2 = routes.clone();
    let net = rt.block_on(Net::start(net_cfg, access.clone(), Arc::new(Chunks(served)), move |ev| {
        let targets: Vec<FolderId> = match &ev {
            NetEvent::Folder { folder, .. } => vec![*folder],
            NetEvent::Connected { folders, .. } => folders.clone(),
            NetEvent::Disconnected { .. } => r2.keys().copied().collect(),
        };
        for f in targets {
            if let Some(tx) = r2.get(&f) {
                let _ = tx.send(Ev::Net(ev.clone()));
            }
        }
    }))?;
    log.line(&format!(
        "listening on {}; {} other member device(s)",
        net.bound().iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", "),
        n_peers
    ));
    if !config::data_dir()?.join("recovery-kit-made").exists() {
        log.line(
            "note: no recovery kit yet. If every device holding these folders' keys were lost, nothing could \
             decrypt them. Run `worm recovery-kit` and keep the phrase on paper",
        );
    }
    let book = Arc::new(PeerBook { access: access.clone(), net: net.clone(), rt: rt.handle().clone(), me, cfg_path });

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
    for (f, id, key, root, dir, index, replica, ro, served_bytes, tx, rx) in starts {
        let label =
            root.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| id.to_hex()[..8].into());
        let git = f.git_sync()?;
        let rules =
            IgnoreConfig { git_mode: if git { GitMode::Sync } else { GitMode::Ignore }, ..IgnoreConfig::default() };
        let engine = Arc::new(IgnoreEngine::new(&root, rules));
        let tree = Arc::new(IgnoreTree::new(engine));
        let applier = Arc::new(Applier::new(tree.clone(), dir.join("trash")));
        let scanner = LiveScanner::new(tree.clone(), index, key.clone());
        let ctx = Arc::new(StageCtx {
            root: root.clone(),
            trash: dir.join("trash"),
            key: key.clone(),
            ro,
            applier: applier.clone(),
            fetcher: Fetcher::new(id, key, net.clone(), rt.handle().clone()),
            inline: Mutex::new(InlineCache::default()),
            served: served_bytes,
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
        );
        log.line(&format!(
            "{label}: syncing {} (folder {}){}{}",
            root.display(),
            &id.to_hex()[..8],
            if applier.case_insensitive() { ", case-insensitive filesystem" } else { "" },
            if git { "" } else { ", .git not synced" }
        ));
        if git && repo_inside(&root) {
            log.line(&format!(
                "{label}: note: .git directories sync file by file. Until git-aware sync (M6), don't run git in \
                 the same repo on two devices at once, or set git = \"ignore\" for this folder"
            ));
        }
        threads.push(std::thread::Builder::new().name(format!("folder-{label}")).spawn(move || actor.run(rx))?);
        let watcher = Watcher::start(tree, ChannelSink { tx }, WatchConfig::default())
            .with_context(|| format!("watching {}", root.display()))?;
        watchers.push(watcher);
    }

    rt.block_on(async {
        let _ = tokio::signal::ctrl_c().await;
    });
    log.line("shutting down");
    drop(watchers);
    for tx in routes.values() {
        let _ = tx.send(Ev::Stop);
    }
    for t in threads {
        let _ = t.join();
    }
    rt.block_on(net.shutdown());
    Ok(())
}
