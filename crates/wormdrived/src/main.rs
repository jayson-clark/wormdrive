//! `wormdrived`: the wormdrive daemon. Syncs every folder in the config with every
//! configured peer, in the foreground, logging what it does.
//!
//! M2: peers are configured by hand (`worm peer add`), records travel as plaintext
//! inside the QUIC session, and there's no control socket yet.

mod folder;
mod log;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use wormdrive_chunk::{ChunkId, ChunkKey};
use wormdrive_core::config::{self, Config};
use wormdrive_core::{DeviceId, FolderId};
use wormdrive_ignore::{IgnoreConfig, IgnoreEngine, IgnoreTree};
use wormdrive_index::Index;
use wormdrive_net::{ChunkSource, Net, NetConfig, NetEvent, PeerConfig};
use wormdrive_scan::LiveScanner;
use wormdrive_sync::apply::{Applier, read_chunk};
use wormdrive_sync::{Folder, Replica};
use wormdrive_watch::{WatchConfig, Watcher};

use crate::folder::{ChannelSink, Ev, FolderActor, StageCtx};
use crate::log::Log;

struct Served {
    root: PathBuf,
    key: ChunkKey,
    ro: Arc<Mutex<Index>>,
}

/// Serves chunks from each folder's working tree, through a read-only index.
struct Chunks(HashMap<FolderId, Served>);

impl ChunkSource for Chunks {
    fn get(&self, folder: &FolderId, id: &ChunkId) -> Option<Vec<u8>> {
        let s = self.0.get(folder)?;
        let idx = s.ro.lock().ok()?;
        read_chunk(&s.root, &idx, &s.key, id)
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

fn run(verbose: bool) -> Result<()> {
    let cfg_path = config::config_path()?;
    let cfg = Config::load(&cfg_path)?;
    if cfg.folders.is_empty() {
        bail!("no folders in {}; add one with `worm folder create <dir>`", cfg_path.display());
    }
    let secret = config::device_secret()?;
    let me = DeviceId(*wormdrive_net::iroh::SecretKey::from_bytes(&secret).public().as_bytes());
    let log = Log::new();
    log.line(&format!("wormdrived: device {} ({me})", cfg.device.name));

    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let mut routes: HashMap<FolderId, Sender<Ev>> = HashMap::new();
    let mut served = HashMap::new();
    let mut starts = Vec::new();

    for f in &cfg.folders {
        let id = f.folder_id()?;
        let key = ChunkKey::derive(&f.folder_key()?);
        let root = std::fs::canonicalize(&f.path).with_context(|| format!("folder {}", f.path.display()))?;
        let dir = config::folder_dir(&id)?;
        std::fs::create_dir_all(&dir)?;
        let index_path = dir.join("index.db");
        let mut index = Index::open(&index_path).with_context(|| format!("opening {}", index_path.display()))?;
        let replica = Replica::open(&mut index, id, me, &cfg.device.name)?;
        let ro = Arc::new(Mutex::new(Index::open_readonly(&index_path)?));
        served.insert(id, Served { root: root.clone(), key: key.clone(), ro: ro.clone() });
        let (tx, rx) = std::sync::mpsc::channel();
        routes.insert(id, tx.clone());
        starts.push((f.clone(), id, key, root, dir, index, replica, ro, tx, rx));
    }

    let peers: Vec<PeerConfig> = cfg
        .peers
        .iter()
        .map(|p| Ok(PeerConfig { id: p.device_id()?, name: p.name.clone(), addrs: p.addrs.clone() }))
        .collect::<Result<_>>()?;
    let net_cfg = NetConfig {
        secret,
        name: cfg.device.name.clone(),
        port: cfg.device.port,
        peers,
        folders: routes.keys().copied().collect(),
        internet: cfg.device.internet,
        mdns: cfg.device.mdns,
    };
    let routes = Arc::new(routes);
    let r2 = routes.clone();
    let net = rt.block_on(Net::start(net_cfg, Arc::new(Chunks(served)), move |ev| {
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
        "listening on {}; {} peer(s) configured",
        net.bound().iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", "),
        cfg.peers.len()
    ));

    let mut watchers = Vec::new();
    let mut threads = Vec::new();
    for (f, id, key, root, dir, index, replica, ro, tx, rx) in starts {
        let label =
            root.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| id.to_hex()[..8].into());
        let engine = Arc::new(IgnoreEngine::new(&root, IgnoreConfig::default()));
        let tree = Arc::new(IgnoreTree::new(engine));
        let applier = Arc::new(Applier::new(tree.clone(), dir.join("trash")));
        let scanner = LiveScanner::new(tree.clone(), index, key.clone());
        let ctx =
            Arc::new(StageCtx { root: root.clone(), folder: id, key, ro, applier: applier.clone(), net: net.clone() });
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
            verbose,
        );
        log.line(&format!(
            "{label}: syncing {} (folder {}){}",
            root.display(),
            &id.to_hex()[..8],
            if applier.case_insensitive() { ", case-insensitive filesystem" } else { "" }
        ));
        let _ = f;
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
