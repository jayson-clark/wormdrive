//! Opening the configured folders, and starting a thread for each.

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;

use anyhow::{Context, Result, bail};
use wormdrive_core::config::{self, Config, FolderConfig};
use wormdrive_core::control::{FolderState, FolderStatus, human_bytes};
use wormdrive_core::wire::Role;
use wormdrive_core::{FolderId, RootId};
use wormdrive_crypto::{DeviceKey, FolderKeys, keystore};
use wormdrive_ignore::{IgnoreEngine, IgnoreTree};
use wormdrive_index::Index;
use wormdrive_net::Net;
use wormdrive_scan::LiveScanner;
use wormdrive_sync::apply::Applier;
use wormdrive_sync::blind::BlindLog;
use wormdrive_sync::packs::PackStore;
use wormdrive_sync::replica::{Crypto, Replica};
use wormdrive_sync::session::Folder;
use wormdrive_watch::{WatchConfig, Watcher};

use crate::blind::{BlindActor, BlindStore, SharedStore};
use crate::fetch::Fetcher;
use crate::folder::{ChannelSink, Ev, FolderActor, FolderOpts, InlineCache, StageCtx};
use crate::hub::Hub;
use crate::log::Log;
use crate::{PeerBook, SharedKeys};

/// What the folders' threads share.
pub struct Shared {
    pub log: Log,
    pub hub: Arc<Hub>,
    pub net: Net,
    pub rt: tokio::runtime::Handle,
    pub book: Arc<PeerBook>,
    pub signer: DeviceKey,
    pub opts: FolderOpts,
}

/// Why a folder isn't synced.
pub struct Skip {
    pub why: String,
    pub retry: Retry,
}

/// When to look again at a folder that isn't synced.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Retry {
    /// Once something about it changed, and that's a reload.
    Never,
    /// Once its files are there (an unmounted disk).
    Ready,
    /// Now and then: something about it failed (its index, its keys, watching it).
    Open,
}

impl Skip {
    fn new(why: impl ToString, retry: Retry) -> Skip {
        Skip { why: why.to_string(), retry }
    }
}

/// What goes wrong with one folder only concerns that one.
impl From<anyhow::Error> for Skip {
    fn from(e: anyhow::Error) -> Skip {
        Skip::new(format!("{e:#}"), Retry::Open)
    }
}

pub enum Opened {
    Trusted(Box<OpenFolder>),
    Blind(Box<OpenBlind>),
}

/// A folder we hold the keys of.
pub struct OpenFolder {
    pub id: FolderId,
    cfg: FolderConfig,
    git: bool,
    pub keys: Arc<FolderKeys>,
    pub root: PathBuf,
    pub dir: PathBuf,
    index: Index,
    pub replica: Replica,
    /// For serving chunks while the folder's thread writes.
    pub ro: Arc<Mutex<Index>>,
    tree: Arc<IgnoreTree>,
    watcher: Watcher,
    pub served: Arc<AtomicU64>,
    pub tx: Sender<Ev>,
    rx: Receiver<Ev>,
}

/// A folder we're a blind peer for.
pub struct OpenBlind {
    pub id: FolderId,
    pub log: BlindLog,
    pub store: SharedStore,
    pub tx: Sender<Ev>,
    rx: Receiver<Ev>,
}

/// Can the folder's files be listed? If not, why, in words for the user.
fn readable(path: &Path) -> Result<()> {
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

/// Can the folder be synced: is it there, and what it was? If not, why.
pub fn ready(f: &FolderConfig) -> Result<()> {
    readable(&f.path)?;
    let path = config::folder_dir(&f.folder_id()?)?.join("index.db");
    if path.exists() {
        wormdrive_scan::root::accept(&std::fs::canonicalize(&f.path)?, &Index::open(&path)?)?;
    }
    Ok(())
}

/// Open a folder: whatever can fail about it alone fails here, before the network knows of it.
pub fn open(f: &FolderConfig, cfg: &Config, signer: &DeviceKey) -> Result<Opened, Skip> {
    let id = f.folder_id().map_err(|e| Skip::new(e, Retry::Never))?;
    let folder_root = f.root_id().map_err(|e| Skip::new(e, Retry::Never))?;
    if f.blind {
        return Ok(Opened::Blind(Box::new(open_blind(id, folder_root, signer)?)));
    }
    readable(&f.path).map_err(|e| Skip::new(e, Retry::Ready))?;
    let dir = config::folder_dir(&id).map_err(anyhow::Error::from)?;
    let (index_path, mut index) = open_index(&dir)?;
    let root = std::fs::canonicalize(&f.path).with_context(|| format!("folder {}", f.path.display()))?;
    wormdrive_scan::root::accept(&root, &index).map_err(|e| Skip::new(e, Retry::Ready))?;
    let opened = || -> Result<Option<OpenFolder>> {
        let stored = keystore::load_folder_keys(&id)?;
        let keys = FolderKeys::new(id, &stored).with_context(|| format!("keys of folder {}", f.path.display()))?;
        let crypto = Crypto { keys: Arc::new(keys), signer: signer.clone(), root: folder_root };
        let mut replica = Replica::open(&mut index, crypto, &cfg.device.name)?;
        let keys = replica.keys().clone();
        if keys.export().len() > stored.len() {
            // A key granted to us that wasn't saved (a crash, a full disk).
            keystore::save_folder_keys(&id, &keys.export())?;
        }
        if !replica.members().is_trusted(&signer.id()) {
            return Ok(None);
        }
        let ro = Arc::new(Mutex::new(Index::open_readonly(&index_path)?));
        let rules = wormdrive_ignore::folder_config(cfg, f, &root)?;
        replica.keep_others(rules.nested_roots.iter().chain(&rules.own_dirs).cloned().collect());
        let tree = Arc::new(IgnoreTree::new(Arc::new(IgnoreEngine::new(&root, rules))));
        if !wormdrive_sync::apply::keeps_exec(&root) {
            replica.no_exec();
        }
        let git = f.git_sync()?;
        let (tx, rx) = channel();
        // What happens until the folder's thread runs waits in the channel.
        let watcher = Watcher::start(tree.clone(), ChannelSink { tx: tx.clone() }, WatchConfig::default())
            .with_context(|| format!("watching {}", root.display()))?;
        let (cfg, served) = (f.clone(), Arc::new(AtomicU64::new(0)));
        Ok(Some(OpenFolder { id, cfg, git, keys, root, dir, index, replica, ro, tree, watcher, served, tx, rx }))
    };
    match opened()? {
        Some(o) => Ok(Opened::Trusted(Box::new(o))),
        None => {
            let why = "this device isn't in the folder's membership list. Pair again with `worm join`";
            Err(Skip::new(why, Retry::Never))
        }
    }
}

fn open_index(dir: &Path) -> Result<(PathBuf, Index)> {
    config::private_dir(dir).with_context(|| format!("creating {}", dir.display()))?;
    let path = dir.join("index.db");
    let index = Index::open(&path).with_context(|| format!("opening {}", path.display()))?;
    Ok((path, index))
}

fn open_blind(id: FolderId, root: RootId, signer: &DeviceKey) -> Result<OpenBlind, Skip> {
    let me = signer.id();
    let dir = config::folder_dir(&id).map_err(anyhow::Error::from)?;
    let (_, idx) = open_index(&dir)?;
    let log = BlindLog::open(&idx, id, root, me).map_err(anyhow::Error::from)?;
    if log.members().role(&me) != Some(Role::Blind) {
        return Err(Skip::new("this device isn't a blind member of it", Retry::Never));
    }
    let packs = PackStore::open(&dir.join("packs")).map_err(anyhow::Error::from)?;
    let (tx, rx) = channel();
    Ok(OpenBlind { id, log, store: Arc::new(Mutex::new(BlindStore { idx, packs })), tx, rx })
}

pub fn folder_status(f: &FolderConfig) -> FolderStatus {
    let name = f.path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| f.id[..8].into());
    FolderStatus {
        id: f.id.clone(),
        name: if f.blind { format!("blind-{}", &f.id[..8]) } else { name },
        path: f.path.display().to_string(),
        blind: f.blind,
        state: if f.blind { FolderState::UpToDate } else { FolderState::default() },
        ..FolderStatus::default()
    }
}

impl OpenBlind {
    pub fn start(self, sh: &Shared) -> Result<JoinHandle<()>> {
        let label = format!("blind-{}", &self.id.to_hex()[..8]);
        let (n, b) = self.store.lock().expect("blind store").idx.sealed_stats().unwrap_or_default();
        sh.log.line(&format!(
            "{label}: blind peer for folder {} ({} members; {n} sealed chunks, {})",
            &self.id.to_hex()[..8],
            self.log.members().len(),
            human_bytes(b)
        ));
        let actor = BlindActor::new(
            label.clone(),
            Folder::new(self.log),
            self.store,
            sh.net.clone(),
            sh.log.clone(),
            sh.book.clone(),
            sh.opts.verbose,
        );
        Ok(std::thread::Builder::new().name(label).spawn(move || actor.run(self.rx))?)
    }
}

impl OpenFolder {
    /// The folder's thread, and what watches its files.
    pub fn start(self, sh: &Shared) -> Result<(JoinHandle<()>, Watcher)> {
        let OpenFolder { id, cfg: f, git, keys, root, dir, index, replica, ro, tree, watcher, served, tx, rx } = self;
        let key = keys.chunk_key();
        let label =
            root.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| id.to_hex()[..8].into());
        let trash = dir.join("trash");
        let mut applier = Applier::new(tree.clone(), trash.clone());
        if wormdrive_scan::root::unstable(&index).unwrap_or_default() {
            applier.unstable_root();
        }
        let applier = Arc::new(applier);
        let keys: SharedKeys = Arc::new(RwLock::new(keys));
        let scanner = LiveScanner::new(tree, index, key.clone());
        let ctx = Arc::new(StageCtx {
            root: root.clone(),
            trash,
            key,
            ro,
            applier: applier.clone(),
            fetcher: Fetcher::new(id, keys.clone(), sh.net.clone(), sh.rt.clone()),
            inline: Mutex::new(InlineCache::default()),
            kept: Default::default(),
            disk: tokio::sync::Semaphore::new(crate::folder::DISK_PARALLEL),
            served,
            keys,
            signer: sh.signer.clone(),
        });
        sh.log.line(&format!(
            "{label}: syncing {} (folder {}){}{}",
            root.display(),
            &id.to_hex()[..8],
            if applier.case_insensitive() { ", case-insensitive filesystem" } else { "" },
            if git { "" } else { ", .git not synced" }
        ));
        let name = format!("folder-{label}");
        let actor = FolderActor::new(label, scanner, Folder::new(replica), ctx, tx, folder_status(&f), sh);
        let thread = std::thread::Builder::new().name(name).spawn(move || actor.run(rx))?;
        Ok((thread, watcher))
    }
}
