//! Opening the configured folders, and starting a thread for each.

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;

use anyhow::{Context, Result, bail};
use wormdrive_core::FolderId;
use wormdrive_core::config::{self, Config, FolderConfig};
use wormdrive_core::control::{FolderState, FolderStatus, human_bytes};
use wormdrive_core::wire::Role;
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
    /// It may work later (an unmounted disk).
    pub later: bool,
}

fn skip<T>(why: impl ToString) -> Result<Result<T, Skip>> {
    Ok(Err(Skip { why: why.to_string(), later: false }))
}

pub enum Opened {
    Trusted(Box<OpenFolder>),
    Blind(Box<OpenBlind>),
}

/// A folder we hold the keys of.
pub struct OpenFolder {
    pub id: FolderId,
    cfg: FolderConfig,
    pub keys: Arc<FolderKeys>,
    pub root: PathBuf,
    pub dir: PathBuf,
    index: Index,
    pub replica: Replica,
    /// For serving chunks while the folder's thread writes.
    pub ro: Arc<Mutex<Index>>,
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

pub fn open(f: &FolderConfig, device_name: &str, signer: &DeviceKey) -> Result<Result<Opened, Skip>> {
    let me = signer.id();
    let id = f.folder_id()?;
    let folder_root = match f.root_id() {
        Ok(r) => r,
        Err(e) => return skip(e),
    };
    if !f.blind
        && let Err(e) = readable(&f.path)
    {
        return Ok(Err(Skip { why: e.to_string(), later: true }));
    }
    let dir = config::folder_dir(&id)?;
    std::fs::create_dir_all(&dir)?;
    let index_path = dir.join("index.db");
    let mut index = Index::open(&index_path).with_context(|| format!("opening {}", index_path.display()))?;
    let (tx, rx) = channel();
    if f.blind {
        let log = BlindLog::open(&index, id, folder_root, me)?;
        if log.members().role(&me) != Some(Role::Blind) {
            return skip("this device isn't a blind member of it");
        }
        let packs = PackStore::open(&dir.join("packs"))?;
        let store: SharedStore = Arc::new(Mutex::new(BlindStore { idx: index, packs }));
        return Ok(Ok(Opened::Blind(Box::new(OpenBlind { id, log, store, tx, rx }))));
    }
    let stored = keystore::load_folder_keys(&id)?;
    let keys = Arc::new(FolderKeys::new(id, &stored).with_context(|| format!("keys of folder {}", f.path.display()))?);
    let root = std::fs::canonicalize(&f.path).with_context(|| format!("folder {}", f.path.display()))?;
    if let Err(e) = wormdrive_scan::root::accept(&root, &index) {
        return Ok(Err(Skip { why: e.to_string(), later: true }));
    }
    let replica = Replica::open(&mut index, Crypto { keys, signer: signer.clone(), root: folder_root }, device_name)?;
    let keys = replica.keys().clone();
    if keys.export().len() > stored.len() {
        // A key granted to us that wasn't saved (a crash, a full disk).
        keystore::save_folder_keys(&id, &keys.export())?;
    }
    if !replica.members().is_trusted(&me) {
        return skip("this device isn't in the folder's membership list. Pair again with `worm join`");
    }
    let ro = Arc::new(Mutex::new(Index::open_readonly(&index_path)?));
    let served = Arc::new(AtomicU64::new(0));
    let cfg = f.clone();
    Ok(Ok(Opened::Trusted(Box::new(OpenFolder { id, cfg, keys, root, dir, index, replica, ro, served, tx, rx }))))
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
    pub fn start(self, cfg: &Config, sh: &Shared) -> Result<(JoinHandle<()>, Watcher)> {
        let OpenFolder { id, cfg: f, keys, root, dir, index, replica, ro, served, tx, rx } = self;
        let key = keys.chunk_key();
        let label =
            root.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| id.to_hex()[..8].into());
        let rules = wormdrive_ignore::folder_config(cfg, &f, &root)?;
        let tree = Arc::new(IgnoreTree::new(Arc::new(IgnoreEngine::new(&root, rules))));
        let trash = dir.join("trash");
        let applier = Arc::new(Applier::new(tree.clone(), trash.clone()));
        let keys: SharedKeys = Arc::new(RwLock::new(keys));
        let scanner = LiveScanner::new(tree.clone(), index, key.clone());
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
            if f.git_sync()? { "" } else { ", .git not synced" }
        ));
        let name = format!("folder-{label}");
        let actor = FolderActor::new(label, scanner, Folder::new(replica), ctx, tx.clone(), folder_status(&f), sh);
        let thread = std::thread::Builder::new().name(name).spawn(move || actor.run(rx))?;
        let watcher = Watcher::start(tree, ChannelSink { tx }, WatchConfig::default())
            .with_context(|| format!("watching {}", root.display()))?;
        Ok((thread, watcher))
    }
}
