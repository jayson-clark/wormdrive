//! One synced folder: a thread that owns its index and runs the scanner, the sync
//! engine and the applier, fed by the watcher, the network and staging tasks.
//!
//! ```text
//!  watcher ──Batch──▶ ┌──────────────── folder thread ────────────────┐
//!                     │ scan → guard → author records → push to peers │
//!  net ──NetEvent───▶ │ receive → fold → plan jobs ─┐                 │
//!                     │                             ▼                 │
//!  staging ─Staged──▶ │ install (trash + rename) → commit → publish   │
//!   (tokio tasks:     └──────────────────────────────┬────────────────┘
//!    inline, local,                                  │ chunk fetches, temp files
//!    clone, fetcher) ◀───────────────────────────────┘
//! ```
//!
//! Content for a file being applied comes from, in order (docs/04, "Chunks"):
//! a whole local copy with the same content hash (cloned), chunks sent inline with
//! the change, chunks found in local files or in trash, and finally the
//! [`Fetcher`], which spreads the rest over the connected peers.
//!
//! Blind peers (docs/05, "Blind peers") get no plaintext. After publishing, the
//! folder pushes the new content to every connected blind peer, sealed; at connect
//! and now and then it sends each one a signed live set, and pushes whatever the
//! blind peer says it's missing.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use wormdrive_chunk::{ChunkId, ChunkKey};
use wormdrive_core::control::{Diverged, FolderState, FolderStatus, HeldDir, Recent};
use wormdrive_core::wire::{FolderMsg, INLINE_MAX, LIVESET_PART, LiveSet, Role};
use wormdrive_core::{DeviceId, FileKind, Record, RelPath, ShortId, now_ns};
use wormdrive_crypto::DeviceKey;
use wormdrive_index::{Held, Index, LocalState, TransferStats};
use wormdrive_net::{Net, NetEvent};
use wormdrive_scan::{ChangeKind, LiveScanner, ScanReport};
use wormdrive_sync::apply::{Applier, Check, Staged, local_copy, read_chunk};
use wormdrive_sync::{Folder, Job, Outcome, Written};
use wormdrive_watch::{Batch, DirtyPath, Sink};

mod git;

use crate::fetch::{Fetcher, Got};
use crate::guard::{Guard, GuardConfig, under};
use crate::hub::Hub;
use crate::log::{Log, bytes, ms};
use crate::{PeerBook, SharedKeys};

/// Jobs staging at once.
const MAX_INFLIGHT: usize = 128;
/// Retry delay for jobs whose content no peer had.
const RETRY: Duration = Duration::from_secs(2);
/// Frontier consistency check.
const RESYNC_EVERY: Duration = Duration::from_secs(300);
/// Held directories (the CLI may change them), stats.
const HOUSEKEEPING_EVERY: Duration = Duration::from_secs(2);
/// Re-check paths blocked by a case collision.
const COLLISIONS_EVERY: Duration = Duration::from_secs(10);
/// Expire old trash.
const TRASH_EVERY: Duration = Duration::from_secs(3600);
/// Send connected blind peers a live set.
const LIVESET_EVERY: Duration = Duration::from_secs(900);
/// Sealed bytes per push request to a blind peer.
const PUSH_BATCH: usize = 1024 * 1024;
/// Files at least this big are cloned from an identical local copy, if there is
/// one, instead of copied chunk by chunk.
const CLONE_MIN: u64 = 1024 * 1024;
/// Status snapshots for the control socket, at most this often.
const STATUS_EVERY: Duration = Duration::from_secs(1);
/// Latest changes in the status.
const RECENT: usize = 8;
/// Inline content kept for staging.
const INLINE_CACHE_BYTES: usize = 16 * 1024 * 1024;

pub type StageResult = Result<(HashMap<String, Staged>, Vec<Written>, TransferStats), StageFail>;

pub enum Ev {
    Batch { batch: Batch, reply: SyncSender<Vec<DirtyPath>> },
    Net(NetEvent),
    Staged { id: u64, result: StageResult },
    Stop,
}

#[derive(Debug)]
pub enum StageFail {
    /// No connected peer had some chunk.
    Unavailable(String),
    /// A parent turned out to be a file, etc.
    Io(String),
}

/// Hands settled watcher batches to the folder thread and waits for the result.
pub struct ChannelSink {
    pub tx: Sender<Ev>,
}

impl Sink for ChannelSink {
    fn process(&mut self, batch: &Batch) -> Vec<DirtyPath> {
        let (reply, rx) = std::sync::mpsc::sync_channel(1);
        if self.tx.send(Ev::Batch { batch: batch.clone(), reply }).is_err() {
            return Vec::new();
        }
        rx.recv().unwrap_or_default()
    }

    fn error(&mut self, message: &str) {
        eprintln!("wormdrive: {message}");
    }
}

/// Small files' content that arrived inline with their records (FIFO, bounded).
#[derive(Default)]
pub struct InlineCache {
    map: HashMap<ChunkId, Vec<u8>>,
    order: VecDeque<ChunkId>,
    bytes: usize,
}

impl InlineCache {
    pub fn insert(&mut self, id: ChunkId, data: Vec<u8>) {
        if self.map.contains_key(&id) {
            return;
        }
        self.bytes += data.len();
        self.map.insert(id, data);
        self.order.push_back(id);
        while self.bytes > INLINE_CACHE_BYTES
            && let Some(old) = self.order.pop_front()
        {
            if let Some(d) = self.map.remove(&old) {
                self.bytes -= d.len();
            }
        }
    }

    pub fn get(&self, id: &ChunkId) -> Option<&Vec<u8>> {
        self.map.get(id)
    }
}

/// What staging tasks need, shared across them.
pub struct StageCtx {
    pub root: PathBuf,
    pub trash: PathBuf,
    pub key: ChunkKey,
    /// Read-only connection for finding local chunks (dedup) off the folder thread.
    pub ro: Arc<Mutex<Index>>,
    pub applier: Arc<Applier>,
    pub fetcher: Fetcher,
    pub inline: Mutex<InlineCache>,
    /// Chunk bytes served to peers (counted by the chunk server).
    pub served: Arc<AtomicU64>,
    /// The folder keys (they change when a key is rotated).
    pub keys: SharedKeys,
    /// Signs live sets.
    pub signer: DeviceKey,
    /// Sealed bytes pushed to blind peers.
    pub pushed: AtomicU64,
}

/// Per-folder settings from the config.
#[derive(Debug, Clone, Copy)]
pub struct FolderOpts {
    pub verbose: bool,
    pub guard: GuardConfig,
    pub trash_days: u64,
}

pub struct FolderActor {
    pub label: String,
    pub scanner: LiveScanner,
    pub folder: Folder,
    pub applier: Arc<Applier>,
    pub ctx: Arc<StageCtx>,
    pub net: Net,
    pub rt: tokio::runtime::Handle,
    pub tx: Sender<Ev>,
    pub log: Log,
    pub verbose: bool,
    opts: FolderOpts,
    inflight: HashMap<u64, Job>,
    busy: HashSet<String>,
    next_job: u64,
    retry_at: Option<Instant>,
    next_resync: Instant,
    next_housekeeping: Instant,
    next_collisions: Instant,
    next_trash: Instant,
    next_liveset: Instant,
    /// This device was removed from the folder: stop.
    removed: bool,
    peer_names: HashMap<DeviceId, String>,
    /// Applies since the last progress line (bulk sync).
    progress: Progress,
    scanned: bool,
    guard: Guard,
    /// Directories the guard holds (and ones the user allowed), as in the index.
    held: Vec<Held>,
    transfer: TransferStats,
    transfer_saved: TransferStats,
    served_seen: u64,
    /// Fetched bytes counted before this run (the fetcher counts this run's).
    fetched_base: u64,
    book: Arc<PeerBook>,
    /// Repositories (docs/07-git.md).
    git: git::GitState,
    hub: Arc<Hub>,
    status: FolderStatus,
    /// Something happened since the status was last worked out.
    status_due: bool,
    next_status: Instant,
}

#[derive(Default)]
struct Progress {
    files: u64,
    bytes: u64,
    fetched: u64,
    since: Option<Instant>,
}

impl FolderActor {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        label: String,
        scanner: LiveScanner,
        folder: Folder,
        applier: Arc<Applier>,
        ctx: Arc<StageCtx>,
        net: Net,
        rt: tokio::runtime::Handle,
        tx: Sender<Ev>,
        log: Log,
        opts: FolderOpts,
        book: Arc<PeerBook>,
        (hub, status): (Arc<Hub>, FolderStatus),
    ) -> Self {
        let held = scanner.index().held().unwrap_or_default();
        let transfer = scanner.index().transfer_stats().unwrap_or_default();
        let now = Instant::now();
        FolderActor {
            label,
            scanner,
            folder,
            applier,
            ctx,
            net,
            rt,
            tx,
            log,
            verbose: opts.verbose,
            opts,
            inflight: HashMap::new(),
            busy: HashSet::new(),
            next_job: 0,
            retry_at: None,
            next_resync: now + RESYNC_EVERY,
            next_housekeeping: now + HOUSEKEEPING_EVERY,
            next_collisions: now + COLLISIONS_EVERY,
            next_trash: now + Duration::from_secs(60),
            next_liveset: now + LIVESET_EVERY,
            removed: false,
            peer_names: HashMap::new(),
            progress: Progress::default(),
            scanned: false,
            guard: Guard::new(opts.guard),
            held,
            transfer,
            transfer_saved: transfer,
            served_seen: 0,
            fetched_base: transfer.fetched,
            book,
            git: git::GitState::default(),
            hub,
            status,
            status_due: true,
            next_status: now,
        }
    }

    pub fn run(mut self, rx: Receiver<Ev>) {
        self.git_startup();
        loop {
            let next = [self.retry_at, self.git_deadline()].into_iter().flatten().min();
            let wait = next.map(|t| t.saturating_duration_since(Instant::now())).unwrap_or(Duration::from_secs(1));
            let first = match rx.recv_timeout(wait.min(Duration::from_secs(1))) {
                Ok(ev) => Some(ev),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => return self.save_stats(),
            };
            let mut evs: Vec<Ev> = first.into_iter().collect();
            while evs.len() < 4096
                && let Ok(ev) = rx.try_recv()
            {
                evs.push(ev);
            }
            self.status_due |= !evs.is_empty();
            let mut outcomes = Vec::new();
            for ev in evs {
                match ev {
                    Ev::Stop => return self.save_stats(),
                    Ev::Batch { batch, reply } => {
                        let retry = self.on_batch(&batch);
                        let _ = reply.send(retry);
                    }
                    Ev::Net(e) => self.on_net(e),
                    Ev::Staged { id, result } if self.git.is_inflight(id) => self.git_staged(id, result),
                    Ev::Staged { id, result } => {
                        if let Some(o) = self.on_staged(id, result) {
                            outcomes.push(o);
                        }
                    }
                }
            }
            if !outcomes.is_empty() {
                self.commit(outcomes);
            }
            if self.retry_at.is_some_and(|t| t <= Instant::now()) {
                self.retry_at = None;
            }
            let now = Instant::now();
            if now >= self.next_resync {
                self.next_resync = now + RESYNC_EVERY;
                let out = self.folder.resync();
                self.send(out);
            }
            if now >= self.next_housekeeping {
                self.next_housekeeping = now + HOUSEKEEPING_EVERY;
                self.reload_held();
                self.reload_members();
                self.save_stats();
                self.git_housekeeping();
            }
            if now >= self.next_collisions {
                self.next_collisions = now + COLLISIONS_EVERY;
                self.check_collisions();
            }
            if now >= self.next_trash {
                self.next_trash = now + TRASH_EVERY;
                self.expire_trash();
            }
            if now >= self.next_liveset {
                self.next_liveset = now + LIVESET_EVERY;
                let blind = self.blind_peers();
                self.send_liveset(blind);
            }
            if self.removed {
                self.status.state = FolderState::Error;
                self.status.error = Some("This device was removed from the folder. The files stay here.".into());
                self.hub.set_folder(self.status.clone());
                return self.save_stats();
            }
            if self.scanned {
                self.git_tick();
            }
            if self.scanned && self.retry_at.is_none() {
                self.pump();
                self.git_pump();
            }
            self.flush_progress(false);
            if self.scanned && self.status_due && now >= self.next_status {
                self.update_status();
            }
        }
    }

    fn send(&self, out: Vec<(DeviceId, FolderMsg)>) {
        for (peer, msg) in out {
            self.net.send(&peer, self.folder.replica.folder(), msg);
        }
    }

    // ---- local changes ----

    fn on_batch(&mut self, batch: &Batch) -> Vec<DirtyPath> {
        let paths: Vec<_> = batch.paths.iter().map(|d| (d.path.clone(), d.first_event)).collect();
        let res = self.scanner.scan(&paths, &batch.subtrees);
        let done = Instant::now();
        let retry = match &res {
            Ok(r) => batch.paths.iter().filter(|d| r.deferred.contains(&d.path)).cloned().collect(),
            Err(_) => Vec::new(),
        };
        match res {
            Ok(r) => {
                // A repository's quiet window restarts on real changes (and files
                // still being written), not on events: the echo of our own writes
                // mustn't hold back the next batch from a peer.
                let changed = r.changes.iter().map(|c| c.path.as_str()).chain(r.deferred.iter().map(|p| p.as_str()));
                self.git_note(changed, batch.last_event);
                self.log_scan(batch, &r, done);
                // The startup scan sees everything as new; the guard is for bursts.
                if !batch.subtrees.iter().any(|s| s.is_root()) {
                    self.run_guard(&r);
                }
                if self.scanned {
                    let held = |p: &str| self.held.iter().any(|h| !h.allowed && under(p, &h.path));
                    let sent: Vec<_> = r.changes.iter().rev().filter(|c| !held(&c.path)).take(RECENT).collect();
                    for c in sent.into_iter().rev() {
                        self.note_recent(&c.path, change_label(c.kind), None);
                    }
                }
                self.publish(batch.burst);
            }
            Err(e) => self.log.line(&format!("{}: scan failed: {e}", self.label)),
        }
        if !self.scanned {
            self.scanned = true;
            // Local state is known: safe to apply remote changes now.
            let out = self.folder.resync();
            self.send(out);
        }
        retry
    }

    /// Hold directories that just gained too many new files (docs/02, "Big-directory
    /// guard").
    fn run_guard(&mut self, r: &ScanReport) {
        let added: Vec<(String, bool, u64)> = {
            let idx = self.scanner.index();
            r.changes
                .iter()
                .filter(|c| c.kind == ChangeKind::Added)
                .filter_map(|c| {
                    let row = idx.get_file(&c.path).ok()??;
                    Some((c.path.clone(), row.kind == FileKind::Dir, row.size))
                })
                .collect()
        };
        if added.is_empty() {
            return;
        }
        let held = self.held.clone();
        let tripped = self
            .guard
            .observe(Instant::now(), &added, &|d| held.iter().any(|h| under(d, &h.path) || under(&h.path, d)));
        if tripped.is_empty() {
            return;
        }
        let now = now_ns();
        let res = self.scanner.index_mut().write(|w| {
            for t in &tripped {
                w.held_upsert(&Held {
                    path: t.path.clone(),
                    files: t.files,
                    bytes: t.bytes,
                    since_ns: now,
                    allowed: false,
                })?;
            }
            Ok(())
        });
        if let Err(e) = res {
            return self.log.line(&format!("{}: holding directories failed: {e}", self.label));
        }
        for t in &tripped {
            self.log.line(&format!(
                "{}: holding {}/: it gained {} files ({}) in under {} s. Not syncing it until you run \
                 `worm ignore {}` or `worm allow {}`",
                self.label,
                t.path,
                t.files,
                bytes(t.bytes),
                self.opts.guard.window.as_secs(),
                self.abs_display(&t.path),
                self.abs_display(&t.path),
            ));
        }
        self.held = self.scanner.index().held().unwrap_or_default();
    }

    fn abs_display(&self, rel: &str) -> String {
        self.ctx.root.join(rel).display().to_string()
    }

    /// Pick up changes the CLI made to held directories; drop holds on directories
    /// that are gone or now ignored.
    fn reload_held(&mut self) {
        let Ok(mut now) = self.scanner.index().held() else { return };
        let mut gone = Vec::new();
        for h in &now {
            if h.allowed {
                continue;
            }
            let abs = self.ctx.root.join(&h.path);
            let ignored = RelPath::new(&h.path).is_ok_and(|r| self.applier_tree_ignored(&r));
            if ignored || std::fs::symlink_metadata(&abs).map(|m| !m.is_dir()).unwrap_or(true) {
                gone.push(h.path.clone());
            }
        }
        if !gone.is_empty() {
            let _ = self.scanner.index_mut().write(|w| {
                for p in &gone {
                    w.held_remove(p)?;
                }
                Ok(())
            });
            now.retain(|h| !gone.contains(&h.path));
        }
        let was_holding: Vec<&str> = self.held.iter().filter(|h| !h.allowed).map(|h| h.path.as_str()).collect();
        let holding: Vec<&str> = now.iter().filter(|h| !h.allowed).map(|h| h.path.as_str()).collect();
        let released: Vec<String> =
            was_holding.iter().filter(|p| !holding.contains(p)).map(|p| p.to_string()).collect();
        self.status_due |= self.held != now;
        self.held = now;
        for p in &released {
            let why = if self.held.iter().any(|h| &h.path == p) { "allowed" } else { "no longer held" };
            self.log.line(&format!("{}: {p}/ {why}: syncing it", self.label));
        }
        if !released.is_empty() {
            self.publish(false);
        }
    }

    /// Pick up members `worm pair` added to the index, and removals and key grants
    /// `worm device remove` added.
    fn reload_members(&mut self) {
        let idx = self.scanner.index();
        let (Ok(stored), Ok(removals), Ok(grants)) = (idx.members(), idx.removals(), idx.grants()) else { return };
        let m = self.folder.replica.members();
        let new: Vec<_> = stored.into_iter().filter(|e| !m.all().any(|k| k.signature == e.signature)).collect();
        let new_removals: Vec<_> =
            removals.into_iter().filter(|r| !m.all_removals().any(|k| k.signature == r.signature)).collect();
        let known = self.folder.replica.grants();
        let new_grants: Vec<_> =
            grants.into_iter().filter(|g| !known.iter().any(|k| k.signature == g.signature)).collect();
        if new.is_empty() && new_removals.is_empty() && new_grants.is_empty() {
            return;
        }
        let idx = self.scanner.index_mut();
        let res = (|| {
            let (mut out, added) = self.folder.add_members(idx, new, None)?;
            let (o, removed) = self.folder.add_removals(idx, new_removals, None)?;
            out.extend(o);
            let (o, keys) = self.folder.add_grants(idx, new_grants, None)?;
            out.extend(o);
            Ok::<_, wormdrive_sync::Error>((out, !added.is_empty() || !removed.is_empty(), keys))
        })();
        match res {
            Ok((out, changed, keys)) => {
                // Keys first: what we send from now on uses them.
                self.keys_changed(keys);
                self.send(out);
                if changed {
                    self.members_changed();
                }
            }
            Err(e) => self.log.line(&format!("{}: reading members failed: {e}", self.label)),
        }
    }

    /// Keys granted to us: use them, and keep them.
    fn keys_changed(&mut self, keys: Vec<(u32, [u8; 32])>) {
        if keys.is_empty() {
            return;
        }
        let k = self.folder.replica.keys().clone();
        *self.ctx.keys.write().expect("keys") = k.clone();
        let folder = self.folder.replica.folder();
        if let Err(e) = wormdrive_core::config::save_folder_keys(&folder, &k.export()) {
            self.log.line(&format!("{}: saving the new folder key failed: {e}", self.label));
        }
        for (epoch, _) in keys {
            self.log.line(&format!("{}: got the folder key for epoch {epoch}; new changes use it", self.label));
        }
    }

    /// The membership list changed: update who may connect, dial new members, drop
    /// removed ones.
    fn members_changed(&mut self) {
        let folder = self.folder.replica.folder();
        let me = self.folder.replica.me();
        let m = self.folder.replica.members();
        if !m.is_trusted(&me) {
            let by = m.removed(&me).map(|r| r.by).and_then(|d| m.get(&d).map(|e| e.name.clone()));
            self.log.line(&format!(
                "{}: this device was removed from the folder{}. Not syncing it any more; the files stay",
                self.label,
                by.map(|n| format!(" by {n}")).unwrap_or_default()
            ));
            self.book.access.remove_folder(&folder);
            self.removed = true;
            for p in self.folder.peers().copied().collect::<Vec<_>>() {
                self.net.reconnect(&p);
            }
            self.book.refresh();
            return;
        }
        let epoch = self.folder.replica.keys().current_epoch();
        let before: HashSet<DeviceId> = self.book.access.devices().into_iter().map(|(d, _)| d).collect();
        self.book.access.set_folder(folder, epoch, m.entries().map(|e| (e.device, e.role, e.name.clone())));
        // Removed devices: drop their connections (they're refused from now on).
        for d in m.removed_devices() {
            if self.folder.is_connected(d) || self.net.is_connected(d) {
                let name = self.peer_names.get(d).cloned().unwrap_or_else(|| d.fmt_short());
                self.log.line(&format!("{}: {name} was removed from the folder; disconnecting", self.label));
                self.net.reconnect(d);
            }
        }
        let added: Vec<(DeviceId, String)> =
            m.entries().filter(|e| !before.contains(&e.device)).map(|e| (e.device, e.name.clone())).collect();
        for (d, name) in &added {
            if *d != self.folder.replica.me() {
                self.log.line(&format!("{}: {name} ({}) is now a member", self.label, d.fmt_short()));
            }
        }
        // A member already connected for other folders: its connection doesn't
        // carry this one yet.
        for e in m.entries() {
            if e.device != self.folder.replica.me()
                && self.net.is_connected(&e.device)
                && !self.folder.is_connected(&e.device)
            {
                self.net.reconnect(&e.device);
            }
        }
        self.book.refresh();
    }

    fn applier_tree_ignored(&self, rel: &RelPath) -> bool {
        self.scanner.tree().lookup(rel, true).is_ignored()
    }

    /// Publish local changes (rows the scanner marked) and push them, with the
    /// content of small files inline.
    fn publish(&mut self, burst: bool) {
        let holding: Vec<String> = self.held.iter().filter(|h| !h.allowed).map(|h| h.path.clone()).collect();
        let hold = |p: &str| holding.iter().any(|h| under(p, h));
        let envs = match self.folder.replica.author_local_except(self.scanner.index_mut(), burst, &hold) {
            Ok(e) => e,
            Err(e) => return self.log.line(&format!("{}: publishing failed: {e}", self.label)),
        };
        self.send_published(&envs);
    }

    /// Push records we just published to peers: to trusted peers with the content
    /// of small files inline, to blind peers with all their content, sealed.
    fn send_published(&mut self, envs: &[wormdrive_core::Envelope]) {
        if envs.is_empty() {
            return;
        }
        let envs = envs.to_vec();
        let out = self.folder.push(&envs, None);
        let peers: Vec<DeviceId> = {
            let mut p: Vec<DeviceId> = out.iter().map(|(p, _)| *p).filter(|p| !self.is_blind(p)).collect();
            p.sort();
            p.dedup();
            p
        };
        let blind = self.blind_peers();
        if !blind.is_empty() {
            let ids = self.chunks_of_envs(&envs);
            self.push_sealed(ids, blind);
        }
        if !peers.is_empty() {
            let inline = self.inline_content(&envs);
            if !inline.is_empty() {
                for p in &peers {
                    self.net.send(p, self.folder.replica.folder(), FolderMsg::Inline(inline.clone()));
                }
            }
        }
        self.send(out);
        if self.verbose {
            self.log.line(&format!("{}: published {} record(s) to {} peer(s)", self.label, envs.len(), peers.len()));
        }
    }

    fn is_blind(&self, peer: &DeviceId) -> bool {
        self.folder.replica.members().role(peer) == Some(Role::Blind)
    }

    /// Connected blind peers.
    fn blind_peers(&self) -> Vec<DeviceId> {
        self.folder.peers().filter(|p| self.is_blind(p)).copied().collect()
    }

    /// Chunk ids of the files among `envs` (ours, so we can read them).
    fn chunks_of_envs(&self, envs: &[wormdrive_core::Envelope]) -> Vec<ChunkId> {
        let keys = self.folder.replica.keys();
        let mut ids: Vec<ChunkId> = envs
            .iter()
            .filter_map(|e| keys.decrypt_record(e).ok())
            .flat_map(|r| r.chunks.into_iter().map(|(id, _)| id))
            .collect();
        ids.sort();
        ids.dedup();
        ids
    }

    /// Seal the chunks we have among `ids` and push them to `peers` (blind).
    fn push_sealed(&self, ids: Vec<ChunkId>, peers: Vec<DeviceId>) {
        if ids.is_empty() || peers.is_empty() {
            return;
        }
        let ctx = self.ctx.clone();
        let net = self.net.clone();
        let folder = self.folder.replica.folder();
        let log = self.log.clone();
        let label = self.label.clone();
        let verbose = self.verbose;
        let names: Vec<String> =
            peers.iter().map(|p| self.peer_names.get(p).cloned().unwrap_or_else(|| p.fmt_short())).collect();
        self.rt.spawn(async move {
            let (mut sent, mut total, mut failed) = (0usize, 0u64, None);
            for batch in ids.chunks(256) {
                let c2 = ctx.clone();
                let batch = batch.to_vec();
                // Read and seal off the runtime; batches of about PUSH_BATCH bytes.
                let sealed: Vec<Vec<(ChunkId, Vec<u8>)>> = tokio::task::spawn_blocking(move || {
                    let keys = c2.keys.read().expect("keys").clone();
                    let mut out: Vec<Vec<(ChunkId, Vec<u8>)>> = vec![Vec::new()];
                    let mut size = 0usize;
                    for id in batch {
                        let plain = {
                            let ro = c2.ro.lock().expect("ro index");
                            read_chunk(&c2.root, &c2.trash, &ro, &c2.key, &id)
                        };
                        let Some(plain) = plain else { continue };
                        let s = keys.seal_chunk(&id, &plain);
                        if size + s.len() > PUSH_BATCH && size > 0 {
                            out.push(Vec::new());
                            size = 0;
                        }
                        size += s.len();
                        out.last_mut().expect("non-empty").push((id, s));
                    }
                    out
                })
                .await
                .unwrap_or_default();
                for part in sealed.into_iter().filter(|p| !p.is_empty()) {
                    let n: u64 = part.iter().map(|(_, b)| b.len() as u64).sum();
                    for p in &peers {
                        match net.put_chunks(p, folder, part.clone()).await {
                            Ok(_) => {
                                ctx.pushed.fetch_add(n, Ordering::Relaxed);
                            }
                            Err(e) => failed = Some(e.to_string()),
                        }
                    }
                    sent += part.len();
                    total += n;
                }
            }
            if let Some(e) = failed {
                log.line(&format!("{label}: pushing content to {} failed: {e}", names.join(", ")));
            } else if verbose || total > 1024 * 1024 {
                log.line(&format!("{label}: → pushed {sent} chunk(s) ({}) to {}", bytes(total), names.join(", ")));
            }
        });
    }

    /// Send `peers` (blind) a signed live set: every chunk the folder still needs.
    fn send_liveset(&self, peers: Vec<DeviceId>) {
        if peers.is_empty() {
            return;
        }
        let ctx = self.ctx.clone();
        let net = self.net.clone();
        let folder = self.folder.replica.folder();
        self.rt.spawn(async move {
            let c2 = ctx.clone();
            let ids = tokio::task::spawn_blocking(move || c2.ro.lock().expect("ro index").live_chunks().ok())
                .await
                .ok()
                .flatten();
            let Some(ids) = ids else { return };
            let at_ns = now_ns();
            let parts: Vec<&[ChunkId]> = if ids.is_empty() { vec![&[]] } else { ids.chunks(LIVESET_PART).collect() };
            let n = parts.len();
            for (i, part) in parts.into_iter().enumerate() {
                let l = wormdrive_crypto::sign_liveset(
                    &ctx.signer,
                    LiveSet {
                        folder,
                        device: ctx.signer.id(),
                        at_ns,
                        part: i as u32,
                        last: i + 1 == n,
                        ids: part.to_vec(),
                        signature: Vec::new(),
                    },
                );
                for p in &peers {
                    net.send(p, folder, FolderMsg::LiveSet(l.clone()));
                }
            }
        });
    }

    /// The content of small files among `envs`, read back and checked against the
    /// record (the file may have changed again since it was scanned).
    fn inline_content(&self, envs: &[wormdrive_core::Envelope]) -> Vec<(ChunkId, Vec<u8>)> {
        let mut out = Vec::new();
        for e in envs {
            let Ok(r) = self.folder.replica.keys().decrypt_record(e) else { continue };
            if r.kind != FileKind::File || r.size == 0 || r.size > INLINE_MAX || r.chunks.len() != 1 {
                continue;
            }
            let Ok(rel) = RelPath::new(&r.path) else { continue };
            let Ok(data) = std::fs::read(rel.to_path(&self.ctx.root)) else { continue };
            let (id, len) = r.chunks[0];
            if data.len() as u64 == r.size && data.len() == len as usize && self.ctx.key.id(&data) == id {
                out.push((id, data));
            }
        }
        out
    }

    fn log_scan(&self, batch: &Batch, r: &ScanReport, done: Instant) {
        let c = &r.counts;
        if batch.subtrees.iter().any(|s| s.is_root()) {
            self.log.line(&format!(
                "{}: scanned in {}: {} files, {} dirs ({}); {} changes since last run",
                self.label,
                ms(r.timings.total),
                c.files,
                c.dirs,
                bytes(c.bytes),
                r.changes.len()
            ));
            return;
        }
        if r.changes.is_empty() {
            return;
        }
        let lat = ms(done.saturating_duration_since(batch.first_event));
        if r.changes.len() <= 3 || self.verbose {
            for ch in &r.changes {
                self.log.line(&format!(
                    "{}: → {:<9} {}  (event → commit {lat})",
                    self.label,
                    change_label(ch.kind),
                    ch.path
                ));
            }
        } else {
            self.log.line(&format!(
                "{}: → {} local changes{} (event → commit {lat})",
                self.label,
                r.changes.len(),
                if batch.burst { ", one batch" } else { "" }
            ));
        }
    }

    // ---- network ----

    fn on_net(&mut self, e: NetEvent) {
        match e {
            NetEvent::Connected { peer, name, folders, addrs } => {
                if !folders.contains(&self.folder.replica.folder()) {
                    return;
                }
                self.book.learn(&peer, &name, addrs);
                self.peer_names.insert(peer, name.clone());
                let path = self.net.peer_stats(&peer).map(|s| s.path).unwrap_or_default();
                let blind = self.is_blind(&peer);
                self.log.line(&format!(
                    "{}: connected to {name}{} ({})",
                    self.label,
                    if blind { " (blind peer)" } else { "" },
                    path
                ));
                let out = self.folder.connected(peer);
                self.ctx.fetcher.set_peers(self.folder.peers().copied().collect());
                self.send(out);
                if blind {
                    self.send_liveset(vec![peer]);
                }
            }
            NetEvent::Disconnected { peer, reason } => {
                if self.folder.is_connected(&peer) {
                    let name = self.peer_names.get(&peer).cloned().unwrap_or_else(|| peer.fmt_short());
                    self.log.line(&format!("{}: disconnected from {name}: {reason}", self.label));
                }
                self.folder.disconnected(&peer);
                self.ctx.fetcher.set_peers(self.folder.peers().copied().collect());
            }
            NetEvent::Folder { peer, msg: FolderMsg::Missing(ids), .. } => {
                if self.is_blind(&peer) && self.folder.is_connected(&peer) {
                    if self.verbose {
                        let name = self.peer_names.get(&peer).cloned().unwrap_or_else(|| peer.fmt_short());
                        self.log.line(&format!("{}: {name} is missing {} chunk(s)", self.label, ids.len()));
                    }
                    self.push_sealed(ids, vec![peer]);
                }
            }
            // Live sets go to blind peers, not from them.
            NetEvent::Folder { msg: FolderMsg::LiveSet(_), .. } => {}
            NetEvent::Folder { peer, msg: FolderMsg::Inline(_), .. } if self.is_blind(&peer) => {}
            NetEvent::Folder { msg: FolderMsg::Inline(chunks), .. } => {
                let mut cache = self.ctx.inline.lock().expect("inline cache");
                for (id, data) in chunks {
                    if data.len() as u64 <= INLINE_MAX && self.ctx.key.id(&data) == id {
                        cache.insert(id, data);
                    }
                }
            }
            NetEvent::Folder { peer, msg, .. } => {
                let idx = self.scanner.index_mut();
                match self.folder.on_msg(idx, peer, msg) {
                    Ok((out, _new, stats)) => {
                        if stats.new > 0 {
                            self.git.plan_due = true;
                        }
                        self.keys_changed(stats.new_keys.clone());
                        self.send(out);
                        if stats.members > 0 || stats.removals > 0 {
                            self.members_changed();
                        }
                        if stats.invalid > 0 {
                            let from = self.peer_names.get(&peer).cloned().unwrap_or_else(|| peer.fmt_short());
                            self.log.line(&format!(
                                "{}: refused {} record(s) from {from} that failed signature or decryption checks",
                                self.label, stats.invalid
                            ));
                        }
                        if self.verbose && (stats.new > 0 || stats.unknown > 0) {
                            self.log.line(&format!(
                                "{}: received {} new record(s){}",
                                self.label,
                                stats.new,
                                if stats.unknown > 0 {
                                    format!(", {} from devices not known to be members yet", stats.unknown)
                                } else {
                                    String::new()
                                }
                            ));
                        }
                    }
                    Err(e) => self.log.line(&format!("{}: receive failed: {e}", self.label)),
                }
            }
        }
    }

    // ---- applying ----

    /// Plan jobs and start them, as long as there's room.
    fn pump(&mut self) {
        let mut tried: HashSet<String> = HashSet::new();
        loop {
            if self.inflight.len() >= MAX_INFLIGHT {
                return;
            }
            let mut skip = self.busy.clone();
            skip.extend(tried.iter().cloned());
            let room = MAX_INFLIGHT - self.inflight.len();
            let mut jobs = {
                let idx = self.scanner.index_mut();
                match self.folder.replica.plan(idx, &skip, room.min(256)) {
                    Ok(j) => j,
                    Err(e) => return self.log.line(&format!("{}: planning failed: {e}", self.label)),
                }
            };
            if jobs.is_empty() {
                return;
            }
            // Deletions and other jobs without content first: what they move to
            // trash is then there to copy from (the old side of a rename).
            jobs.sort_by_key(needs_content);
            let mut outcomes = Vec::new();
            for job in jobs {
                tried.insert(job.path.clone());
                if let Some(o) = self.start(job) {
                    outcomes.push(o);
                }
            }
            if !outcomes.is_empty() {
                self.commit(outcomes);
            }
        }
    }

    /// Check a job and start staging its content; jobs with nothing to fetch are
    /// installed right away (returned as an outcome).
    fn start(&mut self, job: Job) -> Option<Outcome> {
        match self.applier.check(self.scanner.index(), &job) {
            Check::Ok => {}
            Check::Stale(paths) => {
                self.rescan(&paths);
                return Some(Outcome::Stale { job });
            }
            Check::Ignored => return Some(Outcome::Ignored { job }),
            Check::Collision(p) if p == job.path => return Some(Outcome::Collision { job }),
            Check::Collision(_) => return Some(Outcome::Unavailable { job }),
        }
        let mut files: Vec<Record> = Vec::new();
        if job.write && job.target.kind == FileKind::File {
            files.push(job.target.clone());
        }
        for c in &job.copies {
            if c.record.kind == FileKind::File {
                files.push(c.record.clone());
            }
        }
        if files.is_empty() {
            let o = self.applier.install(self.scanner.index(), job, HashMap::new(), Vec::new());
            self.record_trash();
            return Some(o);
        }
        self.next_job += 1;
        let id = self.next_job;
        self.busy.insert(job.path.clone());
        for c in &job.copies {
            self.busy.insert(c.record.path.clone());
        }
        let origin = job.from.and_then(|(o, _)| self.folder.replica.device_of(o));
        self.inflight.insert(id, job);
        let ctx = self.ctx.clone();
        let tx = self.tx.clone();
        self.rt.spawn(async move {
            let result = stage_files(&ctx, files, origin).await;
            let _ = tx.send(Ev::Staged { id, result });
        });
        None
    }

    /// Note in the index what the applier just moved to trash, with the chunk layout
    /// of what was at each path (still in the index until the outcome commits).
    fn record_trash(&mut self) {
        let trashed = self.applier.take_trashed();
        if trashed.is_empty() {
            return;
        }
        let res = (|| {
            let idx = self.scanner.index_mut();
            let tx = idx.tx()?;
            for mut e in trashed {
                let row = tx.get_file(&e.path)?;
                let tracked = row.filter(|r| {
                    r.kind == FileKind::File
                        && e.kind == FileKind::File
                        && r.local_state != LocalState::Ignored
                        && r.size == e.size
                });
                e.content_hash = tracked.as_ref().and_then(|r| r.content_hash);
                tx.w().trash_add(&e, tracked.is_some())?;
            }
            tx.commit()
        })();
        if let Err(e) = res {
            self.log.line(&format!("{}: recording trash failed: {e}", self.label));
        }
    }

    fn on_staged(&mut self, id: u64, result: StageResult) -> Option<Outcome> {
        let job = self.inflight.remove(&id)?;
        self.busy.remove(&job.path);
        for c in &job.copies {
            self.busy.remove(&c.record.path);
        }
        Some(match result {
            Ok((staged, created, stats)) => {
                let o = self.applier.install(self.scanner.index(), job, staged, created);
                self.record_trash();
                if let Outcome::Stale { job } = &o {
                    let mut paths = vec![job.path.clone()];
                    paths.extend(job.copies.iter().map(|c| c.record.path.clone()));
                    self.rescan(&paths);
                }
                if matches!(o, Outcome::Done { .. }) {
                    self.transfer.add(&TransferStats { fetched: 0, ..stats });
                    self.progress.fetched += stats.fetched;
                }
                o
            }
            Err(StageFail::Unavailable(why)) | Err(StageFail::Io(why)) => {
                if self.verbose {
                    self.log.line(&format!("{}: can't get {} yet: {why}", self.label, job.path));
                }
                Outcome::Unavailable { job }
            }
        })
    }

    /// Scan paths that turned out to differ from the index, and publish.
    fn rescan(&mut self, paths: &[String]) {
        let now = Instant::now();
        let ps: Vec<_> = paths.iter().filter_map(|p| RelPath::new(p).ok()).map(|p| (p, now)).collect();
        if let Err(e) = self.scanner.scan(&ps, &[]) {
            self.log.line(&format!("{}: rescan failed: {e}", self.label));
        }
        self.git_note(paths.iter().map(String::as_str), Instant::now());
        self.publish(false);
    }

    fn commit(&mut self, outcomes: Vec<Outcome>) {
        let now = now_ns();
        let mut lines = Vec::new();
        let mut unavailable = false;
        for o in &outcomes {
            match o {
                // A repository's changes are reported as one line (git.rs).
                Outcome::Done { job, .. } if wormdrive_git::is_git_path(&job.path) => {}
                Outcome::Done { job, .. } => {
                    if job.write || !job.copies.is_empty() {
                        lines.push(self.describe_apply(job, now));
                        let from = job.from.map(|(o, _)| self.folder.replica.name_of(o));
                        self.note_recent(&job.path, apply_label(job), Some(from.unwrap_or_else(|| "conflict".into())));
                        self.progress.files += 1;
                        self.progress.bytes += job.target.size;
                        self.progress.since.get_or_insert_with(Instant::now);
                    }
                }
                Outcome::Unavailable { .. } => unavailable = true,
                Outcome::Collision { job } => lines.push(format!(
                    "not writing {}: a name differing only in case is already there on this filesystem; \
                     rename one of them and it will sync",
                    job.path
                )),
                Outcome::Stale { .. } | Outcome::Ignored { .. } => {}
            }
        }
        let envs = {
            let idx = self.scanner.index_mut();
            match self.folder.replica.commit(idx, outcomes) {
                Ok(e) => e,
                Err(e) => return self.log.line(&format!("{}: commit failed: {e}", self.label)),
            }
        };
        let out = self.folder.push(&envs, None);
        self.send(out);
        // Parent directories created on the way are local changes.
        self.publish(false);
        if unavailable && self.retry_at.is_none() {
            self.retry_at = Some(Instant::now() + RETRY);
        }
        let bulk = lines.len() > 3 || self.progress.files > 20;
        if self.verbose || !bulk {
            for l in lines {
                self.log.line(&format!("{}: {l}", self.label));
            }
        }
        if bulk && !self.verbose {
            self.flush_progress(false);
        }
    }

    fn flush_progress(&mut self, force: bool) {
        let Some(since) = self.progress.since else { return };
        let idle = self.inflight.is_empty();
        if !(force || idle || since.elapsed() >= Duration::from_secs(1)) {
            return;
        }
        if self.progress.files > 3 || !idle {
            let pending = self.scanner.index().pending_count().unwrap_or(0);
            self.log.line(&format!(
                "{}: ← applied {} changes ({}, {} fetched) in {}{}",
                self.label,
                self.progress.files,
                bytes(self.progress.bytes),
                bytes(self.progress.fetched),
                ms(since.elapsed()),
                if pending > 0 { format!(", {pending} pending") } else { String::new() }
            ));
        }
        self.progress = Progress::default();
    }

    fn describe_apply(&self, job: &Job, now: i64) -> String {
        let origin: Option<ShortId> = job.from.map(|(o, _)| o);
        let from = origin.map(|o| self.folder.replica.name_of(o)).unwrap_or_else(|| "conflict".into());
        let what = apply_label(job);
        let mut s = format!("← {what:<9} {}", job.path);
        if job.publish {
            s.push_str("  (conflict resolved");
            for c in &job.copies {
                s.push_str(&format!("; kept {}", c.record.path));
            }
            s.push(')');
        } else {
            s.push_str(&format!("  from {from}"));
        }
        // Save → apply latency, when we know the origin's clock offset and the save is
        // recent (initial syncs of old files would show nonsense).
        if let Some(o) = origin
            && let Some(peer) = self.folder.replica.device_of(o)
            && let Some(off) = self.net.peer_stats(&peer).and_then(|s| s.clock_offset_ns)
        {
            let saved =
                if job.target.kind == FileKind::Tombstone { job.target.committed_ns } else { job.target.mtime_ns };
            let lat = now - (saved + off);
            if (0..60_000_000_000).contains(&lat) {
                s.push_str(&format!("  save → apply {:.1} ms", lat as f64 / 1e6));
            }
        }
        s
    }

    // ---- housekeeping ----

    /// Tell the hub how the folder is doing.
    fn update_status(&mut self) {
        self.next_status = Instant::now() + STATUS_EVERY;
        let idx = self.scanner.index();
        let pending = idx.pending_count().unwrap_or(0);
        let busy = pending > 0 || !self.inflight.is_empty();
        let s = &mut self.status;
        s.state = if busy { FolderState::Syncing } else { FolderState::UpToDate };
        s.pending = pending;
        s.held = self
            .held
            .iter()
            .filter(|h| !h.allowed)
            .map(|h| HeldDir { path: h.path.clone(), files: h.files, bytes: h.bytes })
            .collect();
        s.conflicts = idx.conflict_copies().unwrap_or_default();
        s.collisions = idx.collisions().unwrap_or_default();
        s.diverged = wormdrive_sync::gitapply::kept_refs(idx, &self.ctx.root)
            .into_iter()
            .map(|(repo, refs)| Diverged { repo: if repo.is_empty() { ".".into() } else { repo }, refs })
            .collect();
        self.hub.set_folder(s.clone());
        // While busy, look again without waiting for an event.
        self.status_due = busy;
    }

    fn note_recent(&mut self, path: &str, what: &str, from: Option<String>) {
        if wormdrive_git::is_git_path(path) {
            return;
        }
        let r = &mut self.status.recent;
        r.retain(|x| x.path != path);
        r.insert(0, Recent { path: path.into(), what: what.into(), from, at_ms: now_ns() / 1_000_000 });
        r.truncate(RECENT);
    }

    /// Persist transfer counters for `worm status`.
    fn save_stats(&mut self) {
        let served = self.ctx.served.load(Ordering::Relaxed);
        self.transfer.served += served - self.served_seen;
        self.served_seen = served;
        self.transfer.fetched = self.fetched_base + self.ctx.fetcher.received();
        if self.transfer != self.transfer_saved && self.scanner.index().set_transfer_stats(&self.transfer).is_ok() {
            self.transfer_saved = self.transfer;
        }
    }

    /// Retry paths blocked by a case collision once the other name is gone.
    fn check_collisions(&mut self) {
        let Ok(paths) = self.scanner.index().collisions() else { return };
        let clear: Vec<String> = paths.into_iter().filter(|p| !self.applier.still_collides(p)).collect();
        if clear.is_empty() {
            return;
        }
        let _ = self.scanner.index_mut().write(|w| {
            for p in &clear {
                w.collision_remove(p)?;
            }
            Ok(())
        });
        for p in &clear {
            self.log.line(&format!("{}: {p}: no longer collides; syncing it", self.label));
        }
        self.status_due = true;
    }

    fn expire_trash(&mut self) {
        let cutoff = now_ns() - (self.opts.trash_days as i64) * 86_400 * 1_000_000_000;
        let trash = self.ctx.trash.clone();
        match wormdrive_sync::trash::expire(self.scanner.index_mut(), &trash, cutoff) {
            Ok(e) if e.entries > 0 => self.log.line(&format!(
                "{}: trash: removed {} entries ({}) older than {} days",
                self.label,
                e.entries,
                bytes(e.bytes),
                self.opts.trash_days
            )),
            Ok(_) => {}
            Err(e) => self.log.line(&format!("{}: expiring trash failed: {e}", self.label)),
        }
    }
}

fn needs_content(j: &Job) -> bool {
    (j.write && j.target.kind == FileKind::File) || j.copies.iter().any(|c| c.record.kind == FileKind::File)
}

fn apply_label(job: &Job) -> &'static str {
    match job.target.kind {
        FileKind::Tombstone => "deleted",
        FileKind::Dir => "dir",
        FileKind::Symlink => "symlink",
        FileKind::File if job.base.is_absent() => "added",
        FileKind::File => "modified",
    }
}

fn change_label(k: ChangeKind) -> &'static str {
    match k {
        ChangeKind::Added => "added",
        ChangeKind::Modified => "modified",
        ChangeKind::MetaOnly => "metadata",
        ChangeKind::Deleted => "deleted",
        ChangeKind::NewlyIgnored => "ignored",
    }
}

/// Assemble each file into a temp file.
async fn stage_files(ctx: &Arc<StageCtx>, files: Vec<Record>, origin: Option<DeviceId>) -> StageResult {
    let mut staged = HashMap::new();
    let mut created = Vec::new();
    let mut stats = TransferStats::default();
    for r in files {
        let (s, c, st) = stage_verified(ctx, r.clone(), origin, false).await?;
        created.extend(c);
        stats.add(&st);
        staged.insert(r.path.clone(), s);
    }
    Ok((staged, created, stats))
}

/// Files staged at once for a repository's changes (many small loose objects).
const STAGE_PARALLEL: usize = 32;

/// [`stage_files`] for a repository's changes: several at a time, each under its
/// own key (losing versions share their path with the winner), in the folder's
/// root, so no directory inside `.git` appears before the changes are installed.
/// Losing versions are optional: their content may be gone everywhere (merged
/// into a newer version already), and the merge is then left to others.
async fn stage_keyed(ctx: &Arc<StageCtx>, files: Vec<(String, Record)>, origin: Option<DeviceId>) -> StageResult {
    let mut staged = HashMap::new();
    let mut created = Vec::new();
    let mut stats = TransferStats::default();
    let mut todo = files.into_iter();
    let mut set = tokio::task::JoinSet::new();
    loop {
        while set.len() < STAGE_PARALLEL
            && let Some((key, r)) = todo.next()
        {
            let ctx = ctx.clone();
            set.spawn(async move { (key, stage_verified(&ctx, r, origin, true).await) });
        }
        match set.join_next().await {
            None => break,
            Some(Ok((key, Err(_)))) if key.contains('\0') => {}
            Some(Ok((key, res))) => {
                let (s, c, st) = res?;
                created.extend(c);
                stats.add(&st);
                staged.insert(key, s);
            }
            Some(Err(e)) => return Err(StageFail::Io(e.to_string())),
        }
    }
    Ok((staged, created, stats))
}

/// Stage one file; a clone that didn't verify (its source changed since it was
/// scanned) is assembled chunk by chunk instead.
async fn stage_verified(
    ctx: &Arc<StageCtx>,
    r: Record,
    origin: Option<DeviceId>,
    at_root: bool,
) -> Result<(Staged, Vec<Written>, TransferStats), StageFail> {
    match stage_one(ctx, r.clone(), origin, true, at_root).await {
        Err(StageFail::Unavailable(why)) if why == CLONE_MISMATCH => stage_one(ctx, r, origin, false, at_root).await,
        other => other,
    }
}

const CLONE_MISMATCH: &str = "cloned copy didn't match";

async fn stage_one(
    ctx: &Arc<StageCtx>,
    r: Record,
    origin: Option<DeviceId>,
    allow_clone: bool,
    at_root: bool,
) -> Result<(Staged, Vec<Written>, TransferStats), StageFail> {
    let io = |e: std::io::Error| StageFail::Io(e.to_string());
    // Local part: create the temp file; clone a whole local copy, or fill in the
    // chunks we already have.
    let c2 = ctx.clone();
    let r2 = r.clone();
    let (mut st, created, missing, mut stats, cloned) = tokio::task::spawn_blocking(move || {
        let mut created = Vec::new();
        let mut st =
            if at_root { c2.applier.stage_at_root() } else { c2.applier.stage(&r2, &mut created) }.map_err(io)?;
        let mut stats = TransferStats::default();
        if allow_clone
            && r2.size >= CLONE_MIN
            && let Some(hash) = &r2.content_hash
        {
            let src = {
                let ro = c2.ro.lock().expect("ro index");
                local_copy(&c2.root, &c2.trash, &ro, hash, r2.size)
            };
            if let Some(src) = src
                && st.clone_from(&src).is_ok()
            {
                stats.cloned = r2.size;
                return Ok::<_, StageFail>((st, created, Vec::new(), stats, true));
            }
        }
        // An edit to a big file: start from a clone of the current version and
        // write only the chunks that differ (same id at the same offset is the same
        // bytes; the final hash check covers a base that changed meanwhile).
        let mut base: HashMap<u64, (ChunkId, u32)> = HashMap::new();
        let mut based = false;
        if allow_clone && r2.size >= CLONE_MIN {
            let (layout, abs) = {
                let ro = c2.ro.lock().expect("ro index");
                let row = ro.get_file(&r2.path).ok().flatten();
                let layout = match row {
                    Some(row) if row.kind == FileKind::File && row.local_state != LocalState::Ignored => {
                        ro.chunks_of(&r2.path).unwrap_or_default()
                    }
                    _ => Vec::new(),
                };
                (layout, RelPath::new(&r2.path).ok().map(|p| p.to_path(&c2.root)))
            };
            if !layout.is_empty()
                && let Some(abs) = abs
                && st.clone_from(&abs).is_ok()
            {
                based = true;
                base = layout.into_iter().map(|c| (c.offset, (c.id, c.len))).collect();
            }
        }
        let mut missing: Vec<(u64, ChunkId, u32)> = Vec::new();
        let mut off = 0u64;
        for (id, len) in &r2.chunks {
            if base.get(&off) == Some(&(*id, *len)) {
                stats.cloned += *len as u64;
                off += *len as u64;
                continue;
            }
            let inline = c2.inline.lock().expect("inline cache").get(id).filter(|b| b.len() == *len as usize).cloned();
            if let Some(b) = inline {
                st.write_at(off, &b).map_err(io)?;
                stats.inline += *len as u64;
            } else {
                let local = {
                    let ro = c2.ro.lock().expect("ro index");
                    read_chunk(&c2.root, &c2.trash, &ro, &c2.key, id)
                };
                match local {
                    Some(b) if b.len() == *len as usize => {
                        st.write_at(off, &b).map_err(io)?;
                        stats.local += *len as u64;
                    }
                    _ => missing.push((off, *id, *len)),
                }
            }
            off += *len as u64;
        }
        Ok((st, created, missing, stats, based))
    })
    .await
    .map_err(|e| StageFail::Io(e.to_string()))??;

    // Network part.
    if !missing.is_empty() {
        let mut at: HashMap<ChunkId, Vec<(u64, u32)>> = HashMap::new();
        let mut want: Vec<(ChunkId, u32)> = Vec::new();
        for (off, id, len) in &missing {
            let e = at.entry(*id).or_default();
            if e.is_empty() {
                want.push((*id, *len));
            }
            e.push((*off, *len));
        }
        let mut rx = ctx.fetcher.fetch(&want, r.size, origin);
        let mut left = want.len();
        while left > 0 {
            match rx.recv().await {
                Some(Got::Chunk(id, data)) => {
                    let Some(offs) = at.remove(&id) else { continue };
                    for (off, _) in offs {
                        st.write_at(off, &data).map_err(io)?;
                        stats.fetched += data.len() as u64;
                    }
                    left -= 1;
                }
                Some(Got::Missing(id)) => {
                    if at.remove(&id).is_some() {
                        return Err(StageFail::Unavailable(format!(
                            "{} chunk(s) not found on any connected peer",
                            left
                        )));
                    }
                }
                None => return Err(StageFail::Unavailable("fetcher went away".into())),
            }
        }
    }
    let staged = tokio::task::spawn_blocking(move || st.finish(&r))
        .await
        .map_err(|e| StageFail::Io(e.to_string()))?
        .map_err(|e| {
            if cloned && e.kind() == std::io::ErrorKind::InvalidData {
                StageFail::Unavailable(CLONE_MISMATCH.into())
            } else {
                StageFail::Unavailable(e.to_string())
            }
        })?;
    Ok((staged, created, stats))
}
