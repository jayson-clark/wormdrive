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
//! Content for a file being applied comes from, in order (docs/internals/sync-model.md, "Chunks"):
//! a whole local copy with the same content hash (cloned), chunks sent inline with
//! the change, chunks found in local files or in trash, and finally the
//! [`Fetcher`], which spreads the rest over the connected peers.
//!
//! Blind peers (docs/internals/networking.md, "Blind peers") get no plaintext. After publishing, the
//! folder pushes the new content to every connected blind peer, sealed; at connect
//! and now and then it sends each one a signed live set, and pushes whatever the
//! blind peer says it's missing.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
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
use wormdrive_sync::apply::{Applier, Check, Staged, Staging, local_copy, read_chunk};
use wormdrive_sync::{Folder, Job, Outcome, Published, Written};
use wormdrive_watch::{Batch, DirtyPath, Sink};

use crate::fetch::{Fetcher, Got};
use crate::guard::{Guard, GuardConfig, under};
use crate::hub::Hub;
use crate::log::{Log, bytes, ms};
use crate::open::Shared;
use crate::{PeerBook, SharedKeys};

mod blind;
mod git;
mod held;
mod members;
mod staging;
mod status;
mod upkeep;

use staging::stage_files;
pub use staging::{DISK_PARALLEL, InlineCache, KeptStages, StageFail};
use status::{Progress, apply_label};
use upkeep::release_memory;

/// Jobs staging at once.
const MAX_INFLIGHT: usize = 128;
/// Retry delay for jobs whose content no peer had.
const RETRY: Duration = Duration::from_secs(2);
/// ... doubling up to this.
const RETRY_MAX: Duration = Duration::from_secs(60);
/// Frontier consistency check.
const RESYNC_EVERY: Duration = Duration::from_secs(300);
/// Held directories (the CLI may change them), stats.
const HOUSEKEEPING_EVERY: Duration = Duration::from_secs(2);
/// Re-check paths blocked by a case collision.
const COLLISIONS_EVERY: Duration = Duration::from_secs(10);
/// Expire old trash, and compact the log.
const TRASH_EVERY: Duration = Duration::from_secs(3600);
/// Send connected blind peers a live set.
const LIVESET_EVERY: Duration = Duration::from_secs(900);
/// Status snapshots for the control socket, at most this often.
const STATUS_EVERY: Duration = Duration::from_secs(1);
/// Latest changes in the status.
const RECENT: usize = 8;
/// Content sent along with a change, at most.
const INLINE_TOTAL: u64 = 1024 * 1024;

pub type StageResult = Result<(HashMap<String, Staged>, Vec<Written>, TransferStats), StageFail>;

pub enum Ev {
    Batch {
        batch: Batch,
        reply: SyncSender<Vec<DirtyPath>>,
    },
    Net(NetEvent),
    Staged {
        id: u64,
        result: StageResult,
    },
    /// Some directories aren't watched, and why, or all are again.
    Unwatched(Option<String>),
    /// `worm` changed something in the index.
    Refresh,
    Stop,
}

/// The same while there's no one to ask: only a copy that turns up here would help.
const RETRY_ALONE: Duration = Duration::from_secs(600);

/// A path whose content couldn't be had: when to try again.
struct Stuck {
    at: Instant,
    wait: Duration,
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
        wormdrive_core::report(&format!("wormdrive: {message}"));
    }

    fn unwatched(&mut self, why: Option<String>) {
        let _ = self.tx.send(Ev::Unwatched(why));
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
    pub kept: Mutex<KeptStages>,
    /// Turns at the disk, for staging.
    pub disk: tokio::sync::Semaphore,
    /// Chunk bytes served to peers (counted by the chunk server).
    pub served: Arc<AtomicU64>,
    /// The folder keys (they change when a key is rotated).
    pub keys: SharedKeys,
    /// Signs live sets.
    pub signer: DeviceKey,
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
    stuck: HashMap<String, Stuck>,
    /// Something may have to be applied that didn't before.
    pump_due: bool,
    /// When that was last looked at.
    pumped: Instant,
    /// How far the log has been compacted, this time round.
    compact_at: Option<(ShortId, u64)>,
    next_resync: Instant,
    next_housekeeping: Instant,
    next_collisions: Instant,
    next_trash: Instant,
    next_liveset: Instant,
    next_release: Instant,
    /// This device was removed from the folder: stop.
    removed: bool,
    /// The folder's root is gone or another directory (a disk was disconnected): nothing
    /// is synced any more, and the daemon is starting over.
    root_lost: bool,
    peer_names: HashMap<DeviceId, String>,
    pushes: Arc<blind::Pushes>,
    /// Applies since the last progress line (bulk sync).
    progress: Progress,
    scanned: bool,
    guard: Guard,
    problems: Problems,
    /// Changes in some directories aren't noticed, and why.
    unwatched: Option<String>,
    /// Since when a member has lacked a key (see `grant_missing`).
    ungranted: Option<Instant>,
    /// Directories the guard holds (and ones the user allowed), as in the index.
    held: Vec<Held>,
    transfer: TransferStats,
    transfer_saved: TransferStats,
    served_seen: u64,
    /// Fetched bytes counted before this run (the fetcher counts this run's).
    fetched_base: u64,
    book: Arc<PeerBook>,
    /// Repositories (docs/internals/git.md).
    git: git::GitState,
    hub: Arc<Hub>,
    status: FolderStatus,
    /// Something happened since the status was last worked out.
    status_due: bool,
    next_status: Instant,
}

/// Paths that couldn't be scanned (unreadable, or a database error), looked at again less
/// and less often.
#[derive(Default)]
struct Problems {
    paths: BTreeMap<RelPath, Problem>,
    non_utf8: BTreeSet<PathBuf>,
}

struct Problem {
    why: Option<String>,
    tries: u32,
    next: Instant,
}

impl Problems {
    /// Returns what's new, to log.
    fn add(&mut self, failed: impl Iterator<Item = (RelPath, Option<String>)>) -> Vec<String> {
        let mut out = Vec::new();
        for (p, why) in failed {
            let next = Instant::now() + Duration::from_secs(2);
            let e = self.paths.entry(p.clone()).or_insert(Problem { why: None, tries: 0, next });
            if why.is_some() && e.why != why {
                out.push(format!("can't read {p}: {}", why.as_deref().unwrap_or_default()));
                e.why = why;
            }
        }
        out
    }

    fn due(&mut self) -> Vec<RelPath> {
        let now = Instant::now();
        let mut out = Vec::new();
        for (p, e) in self.paths.iter_mut().filter(|(_, e)| e.next <= now) {
            e.tries += 1;
            e.next = now + Duration::from_secs(2) * (1 << e.tries.min(8));
            out.push(p.clone());
        }
        out
    }

    fn clear(&mut self, p: &RelPath) {
        self.paths.remove(p);
    }

    /// For the status: what can't be read or named.
    fn list(&self) -> Vec<String> {
        let unreadable = self.paths.iter().filter_map(|(p, e)| Some(format!("{p}: {}", e.why.as_ref()?)));
        let names = self.non_utf8.iter().map(|p| format!("{}: its name isn't valid UTF-8", p.display()));
        unreadable.chain(names).take(100).collect()
    }
}

impl FolderActor {
    pub fn new(
        label: String,
        scanner: LiveScanner,
        folder: Folder,
        ctx: Arc<StageCtx>,
        tx: Sender<Ev>,
        status: FolderStatus,
        shared: &Shared,
    ) -> Self {
        let opts = shared.opts;
        let held = scanner.index().held().unwrap_or_default();
        let transfer = scanner.index().transfer_stats().unwrap_or_default();
        let now = Instant::now();
        FolderActor {
            label,
            scanner,
            folder,
            applier: ctx.applier.clone(),
            ctx,
            net: shared.net.clone(),
            rt: shared.rt.clone(),
            tx,
            log: shared.log.clone(),
            verbose: opts.verbose,
            opts,
            inflight: HashMap::new(),
            busy: HashSet::new(),
            next_job: 0,
            stuck: HashMap::new(),
            pump_due: true,
            pumped: now,
            compact_at: None,
            next_resync: now + RESYNC_EVERY,
            next_housekeeping: now + HOUSEKEEPING_EVERY,
            next_collisions: now + COLLISIONS_EVERY,
            next_trash: now + Duration::from_secs(60),
            next_liveset: now + LIVESET_EVERY,
            next_release: now + TRASH_EVERY,
            removed: false,
            root_lost: false,
            peer_names: HashMap::new(),
            pushes: Arc::default(),
            progress: Progress::default(),
            scanned: false,
            guard: Guard::new(opts.guard),
            problems: Problems::default(),
            unwatched: None,
            ungranted: None,
            held,
            transfer,
            transfer_saved: transfer,
            served_seen: 0,
            fetched_base: transfer.fetched,
            book: shared.book.clone(),
            git: git::GitState::default(),
            hub: shared.hub.clone(),
            status,
            status_due: true,
            next_status: now,
        }
    }

    pub fn run(mut self, rx: Receiver<Ev>) {
        self.git_startup();
        loop {
            let retry = self.stuck.values().map(|s| s.at).filter(|t| *t > Instant::now()).min();
            let next = [retry, self.git_deadline()].into_iter().flatten().min();
            // With nothing under way, housekeeping is all there is to wake up for.
            let quiet = !self.status_due && self.inflight.is_empty() && self.progress.since.is_none();
            let most = if quiet { self.next_housekeeping } else { Instant::now() + Duration::from_secs(1) };
            let wait = next.map_or(most, |t| t.min(most)).saturating_duration_since(Instant::now());
            let first = match rx.recv_timeout(wait) {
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
            // Going through what's pending takes a while if it's a lot: only if something
            // happened, or it's time to try one again.
            let retry_due = |s: &Stuck| s.at > self.pumped && s.at <= Instant::now();
            self.pump_due |= !evs.is_empty() || self.stuck.values().any(retry_due);
            let mut outcomes = Vec::new();
            for ev in evs {
                match ev {
                    Ev::Stop => return self.save_stats(),
                    Ev::Batch { batch, reply } => {
                        let retry = self.on_batch(&batch);
                        let _ = reply.send(retry);
                    }
                    Ev::Net(e) => self.on_net(e),
                    Ev::Unwatched(why) => {
                        if let Some(w) = &why {
                            self.log.line(&format!("{}: {w}", self.label));
                        }
                        self.unwatched = why;
                        self.status_due = true;
                    }
                    Ev::Refresh => {
                        self.reload_held();
                        self.reload_members();
                    }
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
            let now = Instant::now();
            if now >= self.next_resync {
                self.next_resync = now + RESYNC_EVERY;
                let out = self.folder.compare(self.scanner.index_mut());
                self.send(out);
            }
            if now >= self.next_housekeeping {
                self.next_housekeeping = now + HOUSEKEEPING_EVERY;
                if let Err(e) = wormdrive_scan::root::check(&self.ctx.root, self.scanner.index()) {
                    self.scan_failed(&e);
                }
                self.reload_held();
                self.save_stats();
                self.git_housekeeping();
                self.retry_problems();
                self.grant_missing();
                self.compact();
                self.ctx.kept.lock().expect("kept stages").expire();
            }
            if now >= self.next_collisions {
                self.next_collisions = now + COLLISIONS_EVERY;
                self.check_collisions();
                self.pump_due = true;
            }
            if now >= self.next_trash {
                self.next_trash = now + TRASH_EVERY;
                self.expire_trash();
                self.start_compacting();
                self.next_release = now + Duration::from_secs(10);
            }
            if now >= self.next_release {
                self.next_release = now + TRASH_EVERY;
                release_memory();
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
            if self.scanned && !self.root_lost {
                self.git_tick();
                if std::mem::take(&mut self.pump_due) {
                    self.pump();
                }
                self.git_pump();
            }
            self.flush_progress(false);
            if self.scanned && !self.root_lost && self.status_due && now >= self.next_status {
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
        let (res, retry) = self.scanner.scan_batch(batch);
        let done = Instant::now();
        match res {
            Ok(r) => {
                // A repository's quiet window restarts on real changes (and files
                // still being written), not on events: the echo of our own writes
                // mustn't hold back the next batch from a peer.
                let changed = r.changes.iter().map(|c| c.path.as_str()).chain(r.deferred.iter().map(|p| p.as_str()));
                self.git_note(changed, batch.last_event);
                self.log_scan(batch, &r, done);
                // The startup scan sees everything as new; the guard is for bursts.
                if self.scanned {
                    self.run_guard(&r);
                }
                self.reconsider_ignored(batch);
                self.note_problems(&r, batch);
                if batch.subtrees.iter().any(RelPath::is_root) {
                    self.sweep(&r);
                }
                if self.scanned {
                    let held = |p: &str| self.held.iter().any(|h| !h.allowed && under(p, &h.path));
                    let sent: Vec<_> = r.changes.iter().rev().filter(|c| !held(&c.path)).take(RECENT).collect();
                    for c in sent.into_iter().rev() {
                        self.note_recent(&c.path, c.kind.label(), None);
                    }
                }
                self.publish(batch.burst);
            }
            Err(e) => {
                self.scan_failed(&e);
                let all = batch.paths.iter().map(|d| &d.path).chain(&batch.subtrees);
                self.problems.add(all.map(|p| (p.clone(), None)));
            }
        }
        if !self.scanned && !self.root_lost {
            self.scanned = true;
            // Local state is known: safe to apply remote changes now.
            let out = self.folder.resync(self.scanner.index_mut());
            self.send(out);
            self.next_release = Instant::now() + Duration::from_secs(3);
        }
        retry
    }

    /// Clean up temp files that a crash left. `worm restore` can be writing one right now.
    fn sweep(&mut self, r: &ScanReport) {
        let older = Duration::from_secs(if self.scanned { 24 * 3600 } else { 300 });
        let n = self.applier.sweep(r.walk.ignored.iter().map(|i| &i.rel), older);
        if n > 0 {
            self.log.line(&format!("{}: moved {n} temp file(s) left by a crash to trash", self.label));
            self.record_trash();
        }
    }

    /// Rules may have changed for what's in the batch (a rule file, what git tracks):
    /// records kept because their path was ignored may apply now.
    fn reconsider_ignored(&mut self, batch: &Batch) {
        let res = self.scanner.index_mut().write(|w| {
            let paths = batch.paths.iter().map(|d| &d.path);
            let mut n = 0;
            for p in paths.chain(&batch.subtrees) {
                n += w.pending_reconsider(p.as_str())?;
            }
            Ok(n)
        });
        if matches!(res, Ok(n) if n > 0) {
            self.git.plan_due = true;
        }
    }

    /// What a scan couldn't read: say so, and look again later.
    fn note_problems(&mut self, r: &ScanReport, batch: &Batch) {
        self.note_rescued(&r.walk.rescued);
        let retried = |p: &RelPath| batch.paths.iter().any(|d| d.path == *p);
        let failed = r.errors.iter().chain(&r.walk.failed).map(|(p, why)| (p.clone(), Some(why.clone())));
        let changing = r.deferred.iter().filter(|p| !retried(p)).map(|p| (p.clone(), None));
        for line in self.problems.add(failed.chain(changing).collect::<Vec<_>>().into_iter()) {
            self.log.line(&format!("{}: {line}", self.label));
        }
        for w in &r.warnings {
            self.log.line(&format!("{}: {}: {}", self.label, w.file.display(), w.message));
        }
        for p in &r.walk.non_utf8 {
            if self.problems.non_utf8.insert(p.clone()) {
                self.log.line(&format!("{}: not syncing {}: its name isn't valid UTF-8", self.label, p.display()));
            }
        }
    }

    /// Look again at paths that couldn't be scanned.
    fn retry_problems(&mut self) {
        let due = self.problems.due();
        if due.is_empty() {
            return;
        }
        match self.scanner.scan(&[], &due) {
            Ok(r) => {
                let failed = |p: &RelPath| r.errors.iter().chain(&r.walk.failed).any(|(f, _)| f.starts_with(p));
                for p in due.iter().filter(|p| !failed(p) && !r.deferred.contains(p)) {
                    self.problems.clear(p);
                }
                self.git_note(r.changes.iter().map(|c| c.path.as_str()), Instant::now());
                self.publish(false);
            }
            Err(e) => self.scan_failed(&e),
        }
        self.status_due = true;
    }

    /// Without its root (a disk was disconnected), the folder can't go on: its files
    /// aren't watched any more either. The daemon starts over, and waits for it.
    fn scan_failed(&mut self, e: &wormdrive_scan::Error) {
        if self.root_lost {
            return;
        }
        self.log.line(&format!("{}: scan failed: {e}", self.label));
        if matches!(e, wormdrive_scan::Error::Root(_)) {
            self.root_lost = true;
            self.status.state = FolderState::Error;
            self.status.error = Some(e.to_string());
            self.hub.set_folder(self.status.clone());
            self.hub.reload();
        }
    }

    /// Publish local changes (rows the scanner marked) and push them, with the
    /// content of small files inline.
    fn publish(&mut self, burst: bool) {
        let holding: Vec<String> = self.held.iter().filter(|h| !h.allowed).map(|h| h.path.clone()).collect();
        match self.folder.replica.author_local_except(self.scanner.index_mut(), burst, &holding) {
            Ok(p) => self.send_published(p),
            Err(e) => self.log.line(&format!("{}: publishing failed: {e}", self.label)),
        }
    }

    /// Push records we just published to peers: to trusted peers with the content
    /// of small files inline, to blind peers with all their content, sealed.
    fn send_published(&mut self, p: Published) {
        if p.envs.is_empty() {
            return;
        }
        let out = self.push(&p.envs);
        let peers: BTreeSet<DeviceId> = out.iter().map(|(p, _)| *p).filter(|p| !self.is_blind(p)).collect();
        let blind = self.blind_peers();
        if !blind.is_empty() {
            let ids: Vec<ChunkId> = p.records.iter().flat_map(|r| r.chunks.iter().map(|c| c.0)).collect();
            self.push_published(&ids, &blind);
        }
        if !peers.is_empty() {
            let inline = self.inline_content(&p.records);
            if !inline.is_empty() {
                for p in &peers {
                    self.net.send(p, self.folder.replica.folder(), FolderMsg::Inline(inline.clone()));
                }
            }
        }
        self.send(out);
        if self.verbose {
            self.log.line(&format!("{}: published {} record(s) to {} peer(s)", self.label, p.envs.len(), peers.len()));
        }
    }

    /// Messages that bring new entries to the peers.
    fn push(&mut self, envs: &[wormdrive_core::Envelope]) -> Vec<(DeviceId, FolderMsg)> {
        self.folder.push(self.scanner.index(), envs, None).unwrap_or_else(|e| {
            // They go out with the next resync.
            self.log.line(&format!("{}: reading the log failed: {e}", self.label));
            Vec::new()
        })
    }

    /// The content of small files among `records`, read back and checked against the
    /// record (the file may have changed again since it was scanned). A limited amount:
    /// for a lot of files, fetching is as fast.
    fn inline_content(&self, records: &[Record]) -> Vec<(ChunkId, Vec<u8>)> {
        let small = |r: &&Record| r.kind == FileKind::File && r.size > 0 && r.size <= INLINE_MAX && r.chunks.len() == 1;
        if records.iter().filter(small).map(|r| r.size).sum::<u64>() > INLINE_TOTAL {
            return Vec::new();
        }
        let mut out = Vec::new();
        for r in records.iter().filter(small) {
            let Ok(rel) = RelPath::new(&r.path) else { continue };
            let Ok(data) = std::fs::read(rel.to_path(&self.ctx.root)) else { continue };
            let (id, len) = r.chunks[0];
            if data.len() as u64 == r.size && data.len() == len as usize && self.ctx.key.id(&data) == id {
                out.push((id, data));
            }
        }
        out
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
                let out = self.folder.connected(self.scanner.index_mut(), peer);
                self.ctx.fetcher.set_peers(self.folder.peers().copied().collect());
                self.stuck.clear();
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
                    self.push_missing(&ids, peer);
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
                    Ok((out, new, stats)) => {
                        if !self.stuck.is_empty() {
                            let idx = self.scanner.index();
                            for r in new.iter().filter_map(|e| idx.log_record(e.replica, e.seq).ok()?) {
                                self.stuck.remove(&r.path);
                            }
                        }
                        if stats.new > 0 {
                            self.git.plan_due = true;
                        }
                        self.keys_changed(stats.new_keys.clone());
                        self.send(out);
                        if stats.new_log {
                            self.log.line(&format!(
                                "{}: this device's index is older than what it sent before (a restored snapshot?). \
                                 Starting a new log",
                                self.label
                            ));
                        }
                        if stats.again {
                            self.publish(false);
                        }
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
        let now = Instant::now();
        self.pumped = now;
        let mut tried: HashSet<String> =
            self.stuck.iter().filter(|(_, s)| s.at > now).map(|(p, _)| p.clone()).collect();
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
                    Err(e) => {
                        self.pump_due = true;
                        return self.log.line(&format!("{}: planning failed: {e}", self.label));
                    }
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
            Check::Collision(_) | Check::Away => return Some(Outcome::Unavailable { job }),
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
            Err(why) => {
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
        self.applier.sync_dirs();
        for o in &outcomes {
            match o {
                Outcome::Unavailable { job } => {
                    let s = self.stuck.entry(job.path.clone()).or_insert(Stuck { at: Instant::now(), wait: RETRY / 2 });
                    let alone = needs_content(job) && !self.ctx.fetcher.has_peers();
                    s.wait = if alone { RETRY_ALONE } else { (2 * s.wait).min(RETRY_MAX) };
                    s.at = Instant::now() + s.wait;
                }
                Outcome::Done { job, .. } | Outcome::Stale { job } => _ = self.stuck.remove(&job.path),
                _ => {}
            }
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
                Outcome::Unavailable { .. } => {}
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
        let out = self.push(&envs);
        self.send(out);
        // Parent directories created on the way are local changes.
        self.publish(false);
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

    // ---- housekeeping ----
}

fn needs_content(j: &Job) -> bool {
    (j.write && j.target.kind == FileKind::File) || j.copies.iter().any(|c| c.record.kind == FileKind::File)
}
