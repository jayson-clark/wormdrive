//! One synced folder: a thread that owns its index and runs the scanner, the sync
//! engine and the applier, fed by the watcher, the network and staging tasks.
//!
//! ```text
//!  watcher ──Batch──▶ ┌──────────────── folder thread ────────────────┐
//!                     │ scan → author records → push to peers         │
//!  net ──NetEvent───▶ │ receive → fold → plan jobs ─┐                 │
//!                     │                             ▼                 │
//!  staging ─Staged──▶ │ install (trash + rename) → commit → publish   │
//!   (tokio tasks:     └──────────────────────────────┬────────────────┘
//!    local chunks,                                   │ chunk fetches, temp files
//!    peer fetches) ◀─────────────────────────────────┘
//! ```

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use wormdrive_chunk::{ChunkId, ChunkKey};
use wormdrive_core::wire::{ChunkResp, FolderMsg};
use wormdrive_core::{DeviceId, FileKind, FolderId, Record, ShortId, now_ns};
use wormdrive_index::Index;
use wormdrive_net::{Net, NetEvent};
use wormdrive_scan::{ChangeKind, LiveScanner, ScanReport};
use wormdrive_sync::apply::{Applier, Check, Staged, read_chunk};
use wormdrive_sync::{Folder, Job, Outcome, Written};
use wormdrive_watch::{Batch, DirtyPath, Sink};

use crate::log::{Log, bytes, ms};

/// Jobs staging at once.
const MAX_INFLIGHT: usize = 128;
/// Chunk ids per fetch request.
const FETCH_BATCH: usize = 64;
/// Retry delay for jobs whose content no peer had.
const RETRY: Duration = Duration::from_secs(2);
/// Frontier consistency check.
const RESYNC_EVERY: Duration = Duration::from_secs(300);

pub enum Ev {
    Batch { batch: Batch, reply: SyncSender<Vec<DirtyPath>> },
    Net(NetEvent),
    Staged { id: u64, result: Result<(HashMap<String, Staged>, Vec<Written>), StageFail> },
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

/// What staging tasks need, shared across them.
pub struct StageCtx {
    pub root: PathBuf,
    pub folder: FolderId,
    pub key: ChunkKey,
    /// Read-only connection for finding local chunks (dedup) off the folder thread.
    pub ro: Arc<Mutex<Index>>,
    pub applier: Arc<Applier>,
    pub net: Net,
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
    inflight: HashMap<u64, Job>,
    busy: HashSet<String>,
    next_job: u64,
    retry_at: Option<Instant>,
    next_resync: Instant,
    peer_names: HashMap<DeviceId, String>,
    /// Applies since the last progress line (bulk sync).
    progress: Progress,
    scanned: bool,
}

#[derive(Default)]
struct Progress {
    files: u64,
    bytes: u64,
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
        verbose: bool,
    ) -> Self {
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
            verbose,
            inflight: HashMap::new(),
            busy: HashSet::new(),
            next_job: 0,
            retry_at: None,
            next_resync: Instant::now() + RESYNC_EVERY,
            peer_names: HashMap::new(),
            progress: Progress::default(),
            scanned: false,
        }
    }

    pub fn run(mut self, rx: Receiver<Ev>) {
        loop {
            let wait =
                self.retry_at.map(|t| t.saturating_duration_since(Instant::now())).unwrap_or(Duration::from_secs(1));
            let first = match rx.recv_timeout(wait.min(Duration::from_secs(1))) {
                Ok(ev) => Some(ev),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => return,
            };
            let mut evs: Vec<Ev> = first.into_iter().collect();
            while evs.len() < 4096
                && let Ok(ev) = rx.try_recv()
            {
                evs.push(ev);
            }
            let mut outcomes = Vec::new();
            for ev in evs {
                match ev {
                    Ev::Stop => return,
                    Ev::Batch { batch, reply } => {
                        let retry = self.on_batch(&batch);
                        let _ = reply.send(retry);
                    }
                    Ev::Net(e) => self.on_net(e),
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
            if Instant::now() >= self.next_resync {
                self.next_resync = Instant::now() + RESYNC_EVERY;
                let out = self.folder.resync();
                self.send(out);
            }
            if self.scanned && self.retry_at.is_none() {
                self.pump();
            }
            self.flush_progress(false);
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
                self.log_scan(batch, &r, done);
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

    /// Publish local changes (rows the scanner marked) and push them.
    fn publish(&mut self, burst: bool) {
        let envs = match self.folder.replica.author_local(self.scanner.index_mut(), burst) {
            Ok(e) => e,
            Err(e) => return self.log.line(&format!("{}: publishing failed: {e}", self.label)),
        };
        if envs.is_empty() {
            return;
        }
        let out = self.folder.push(&envs, None);
        let peers = out.iter().map(|(p, _)| *p).collect::<HashSet<_>>().len();
        self.send(out);
        if self.verbose {
            self.log.line(&format!("{}: published {} record(s) to {peers} peer(s)", self.label, envs.len()));
        }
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
            NetEvent::Connected { peer, name, folders, devices } => {
                if !folders.contains(&self.folder.replica.folder()) {
                    return;
                }
                for (id, n) in &devices {
                    let _ = self.folder.replica.set_name(self.scanner.index_mut(), id, n);
                }
                self.peer_names.insert(peer, name.clone());
                let path = self.net.peer_stats(&peer).map(|s| s.path).unwrap_or_default();
                self.log.line(&format!("{}: connected to {name} ({})", self.label, path));
                let out = self.folder.connected(peer);
                self.send(out);
            }
            NetEvent::Disconnected { peer, reason } => {
                if self.folder.is_connected(&peer) {
                    let name = self.peer_names.get(&peer).cloned().unwrap_or_else(|| peer.fmt_short());
                    self.log.line(&format!("{}: disconnected from {name}: {reason}", self.label));
                }
                self.folder.disconnected(&peer);
            }
            NetEvent::Folder { peer, msg, .. } => {
                let idx = self.scanner.index_mut();
                match self.folder.on_msg(idx, peer, msg) {
                    Ok((out, new, stats)) => {
                        self.send(out);
                        if self.verbose && (stats.new > 0 || stats.invalid > 0) {
                            self.log.line(&format!(
                                "{}: received {} new record(s){}",
                                self.label,
                                stats.new,
                                if stats.invalid > 0 { format!(", {} invalid", stats.invalid) } else { String::new() }
                            ));
                        }
                        let _ = new;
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
            let jobs = {
                let idx = self.scanner.index_mut();
                match self.folder.replica.plan(idx, &skip, room.min(256)) {
                    Ok(j) => j,
                    Err(e) => return self.log.line(&format!("{}: planning failed: {e}", self.label)),
                }
            };
            if jobs.is_empty() {
                return;
            }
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
            Check::Collision(p) => {
                self.log.line(&format!(
                    "{}: not writing {p}: a name differing only in case is already there; rename one of them",
                    self.label
                ));
                return Some(Outcome::Ignored { job });
            }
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
            return Some(self.applier.install(self.scanner.index(), job, HashMap::new(), Vec::new()));
        }
        self.next_job += 1;
        let id = self.next_job;
        self.busy.insert(job.path.clone());
        for c in &job.copies {
            self.busy.insert(c.record.path.clone());
        }
        let peers: Vec<DeviceId> = self.folder.peers().copied().collect();
        let origin = job.from.and_then(|(o, _)| self.folder.replica.device_of(o));
        let peers = order_peers(peers, origin);
        self.inflight.insert(id, job);
        let ctx = self.ctx.clone();
        let tx = self.tx.clone();
        self.rt.spawn(async move {
            let result = stage_files(&ctx, files, &peers).await;
            let _ = tx.send(Ev::Staged { id, result });
        });
        None
    }

    fn on_staged(
        &mut self,
        id: u64,
        result: Result<(HashMap<String, Staged>, Vec<Written>), StageFail>,
    ) -> Option<Outcome> {
        let job = self.inflight.remove(&id)?;
        self.busy.remove(&job.path);
        for c in &job.copies {
            self.busy.remove(&c.record.path);
        }
        Some(match result {
            Ok((staged, created)) => {
                let o = self.applier.install(self.scanner.index(), job, staged, created);
                if let Outcome::Stale { job } = &o {
                    let mut paths = vec![job.path.clone()];
                    paths.extend(job.copies.iter().map(|c| c.record.path.clone()));
                    self.rescan(&paths);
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
        let ps: Vec<_> = paths.iter().filter_map(|p| wormdrive_core::RelPath::new(p).ok()).map(|p| (p, now)).collect();
        if let Err(e) = self.scanner.scan(&ps, &[]) {
            self.log.line(&format!("{}: rescan failed: {e}", self.label));
        }
        self.publish(false);
    }

    fn commit(&mut self, outcomes: Vec<Outcome>) {
        let now = now_ns();
        let mut lines = Vec::new();
        let mut unavailable = false;
        for o in &outcomes {
            match o {
                Outcome::Done { job, .. } => {
                    if job.write || !job.copies.is_empty() {
                        lines.push(self.describe_apply(job, now));
                        self.progress.files += 1;
                        self.progress.bytes += job.target.size;
                        self.progress.since.get_or_insert_with(Instant::now);
                    }
                }
                Outcome::Unavailable { .. } => unavailable = true,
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
                "{}: ← applied {} changes ({}) in {}{}",
                self.label,
                self.progress.files,
                bytes(self.progress.bytes),
                ms(since.elapsed()),
                if pending > 0 { format!(", {pending} pending") } else { String::new() }
            ));
        }
        self.progress = Progress::default();
    }

    fn describe_apply(&self, job: &Job, now: i64) -> String {
        let origin: Option<ShortId> = job.from.map(|(o, _)| o);
        let from = origin.map(|o| self.folder.replica.name_of(o)).unwrap_or_else(|| "conflict".into());
        let what = match job.target.kind {
            FileKind::Tombstone => "deleted",
            FileKind::Dir => "dir",
            FileKind::Symlink => "symlink",
            FileKind::File if job.base.is_absent() => "added",
            FileKind::File => "modified",
        };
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

/// Ask the record's origin first, then everyone else.
fn order_peers(mut peers: Vec<DeviceId>, origin: Option<DeviceId>) -> Vec<DeviceId> {
    if let Some(o) = origin {
        peers.sort_by_key(|p| *p != o);
    }
    peers
}

/// Assemble each file into a temp file: chunks found locally first (dedup), the
/// rest from peers.
async fn stage_files(
    ctx: &Arc<StageCtx>,
    files: Vec<Record>,
    peers: &[DeviceId],
) -> Result<(HashMap<String, Staged>, Vec<Written>), StageFail> {
    let mut staged = HashMap::new();
    let mut created = Vec::new();
    for r in files {
        let (s, c) = stage_one(ctx, r.clone(), peers).await?;
        created.extend(c);
        staged.insert(r.path.clone(), s);
    }
    Ok((staged, created))
}

async fn stage_one(ctx: &Arc<StageCtx>, r: Record, peers: &[DeviceId]) -> Result<(Staged, Vec<Written>), StageFail> {
    // Local part: create the temp file and fill in chunks we already have.
    let c2 = ctx.clone();
    let r2 = r.clone();
    let (staging, created, missing) = tokio::task::spawn_blocking(move || {
        let mut created = Vec::new();
        let mut st = c2.applier.stage(&r2, &mut created).map_err(|e| StageFail::Io(e.to_string()))?;
        let mut missing: Vec<(u64, ChunkId, u32)> = Vec::new();
        let mut off = 0u64;
        let ro = c2.ro.lock().expect("ro index");
        for (id, len) in &r2.chunks {
            match read_chunk(&c2.root, &ro, &c2.key, id) {
                Some(b) if b.len() == *len as usize => {
                    st.write_at(off, &b).map_err(|e| StageFail::Io(e.to_string()))?
                }
                _ => missing.push((off, *id, *len)),
            }
            off += *len as u64;
        }
        Ok::<_, StageFail>((st, created, missing))
    })
    .await
    .map_err(|e| StageFail::Io(e.to_string()))??;

    // Network part.
    let mut st = staging;
    let mut missing = missing;
    for peer in peers {
        if missing.is_empty() {
            break;
        }
        let mut still = Vec::new();
        for batch in missing.chunks(FETCH_BATCH) {
            let ids: Vec<ChunkId> = batch.iter().map(|(_, id, _)| *id).collect();
            let resp = match ctx.net.get_chunks(peer, ctx.folder, ids).await {
                Ok(r) => r,
                Err(_) => {
                    still.extend_from_slice(batch);
                    continue;
                }
            };
            for ((off, id, len), resp) in batch.iter().zip(resp) {
                match resp {
                    ChunkResp::Data { id: got, bytes }
                        if got == *id && bytes.len() == *len as usize && ctx.key.id(&bytes) == *id =>
                    {
                        if let Err(e) = st.write_at(*off, &bytes) {
                            return Err(StageFail::Io(e.to_string()));
                        }
                    }
                    _ => still.push((*off, *id, *len)),
                }
            }
        }
        missing = still;
    }
    if !missing.is_empty() {
        return Err(StageFail::Unavailable(format!("{} chunk(s) not found on any connected peer", missing.len())));
    }
    let staged = tokio::task::spawn_blocking(move || st.finish(&r))
        .await
        .map_err(|e| StageFail::Io(e.to_string()))?
        .map_err(|e| StageFail::Unavailable(e.to_string()))?;
    Ok((staged, created))
}
