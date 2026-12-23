//! The watch pipeline (docs/internals/change-detection.md, "Pipeline"):
//!
//! ```text
//! OS events ─▶ normalize ─▶ ignore filter ─▶ dirty set ─▶ settle ─▶ Sink (scan + commit)
//! ```
//!
//! One thread owns the settle state and calls the [`Sink`] for each settled batch.
//! The first batch is always a full scan (startup), and a safety-net full scan runs
//! periodically.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use wormdrive_core::RelPath;
use wormdrive_ignore::{IgnoreTree, RuleImpact, conditional_children, rule_impact};

use crate::backend;
use crate::event::{Msg, RawKind};
use crate::settle::{Batch, DirtyPath, Hint, SettleConfig, Settler};

/// Scans and commits settled batches.
pub trait Sink: Send + 'static {
    /// Scan and commit `batch`. Return the paths that were still changing, to retry.
    fn process(&mut self, batch: &Batch) -> Vec<DirtyPath>;

    /// A backend problem.
    fn error(&mut self, message: &str) {
        wormdrive_core::report(&format!("wormdrive: {message}"));
    }

    /// Why some directories aren't watched (e.g. the inotify limit), or that all are again.
    fn unwatched(&mut self, why: Option<String>) {
        if let Some(w) = why {
            self.error(&w);
        }
    }
}

#[derive(Debug, Clone)]
pub struct WatchConfig {
    pub settle: SettleConfig,
    /// FSEvents stream latency (macOS).
    pub fsevent_latency: Duration,
    /// Scan the whole folder first.
    pub startup_scan: bool,
    /// Periodic safety-net scan.
    pub safety_scan: Option<Duration>,
    /// How often to try again to watch directories that couldn't be (Linux).
    pub rewatch: Duration,
}

impl Default for WatchConfig {
    fn default() -> Self {
        WatchConfig {
            settle: SettleConfig::default(),
            fsevent_latency: Duration::from_millis(5),
            startup_scan: true,
            safety_scan: Some(Duration::from_secs(60 * 60)),
            rewatch: Duration::from_secs(60),
        }
    }
}

/// A running watcher. Stops when dropped.
pub struct Watcher {
    tx: Sender<Msg>,
    thread: Option<JoinHandle<()>>,
    _backend: backend::Guard,
}

impl Watcher {
    /// Start watching `tree`'s root. Events are captured from the moment this returns.
    pub fn start<S: Sink>(tree: Arc<IgnoreTree>, sink: S, cfg: WatchConfig) -> io::Result<Watcher> {
        let root = tree.engine().root().to_path_buf();
        let (tx, rx) = mpsc::channel();
        let guard = backend::start(&root, tree.clone(), tx.clone(), &cfg)?;
        let mut pipeline = Pipeline { root, tree, settler: Settler::new(cfg.settle.clone()), sink };
        let thread =
            std::thread::Builder::new().name("wormdrive-watch".into()).spawn(move || pipeline.run(rx, &cfg))?;
        Ok(Watcher { tx, thread: Some(thread), _backend: guard })
    }

    /// Stop and wait for the pipeline thread (finishing the batch in progress).
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        let _ = self.tx.send(Msg::Stop);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct Pipeline<S> {
    root: PathBuf,
    tree: Arc<IgnoreTree>,
    settler: Settler,
    sink: S,
}

/// Retry delay for a path that was still changing: 10, 20, 40 … 320 ms.
fn retry_delay(retries: u32) -> Duration {
    Duration::from_millis(10u64 << retries.min(5))
}

/// Was any dirty path, or the directory holding one, modified within `window`?
/// Creating, deleting or renaming a file updates its directory's mtime, so this
/// catches writes whose events haven't arrived yet. With `dirs_only`, only dirty
/// paths that are directories, and subtrees, are checked.
fn written_within(root: &Path, batch: &Batch, window: Duration, dirs_only: bool) -> bool {
    use std::collections::HashSet;
    let Some(cutoff) = SystemTime::now().checked_sub(window) else { return false };
    let fresh = |rel: &RelPath, want_dir: bool| {
        std::fs::symlink_metadata(rel.to_path(root))
            .is_ok_and(|m| (!want_dir || m.is_dir()) && m.modified().is_ok_and(|t| t > cutoff))
    };
    if batch.subtrees.iter().any(|s| fresh(s, false)) {
        return true;
    }
    if dirs_only {
        return batch.paths.iter().take(10_000).any(|d| fresh(&d.path, true));
    }
    let mut seen = HashSet::new();
    let candidates = batch.paths.iter().flat_map(|d| [Some(d.path.clone()), d.path.parent()]).flatten().take(10_000);
    for rel in candidates {
        if seen.insert(rel.clone()) && fresh(&rel, false) {
            return true;
        }
    }
    false
}

impl<S: Sink> Pipeline<S> {
    fn run(&mut self, rx: mpsc::Receiver<Msg>, cfg: &WatchConfig) {
        if cfg.startup_scan {
            self.settler.push_subtree(RelPath::root(), Instant::now());
        }
        let mut next_safety = cfg.safety_scan.map(|d| Instant::now() + d);
        loop {
            let now = Instant::now();
            let deadline = [self.settler.next_deadline(), next_safety].into_iter().flatten().min();
            let first = match deadline {
                Some(d) => rx.recv_timeout(d.saturating_duration_since(now)),
                None => rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
            };
            match first {
                Ok(msg) => {
                    if !self.handle(msg) {
                        return;
                    }
                    // Fold in everything already queued before deciding what's ready.
                    while let Ok(msg) = rx.try_recv() {
                        if !self.handle(msg) {
                            return;
                        }
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            let now = Instant::now();
            if let (Some(at), Some(every)) = (next_safety, cfg.safety_scan)
                && at <= now
            {
                self.settler.push_subtree(RelPath::root(), now);
                next_safety = Some(now + every);
            }
            while let Some(batch) = self.settler.poll(Instant::now()) {
                // Events lag behind writes under load. Before committing a burst,
                // check the disk: if anything in it was written moments ago, the
                // burst isn't over, whatever the event stream says.
                // Bursts check every path and its directory. Other batches check only
                // directories (a new directory whose files are still being written):
                // an atomic save touches its parent's mtime and mustn't be delayed.
                let age = batch.ready_at.saturating_duration_since(batch.first_event);
                let dirs_only = !(batch.busy || batch.burst);
                if age < self.settler.config().batch_max_age
                    && written_within(&self.root, &batch, self.settler.config().busy_quiet, dirs_only)
                {
                    self.settler.hold(batch, Instant::now());
                    continue;
                }
                for d in self.sink.process(&batch) {
                    let delay = retry_delay(d.retries);
                    self.settler.retry(d, Instant::now(), delay);
                }
            }
        }
    }

    /// Returns false to stop.
    fn handle(&mut self, msg: Msg) -> bool {
        match msg {
            Msg::Stop => return false,
            Msg::Error(e) => self.sink.error(&e),
            Msg::Unwatched(why) => self.sink.unwatched(why),
            Msg::Rescan { path, at, .. } => {
                let rel = path.and_then(|p| self.rel(&p)).unwrap_or_default();
                self.tree.invalidate_subtree(&rel);
                self.settler.push_subtree(rel, at);
            }
            Msg::Event { path, kind, at } => self.on_event(&path, kind, at),
        }
        true
    }

    fn rel(&self, abs: &Path) -> Option<RelPath> {
        RelPath::from_path(abs.strip_prefix(&self.root).ok()?).ok()
    }

    fn on_event(&mut self, abs: &Path, kind: RawKind, at: Instant) {
        // Normalize: folder-relative, NFC. Non-UTF-8 names aren't synced in v1.
        let Some(rel) = self.rel(abs) else { return };
        if rel.is_root() {
            return;
        }

        // Rule changes re-evaluate the subtree they govern (docs/internals/ignore-engine.md).
        // Not in an ignored directory: a package manager writes thousands of them there.
        let ignored = |d: &RelPath| self.tree.dir(d).is_ignored();
        match rule_impact(&rel) {
            Some(RuleImpact::Subtree(d) | RuleImpact::Children(d)) if ignored(&d) => {}
            Some(RuleImpact::Subtree(d)) => {
                self.tree.invalidate_subtree(&d);
                self.settler.push_subtree(d, at);
            }
            Some(RuleImpact::Children(d)) if kind != RawKind::Modified && kind != RawKind::Closed => {
                for c in conditional_children(&self.root, &d) {
                    self.tree.invalidate_subtree(&c);
                    self.settler.push_subtree(c, at);
                }
            }
            Some(RuleImpact::Index) => {
                for p in self.tree.index_changed(&rel) {
                    self.settler.push_written(p, Hint::Changed, at, None);
                }
            }
            _ => {}
        }

        // Ignore filter. Events inside ignored directories are dropped without
        // touching the disk; the leaf needs an lstat to know if it's a directory.
        let parent = rel.parent().unwrap_or_default();
        if self.tree.dir(&parent).is_ignored() {
            return;
        }
        let md = std::fs::symlink_metadata(abs).ok();
        let is_dir = md.as_ref().is_some_and(|m| m.is_dir());
        if self.tree.lookup(&rel, is_dir).is_ignored() {
            return;
        }

        // A rename onto a path, or a close after writing, means the file is complete.
        let complete = matches!(kind, RawKind::Renamed | RawKind::Closed) && md.as_ref().is_some_and(|m| m.is_file());
        // When the file was last written, mapped onto the monotonic clock.
        let written = md.filter(|m| m.is_file()).and_then(|m| m.modified().ok()).map(|mtime| {
            let ago = SystemTime::now().duration_since(mtime).unwrap_or_default();
            Instant::now().checked_sub(ago).unwrap_or(at)
        });
        self.settler.push_written(rel, if complete { Hint::Complete } else { Hint::Changed }, at, written);
    }
}
