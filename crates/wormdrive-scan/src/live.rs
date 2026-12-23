//! Scanning settled batches from the watcher: only the dirty paths and subtrees,
//! and only the index rows in scope (no full index load on the hot path).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use wormdrive_chunk::ChunkKey;
use wormdrive_core::disk::Disk;
use wormdrive_core::{FileKind, RelPath};
use wormdrive_ignore::{IgnoreTree, Lookup};
use wormdrive_index::{FileRow, Index, LocalState};
use wormdrive_watch::{Batch, DirtyPath, Sink};

use crate::walk::{self, IgnoredEntry, Walk, entry_for};
use crate::{Error, ScanReport, Unstable, reconcile};

/// After this long, a file that keeps changing is committed as-is (marked racy, so
/// the next event or scan corrects it).
pub const ACCEPT_UNSTABLE_AFTER: Duration = Duration::from_secs(2);

pub struct LiveScanner {
    tree: Arc<IgnoreTree>,
    index: Index,
    key: ChunkKey,
}

impl LiveScanner {
    pub fn new(tree: Arc<IgnoreTree>, index: Index, key: ChunkKey) -> Self {
        LiveScanner { tree, index, key }
    }

    pub fn index(&self) -> &Index {
        &self.index
    }

    pub fn tree(&self) -> &Arc<IgnoreTree> {
        &self.tree
    }

    pub fn index_mut(&mut self) -> &mut Index {
        &mut self.index
    }

    /// [`LiveScanner::scan`] a batch of events. Also returns the paths to try again soon:
    /// those still changing.
    pub fn scan_batch(&mut self, batch: &Batch) -> (Result<ScanReport, Error>, Vec<DirtyPath>) {
        let paths: Vec<(RelPath, Instant)> = batch.paths.iter().map(|d| (d.path.clone(), d.first_event)).collect();
        let res = self.scan(&paths, &batch.subtrees);
        let deferred = |d: &&DirtyPath| res.as_ref().is_ok_and(|r| r.deferred.contains(&d.path));
        let retry = batch.paths.iter().filter(deferred).cloned().collect();
        (res, retry)
    }

    /// Scan `paths` (with the time each first changed) and rescan `subtrees`, then
    /// commit in one transaction. Files still changing and dirty for less than
    /// [`ACCEPT_UNSTABLE_AFTER`] come back in `report.deferred`.
    pub fn scan(&mut self, paths: &[(RelPath, Instant)], subtrees: &[RelPath]) -> Result<ScanReport, Error> {
        let start = Instant::now();
        let root = self.tree.engine().root().to_path_buf();
        let mut report = ScanReport::default();
        let mut subtrees: Vec<RelPath> = subtrees.to_vec();
        let mut prev: HashMap<String, FileRow> = HashMap::new();
        let mut entries = Vec::new();
        let mut walk = Walk::default();

        // Classify dirty paths. A directory that's new (or was a file), or a tracked
        // directory that's gone or something else now, needs its whole subtree looked at.
        let mut singles = Vec::new();
        let mut dir_known: HashMap<RelPath, bool> = HashMap::new();
        let mut disk = Disk::new(&root);
        for (p, _) in paths {
            let md = match disk.lstat(p) {
                Ok(md) => md,
                Err(e) => {
                    walk.failed.push((p.clone(), e.to_string()));
                    continue;
                }
            };
            let row = self.index.get_file(p.as_str())?;
            let tracked_dir = row.as_ref().is_some_and(is_tracked_dir);
            match &md {
                Some(m) if m.is_dir() && !tracked_dir => subtrees.push(p.clone()),
                Some(m) if tracked_dir && !m.is_dir() => subtrees.push(p.clone()),
                None if tracked_dir => subtrees.push(p.clone()),
                // A path in a directory the index doesn't know yet (its own event
                // hasn't settled): scan from the highest unknown ancestor, so a file
                // is never committed without its parent directories.
                Some(_) if let Some(a) = self.untracked_ancestor(p, &mut dir_known)? => subtrees.push(a),
                _ => singles.push((p.clone(), md, row)),
            }
        }
        subtrees.sort();
        let mut kept: Vec<RelPath> = Vec::new();
        for s in subtrees {
            // Ancestors come first, though not right before (`a`, `a-b`, `a/c`).
            if !std::iter::successors(Some(s.clone()), RelPath::parent).any(|a| kept.binary_search(&a).is_ok()) {
                kept.push(s);
            }
        }
        let subtrees = kept;
        report.first_scan = subtrees.iter().any(RelPath::is_root) && self.index.stats()?.files == 0;

        for s in &subtrees {
            for r in self.index.files_under(s.as_str())? {
                prev.insert(r.path.clone(), r);
            }
            if s.is_root() {
                let w = walk::walk(self.tree.engine());
                merge(&mut walk, &mut entries, w);
                continue;
            }
            let abs = s.to_path(&root);
            let md = match disk.lstat(s) {
                Ok(Some(md)) => md,
                Ok(None) => continue, // gone: rows become tombstones
                Err(e) => {
                    walk.failed.push((s.clone(), e.to_string()));
                    continue;
                }
            };
            if let Some(why) = self.tree.unreadable(s) {
                walk.failed.push((s.clone(), why));
                continue;
            }
            match self.tree.lookup(s, md.is_dir()) {
                // Rows become "newly ignored".
                Lookup::Ignored { at, decision } => {
                    walk.ignored.push(IgnoredEntry { rel: at, is_dir: md.is_dir(), decision })
                }
                Lookup::Tracked { ctx, rescued } => {
                    if rescued {
                        walk.rescued.push(s.clone());
                    }
                    match entry_for(s.clone(), abs, &md) {
                        Ok(Some(e)) => entries.push(e),
                        Ok(None) => {}
                        Err(e) => walk.failed.push((s.clone(), e.to_string())),
                    }
                    if let Some(ctx) = ctx.filter(|_| md.is_dir()) {
                        let w = walk::walk_entered(self.tree.engine(), ctx, s.clone());
                        merge(&mut walk, &mut entries, w);
                    }
                }
            }
        }
        for (p, md, row) in singles {
            if subtrees.iter().any(|s| p.starts_with(s)) {
                continue;
            }
            if let Some(r) = row {
                prev.insert(r.path.clone(), r);
            }
            let Some(md) = md else { continue }; // missing: becomes a tombstone if tracked
            if let Some(why) = self.tree.unreadable(&p) {
                walk.failed.push((p, why));
                continue;
            }
            match self.tree.lookup(&p, md.is_dir()) {
                Lookup::Ignored { at, decision } => {
                    walk.ignored.push(IgnoredEntry { rel: at, is_dir: md.is_dir(), decision })
                }
                Lookup::Tracked { rescued, .. } => {
                    if rescued {
                        walk.rescued.push(p.clone());
                    }
                    match entry_for(p.clone(), p.to_path(&root), &md) {
                        Ok(Some(e)) => entries.push(e),
                        Ok(None) => {}
                        Err(e) => walk.failed.push((p.clone(), e.to_string())),
                    }
                }
            }
        }
        report.walk = walk;
        report.timings.walk = start.elapsed();
        report.warnings = self.tree.engine().take_warnings();

        let now = Instant::now();
        let first_seen: HashMap<&RelPath, Instant> = paths.iter().map(|(p, t)| (p, *t)).collect();
        let defer = |p: &RelPath| first_seen.get(p).is_some_and(|t| now.duration_since(*t) < ACCEPT_UNSTABLE_AFTER);
        reconcile(&root, &self.key, &mut self.index, &entries, prev, Unstable::Defer(&defer), &mut report)?;
        report.walk.entries = entries;
        report.timings.total = start.elapsed();
        Ok(report)
    }
}

impl LiveScanner {
    /// The highest ancestor of `p` (below the root) that isn't a tracked directory.
    fn untracked_ancestor(&self, p: &RelPath, known: &mut HashMap<RelPath, bool>) -> Result<Option<RelPath>, Error> {
        let mut highest = None;
        let mut cur = p.parent();
        while let Some(dir) = cur.filter(|d| !d.is_root()) {
            let tracked = match known.get(&dir) {
                Some(t) => *t,
                None => {
                    let t = self.index.get_file(dir.as_str())?.as_ref().is_some_and(is_tracked_dir);
                    known.insert(dir.clone(), t);
                    t
                }
            };
            if tracked {
                break; // its ancestors were tracked when it was
            }
            cur = dir.parent();
            highest = Some(dir);
        }
        Ok(highest)
    }
}

fn is_tracked_dir(r: &FileRow) -> bool {
    r.kind == FileKind::Dir && r.local_state != LocalState::Ignored
}

fn merge(into: &mut Walk, entries: &mut Vec<walk::Entry>, w: Walk) {
    entries.extend(w.entries);
    into.ignored.extend(w.ignored);
    into.rescued.extend(w.rescued);
    into.non_utf8.extend(w.non_utf8);
    into.failed.extend(w.failed);
}

/// Called after each committed batch, with the time the commit finished.
pub type CommitHook = Box<dyn FnMut(&Batch, &Result<ScanReport, Error>, Instant) + Send>;

/// Adapts a [`LiveScanner`] to the watcher's [`Sink`].
pub struct LiveSink {
    scanner: LiveScanner,
    hook: CommitHook,
    on_error: Box<dyn FnMut(&str) + Send>,
}

impl LiveSink {
    pub fn new(scanner: LiveScanner, hook: CommitHook) -> Self {
        LiveSink { scanner, hook, on_error: Box::new(|m| wormdrive_core::report(&format!("wormdrive: {m}"))) }
    }

    pub fn on_error(mut self, f: impl FnMut(&str) + Send + 'static) -> Self {
        self.on_error = Box::new(f);
        self
    }
}

impl Sink for LiveSink {
    fn process(&mut self, batch: &Batch) -> Vec<DirtyPath> {
        let (res, retry) = self.scanner.scan_batch(batch);
        let done = Instant::now();
        (self.hook)(batch, &res, done);
        retry
    }

    fn error(&mut self, message: &str) {
        (self.on_error)(message)
    }
}
