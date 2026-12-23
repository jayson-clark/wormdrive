//! Scanning: compare what's on disk against the index by stat, hash + chunk what
//! changed, and commit everything in one transaction
//! (docs/internals/change-detection.md, "Scanning a dirty path").
//!
//! - [`Scanner`] scans a whole folder (startup, CLI).
//! - [`LiveScanner`] scans the dirty paths and subtrees of one settled batch from
//!   the watcher, touching only the index rows in scope.

pub mod live;
pub mod root;
pub mod walk;

use std::collections::{HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rayon::prelude::*;
use wormdrive_chunk::{ChunkKey, ChunkRef, FileDigest};
use wormdrive_core::disk::{self, Disk};
use wormdrive_core::{FileKind, RelPath};
use wormdrive_ignore::{IgnoreEngine, Warning};
use wormdrive_index::{FileRow, Index, LocalState};

pub use live::{LiveScanner, LiveSink};
pub use walk::{Entry, IgnoredEntry, Stat, Walk, disk_usage, walk};

/// Could a file changed at `s` change again without its stat showing it, after it was
/// hashed at `now`? Only within the resolution of the filesystem's timestamps: a few
/// milliseconds (Linux takes them from the timer tick), or up to 2 s where they're whole
/// seconds.
fn is_racy(s: &Stat, now: i64) -> bool {
    let coarse = s.ctime_ns % 1_000_000_000 == 0;
    let window = if coarse { 2_000_000_000 } else { 20_000_000 };
    now.saturating_sub(s.ctime_ns) < window
}

/// Backoff between re-hashes of a file that changed while we hashed it (full scans).
const UNSTABLE_BACKOFF: &[Duration] =
    &[Duration::from_millis(10), Duration::from_millis(50), Duration::from_millis(200), Duration::from_millis(500)];

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Index(#[from] wormdrive_index::Error),
    /// The folder's root isn't there, or isn't the directory it was ([`root`]). Nothing
    /// was committed.
    #[error("{0}")]
    Root(String),
}

#[derive(Debug, Default, Clone)]
pub struct Timings {
    pub load_index: Duration,
    pub walk: Duration,
    pub hash: Duration,
    pub commit: Duration,
    pub total: Duration,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Counts {
    /// Tracked entries found on disk (within the scanned scope).
    pub files: u64,
    pub dirs: u64,
    pub symlinks: u64,
    pub bytes: u64,
    /// Ignored entries at the point they were pruned (an ignored dir counts once).
    pub ignored: u64,
    /// New tracked paths (including previously ignored ones).
    pub added: u64,
    /// Content (or symlink target, or exec bit) changed.
    pub modified: u64,
    /// Stat changed but content didn't (touch, copy-in-place).
    pub meta_only: u64,
    /// Removed from disk: recorded as tombstones.
    pub deleted: u64,
    /// Still on disk but now ignored: tracking stopped, no deletion recorded.
    pub newly_ignored: u64,
    pub unchanged: u64,
    pub hashed_files: u64,
    pub hashed_bytes: u64,
    /// Files that kept changing while being hashed; committed as racy.
    pub unstable: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    Added,
    Modified,
    MetaOnly,
    Deleted,
    NewlyIgnored,
}

impl ChangeKind {
    /// For logs and listings.
    pub fn label(self) -> &'static str {
        match self {
            ChangeKind::Added => "added",
            ChangeKind::Modified => "modified",
            ChangeKind::MetaOnly => "metadata",
            ChangeKind::Deleted => "deleted",
            ChangeKind::NewlyIgnored => "now ignored",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub path: String,
    pub kind: ChangeKind,
}

#[derive(Debug, Default)]
pub struct ScanReport {
    pub counts: Counts,
    pub timings: Timings,
    pub first_scan: bool,
    pub walk: Walk,
    /// Every committed change.
    pub changes: Vec<Change>,
    /// Still changing; not committed (live scans only). Retry later.
    pub deferred: Vec<RelPath>,
    /// Errors hashing files (left untouched in the index).
    pub errors: Vec<(RelPath, String)>,
    pub warnings: Vec<Warning>,
}

/// What to do with a file that changes while it's being hashed.
#[derive(Clone, Copy)]
pub(crate) enum Unstable<'a> {
    /// Re-hash with backoff (sleeping) until it settles or we give up.
    Wait,
    /// Hash once; if unstable and `defer(path)` says so, report it instead of committing.
    Defer(&'a dyn Fn(&RelPath) -> bool),
}

/// Full-folder scanner.
pub struct Scanner<'a> {
    engine: &'a IgnoreEngine,
    key: ChunkKey,
}

impl<'a> Scanner<'a> {
    pub fn new(engine: &'a IgnoreEngine, key: ChunkKey) -> Self {
        Scanner { engine, key }
    }

    pub fn root(&self) -> &Path {
        self.engine.root()
    }

    /// Scan the whole folder and bring the index up to date.
    pub fn scan(&self, index: &mut Index) -> Result<ScanReport, Error> {
        let start = Instant::now();
        let mut report = ScanReport::default();

        let t = Instant::now();
        let prev = index.load_files()?;
        report.first_scan = prev.is_empty();
        report.timings.load_index = t.elapsed();

        let t = Instant::now();
        report.walk = walk::walk(self.engine);
        report.timings.walk = t.elapsed();
        report.warnings = self.engine.take_warnings();

        let entries = std::mem::take(&mut report.walk.entries);
        reconcile(self.root(), &self.key, index, &entries, prev, Unstable::Wait, &mut report)?;
        report.walk.entries = entries;
        report.timings.total = start.elapsed();
        Ok(report)
    }
}

enum Hashed {
    Ok { digest: FileDigest, stat: Stat, stable: bool },
    Vanished,
    Err(String),
}

/// Compare `entries` (what's on disk, already ignore-filtered) with `prev` (the index
/// rows in scope), hash what changed, and commit. Rows in `prev` with no entry are
/// deleted or newly ignored, except below paths `report.walk` failed to read.
pub(crate) fn reconcile(
    root: &Path,
    key: &ChunkKey,
    index: &mut Index,
    entries: &[Entry],
    mut prev: HashMap<String, FileRow>,
    unstable: Unstable<'_>,
    report: &mut ScanReport,
) -> Result<(), Error> {
    let scan_ns = now_ns();
    let c = &mut report.counts;
    let changes = &mut report.changes;
    c.ignored += report.walk.ignored.len() as u64;

    // Compare by stat; collect what needs hashing.
    let mut writes: Vec<(FileRow, Option<Vec<ChunkRef>>)> = Vec::new();
    let mut to_hash: Vec<(&Entry, Option<FileRow>)> = Vec::new();
    for e in entries {
        let p = prev.remove(e.rel.as_str());
        let tracked = p.as_ref().filter(|p| is_tracked(p));
        match e.kind {
            FileKind::Dir => c.dirs += 1,
            FileKind::Symlink => c.symlinks += 1,
            FileKind::File => {
                c.files += 1;
                c.bytes += e.stat.size;
            }
            FileKind::Tombstone => unreachable!("entries come from disk"),
        }
        if e.kind == FileKind::File {
            match tracked {
                Some(p) if p.kind == FileKind::File && !p.racy && p.mode == e.stat.mode && same_stat(p, &e.stat) => {
                    c.unchanged += 1;
                }
                _ => to_hash.push((e, p)),
            }
            continue;
        }
        let same = tracked.is_some_and(|p| {
            p.kind == e.kind && exec_bit(p.mode) == exec_bit(e.stat.mode) && p.symlink_target == e.symlink_target
        });
        if same {
            c.unchanged += 1;
            continue;
        }
        let kind = if tracked.is_some() { ChangeKind::Modified } else { ChangeKind::Added };
        count(c, kind);
        changes.push(Change { path: e.rel.as_str().to_string(), kind });
        let clear_chunks = tracked.is_some_and(|p| p.kind == FileKind::File);
        writes.push((row(e, None, LocalState::LocalNewer, false), clear_chunks.then(Vec::new)));
    }

    // Hash with a stability check around each file: several files at once, then the ones
    // so big that the rest would wait for them, one after another on all threads.
    let t = Instant::now();
    let wait = matches!(unstable, Unstable::Wait);
    let total: u64 = to_hash.iter().map(|(e, _)| e.stat.size).sum();
    let limit = wormdrive_chunk::PARALLEL_MIN.max(total / rayon::current_num_threads() as u64);
    let big = |e: &Entry| e.stat.size >= limit;
    let small: Vec<Option<Hashed>> =
        to_hash.par_iter().map(|(e, _)| (!big(e)).then(|| hash_stable(e, key, wait, false))).collect();
    let hashed: Vec<Hashed> =
        to_hash.iter().zip(small).map(|((e, _), h)| h.unwrap_or_else(|| hash_stable(e, key, wait, true))).collect();
    report.timings.hash += t.elapsed();

    for ((e, p), h) in to_hash.into_iter().zip(hashed) {
        let (digest, stat, stable) = match h {
            Hashed::Ok { digest, stat, stable } => (digest, stat, stable),
            Hashed::Vanished => {
                // Gone since the walk: handle it with the other unseen paths.
                c.files -= 1;
                c.bytes -= e.stat.size;
                if let Some(p) = p {
                    prev.insert(p.path.clone(), p);
                }
                continue;
            }
            Hashed::Err(msg) => {
                report.errors.push((e.rel.clone(), msg));
                continue;
            }
        };
        c.hashed_files += 1;
        c.hashed_bytes += digest.size;
        if !stable {
            if let Unstable::Defer(defer) = unstable
                && defer(&e.rel)
            {
                report.deferred.push(e.rel.clone());
                continue;
            }
            c.unstable += 1;
        }
        let racy = !stable || is_racy(&stat, scan_ns);
        let mut entry = e.clone();
        entry.stat = stat;
        let known = p.is_some();
        match p.filter(is_tracked) {
            Some(p) if p.kind == FileKind::File && p.content_hash == Some(digest.content_hash) => {
                let exec_changed = exec_bit(p.mode) != exec_bit(stat.mode);
                let state = if exec_changed { LocalState::LocalNewer } else { p.local_state };
                let kind = if exec_changed {
                    Some(ChangeKind::Modified)
                } else if same_stat(&p, &stat) && p.mode == stat.mode {
                    None // a racy re-check that found nothing new
                } else {
                    Some(ChangeKind::MetaOnly)
                };
                match kind {
                    Some(k) => {
                        count(c, k);
                        changes.push(Change { path: e.rel.as_str().to_string(), kind: k });
                    }
                    None => c.unchanged += 1,
                }
                writes.push((row(&entry, Some(&digest), state, racy), None));
            }
            // No longer ignored, and as it was when it last synced.
            None if known
                && index
                    .synced_record(e.rel.as_str())?
                    .is_some_and(|r| r.content_hash == Some(digest.content_hash) && r.exec == exec_bit(stat.mode)) =>
            {
                count(c, ChangeKind::Added);
                changes.push(Change { path: e.rel.as_str().to_string(), kind: ChangeKind::Added });
                writes.push((row(&entry, Some(&digest), LocalState::InSync, racy), Some(digest.chunks)));
            }
            tracked => {
                let kind = if tracked.is_some() { ChangeKind::Modified } else { ChangeKind::Added };
                count(c, kind);
                changes.push(Change { path: e.rel.as_str().to_string(), kind });
                writes.push((row(&entry, Some(&digest), LocalState::LocalNewer, racy), Some(digest.chunks)));
            }
        }
    }

    // Disks mounted inside the folder: what's on them isn't deleted when they're gone.
    let known = index.mounts()?;
    let here = std::fs::symlink_metadata(root).map(|m| m.dev()).ok();
    let elsewhere = entries.iter().filter(|e| e.kind == FileKind::Dir && Some(e.stat.dev) != here);
    let mut mounts = known.clone();
    mounts.extend(elsewhere.filter(|e| disk::is_mount(&e.abs) == Some(true)).map(|e| e.rel.to_string()));
    mounts.sort();
    mounts.dedup();
    let away: Vec<RelPath> =
        mounts.iter().filter(|m| disk::unmounted(&root.join(m))).filter_map(|m| RelPath::new(m).ok()).collect();
    // Something else is there now, or nothing.
    mounts.retain(|m| disk::is_mount(&root.join(m)) == Some(true) || away.iter().any(|a| a.as_str() == m));
    if mounts != known {
        index.set_mounts(&mounts)?;
    }

    // Index rows not seen on disk: deleted, or newly ignored.
    let ignored: HashSet<RelPath> = report.walk.ignored.iter().map(|i| i.rel.clone()).collect();
    let is_ignored =
        |p: &RelPath| std::iter::successors(Some(p.clone()), RelPath::parent).any(|a| ignored.contains(&a));
    let mut on_disk = Disk::new(root);
    let mut waiting = Vec::new();
    let mut removals: Vec<(FileRow, bool)> = Vec::new(); // (row, delete the row entirely)
    for (_, p) in prev {
        if p.kind == FileKind::Tombstone {
            continue;
        }
        let rel = RelPath::new(&p.path).unwrap_or_default();
        if report.walk.is_failed(&rel) || report.deferred.contains(&rel) {
            continue;
        }
        if let Some(m) = away.iter().find(|m| rel != **m && rel.starts_with(m)) {
            report.walk.failed.push((
                m.clone(),
                "the disk that was mounted here isn't connected. If its files are to be deleted on all devices, delete \
                 this directory"
                    .into(),
            ));
            continue;
        }
        let syncable = |m: &std::fs::Metadata| m.is_file() || m.is_dir() || m.file_type().is_symlink();
        let exists = match on_disk.lstat(&rel) {
            Ok(m) => m.is_some_and(|m| syncable(&m)),
            Err(e) => {
                report.walk.failed.push((rel, e.to_string()));
                continue;
            }
        };
        if p.local_state == LocalState::Ignored {
            if !exists {
                // Was untracked anyway: forget it. Other devices' version comes back if
                // the rules change.
                if let Some(o) = index.get_synced(&p.path)?.and_then(|(_, s)| s.origin) {
                    waiting.push((p.path.clone(), o));
                }
                removals.push((p, true));
            }
            continue;
        }
        if exists && !is_ignored(&rel) {
            // Back since the walk (an editor replacing it).
            report.deferred.push(rel);
            continue;
        }
        let kind = if exists { ChangeKind::NewlyIgnored } else { ChangeKind::Deleted };
        count(c, kind);
        changes.push(Change { path: p.path.clone(), kind });
        let new = if exists {
            FileRow { local_state: LocalState::Ignored, ..p }
        } else {
            FileRow {
                kind: FileKind::Tombstone,
                size: 0,
                content_hash: None,
                symlink_target: None,
                local_state: LocalState::LocalNewer,
                racy: false,
                ..p
            }
        };
        removals.push((new, false));
    }

    let t = Instant::now();
    if !writes.is_empty() || !removals.is_empty() {
        // After everything was looked at: the disk may have gone meanwhile.
        root::check(root, index)?;
        index.write(|w| {
            for (r, chunks) in &writes {
                w.upsert_file(r)?;
                if let Some(chunks) = chunks {
                    w.set_chunks(&r.path, chunks)?;
                }
            }
            for (r, delete_row) in &removals {
                w.delete_chunks(&r.path)?;
                if *delete_row {
                    w.delete_file(&r.path)?;
                } else {
                    w.upsert_file(r)?;
                }
            }
            for (path, (origin, seq)) in &waiting {
                w.pending_add(path, *origin, *seq)?;
                w.pending_ignore(path)?;
            }
            Ok(())
        })?;
        if !removals.is_empty() {
            root::settled(index)?;
        }
    }
    report.timings.commit += t.elapsed();
    Ok(())
}

/// Hash + chunk, checking the file didn't change while we read it.
/// With `wait`, re-hash with backoff while it keeps changing; otherwise hash once.
fn hash_stable(e: &Entry, key: &ChunkKey, wait: bool, parallel: bool) -> Hashed {
    let backoff: &[Duration] = if wait { UNSTABLE_BACKOFF } else { &[] };
    let mut expected = e.stat;
    for attempt in 0..=backoff.len() {
        if attempt > 0 {
            std::thread::sleep(backoff[attempt - 1]);
        }
        let digest = match wormdrive_chunk::digest_file(&e.abs, key, parallel) {
            Ok(d) => d,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Hashed::Vanished,
            Err(err) => return Hashed::Err(err.to_string()),
        };
        let after = match Stat::lstat(&e.abs) {
            Ok(s) => s,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Hashed::Vanished,
            Err(err) => return Hashed::Err(err.to_string()),
        };
        if after.same_content_stat(&expected) && digest.size == after.size {
            return Hashed::Ok { digest, stat: after, stable: true };
        }
        if attempt == backoff.len() {
            return Hashed::Ok { digest, stat: after, stable: false };
        }
        expected = after;
    }
    unreachable!()
}

fn count(c: &mut Counts, k: ChangeKind) {
    match k {
        ChangeKind::Added => c.added += 1,
        ChangeKind::Modified => c.modified += 1,
        ChangeKind::MetaOnly => c.meta_only += 1,
        ChangeKind::Deleted => c.deleted += 1,
        ChangeKind::NewlyIgnored => c.newly_ignored += 1,
    }
}

fn is_tracked(p: &FileRow) -> bool {
    p.kind != FileKind::Tombstone && p.local_state != LocalState::Ignored
}

/// Content unchanged as far as stat can tell. mtimes can be set (and the applier sets
/// them to the author's), so an edit can keep size and mtime, but it always moves ctime.
fn same_stat(p: &FileRow, s: &Stat) -> bool {
    p.size == s.size && p.mtime_ns == s.mtime_ns && p.inode == s.inode && p.ctime_ns == s.ctime_ns
}

fn exec_bit(mode: u32) -> bool {
    mode & 0o111 != 0
}

fn row(e: &Entry, digest: Option<&FileDigest>, local_state: LocalState, racy: bool) -> FileRow {
    FileRow {
        path: e.rel.as_str().to_string(),
        kind: e.kind,
        size: e.stat.size,
        mtime_ns: e.stat.mtime_ns,
        ctime_ns: e.stat.ctime_ns,
        inode: e.stat.inode,
        mode: e.stat.mode,
        content_hash: digest.map(|d| d.content_hash),
        symlink_target: e.symlink_target.clone(),
        local_state,
        racy,
    }
}

fn now_ns() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as i64).unwrap_or(0)
}
