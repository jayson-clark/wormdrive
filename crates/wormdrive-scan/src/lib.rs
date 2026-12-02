//! Full-folder scan: walk the tree (pruning ignored dirs), compare against the index
//! by stat, hash + chunk what changed, and commit everything in one transaction
//! (docs/03-change-detection.md, "Scanning a dirty path").

pub mod walk;

use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rayon::prelude::*;
use wormdrive_chunk::{ChunkKey, ChunkRef, FileDigest};
use wormdrive_core::{FileKind, RelPath};
use wormdrive_ignore::{IgnoreEngine, Warning};
use wormdrive_index::{FileRow, Index, LocalState};

pub use walk::{Entry, IgnoredEntry, Stat, Walk, disk_usage, walk};

/// A file modified within this window of the scan can't be trusted by stat alone.
pub const RACY_WINDOW_NS: i64 = 2_000_000_000;

/// Backoff between re-hashes of a file that changed while we hashed it.
const UNSTABLE_BACKOFF: &[Duration] =
    &[Duration::from_millis(10), Duration::from_millis(50), Duration::from_millis(200), Duration::from_millis(500)];

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Index(#[from] wormdrive_index::Error),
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
    /// Tracked entries found on disk.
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

#[derive(Debug, Default)]
pub struct ScanReport {
    pub counts: Counts,
    pub timings: Timings,
    pub first_scan: bool,
    pub walk: Walk,
    /// Errors hashing files (left untouched in the index).
    pub errors: Vec<(RelPath, String)>,
    pub warnings: Vec<Warning>,
}

pub struct Scanner<'a> {
    engine: &'a IgnoreEngine,
    key: ChunkKey,
}

enum Hashed {
    Ok { digest: FileDigest, stat: Stat, stable: bool },
    Vanished,
    Err(String),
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
        let scan_ns = now_ns();
        let mut report = ScanReport::default();

        let t = Instant::now();
        let mut prev = index.load_files()?;
        report.first_scan = prev.is_empty();
        report.timings.load_index = t.elapsed();

        let t = Instant::now();
        let walk = walk::walk(self.engine);
        report.timings.walk = t.elapsed();
        report.warnings = self.engine.take_warnings();
        let c = &mut report.counts;
        c.ignored = walk.ignored.len() as u64;

        // Compare by stat; collect what needs hashing.
        let mut writes: Vec<(FileRow, Option<Vec<ChunkRef>>)> = Vec::new();
        let mut to_hash: Vec<(&Entry, Option<FileRow>)> = Vec::new();
        for e in &walk.entries {
            let p = prev.remove(e.rel.as_str());
            let tracked = p.as_ref().filter(|p| p.kind != FileKind::Tombstone && p.local_state != LocalState::Ignored);
            match e.kind {
                FileKind::Dir => c.dirs += 1,
                FileKind::Symlink => c.symlinks += 1,
                FileKind::File => {
                    c.files += 1;
                    c.bytes += e.stat.size;
                }
                FileKind::Tombstone => unreachable!(),
            }
            match e.kind {
                FileKind::File => match tracked {
                    Some(p)
                        if p.kind == FileKind::File && !p.racy && p.mode == e.stat.mode && same_stat(p, &e.stat) =>
                    {
                        c.unchanged += 1;
                    }
                    _ => to_hash.push((e, p)),
                },
                FileKind::Dir | FileKind::Symlink => {
                    let same = tracked.is_some_and(|p| {
                        p.kind == e.kind
                            && exec_bit(p.mode) == exec_bit(e.stat.mode)
                            && p.symlink_target == e.symlink_target
                    });
                    if same {
                        c.unchanged += 1;
                    } else {
                        if tracked.is_some() {
                            c.modified += 1
                        } else {
                            c.added += 1
                        }
                        let clear_chunks = tracked.is_some_and(|p| p.kind == FileKind::File);
                        writes.push((row(e, None, LocalState::LocalNewer, false), clear_chunks.then(Vec::new)));
                    }
                }
                FileKind::Tombstone => unreachable!(),
            }
        }

        // Hash in parallel, with a stability check around each file.
        let t = Instant::now();
        let hashed: Vec<Hashed> = to_hash.par_iter().map(|(e, _)| self.hash_stable(e)).collect();
        report.timings.hash = t.elapsed();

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
                c.unstable += 1;
            }
            let racy = !stable || scan_ns.saturating_sub(stat.mtime_ns) < RACY_WINDOW_NS;
            let tracked = p.filter(|p| p.kind != FileKind::Tombstone && p.local_state != LocalState::Ignored);
            let mut entry = e.clone();
            entry.stat = stat;
            match tracked {
                Some(p) if p.kind == FileKind::File && p.content_hash == Some(digest.content_hash) => {
                    let exec_changed = exec_bit(p.mode) != exec_bit(stat.mode);
                    let state = if exec_changed { LocalState::LocalNewer } else { p.local_state };
                    if exec_changed {
                        c.modified += 1;
                    } else if same_stat(&p, &stat) && p.mode == stat.mode {
                        c.unchanged += 1; // a racy re-check that found nothing new
                    } else {
                        c.meta_only += 1;
                    }
                    writes.push((row(&entry, Some(&digest), state, racy), None));
                }
                tracked => {
                    if tracked.is_some() {
                        c.modified += 1
                    } else {
                        c.added += 1
                    }
                    writes.push((row(&entry, Some(&digest), LocalState::LocalNewer, racy), Some(digest.chunks)));
                }
            }
        }

        // Index rows we didn't see on disk: deleted, or newly ignored.
        let mut removals: Vec<(FileRow, bool)> = Vec::new(); // (row, delete_row)
        for (_, p) in prev {
            if p.kind == FileKind::Tombstone {
                continue;
            }
            let rel = RelPath::new(&p.path).unwrap_or_default();
            if walk.is_failed(&rel) {
                continue;
            }
            let disk = match &p.disk_name {
                Some(b) => self.root().join(std::ffi::OsStr::from_bytes(b)),
                None => rel.to_path(self.root()),
            };
            let exists = std::fs::symlink_metadata(&disk).is_ok();
            if p.local_state == LocalState::Ignored {
                if !exists {
                    removals.push((p, true)); // was untracked anyway: just forget it
                }
                continue;
            }
            if exists {
                c.newly_ignored += 1;
                removals.push((FileRow { local_state: LocalState::Ignored, ..p }, false));
            } else {
                c.deleted += 1;
                removals.push((
                    FileRow {
                        kind: FileKind::Tombstone,
                        size: 0,
                        content_hash: None,
                        symlink_target: None,
                        local_state: LocalState::LocalNewer,
                        racy: false,
                        ..p
                    },
                    false,
                ));
            }
        }

        let t = Instant::now();
        if !writes.is_empty() || !removals.is_empty() {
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
                Ok(())
            })?;
        }
        report.timings.commit = t.elapsed();
        report.timings.total = start.elapsed();
        report.walk = walk;
        Ok(report)
    }

    /// Hash + chunk, re-trying while the file changes under us.
    fn hash_stable(&self, e: &Entry) -> Hashed {
        let mut expected = e.stat;
        for (attempt, backoff) in std::iter::once(&Duration::ZERO).chain(UNSTABLE_BACKOFF).enumerate() {
            if attempt > 0 {
                std::thread::sleep(*backoff);
            }
            let digest = match wormdrive_chunk::digest_file(&e.abs, &self.key) {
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
            expected = after;
            if attempt == UNSTABLE_BACKOFF.len() {
                return Hashed::Ok { digest, stat: after, stable: false };
            }
        }
        unreachable!()
    }
}

fn same_stat(p: &FileRow, s: &Stat) -> bool {
    p.size == s.size && p.mtime_ns == s.mtime_ns && p.inode == s.inode
}

fn exec_bit(mode: u32) -> bool {
    mode & 0o111 != 0
}

fn row(e: &Entry, digest: Option<&FileDigest>, local_state: LocalState, racy: bool) -> FileRow {
    FileRow {
        path: e.rel.as_str().to_string(),
        disk_name: e.disk_name.clone(),
        kind: e.kind,
        size: e.stat.size,
        mtime_ns: e.stat.mtime_ns,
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
