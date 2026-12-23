//! The applier: carries out [`Job`]s on the real working tree
//! (docs/internals/sync-model.md, "Applying remote changes").
//!
//! 1. [`Applier::check`]: the index still says what it said when the job was
//!    planned, and the disk still matches the index. If not, there's an unscanned
//!    local edit: scan first ([`Check::Stale`]).
//! 2. File content is assembled into a temp file in the target's directory
//!    ([`Staging`]), verified against the content hash, and given its mode and mtime.
//! 3. [`Applier::install`]: check again, swap the temp file with what's there, look at
//!    what came out (if it was saved meanwhile, it goes back), move that to trash, and
//!    report the resulting stat so the index can record it (echo suppression: the
//!    watcher's event for our own write finds a stat match).

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use wormdrive_chunk::{ChunkId, ChunkKey, ChunkRef, ContentHash};
use wormdrive_core::disk::{self, Disk};
use wormdrive_core::{FileKind, Record, RelPath};
use wormdrive_ignore::IgnoreTree;
use wormdrive_index::{FileRow, Index, LocalState, TrashEntry};

use crate::rename;
use crate::replica::{Base, Job, Outcome, Written};

/// Result of [`Applier::check`].
#[derive(Debug, PartialEq, Eq)]
pub enum Check {
    Ok,
    /// These paths changed on disk (or in the index) since the job was planned.
    Stale(Vec<String>),
    /// The target is ignored on this device.
    Ignored,
    /// Another name differing only in case (or Unicode normalization) is already
    /// there, on a filesystem that treats them as the same (docs/internals/sync-model.md, "Case collisions").
    Collision(String),
    /// It's on a disk mounted inside the folder that isn't connected.
    Away,
}

pub struct Applier {
    root: PathBuf,
    /// Which directory that was at first ([`disk::dir_id`]).
    root_id: Option<[u8; 24]>,
    /// Only the disk it's on, where the other changes for no reason.
    root_dev: Option<u64>,
    tree: Arc<IgnoreTree>,
    trash: PathBuf,
    case_insensitive: bool,
    /// What [`Applier::install`] moved to trash since the last
    /// [`Applier::take_trashed`]: the caller records it in the index (before
    /// committing the outcomes, while the old chunk rows are still there).
    trashed: Mutex<Vec<TrashEntry>>,
    /// Directories installed into, not synced yet.
    unsynced: Mutex<std::collections::BTreeSet<PathBuf>>,
    /// See [`Applier::waiting`].
    waiting: Mutex<BTreeMap<String, String>>,
    /// Files staged before this are covered by a barrier ([`Applier::barrier`]).
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    barrier: AtomicU64,
    /// Use atomic swaps. (Tests turn it off, as on a filesystem without them.)
    swaps: bool,
    /// Called right before a path is written (false) and right after (true).
    #[cfg(test)]
    hook: Hook,
}

#[cfg(test)]
type Hook = Box<dyn Fn(&Path, bool) + Send + Sync>;

/// A temp file being filled with a record's content. Removed if dropped unfinished.
pub struct Staging {
    pub tmp: PathBuf,
    /// `None` while closed ([`Staging::close`]).
    file: Option<File>,
    done: bool,
}

impl Drop for Staging {
    fn drop(&mut self) {
        if !self.done {
            let _ = fs::remove_file(&self.tmp);
        }
    }
}

/// A fully written, verified temp file.
#[derive(Debug)]
pub struct Staged {
    pub tmp: PathBuf,
    /// What was verified to be in it.
    hash: Option<ContentHash>,
    /// Its place in the order files were staged in ([`STAGED`]).
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    at: u64,
    /// Don't remove it.
    keep: bool,
}

/// Files staged so far.
static STAGED: AtomicU64 = AtomicU64::new(1);

impl Staged {
    fn new(tmp: PathBuf) -> Staged {
        Staged { tmp, hash: None, at: STAGED.fetch_add(1, Ordering::SeqCst), keep: false }
    }
}

/// `fcntl(F_BARRIERFSYNC / F_FULLFSYNC)`, where the filesystem has it.
#[cfg(target_os = "macos")]
fn flush(path: &Path, how: libc::c_int) -> bool {
    use std::os::fd::AsRawFd;
    // SAFETY: the descriptor is open during the call.
    File::open(path).is_ok_and(|f| unsafe { libc::fcntl(f.as_raw_fd(), how) } == 0)
}

impl Drop for Staged {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_file(&self.tmp); // no-op once renamed into place
        }
    }
}

impl Applier {
    pub fn new(tree: Arc<IgnoreTree>, trash: PathBuf) -> Applier {
        let root = tree.engine().root().to_path_buf();
        let case_insensitive = probe_case_insensitive(&root);
        let root_id = disk::dir_id(&root).ok();
        Applier {
            root,
            root_id,
            root_dev: None,
            tree,
            trash,
            case_insensitive,
            trashed: Mutex::new(Vec::new()),
            unsynced: Mutex::default(),
            waiting: Mutex::default(),
            barrier: AtomicU64::new(0),
            swaps: true,
            #[cfg(test)]
            hook: Box::new(|_, _| {}),
        }
    }

    /// Temp files among `found`, last changed longer than `older` ago: a crash left them. They
    /// can be what someone had at a path that was being replaced, so they go to trash.
    pub fn sweep<'a>(&self, found: impl Iterator<Item = &'a RelPath>, older: Duration) -> usize {
        let stamp = wormdrive_core::record::utc_minute(wormdrive_core::now_ns()).replace('-', "T");
        let before = wormdrive_core::now_ns() - older.as_nanos() as i64;
        let old = |abs: &Path| {
            fs::symlink_metadata(abs).ok().filter(|m| m.ctime() * 1_000_000_000 + m.ctime_nsec() <= before)
        };
        let mut n = 0;
        for rel in found.filter(|r| is_wd_temp(r.file_name())) {
            let abs = rel.to_path(&self.root);
            let Some(m) = old(&abs) else { continue };
            let gone = if m.is_file() && m.len() == 0 {
                fs::remove_file(&abs)
            } else {
                self.to_trash(rel.as_str(), &abs, &self.trash.join(&stamp), true).map(|_| ())
            };
            match gone {
                Ok(()) => n += 1,
                Err(e) => wormdrive_core::report(&format!("wormdrive: can't clean up {rel}: {e}")),
            }
        }
        n
    }

    /// The root's inode number says nothing here (`wormdrive_scan::root::unstable`).
    pub fn unstable_root(&mut self) {
        self.root_dev = fs::metadata(&self.root).ok().map(|m| m.dev());
    }

    /// Paths that couldn't be written the last time, and why.
    pub fn waiting(&self) -> Vec<(String, String)> {
        self.waiting.lock().expect("waiting lock").iter().map(|(p, w)| (p.clone(), w.clone())).collect()
    }

    /// Is the root still the directory it was? Not if its disk was disconnected: nothing
    /// must be written into the mount point.
    fn root_there(&self) -> bool {
        if let Some(dev) = self.root_dev {
            return fs::metadata(&self.root).is_ok_and(|m| m.is_dir() && m.dev() == dev);
        }
        self.root_id.is_some() && disk::dir_id(&self.root).ok() == self.root_id
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn trash_dir(&self) -> &Path {
        &self.trash
    }

    /// Entries moved to trash since the last call (kind and size from disk; content
    /// hash unknown: the index row for the path has it).
    pub fn take_trashed(&self) -> Vec<TrashEntry> {
        std::mem::take(&mut *self.trashed.lock().expect("trashed lock"))
    }

    /// Is a remote record for `path` still blocked by a name differing only in
    /// case (or normalization)?
    pub fn still_collides(&self, path: &str) -> bool {
        self.parent_collides(path)
            || self.abs(path).and_then(fs::symlink_metadata).is_ok() && !self.exact_name_exists(path)
    }

    /// Is one of the directories `path` is in there under a name in another case only?
    /// What's in it belongs to that one (`Lib`), not to ours (`lib`).
    fn parent_collides(&self, path: &str) -> bool {
        let Ok(rel) = RelPath::new(path) else { return false };
        std::iter::successors(rel.parent(), RelPath::parent).filter(|p| !p.is_root()).any(|p| {
            let abs = p.to_path(&self.root);
            fs::symlink_metadata(&abs).is_ok() && disk::lstat(&abs).is_err_and(|e| disk::is_gone(&e))
        })
    }

    pub fn case_insensitive(&self) -> bool {
        self.case_insensitive
    }

    /// Where `path` is on disk. An error if it isn't a path inside the folder (`..`).
    pub(crate) fn abs(&self, path: &str) -> io::Result<PathBuf> {
        let rel =
            RelPath::new(path).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{path:?}: {e}")))?;
        Ok(rel.to_path(&self.root))
    }

    /// Is the job still valid against the index and the disk?
    pub fn check(&self, idx: &Index, job: &Job) -> Check {
        if !self.root_there() {
            return Check::Stale(vec![job.path.clone()]);
        }
        let on_disk = idx.away(&self.root, &job.path);
        if !matches!(on_disk, Ok(None)) {
            return Check::Away;
        }
        let mut stale = Vec::new();
        let mut targets: Vec<(&str, &Base, &Record)> = vec![(job.path.as_str(), &job.base, &job.target)];
        for c in &job.copies {
            targets.push((c.record.path.as_str(), &c.base, &c.record));
        }
        for (i, (path, base, target)) in targets.iter().enumerate() {
            let now = idx.get_synced(path).ok().flatten();
            let same_index = match (&now, &base.row) {
                (Some((r, s)), Some(b)) => r == b && s.version == base.version,
                (None, None) => true,
                _ => false,
            };
            if !same_index || !self.disk_matches(path, base.row.as_ref()) {
                stale.push(path.to_string());
                continue;
            }
            let writes = i > 0 || job.write;
            if !writes || target.kind == FileKind::Tombstone {
                continue;
            }
            if let Ok(rel) = RelPath::new(path)
                && self.tree.lookup(&rel, target.kind == FileKind::Dir).is_ignored()
            {
                if i == 0 {
                    return Check::Ignored;
                }
                continue; // a copy we won't write; the conflict still resolves
            }
            if base.is_absent() && self.parent_collides(path) {
                return Check::Collision(path.to_string());
            }
            if base.is_absent() && self.abs(path).and_then(fs::symlink_metadata).is_ok() {
                // Something's there that the index doesn't know about: an unscanned
                // new file, or a name that collides on this filesystem.
                if self.exact_name_exists(path) {
                    stale.push(path.to_string());
                } else {
                    return Check::Collision(path.to_string());
                }
            }
        }
        if stale.is_empty() { Check::Ok } else { Check::Stale(stale) }
    }

    fn exact_name_exists(&self, path: &str) -> bool {
        let Ok(abs) = self.abs(path) else { return true };
        let (Some(dir), Some(name)) = (abs.parent(), abs.file_name()) else { return true };
        match fs::read_dir(dir) {
            Ok(rd) => rd.flatten().any(|e| e.file_name() == name),
            Err(_) => true,
        }
    }

    /// Does the disk at `path` match the index row (by stat)?
    pub fn disk_matches(&self, path: &str, row: Option<&FileRow>) -> bool {
        let Ok(abs) = self.abs(path) else { return false };
        // Not through a symlink among its parents: that would be outside the folder.
        let md = match RelPath::new(path).map(|r| Disk::new(&self.root).lstat(&r)) {
            Ok(Ok(Some(m))) => Ok(m),
            Ok(Ok(None)) | Err(_) => Err(io::ErrorKind::NotFound.into()),
            Ok(Err(e)) => Err(e),
        };
        match (live(row), md) {
            // Also when a file is where a parent directory should be: a branch `feature`
            // that becomes `feature/y`.
            (None, Err(e)) => disk::is_gone(&e),
            (None, Ok(_)) => false,
            (Some(_), Err(_)) => false,
            (Some(r), Ok(m)) => is(&abs, &m, r, false),
        }
    }

    /// Start a temp file for `r` next to its target. Creates missing parent
    /// directories (reported in `created` so they can be indexed).
    pub fn stage(&self, r: &Record, created: &mut Vec<Written>) -> io::Result<Staging> {
        let abs = self.abs(&r.path)?;
        let dir = abs.parent().unwrap_or(&self.root).to_path_buf();
        self.ensure_dir(&r.path, created)?;
        let tmp = temp_in(&dir);
        let file = OpenOptions::new().read(true).write(true).create_new(true).open(&tmp)?;
        Ok(Staging { tmp, file: Some(file), done: false })
    }

    /// Start a temp file in the folder's root, for a record installed later in a
    /// directory that may not exist yet ([`Applier::install`] creates it then).
    pub fn stage_at_root(&self) -> io::Result<Staging> {
        let tmp = temp_in(&self.root);
        let file = OpenOptions::new().read(true).write(true).create_new(true).open(&tmp)?;
        Ok(Staging { tmp, file: Some(file), done: false })
    }

    /// Create the parent directories of `path` that don't exist yet.
    pub(crate) fn ensure_dir(&self, path: &str, created: &mut Vec<Written>) -> io::Result<()> {
        let rel = RelPath::new(path).map_err(|e| io::Error::other(e.to_string()))?;
        if !self.root_there() {
            return Err(io::Error::new(io::ErrorKind::NotFound, "the folder isn't there"));
        }
        // Every one, from the top: below a symlink is outside the folder.
        let mut parents: Vec<RelPath> =
            std::iter::successors(rel.parent(), RelPath::parent).filter(|p| !p.is_root()).collect();
        parents.reverse();
        for p in parents {
            let abs = p.to_path(&self.root);
            let not_dir = || io::Error::new(io::ErrorKind::NotADirectory, format!("{p} is not a directory"));
            match disk::lstat(&abs) {
                Ok(m) if m.is_dir() => continue,
                Ok(_) => return Err(not_dir()),
                Err(e) if disk::is_gone(&e) => {}
                Err(e) => return Err(e),
            }
            match fs::create_dir(&abs) {
                Ok(()) => {}
                // Made just now by someone else, or there under a name in another case.
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => match disk::lstat(&abs) {
                    Ok(m) if m.is_dir() => continue,
                    _ => return Err(not_dir()),
                },
                Err(e) => return Err(e),
            }
            let m = fs::symlink_metadata(&abs)?;
            created.push(Written {
                row: stat_row(p.as_str(), &m, None, None, LocalState::LocalNewer),
                chunks: Vec::new(),
            });
        }
        Ok(())
    }

    /// Install a job whose file contents are staged (keyed by path). Checks the
    /// job again first. `created` holds directories made while staging.
    pub fn install(
        &self,
        idx: &Index,
        job: Job,
        mut staged: HashMap<String, Staged>,
        mut created: Vec<Written>,
    ) -> Outcome {
        self.barrier(staged.values());
        match self.check(idx, &job) {
            Check::Ok => {}
            Check::Stale(_) => return Outcome::Stale { job },
            Check::Ignored => return Outcome::Ignored { job },
            Check::Away => return Outcome::Unavailable { job },
            Check::Collision(p) if p == job.path => return Outcome::Collision { job },
            // A conflict copy's name collides: rare enough to just try again later.
            Check::Collision(_) => return Outcome::Unavailable { job },
        }
        let stamp = wormdrive_core::record::utc_minute(wormdrive_core::now_ns()).replace('-', "T");
        let trash = self.trash.join(stamp);
        let mut written = std::mem::take(&mut created);
        let mut todo: Vec<(&Record, Option<&FileRow>)> = Vec::new();
        if job.write {
            todo.push((&job.target, live(job.base.row.as_ref())));
        }
        for c in &job.copies {
            if c.record.kind != FileKind::Tombstone
                && RelPath::new(&c.record.path).is_ok_and(|r| !self.tree.lookup(&r, false).is_ignored())
            {
                todo.push((&c.record, live(c.base.row.as_ref())));
            }
        }
        let mut dirs = Vec::new();
        for (r, row) in todo {
            match self.place(r, row, staged.remove(&r.path), &trash, &mut written) {
                Ok(()) => dirs.extend(self.abs(&r.path).ok().and_then(|p| p.parent().map(Path::to_path_buf))),
                Err(Place::Stale) => return Outcome::Stale { job },
                Err(Place::Later(why)) => {
                    let known = self.waiting.lock().expect("waiting lock").insert(job.path.clone(), why.clone());
                    if known.as_ref() != Some(&why) {
                        wormdrive_core::report(&format!("wormdrive: can't write {} yet: {why}", r.path));
                    }
                    return Outcome::Unavailable { job };
                }
            }
        }
        self.waiting.lock().expect("waiting lock").remove(&job.path);
        self.unsynced.lock().expect("unsynced lock").extend(dirs);
        Outcome::Done { job, written }
    }

    /// The row of a file we put at `abs`, which was `ours` before it got there. If someone
    /// saved it since, the row must not match the disk: they'd seem to be in sync, and
    /// their change would never go out.
    fn installed(
        &self,
        rel: &str,
        abs: &Path,
        ours: &fs::Metadata,
        hash: Option<ContentHash>,
        target: Option<Vec<u8>>,
    ) -> FileRow {
        let same = |m: &fs::Metadata| m.ino() == ours.ino() && m.len() == ours.len() && mtime_ns(m) == mtime_ns(ours);
        match fs::symlink_metadata(abs).ok().filter(same) {
            Some(m) => stat_row(rel, &m, hash, target, LocalState::InSync),
            None => FileRow { racy: true, ..stat_row(rel, ours, hash, target, LocalState::InSync) },
        }
    }

    /// The content of staged files has to reach the disk before the renames that put them
    /// in place, or a power cut leaves empty files. On Linux [`Staging::finish`] sees to
    /// that. On macOS it hands the content to the disk, and this keeps it from being
    /// written after what follows: one call for all files staged by now.
    fn barrier<'a>(&self, staged: impl Iterator<Item = &'a Staged>) {
        #[cfg(target_os = "macos")]
        {
            let covered = self.barrier.load(Ordering::Relaxed);
            let Some(s) = staged.max_by_key(|s| s.at).filter(|s| s.at >= covered) else { return };
            let now = STAGED.load(Ordering::SeqCst);
            if flush(&s.tmp, libc::F_BARRIERFSYNC) {
                self.barrier.store(now, Ordering::Relaxed);
            }
        }
        #[cfg(not(target_os = "macos"))]
        let _ = staged;
    }

    /// Make what was installed since the last call survive a power cut: call it before
    /// the index says it's there.
    pub fn sync_dirs(&self) {
        let dirs = std::mem::take(&mut *self.unsynced.lock().expect("unsynced lock"));
        #[cfg(target_os = "macos")]
        // In order is enough, and one directory does it for all.
        if let Some(d) = dirs.first() {
            flush(d, libc::F_BARRIERFSYNC);
        }
        #[cfg(not(target_os = "macos"))]
        for d in dirs {
            if let Ok(f) = File::open(&d) {
                let _ = f.sync_all();
            }
        }
    }

    /// A repository was changed: wait until all of it is on the disk itself.
    pub(crate) fn sync_repo(&self, git_dir: &Path) {
        self.sync_dirs();
        #[cfg(target_os = "macos")]
        flush(git_dir, libc::F_FULLFSYNC);
        #[cfg(not(target_os = "macos"))]
        let _ = git_dir; // sync_dirs waits
    }

    /// Put one record in place, where `row` is now (if anything).
    fn place(
        &self,
        r: &Record,
        row: Option<&FileRow>,
        staged: Option<Staged>,
        trash: &Path,
        written: &mut Vec<Written>,
    ) -> Result<(), Place> {
        let io = |e: io::Error| Place::Later(e.to_string());
        let abs = self.abs(&r.path).map_err(io)?;
        let row_is = |k: FileKind| row.is_some_and(|r| r.kind == k);
        #[cfg(test)]
        (self.hook)(&abs, false);
        match r.kind {
            FileKind::Tombstone => match row {
                None => Ok(()),
                Some(_) if row_is(FileKind::Dir) => self.remove_dir(&r.path, &abs, trash),
                Some(_) => self.take_out(&r.path, &abs, row, trash),
            },
            FileKind::Dir => {
                self.ensure_dir(&r.path, written).map_err(io)?;
                if row.is_some() && !row_is(FileKind::Dir) {
                    self.take_out(&r.path, &abs, row, trash)?;
                }
                // It can be there already: made while staging a file in it.
                match fs::create_dir(&abs) {
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => match disk::lstat(&abs) {
                        Ok(m) if m.is_dir() => {}
                        _ => return Err(Place::Stale),
                    },
                    made => made.map_err(io)?,
                }
                let m = fs::symlink_metadata(&abs).map_err(io)?;
                written
                    .push(Written { row: stat_row(&r.path, &m, None, None, LocalState::InSync), chunks: Vec::new() });
                Ok(())
            }
            FileKind::Symlink => {
                let target = r.symlink_target.clone().unwrap_or_default();
                self.ensure_dir(&r.path, written).map_err(io)?;
                let dir = abs.parent().unwrap_or(&self.root);
                let tmp = temp_in(if wormdrive_git::is_git_path(&r.path) { &self.root } else { dir });
                std::os::unix::fs::symlink(OsStr::from_bytes(&target), &tmp).map_err(io)?;
                let mut staged = Staged::new(tmp);
                let ours = fs::symlink_metadata(&staged.tmp).map_err(io)?;
                self.replace(&r.path, &abs, row, &mut staged, trash)?;
                #[cfg(test)]
                (self.hook)(&abs, true);
                written.push(Written {
                    row: self.installed(&r.path, &abs, &ours, None, Some(target)),
                    chunks: Vec::new(),
                });
                Ok(())
            }
            FileKind::File => {
                let mut staged = staged.ok_or_else(|| Place::Later("content not staged".into()))?;
                // Recorded as this version, it would never be noticed to be another.
                if staged.hash != r.content_hash {
                    return Err(Place::Later("what's staged is another version".into()));
                }
                self.ensure_dir(&r.path, written).map_err(io)?;
                if let Some(old) = row.filter(|o| o.kind == FileKind::File) {
                    let mode = fs::Permissions::from_mode(mode_after(old.mode, r.exec));
                    fs::set_permissions(&staged.tmp, mode).map_err(io)?;
                }
                let ours = fs::symlink_metadata(&staged.tmp).map_err(io)?;
                self.replace(&r.path, &abs, row, &mut staged, trash)?;
                #[cfg(test)]
                (self.hook)(&abs, true);
                let mut off = 0u64;
                let chunks = r
                    .chunks
                    .iter()
                    .map(|(id, len)| {
                        let c = ChunkRef { id: *id, offset: off, len: *len };
                        off += *len as u64;
                        c
                    })
                    .collect();
                written.push(Written { row: self.installed(&r.path, &abs, &ours, r.content_hash, None), chunks });
                Ok(())
            }
        }
    }

    /// Put `staged` at `abs`, where `row` was, and that in trash. Whoever saves the file at
    /// the same time wins: what comes out is looked at, and goes back if it isn't `row`.
    fn replace(
        &self,
        rel: &str,
        abs: &Path,
        row: Option<&FileRow>,
        staged: &mut Staged,
        trash: &Path,
    ) -> Result<(), Place> {
        let io = |e: io::Error| Place::Later(e.to_string());
        let changed = |e: io::Error| match e.kind() {
            io::ErrorKind::AlreadyExists | io::ErrorKind::NotFound => Place::Stale,
            _ => Place::Later(e.to_string()),
        };
        match row {
            Some(r) if r.kind == FileKind::Dir => {
                self.remove_dir(rel, abs, trash)?;
                return rename::no_replace(&staged.tmp, abs).map_err(changed);
            }
            None => return rename::no_replace(&staged.tmp, abs).map_err(changed),
            Some(_) => {}
        }
        let ours = fs::symlink_metadata(&staged.tmp).map_err(io)?.ino();
        let swapped = if self.swaps { rename::swap(&staged.tmp, abs) } else { Err(io::ErrorKind::Unsupported.into()) };
        match swapped {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::Unsupported || rename::unsupported(&e) => {
                // Copy first, then look again, right before replacing it.
                let copy = self.to_trash(rel, abs, trash, false).map_err(io)?;
                let done =
                    if is_row(abs, row, true) { fs::rename(&staged.tmp, abs).map_err(io) } else { Err(Place::Stale) };
                if done.is_err() {
                    self.untrash(&copy); // or each try would leave one
                }
                return done;
            }
            Err(e) => return Err(changed(e)),
        }
        let failed = if is_row(&staged.tmp, row, true) {
            match self.to_trash(rel, &staged.tmp, trash, true) {
                Ok(_) => return Ok(()),
                Err(e) => io(e),
            }
        } else {
            Place::Stale
        };
        // Back as it was.
        let mut back = rename::swap(&staged.tmp, abs);
        if back.is_ok() && fs::symlink_metadata(&staged.tmp).is_ok_and(|m| m.ino() != ours) {
            // Saved once more meanwhile: that's the newest, and the one before is spare.
            back = rename::swap(&staged.tmp, abs).and(Err(io::ErrorKind::AlreadyExists.into()));
        }
        if back.is_err() && self.to_trash(rel, &staged.tmp, trash, true).is_err() {
            staged.keep = true; // someone's content: never delete it
        }
        Err(failed)
    }

    /// Move the file at `abs` to trash, if it's `row`. One saved meanwhile stays.
    fn take_out(&self, rel: &str, abs: &Path, row: Option<&FileRow>, trash: &Path) -> Result<(), Place> {
        // git would take a temp file under `refs/` for a ref.
        let dir = if wormdrive_git::is_git_path(rel) { &self.root } else { abs.parent().unwrap_or(&self.root) };
        let out = temp_in(dir);
        match fs::rename(abs, &out) {
            Ok(()) => {}
            Err(e) if disk::is_gone(&e) => return Err(Place::Stale),
            Err(e) => return Err(Place::Later(e.to_string())),
        }
        let failed = if is_row(&out, row, true) {
            match self.to_trash(rel, &out, trash, true) {
                Ok(_) => return Ok(()),
                Err(e) => Place::Later(e.to_string()),
            }
        } else {
            Place::Stale
        };
        if let Err(e) = rename::no_replace(&out, abs) {
            // Something newer is there already.
            if self.to_trash(rel, &out, trash, true).is_err() {
                wormdrive_core::report(&format!("wormdrive: {rel}: {e}; an earlier version is in {}", out.display()));
            }
        }
        Err(failed)
    }

    /// Remove a directory that the sync state says is gone. Its tracked children
    /// were removed by their own records; anything left must be ignored here (moved
    /// to trash) or it's an unscanned local file (the job is stale).
    fn remove_dir(&self, rel: &str, abs: &Path, trash: &Path) -> Result<(), Place> {
        let io = |e: io::Error| Place::Later(e.to_string());
        let Ok(rel_path) = RelPath::new(rel) else { return Err(Place::Stale) };
        if self.tree.engine().config().holds_others(&rel_path) {
            return Err(Place::Later("it has another folder in it".into()));
        }
        let entries: Vec<_> = fs::read_dir(abs).map_err(io)?.flatten().collect();
        for e in &entries {
            let name = e.file_name();
            let Some(name) = name.to_str() else {
                // Never synced, so it's only here: not ours to take.
                return Err(Place::Later(format!("{} is in it, which isn't synced", Path::new(&name).display())));
            };
            let Ok(child) = rel_path.join(name) else { return Err(Place::Stale) };
            let is_dir = e.file_type().is_ok_and(|t| t.is_dir());
            // Sockets and the like are never synced either, but there's nothing in them.
            if e.file_type().is_ok_and(|t| !t.is_dir() && !t.is_file() && !t.is_symlink()) {
                continue;
            }
            if !self.tree.lookup(&child, is_dir).is_ignored() && !is_wd_temp(name) {
                return Err(Place::Stale);
            }
        }
        for e in entries {
            let name = e.file_name();
            let name = name.to_string_lossy();
            if is_wd_temp(&name) {
                // Ours, half written: whoever was writing it starts over.
                fs::remove_file(e.path()).map_err(io)?;
                continue;
            }
            let child = format!("{rel}/{name}");
            self.to_trash(&child, &e.path(), trash, true).map_err(io)?;
        }
        fs::remove_dir(abs).map_err(io)
    }

    /// Keep `abs` in trash. With `remove`, it's moved there; otherwise it's hard
    /// linked (the caller is about to rename over it).
    pub(crate) fn to_trash(&self, rel: &str, abs: &Path, trash: &Path, remove: bool) -> io::Result<PathBuf> {
        let dest = trash_dest(trash, rel);
        if let Some(p) = dest.parent() {
            fs::create_dir_all(p)?;
        }
        let md = fs::symlink_metadata(abs)?;
        let moved = remove
            && match fs::rename(abs, &dest) {
                Ok(()) => true,
                Err(e) if e.raw_os_error() == Some(libc::EXDEV) => false,
                Err(e) => return Err(e),
            };
        if !moved && (remove || !md.is_file() || fs::hard_link(abs, &dest).is_err()) {
            copy_tree(abs, &dest)?;
            keep_mtime(&md, &dest);
        }
        if let Ok(rel_trash) = dest.strip_prefix(&self.trash) {
            let kind = if md.is_dir() {
                FileKind::Dir
            } else if md.file_type().is_symlink() {
                FileKind::Symlink
            } else {
                FileKind::File
            };
            self.trashed.lock().expect("trashed lock").push(TrashEntry {
                trash_path: rel_trash.to_string_lossy().into_owned(),
                path: rel.to_string(),
                at_ns: wormdrive_core::now_ns(),
                kind,
                size: if kind == FileKind::File { md.len() } else { 0 },
                content_hash: None,
            });
        }
        match (remove && !moved, md.is_dir()) {
            (false, _) => {}
            (true, true) => fs::remove_dir_all(abs)?,
            (true, false) => fs::remove_file(abs)?,
        }
        Ok(dest)
    }

    /// Forget the copy of a file that was just put in trash at `dest`.
    fn untrash(&self, dest: &Path) {
        let rel = dest.strip_prefix(&self.trash).unwrap_or(dest).to_string_lossy();
        if fs::remove_file(dest).is_ok() {
            self.trashed.lock().expect("trashed lock").retain(|e| e.trash_path != rel);
        }
    }
}

enum Place {
    /// The disk isn't what we expected: scan and plan again.
    Stale,
    /// Can't be done right now (I/O error, a parent is a file): try again later.
    Later(String),
}

impl Staging {
    /// Fill the temp file with a copy of `src` (a local file with the same
    /// content): a copy-on-write clone where the filesystem supports it (APFS,
    /// btrfs, XFS), else an in-kernel copy. [`Staging::finish`] still verifies it.
    pub fn clone_from(&mut self, src: &Path) -> io::Result<()> {
        fs::remove_file(&self.tmp)?;
        let res = fs::copy(src, &self.tmp);
        // Whatever happened, keep an open temp file at our name.
        let reopen = OpenOptions::new().read(true).write(true).create(true).truncate(res.is_err()).open(&self.tmp);
        self.file = Some(reopen?);
        res.map(|_| ())
    }

    pub fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.open()?.write_all_at(data, offset)
    }

    /// Don't hold the file open while waiting for the rest of its content: thousands can
    /// be waiting. It's opened again when it's written to.
    pub fn close(&mut self) {
        self.file = None;
    }

    fn open(&mut self) -> io::Result<&mut File> {
        if self.file.is_none() {
            self.file = Some(OpenOptions::new().read(true).write(true).open(&self.tmp)?);
        }
        Ok(self.file.as_mut().expect("just opened"))
    }

    /// Verify the content, set mode and mtime. On any mismatch the temp file is removed.
    pub fn finish(mut self, r: &Record) -> io::Result<Staged> {
        // From here on the Staged guard owns (and cleans up) the temp file.
        self.done = true;
        let mut staged = Staged::new(self.tmp.clone());
        let file = self.open()?;
        file.flush()?;
        file.set_len(r.size)?;
        file.seek(SeekFrom::Start(0))?;
        // (On one core: on several it takes 75 % more CPU, for 0.1 s with 512 MB.)
        let mut h = blake3::Hasher::new();
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
        }
        if Some(ContentHash(*h.finalize().as_bytes())) != r.content_hash {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "content hash mismatch"));
        }
        file.set_permissions(fs::Permissions::from_mode(if r.exec { 0o755 } else { 0o644 }))?;
        set_mtime(file, r.mtime_ns)?;
        // Before it's renamed into place, or a power cut could leave it empty there. On
        // macOS only as far as the disk's cache, which is quick ([`Applier::barrier`] does
        // the rest); `sync_data` would empty that too.
        #[cfg(target_os = "macos")]
        {
            use std::os::fd::AsRawFd;
            // SAFETY: the descriptor is open during the call.
            if unsafe { libc::fsync(file.as_raw_fd()) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        #[cfg(not(target_os = "macos"))]
        file.sync_data()?;
        staged.at = STAGED.fetch_add(1, Ordering::SeqCst);
        staged.hash = r.content_hash;
        Ok(staged)
    }
}

/// Read a chunk from wherever the index says it is: in the working tree, else in
/// the folder's trash (what sync replaced or deleted, e.g. the old side of a
/// rename). Verified against its id, since a file may have changed since it was
/// scanned.
pub fn read_chunk(root: &Path, trash: &Path, ro: &Mutex<Index>, key: &ChunkKey, id: &ChunkId) -> Option<Vec<u8>> {
    let kept = |idx: &Index| idx.kept_chunk(id).ok().flatten().filter(|d| key.id(d) == *id);
    // Not locked while reading: a slow disk would hold up every other reader.
    let (live, trashed) = {
        let idx = ro.lock().ok()?;
        let live = idx.chunk_locations(id).unwrap_or_default();
        let trashed = idx.trash_chunk_locations(id).unwrap_or_default();
        if live.is_empty() && trashed.is_empty() {
            return kept(&idx); // most chunks in a first sync: no second turn at the lock
        }
        (live, trashed)
    };
    let live = live.into_iter().filter_map(|(p, off, len)| Some((RelPath::new(&p).ok()?.to_path(root), off, len)));
    let trashed = trashed.into_iter().filter_map(|(p, off, len)| Some((trash_file(trash, &p)?, off, len)));
    for (abs, off, len) in live.chain(trashed) {
        let Ok(f) = File::open(&abs) else { continue };
        let mut buf = vec![0u8; len as usize];
        if f.read_exact_at(&mut buf, off).is_ok() && key.id(&buf) == *id {
            return Some(buf);
        }
    }
    kept(&*ro.lock().ok()?)
}

/// A trash entry's file, refusing anything that would leave the trash directory.
pub fn trash_file(trash: &Path, trash_path: &str) -> Option<PathBuf> {
    let p = Path::new(trash_path);
    p.components().all(|c| matches!(c, std::path::Component::Normal(_))).then(|| trash.join(p))
}

/// A local file (tracked, or in trash) whose content is `hash`, to clone instead
/// of assembling chunk by chunk.
pub fn local_copy(root: &Path, trash: &Path, idx: &Index, hash: &ContentHash, size: u64) -> Option<PathBuf> {
    for (p, in_trash) in idx.copies_of(hash, 8).ok()? {
        let abs = if in_trash { trash_file(trash, &p)? } else { RelPath::new(&p).ok()?.to_path(root) };
        if fs::symlink_metadata(&abs).is_ok_and(|m| m.is_file() && m.len() == size) {
            return Some(abs);
        }
    }
    None
}

fn set_mtime(f: &File, ns: i64) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let ts = libc::timespec { tv_sec: ns.div_euclid(1_000_000_000) as _, tv_nsec: ns.rem_euclid(1_000_000_000) as _ };
    let times = [ts, ts];
    // SAFETY: valid fd and a two-element timespec array.
    let rc = unsafe { libc::futimens(f.as_raw_fd(), times.as_ptr()) };
    if rc == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

pub fn mtime_ns(m: &fs::Metadata) -> i64 {
    m.mtime() * 1_000_000_000 + m.mtime_nsec()
}

/// The row, if it says that something is there.
fn live(row: Option<&FileRow>) -> Option<&FileRow> {
    row.filter(|r| r.kind != FileKind::Tombstone && r.local_state != LocalState::Ignored)
}

/// Is what's at `abs` (with `lstat` `m`) as the row says? `moved`: it was renamed since, which
/// changes its ctime.
fn is(abs: &Path, m: &fs::Metadata, r: &FileRow, moved: bool) -> bool {
    match r.kind {
        FileKind::Dir => m.is_dir(),
        FileKind::Symlink => {
            m.file_type().is_symlink()
                && fs::read_link(abs).ok().map(|t| t.as_os_str().as_bytes().to_vec()) == r.symlink_target
        }
        FileKind::File => {
            m.is_file()
                && m.len() == r.size
                && mtime_ns(m) == r.mtime_ns
                && (moved || m.ctime() * 1_000_000_000 + m.ctime_nsec() == r.ctime_ns)
                && m.ino() == r.inode
                && m.mode() == r.mode
        }
        FileKind::Tombstone => false,
    }
}

fn is_row(abs: &Path, row: Option<&FileRow>, moved: bool) -> bool {
    row.is_some_and(|r| fs::symlink_metadata(abs).is_ok_and(|m| is(abs, &m, r, moved)))
}

/// Who may read and write a file is up to this device: an edit from another one doesn't
/// change that (a private `.env` stays private). Whether it can be run is synced.
fn mode_after(old: u32, exec: bool) -> u32 {
    let old = old & 0o777;
    match exec {
        true if old & 0o111 == 0 => old | (old & 0o444) >> 2,
        true => old,
        false => old & !0o111,
    }
}

/// A new temp file name in `dir`.
fn temp_in(dir: &Path) -> PathBuf {
    let mut rnd = [0u8; 8];
    wormdrive_core::ids::getrandom_fill(&mut rnd);
    dir.join(format!(".~wd-{}.tmp", wormdrive_core::ids::hex(&rnd)))
}

pub(crate) fn stat_row(
    path: &str,
    m: &fs::Metadata,
    hash: Option<ContentHash>,
    target: Option<Vec<u8>>,
    state: LocalState,
) -> FileRow {
    let kind = if m.is_dir() {
        FileKind::Dir
    } else if m.file_type().is_symlink() {
        FileKind::Symlink
    } else {
        FileKind::File
    };
    FileRow {
        path: path.to_string(),
        kind,
        size: m.len(),
        mtime_ns: mtime_ns(m),
        ctime_ns: m.ctime() * 1_000_000_000 + m.ctime_nsec(),
        inode: m.ino(),
        mode: m.mode(),
        content_hash: hash,
        symlink_target: target,
        local_state: state,
        racy: false,
    }
}

pub(crate) fn is_wd_temp(name: &str) -> bool {
    name.starts_with(".~wd-") && name.ends_with(".tmp")
}

/// Where in `trash` what was at `rel` goes: the same path, with `~1`, `~2`, … after a
/// name that's taken. That can be a directory's too: `x` was a file and then `x/y`
/// one, both replaced in the same minute.
pub(crate) fn trash_dest(trash: &Path, rel: &str) -> PathBuf {
    let mut dest = trash.to_path_buf();
    let mut names = rel.split('/').filter(|n| !n.is_empty()).peekable();
    while let Some(name) = names.next() {
        let last = names.peek().is_none();
        let free = |p: &PathBuf| match fs::symlink_metadata(p) {
            Ok(m) => !last && m.is_dir(),
            Err(_) => true,
        };
        let numbered = (1..).map(|i| dest.join(format!("{name}~{i}")));
        dest = std::iter::once(dest.join(name)).chain(numbered).find(free).expect("endless");
    }
    dest
}

/// `worm restore --at` goes by it.
pub(crate) fn keep_mtime(from: &fs::Metadata, to: &Path) {
    if from.is_file()
        && let (Ok(t), Ok(f)) = (from.modified(), fs::File::open(to))
    {
        let _ = f.set_modified(t);
    }
}

pub(crate) fn copy_tree(src: &Path, dst: &Path) -> io::Result<()> {
    let m = fs::symlink_metadata(src)?;
    if m.is_dir() {
        fs::create_dir_all(dst)?;
        for e in fs::read_dir(src)? {
            let e = e?;
            copy_tree(&e.path(), &dst.join(e.file_name()))?;
        }
        Ok(())
    } else if m.file_type().is_symlink() {
        std::os::unix::fs::symlink(fs::read_link(src)?, dst)
    } else if m.is_file() {
        fs::copy(src, dst).map(|_| ())
    } else {
        Ok(()) // a pipe would block, a device has no end
    }
}

/// Does the filesystem at `root` keep whether a file can be run? exFAT says yes of all.
pub fn keeps_exec(root: &Path) -> bool {
    let tmp = temp_in(root);
    let mode = |m: u32| {
        fs::set_permissions(&tmp, fs::Permissions::from_mode(m)).is_ok()
            && fs::symlink_metadata(&tmp).is_ok_and(|md| (md.mode() & 0o111 != 0) == (m & 0o111 != 0))
    };
    if File::create(&tmp).is_err() {
        return true; // can't tell
    }
    let keeps = mode(0o644) && mode(0o755);
    let _ = fs::remove_file(&tmp);
    keeps
}

fn probe_case_insensitive(root: &Path) -> bool {
    let mut rnd = [0u8; 6];
    wormdrive_core::ids::getrandom_fill(&mut rnd);
    let name = format!(".~wd-case-{}.tmp", wormdrive_core::ids::hex(&rnd));
    let p = root.join(&name);
    if File::create(&p).is_err() {
        return cfg!(target_os = "macos");
    }
    let upper = root.join(name.to_uppercase());
    let res = fs::symlink_metadata(&upper).is_ok();
    let _ = fs::remove_file(&p);
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn applier(t: &Path) -> Applier {
        let root = t.join("root");
        fs::create_dir_all(&root).unwrap();
        let engine = wormdrive_ignore::IgnoreEngine::new(&root, wormdrive_ignore::IgnoreConfig::hermetic());
        Applier::new(Arc::new(IgnoreTree::new(Arc::new(engine))), t.join("trash"))
    }

    fn rec(path: &str, kind: FileKind, body: &str) -> Record {
        let file = kind == FileKind::File;
        Record {
            path: path.into(),
            version: Default::default(),
            kind,
            exec: false,
            mtime_ns: 1_700_000_000_000_000_000,
            size: if file { body.len() as u64 } else { 0 },
            content_hash: file.then(|| ContentHash(*blake3::hash(body.as_bytes()).as_bytes())),
            chunks: Vec::new(),
            symlink_target: (kind == FileKind::Symlink).then(|| body.as_bytes().to_vec()),
            author: wormdrive_core::ShortId(1),
            committed_ns: 0,
            batch: None,
            batch_end: None,
            batch_logs: Vec::new(),
        }
    }

    /// Install `target`, with whatever is at its path now in the index.
    fn put(a: &Applier, target: Record) -> Outcome {
        let staged = target.clone();
        put_staged(a, target, &staged, b"remote")
    }

    /// `target`, with what was staged for `of`.
    fn put_staged(a: &Applier, target: Record, of: &Record, content: &[u8]) -> Outcome {
        let mut idx = Index::open_in_memory().unwrap();
        let abs = a.abs(&target.path).unwrap();
        if let Ok(m) = fs::symlink_metadata(&abs) {
            let row = stat_row(&target.path, &m, None, None, LocalState::InSync);
            idx.write(|w| w.upsert_file(&row)).unwrap();
        }
        let base = match idx.get_synced(&target.path).unwrap() {
            Some((r, s)) => Base { row: Some(r), version: s.version },
            None => Base { row: None, version: Default::default() },
        };
        let mut staged = HashMap::new();
        if target.kind == FileKind::File {
            let mut st = a.stage_at_root().unwrap();
            st.write_at(0, content).unwrap();
            staged.insert(target.path.clone(), st.finish(of).unwrap());
        }
        let job = Job {
            path: target.path.clone(),
            base,
            target,
            write: true,
            publish: false,
            copies: Vec::new(),
            from: None,
            losers: Vec::new(),
            optional: false,
        };
        a.install(&idx, job, staged, Vec::new())
    }

    /// Save a file like an editor does, right before (or after) it's replaced.
    fn save_at(a: &mut Applier, t: &Path, after: bool) {
        let tmp = t.join("editor.tmp");
        fs::write(&tmp, "my edit").unwrap();
        a.hook = Box::new(move |abs, now| {
            if now == after {
                fs::rename(&tmp, abs).unwrap();
            }
        });
    }

    fn temps(root: &Path) -> usize {
        fs::read_dir(root).unwrap().flatten().filter(|e| is_wd_temp(&e.file_name().to_string_lossy())).count()
    }

    /// A save that lands after the last look at the file, but before it's replaced.
    #[test]
    fn a_save_just_before_is_kept() {
        use FileKind::*;
        for swaps in [true, false] {
            for (was, kind) in
                [(true, File), (true, Tombstone), (true, Dir), (true, Symlink), (false, File), (false, Symlink)]
            {
                let t = tempfile::tempdir().unwrap();
                let mut a = applier(t.path());
                a.swaps = swaps;
                let f = a.root().join("f");
                if was {
                    fs::write(&f, "old").unwrap();
                }
                save_at(&mut a, t.path(), false);
                let what = format!("{kind:?}, was there: {was}, swaps: {swaps}");
                assert!(matches!(put(&a, rec("f", kind, "remote")), Outcome::Stale { .. }), "{what}");
                assert_eq!(fs::read_to_string(&f).unwrap(), "my edit", "{what}");
                assert_eq!(temps(a.root()), 0, "{what}");
            }
        }
    }

    /// One that lands right after: it must not look like it's in sync.
    #[test]
    fn a_save_just_after_is_seen() {
        for kind in [FileKind::File, FileKind::Symlink] {
            let t = tempfile::tempdir().unwrap();
            let mut a = applier(t.path());
            let f = a.root().join("f");
            fs::write(&f, "old").unwrap();
            save_at(&mut a, t.path(), true);
            let Outcome::Done { written, .. } = put(&a, rec("f", kind, "remote")) else { panic!("{kind:?}") };
            assert_eq!(fs::read_to_string(&f).unwrap(), "my edit");
            assert!(written[0].row.racy && !a.disk_matches("f", Some(&written[0].row)), "{kind:?}");
        }
    }

    /// Without anyone in between: the old one is in trash, and the row is right.
    #[test]
    fn replaced_files_go_to_trash() {
        for swaps in [true, false] {
            let t = tempfile::tempdir().unwrap();
            let mut a = applier(t.path());
            a.swaps = swaps;
            let f = a.root().join("f");
            fs::write(&f, "old").unwrap();
            let Outcome::Done { written, .. } = put(&a, rec("f", FileKind::File, "remote")) else { panic!() };
            assert_eq!(fs::read_to_string(&f).unwrap(), "remote");
            assert!(!written[0].row.racy && a.disk_matches("f", Some(&written[0].row)));
            let kept = a.take_trashed();
            assert_eq!(kept.len(), 1);
            let old = trash_file(&t.path().join("trash"), &kept[0].trash_path).unwrap();
            assert_eq!((kept[0].path.as_str(), fs::read_to_string(old).unwrap().as_str()), ("f", "old"));
            assert_eq!(temps(a.root()), 0);
        }
    }

    /// `a` is a symlink here: what's below it isn't in the folder.
    #[test]
    fn nothing_is_written_through_a_symlink() {
        let t = tempfile::tempdir().unwrap();
        let (a, out) = (applier(t.path()), t.path().join("outside"));
        fs::create_dir_all(out.join("b")).unwrap();
        fs::write(out.join("b/x"), "theirs").unwrap();
        std::os::unix::fs::symlink(&out, a.root().join("a")).unwrap();
        for (path, kind) in [("a/b/new", FileKind::File), ("a/b/c", FileKind::Dir), ("a/new", FileKind::Symlink)] {
            assert!(matches!(put(&a, rec(path, kind, "remote")), Outcome::Unavailable { .. }), "{path}");
        }
        assert!(matches!(put(&a, rec("a/b/x", FileKind::Tombstone, "")), Outcome::Stale { .. }));
        assert_eq!(fs::read_dir(&out).unwrap().count(), 1);
        assert_eq!(fs::read_dir(out.join("b")).unwrap().count(), 1);
    }

    /// `lib/new` doesn't go into `Lib`, where the two are the same name.
    #[test]
    fn directories_that_differ_in_case() {
        let t = tempfile::tempdir().unwrap();
        let a = applier(t.path());
        if !a.case_insensitive() {
            return;
        }
        fs::create_dir(a.root().join("Lib")).unwrap();
        assert!(matches!(put(&a, rec("lib/new", FileKind::File, "remote")), Outcome::Collision { .. }));
        assert!(a.still_collides("lib/new") && !a.still_collides("Lib/new"));
        assert_eq!(fs::read_dir(a.root().join("Lib")).unwrap().count(), 0);
        fs::rename(a.root().join("Lib"), a.root().join("other")).unwrap();
        assert!(!a.still_collides("lib/new"));
        assert!(matches!(put(&a, rec("lib/new", FileKind::File, "remote")), Outcome::Done { .. }));
    }

    /// Temp files in a directory that goes away are deleted, not kept as versions.
    #[test]
    fn removed_directories_leave_no_temp_files_in_trash() {
        let t = tempfile::tempdir().unwrap();
        let a = applier(t.path());
        let dir = a.root().join("d");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join(".~wd-0123.tmp"), "").unwrap();
        assert!(a.remove_dir("d", &dir, &t.path().join("trash/now")).is_ok());
        assert!(!dir.exists() && a.trashed.lock().unwrap().is_empty());
    }

    /// A path that was a file and then a directory (or the reverse) in the same minute.
    #[test]
    fn trash_keeps_a_file_and_a_directory_of_the_same_name() {
        let t = tempfile::tempdir().unwrap();
        let (a, root, to) = (applier(t.path()), t.path().join("root"), t.path().join("trash/now"));
        let put = |rel: &str, text: &str| {
            fs::create_dir_all(root.join(rel).parent().unwrap()).unwrap();
            fs::write(root.join(rel), text).unwrap();
            a.to_trash(rel, &root.join(rel), &to, true).unwrap();
        };
        put("d/x", "1");
        for (rel, text) in [("d/x/y", "2"), ("d/x/z", "3"), ("d/x/y", "4")] {
            put(rel, text);
        }
        fs::remove_dir(root.join("d/x")).unwrap();
        put("d/x", "5");
        let kept: Vec<(String, String)> = std::mem::take(&mut *a.trashed.lock().unwrap())
            .into_iter()
            .map(|e| (e.path, fs::read_to_string(trash_file(&t.path().join("trash"), &e.trash_path).unwrap()).unwrap()))
            .collect();
        let want = [("d/x", "1"), ("d/x/y", "2"), ("d/x/z", "3"), ("d/x/y", "4"), ("d/x", "5")];
        assert_eq!(kept, want.map(|(p, s)| (p.to_string(), s.to_string())));
    }

    /// A move to trash that failed leaves no entry.
    #[test]
    fn failed_move_to_trash() {
        let t = tempfile::tempdir().unwrap();
        let (a, root, trash) = (applier(t.path()), t.path().join("root"), t.path().join("trash"));
        fs::create_dir_all(trash.join("now")).unwrap();
        fs::write(root.join("f"), "x").unwrap();
        let to = trash.join("now");
        let mode = |m| fs::set_permissions(&to, fs::Permissions::from_mode(m)).unwrap();
        mode(0o555);
        let failed = a.to_trash("f", &root.join("f"), &to, true).is_err();
        mode(0o755);
        if failed {
            assert!(root.join("f").exists());
            assert!(a.trashed.lock().unwrap().is_empty());
        } // else: root may write anywhere
    }

    /// Where files can't be swapped, the old one is copied to trash first. If replacing it
    /// fails then, each try would leave one more.
    #[test]
    fn a_failed_replace_leaves_nothing_in_trash() {
        let t = tempfile::tempdir().unwrap();
        let mut a = applier(t.path());
        a.swaps = false;
        let (d, trash) = (a.root().join("d"), t.path().join("trash"));
        fs::create_dir(&d).unwrap();
        fs::write(d.join("f"), "old").unwrap();
        let mode = |m| fs::set_permissions(&d, fs::Permissions::from_mode(m)).unwrap();
        mode(0o555);
        let outcome = put(&a, rec("d/f", FileKind::File, "remote"));
        mode(0o755);
        if matches!(outcome, Outcome::Done { .. }) {
            return; // root may write anywhere
        }
        assert!(matches!(outcome, Outcome::Unavailable { .. }));
        assert_eq!(a.waiting().len(), 1);
        assert_eq!(fs::read_to_string(d.join("f")).unwrap(), "old");
        assert!(a.take_trashed().is_empty());
        let now = fs::read_dir(&trash).unwrap().next().unwrap().unwrap().path();
        assert_eq!(fs::read_dir(now.join("d")).unwrap().count(), 0);
        assert!(matches!(put(&a, rec("d/f", FileKind::File, "remote")), Outcome::Done { .. }));
        assert!(a.waiting().is_empty());
    }

    /// Who may read a file is this device's business; whether it's a program is synced.
    #[test]
    fn a_private_file_stays_private() {
        for (old, exec, new) in
            [(0o600, false, 0o600), (0o600, true, 0o700), (0o750, false, 0o640), (0o664, false, 0o664)]
        {
            let t = tempfile::tempdir().unwrap();
            let a = applier(t.path());
            let f = a.root().join(".env");
            fs::write(&f, "old").unwrap();
            fs::set_permissions(&f, fs::Permissions::from_mode(old)).unwrap();
            let target = Record { exec, ..rec(".env", FileKind::File, "remote") };
            let Outcome::Done { written, .. } = put(&a, target) else { panic!("{old:o}") };
            assert_eq!(fs::metadata(&f).unwrap().mode() & 0o777, new);
            assert!(a.disk_matches(".env", Some(&written[0].row)));
        }
    }

    fn fifo(p: &Path) {
        let c = std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
        // SAFETY: a NUL-terminated string that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
    }

    /// What never syncs in a directory that goes away: a pipe goes with it, a file whose
    /// name can't be synced keeps it, and the user is told.
    #[test]
    fn removed_directories_with_things_that_never_sync() {
        let t = tempfile::tempdir().unwrap();
        let a = applier(t.path());
        let dir = a.root().join("d");
        fs::create_dir(&dir).unwrap();
        fifo(&dir.join("pipe"));
        // (APFS refuses such names.)
        let odd = dir.join(OsStr::from_bytes(b"caf\xe9"));
        if fs::write(&odd, "only here").is_ok() {
            assert!(matches!(put(&a, rec("d", FileKind::Tombstone, "")), Outcome::Unavailable { .. }));
            assert!(a.waiting()[0].1.contains("isn't synced"));
            assert!(dir.join("pipe").exists());
            fs::remove_file(&odd).unwrap();
        }
        assert!(matches!(put(&a, rec("d", FileKind::Tombstone, "")), Outcome::Done { .. }));
        assert!(!dir.exists() && a.waiting().is_empty());
    }

    /// Reading a pipe waits for someone to write into it.
    #[test]
    fn pipes_arent_copied() {
        let t = tempfile::tempdir().unwrap();
        let (from, to) = (t.path().join("a"), t.path().join("b"));
        fs::create_dir(&from).unwrap();
        fs::write(from.join("f"), "x").unwrap();
        fifo(&from.join("pipe"));
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(copy_tree(&from, &to).is_ok()));
        assert_eq!(rx.recv_timeout(std::time::Duration::from_secs(10)), Ok(true));
        assert_eq!(fs::read_dir(t.path().join("b")).unwrap().count(), 1);
    }

    /// Temp files that a crash left can hold what someone saved.
    #[test]
    fn old_temp_files_go_to_trash() {
        let t = tempfile::tempdir().unwrap();
        let a = applier(t.path());
        for (name, text) in [(".~wd-1.tmp", "mine"), (".~wd-2.tmp", ""), ("doc", "x")] {
            fs::write(a.root().join(name), text).unwrap();
        }
        let found = [".~wd-1.tmp", ".~wd-2.tmp", "doc", ".~wd-gone.tmp"].map(|p| RelPath::new(p).unwrap());
        assert_eq!(a.sweep(found.iter(), Duration::from_secs(60)), 0);
        assert_eq!(a.sweep(found.iter(), Duration::ZERO), 2);
        assert!(a.root().join("doc").exists() && temps(a.root()) == 0);
        let kept = a.take_trashed();
        assert_eq!(kept.len(), 1);
        assert_eq!(
            fs::read_to_string(trash_file(&t.path().join("trash"), &kept[0].trash_path).unwrap()).unwrap(),
            "mine"
        );
    }

    /// Nothing is written into the mount point of a disk that isn't connected.
    #[test]
    fn a_disk_in_the_folder_that_is_away() {
        let t = tempfile::tempdir().unwrap();
        let a = applier(t.path());
        fs::create_dir(a.root().join("disk")).unwrap();
        let idx = Index::open_in_memory().unwrap();
        let job = |path: &str| Job {
            path: path.into(),
            base: Base { row: None, version: Default::default() },
            target: rec(path, FileKind::Dir, ""),
            write: true,
            publish: false,
            copies: Vec::new(),
            from: None,
            losers: Vec::new(),
            optional: false,
        };
        assert!(matches!(a.check(&idx, &job("disk/new")), Check::Ok));
        idx.set_mounts(&["disk".into()]).unwrap();
        assert!(matches!(a.check(&idx, &job("disk/new")), Check::Away));
        assert!(matches!(a.check(&idx, &job("disk2")), Check::Ok));
    }

    /// Where inode numbers change on their own, the root has to be on the same disk.
    #[test]
    fn a_root_whose_inode_number_changes() {
        let t = tempfile::tempdir().unwrap();
        let mut a = applier(t.path());
        let (root, away) = (a.root().to_path_buf(), t.path().join("away"));
        a.root_id = None;
        a.unstable_root();
        assert!(matches!(put(&a, rec("f", FileKind::File, "remote")), Outcome::Done { .. }));
        fs::rename(&root, &away).unwrap();
        assert!(!a.root_there());
        fs::create_dir(&root).unwrap();
        assert!(a.root_there());
        a.root_dev = a.root_dev.map(|d| d + 1);
        assert!(matches!(put(&a, rec("g", FileKind::File, "remote")), Outcome::Stale { .. }));
        assert!(!root.join("g").exists());
    }

    /// Content that's not the version it would be recorded as isn't put in place.
    #[test]
    fn another_versions_content_is_refused() {
        let t = tempfile::tempdir().unwrap();
        let a = applier(t.path());
        let (new, old) = (rec("f", FileKind::File, "new"), rec("f", FileKind::File, "old"));
        assert!(matches!(put_staged(&a, new, &old, b"old"), Outcome::Unavailable { .. }));
        assert!(!a.root.join("f").exists());
    }
}
