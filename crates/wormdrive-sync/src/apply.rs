//! The applier: carries out [`Job`]s on the real working tree
//! (docs/internals/sync-model.md, "Applying remote changes").
//!
//! 1. [`Applier::check`]: the index still says what it said when the job was
//!    planned, and the disk still matches the index. If not, there's an unscanned
//!    local edit: scan first ([`Check::Stale`]).
//! 2. File content is assembled into a temp file in the target's directory
//!    ([`Staging`]), verified against the content hash, and given its mode and mtime.
//! 3. [`Applier::install`]: check again, move what's there to trash (a hard link,
//!    so it's free), rename the temp file into place, and report the resulting stat
//!    so the index can record it (echo suppression: the watcher's event for our own
//!    write finds a stat match).

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use wormdrive_chunk::{ChunkId, ChunkKey, ChunkRef, ContentHash};
use wormdrive_core::{FileKind, Record, RelPath};
use wormdrive_ignore::IgnoreTree;
use wormdrive_index::{FileRow, Index, LocalState, TrashEntry};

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
}

pub struct Applier {
    root: PathBuf,
    tree: Arc<IgnoreTree>,
    trash: PathBuf,
    case_insensitive: bool,
    /// What [`Applier::install`] moved to trash since the last
    /// [`Applier::take_trashed`]: the caller records it in the index (before
    /// committing the outcomes, while the old chunk rows are still there).
    trashed: Mutex<Vec<TrashEntry>>,
    /// Directories installed into, not synced yet (Linux).
    unsynced: Mutex<std::collections::BTreeSet<PathBuf>>,
}

/// A temp file being filled with a record's content. Removed if dropped unfinished.
pub struct Staging {
    pub tmp: PathBuf,
    file: File,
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
}

impl Drop for Staged {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.tmp); // no-op once renamed into place
    }
}

impl Applier {
    pub fn new(tree: Arc<IgnoreTree>, trash: PathBuf) -> Applier {
        let root = tree.engine().root().to_path_buf();
        let case_insensitive = probe_case_insensitive(&root);
        Applier { root, tree, trash, case_insensitive, trashed: Mutex::new(Vec::new()), unsynced: Mutex::default() }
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
        fs::symlink_metadata(self.abs(path)).is_ok() && !self.exact_name_exists(path)
    }

    pub fn case_insensitive(&self) -> bool {
        self.case_insensitive
    }

    pub(crate) fn abs(&self, path: &str) -> PathBuf {
        RelPath::new(path).map(|r| r.to_path(&self.root)).unwrap_or_else(|_| self.root.join(path))
    }

    /// Is the job still valid against the index and the disk?
    pub fn check(&self, idx: &Index, job: &Job) -> Check {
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
            if base.is_absent() && fs::symlink_metadata(self.abs(path)).is_ok() {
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
        let abs = self.abs(path);
        let (Some(dir), Some(name)) = (abs.parent(), abs.file_name()) else { return true };
        match fs::read_dir(dir) {
            Ok(rd) => rd.flatten().any(|e| e.file_name() == name),
            Err(_) => true,
        }
    }

    /// Does the disk at `path` match the index row (by stat)?
    pub fn disk_matches(&self, path: &str, row: Option<&FileRow>) -> bool {
        let abs = self.abs(path);
        let md = wormdrive_core::disk::lstat(&abs);
        let live = row.filter(|r| r.kind != FileKind::Tombstone && r.local_state != LocalState::Ignored);
        match (live, md) {
            (None, Err(e)) => e.kind() == io::ErrorKind::NotFound,
            (None, Ok(_)) => false,
            (Some(_), Err(_)) => false,
            (Some(r), Ok(m)) => match r.kind {
                FileKind::Dir => m.is_dir(),
                FileKind::Symlink => {
                    m.file_type().is_symlink()
                        && fs::read_link(&abs).ok().map(|t| t.as_os_str().as_bytes().to_vec()) == r.symlink_target
                }
                FileKind::File => {
                    m.is_file()
                        && m.len() == r.size
                        && mtime_ns(&m) == r.mtime_ns
                        && m.ctime() * 1_000_000_000 + m.ctime_nsec() == r.ctime_ns
                        && m.ino() == r.inode
                        && m.mode() == r.mode
                }
                FileKind::Tombstone => false,
            },
        }
    }

    /// Start a temp file for `r` next to its target. Creates missing parent
    /// directories (reported in `created` so they can be indexed).
    pub fn stage(&self, r: &Record, created: &mut Vec<Written>) -> io::Result<Staging> {
        let abs = self.abs(&r.path);
        let dir = abs.parent().unwrap_or(&self.root).to_path_buf();
        self.ensure_dir(&r.path, created)?;
        let mut rnd = [0u8; 8];
        wormdrive_core::ids::getrandom_fill(&mut rnd);
        let tmp = dir.join(format!(".~wd-{}.tmp", wormdrive_core::ids::hex(&rnd)));
        let file = OpenOptions::new().read(true).write(true).create_new(true).open(&tmp)?;
        Ok(Staging { tmp, file, done: false })
    }

    /// Start a temp file in the folder's root, for a record installed later in a
    /// directory that may not exist yet ([`Applier::install`] creates it then).
    pub fn stage_at_root(&self) -> io::Result<Staging> {
        let mut rnd = [0u8; 8];
        wormdrive_core::ids::getrandom_fill(&mut rnd);
        let tmp = self.root.join(format!(".~wd-{}.tmp", wormdrive_core::ids::hex(&rnd)));
        let file = OpenOptions::new().read(true).write(true).create_new(true).open(&tmp)?;
        Ok(Staging { tmp, file, done: false })
    }

    /// Create the parent directories of `path` that don't exist yet.
    pub(crate) fn ensure_dir(&self, path: &str, created: &mut Vec<Written>) -> io::Result<()> {
        let rel = RelPath::new(path).map_err(|e| io::Error::other(e.to_string()))?;
        let mut missing = Vec::new();
        let mut cur = rel.parent();
        while let Some(p) = cur.filter(|p| !p.is_root()) {
            match fs::symlink_metadata(p.to_path(&self.root)) {
                Ok(m) if m.is_dir() => break,
                Ok(_) => {
                    return Err(io::Error::new(io::ErrorKind::NotADirectory, format!("{p} is not a directory")));
                }
                Err(_) => missing.push(p.clone()),
            }
            cur = p.parent();
        }
        for p in missing.into_iter().rev() {
            let abs = p.to_path(&self.root);
            match fs::create_dir(&abs) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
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
        match self.check(idx, &job) {
            Check::Ok => {}
            Check::Stale(_) => return Outcome::Stale { job },
            Check::Ignored => return Outcome::Ignored { job },
            Check::Collision(p) if p == job.path => return Outcome::Collision { job },
            // A conflict copy's name collides: rare enough to just try again later.
            Check::Collision(_) => return Outcome::Unavailable { job },
        }
        let stamp = wormdrive_core::record::utc_minute(wormdrive_core::now_ns()).replace('-', "T");
        let trash = self.trash.join(stamp);
        let mut written = std::mem::take(&mut created);
        let mut todo: Vec<&Record> = Vec::new();
        if job.write {
            todo.push(&job.target);
        }
        for c in &job.copies {
            if c.record.kind != FileKind::Tombstone
                && RelPath::new(&c.record.path).is_ok_and(|r| !self.tree.lookup(&r, false).is_ignored())
            {
                todo.push(&c.record);
            }
        }
        let mut dirs = Vec::new();
        for r in todo {
            match self.place(r, staged.remove(&r.path), &trash, &mut written) {
                Ok(()) => dirs.push(self.abs(&r.path).parent().map(Path::to_path_buf)),
                Err(Place::Stale) => return Outcome::Stale { job },
                Err(Place::Later(why)) => {
                    eprintln!("wormdrive: can't write {} yet: {why}", r.path);
                    return Outcome::Unavailable { job };
                }
            }
        }
        if cfg!(target_os = "linux") {
            self.unsynced.lock().expect("unsynced lock").extend(dirs.into_iter().flatten());
        }
        Outcome::Done { job, written }
    }

    /// Make what was installed since the last call survive a power cut: call it before
    /// the index says it's there.
    pub fn sync_dirs(&self) {
        for d in std::mem::take(&mut *self.unsynced.lock().expect("unsynced lock")) {
            if let Ok(f) = File::open(&d) {
                let _ = f.sync_all();
            }
        }
    }

    fn place(&self, r: &Record, staged: Option<Staged>, trash: &Path, written: &mut Vec<Written>) -> Result<(), Place> {
        let abs = self.abs(&r.path);
        let existing = fs::symlink_metadata(&abs).ok();
        let io = |e: io::Error| Place::Later(e.to_string());
        match r.kind {
            FileKind::Tombstone => {
                match existing {
                    None => {}
                    Some(m) if m.is_dir() => self.remove_dir(&r.path, &abs, trash)?,
                    Some(_) => self.to_trash(&r.path, &abs, trash, true).map_err(io)?,
                }
                Ok(())
            }
            FileKind::Dir => {
                match existing {
                    Some(m) if m.is_dir() => {}
                    Some(_) => {
                        self.to_trash(&r.path, &abs, trash, true).map_err(io)?;
                        self.ensure_dir(&r.path, written).map_err(io)?;
                        fs::create_dir(&abs).map_err(io)?;
                    }
                    None => {
                        self.ensure_dir(&r.path, written).map_err(io)?;
                        fs::create_dir(&abs).map_err(io)?;
                    }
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
                let mut rnd = [0u8; 8];
                wormdrive_core::ids::getrandom_fill(&mut rnd);
                let tmp = dir.join(format!(".~wd-{}.tmp", wormdrive_core::ids::hex(&rnd)));
                std::os::unix::fs::symlink(OsStr::from_bytes(&target), &tmp).map_err(io)?;
                let staged = Staged { tmp };
                self.replace(&r.path, &abs, existing.as_ref(), &staged.tmp, trash)?;
                let m = fs::symlink_metadata(&abs).map_err(io)?;
                written.push(Written {
                    row: stat_row(&r.path, &m, None, Some(target), LocalState::InSync),
                    chunks: Vec::new(),
                });
                Ok(())
            }
            FileKind::File => {
                let staged = staged.ok_or_else(|| Place::Later("content not staged".into()))?;
                self.ensure_dir(&r.path, written).map_err(io)?;
                self.replace(&r.path, &abs, existing.as_ref(), &staged.tmp, trash)?;
                let m = fs::symlink_metadata(&abs).map_err(io)?;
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
                written.push(Written { row: stat_row(&r.path, &m, r.content_hash, None, LocalState::InSync), chunks });
                Ok(())
            }
        }
    }

    /// Rename `tmp` onto `abs`, keeping what was there in trash.
    fn replace(
        &self,
        rel: &str,
        abs: &Path,
        existing: Option<&fs::Metadata>,
        tmp: &Path,
        trash: &Path,
    ) -> Result<(), Place> {
        let io = |e: io::Error| Place::Later(e.to_string());
        match existing {
            Some(m) if m.is_dir() => self.remove_dir(rel, abs, trash)?,
            Some(_) => self.to_trash(rel, abs, trash, false).map_err(io)?,
            None => {}
        }
        fs::rename(tmp, abs).map_err(io)
    }

    /// Remove a directory that the sync state says is gone. Its tracked children
    /// were removed by their own records; anything left must be ignored here (moved
    /// to trash) or it's an unscanned local file (the job is stale).
    fn remove_dir(&self, rel: &str, abs: &Path, trash: &Path) -> Result<(), Place> {
        let io = |e: io::Error| Place::Later(e.to_string());
        let Ok(rel_path) = RelPath::new(rel) else { return Err(Place::Stale) };
        let entries: Vec<_> = fs::read_dir(abs).map_err(io)?.flatten().collect();
        for e in &entries {
            let name = e.file_name();
            let Some(name) = name.to_str() else { return Err(Place::Stale) };
            let Ok(child) = rel_path.join(name) else { return Err(Place::Stale) };
            let is_dir = e.file_type().is_ok_and(|t| t.is_dir());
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
    pub(crate) fn to_trash(&self, rel: &str, abs: &Path, trash: &Path, remove: bool) -> io::Result<()> {
        let dest = trash.join(rel);
        if let Some(p) = dest.parent() {
            fs::create_dir_all(p)?;
        }
        let dest = unique(dest);
        let md = fs::symlink_metadata(abs)?;
        let moved = remove
            && match fs::rename(abs, &dest) {
                Ok(()) => true,
                Err(e) if e.raw_os_error() == Some(libc::EXDEV) => false,
                Err(e) => return Err(e),
            };
        if !moved && (remove || !md.is_file() || fs::hard_link(abs, &dest).is_err()) {
            copy_tree(abs, &dest)?;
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
            (false, _) => Ok(()),
            (true, true) => fs::remove_dir_all(abs),
            (true, false) => fs::remove_file(abs),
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
        self.file = reopen?;
        res.map(|_| ())
    }

    pub fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.file.write_all_at(data, offset)
    }

    /// Verify the content, set mode and mtime. On any mismatch the temp file is removed.
    pub fn finish(mut self, r: &Record) -> io::Result<Staged> {
        // From here on the Staged guard owns (and cleans up) the temp file.
        self.done = true;
        let staged = Staged { tmp: self.tmp.clone() };
        let file = &mut self.file;
        file.flush()?;
        file.set_len(r.size)?;
        file.seek(SeekFrom::Start(0))?;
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

/// `p`, or `p~1`, `p~2`, … if taken.
fn unique(p: PathBuf) -> PathBuf {
    if fs::symlink_metadata(&p).is_err() {
        return p;
    }
    for i in 1.. {
        let mut s = p.as_os_str().to_os_string();
        s.push(format!("~{i}"));
        let c = PathBuf::from(s);
        if fs::symlink_metadata(&c).is_err() {
            return c;
        }
    }
    unreachable!()
}

fn copy_tree(src: &Path, dst: &Path) -> io::Result<()> {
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
    } else {
        fs::copy(src, dst).map(|_| ())
    }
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
}
