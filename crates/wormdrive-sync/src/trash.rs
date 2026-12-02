//! The folder's trash (docs/04-sync-model.md, "Trash and version history"):
//! everything sync replaced or deleted, under `trash/<YYYYMMDDTHHMM>/<path>`.
//!
//! The applier moves things there and the index records each entry (with its chunk
//! layout, so the content can be reused, e.g. for the new side of a rename). This
//! module expires old entries and restores them.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use wormdrive_core::{FileKind, RelPath};
use wormdrive_index::{Index, TrashEntry};

use crate::apply::trash_file;

/// Default retention.
pub const KEEP_DAYS: u64 = 30;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Expired {
    pub entries: u64,
    pub bytes: u64,
}

/// Delete trash entries older than `cutoff_ns`, plus stamp directories older than
/// that which the index doesn't know about (trash from before M3), and empty ones.
pub fn expire(idx: &mut Index, trash: &Path, cutoff_ns: i64) -> Result<Expired, crate::Error> {
    let mut out = Expired::default();
    let old = idx.trash_before(cutoff_ns)?;
    if !old.is_empty() {
        let tx = idx.tx()?;
        for e in &old {
            if let Some(p) = trash_file(trash, &e.trash_path) {
                let _ = remove_any(&p);
            }
            tx.w().trash_remove(&e.trash_path)?;
            out.entries += 1;
            out.bytes += e.size;
        }
        tx.commit()?;
    }
    let cutoff_stamp = wormdrive_core::record::utc_minute(cutoff_ns).replace('-', "T");
    if let Ok(rd) = fs::read_dir(trash) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if !is_stamp(&name) {
                continue;
            }
            let p = e.path();
            if name < cutoff_stamp {
                // Untracked old trash: whatever is left in it has expired.
                if idx.trash_under("")?.iter().all(|t| !t.trash_path.starts_with(&format!("{name}/"))) {
                    let _ = fs::remove_dir_all(&p);
                    continue;
                }
            }
            prune_empty(&p);
        }
    }
    Ok(out)
}

fn is_stamp(name: &str) -> bool {
    name.len() == 13
        && name.as_bytes()[8] == b'T'
        && name.bytes().enumerate().all(|(i, b)| i == 8 || b.is_ascii_digit())
}

/// Remove empty directories under (and including) `dir`.
fn prune_empty(dir: &Path) -> bool {
    let Ok(rd) = fs::read_dir(dir) else { return false };
    let mut empty = true;
    for e in rd.flatten() {
        let is_dir = e.file_type().is_ok_and(|t| t.is_dir());
        if !(is_dir && prune_empty(&e.path())) {
            empty = false;
        }
    }
    empty && fs::remove_dir(dir).is_ok()
}

fn remove_any(p: &Path) -> io::Result<()> {
    match fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => fs::remove_dir_all(p),
        Ok(_) => fs::remove_file(p),
        Err(e) => Err(e),
    }
}

/// For each path at or below `path`, the newest trash entry at or before `at_ns`.
pub fn latest(idx: &Index, path: &str, at_ns: i64) -> Result<Vec<TrashEntry>, crate::Error> {
    let mut by_path: std::collections::BTreeMap<String, TrashEntry> = Default::default();
    for e in idx.trash_under(path)? {
        if e.at_ns <= at_ns {
            by_path.insert(e.path.clone(), e); // oldest first, so the last one wins
        }
    }
    Ok(by_path.into_values().collect())
}

/// What [`restore_entry`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum Restored {
    Done(PathBuf),
    /// Something is already at the destination.
    Exists(PathBuf),
    /// The trash entry's file is gone.
    Missing,
}

/// Copy a trash entry back to `dest` (atomically, via a temp file next to it). The
/// daemon sees a new file there and syncs it like any local change.
pub fn restore_entry(trash: &Path, e: &TrashEntry, dest: &Path) -> io::Result<Restored> {
    let Some(src) = trash_file(trash, &e.trash_path) else { return Ok(Restored::Missing) };
    let Ok(md) = fs::symlink_metadata(&src) else { return Ok(Restored::Missing) };
    if fs::symlink_metadata(dest).is_ok() {
        return Ok(Restored::Exists(dest.to_path_buf()));
    }
    if let Some(p) = dest.parent() {
        fs::create_dir_all(p)?;
    }
    let mut rnd = [0u8; 8];
    wormdrive_core::ids::getrandom_fill(&mut rnd);
    let tmp = dest.with_file_name(format!(".~wd-{}.tmp", wormdrive_core::ids::hex(&rnd)));
    let res = (|| {
        if md.is_dir() {
            copy_dir(&src, &tmp)
        } else if md.file_type().is_symlink() {
            std::os::unix::fs::symlink(fs::read_link(&src)?, &tmp)
        } else {
            fs::copy(&src, &tmp).map(|_| ())
        }
    })();
    if let Err(e) = res {
        let _ = remove_any(&tmp);
        return Err(e);
    }
    fs::rename(&tmp, dest)?;
    Ok(Restored::Done(dest.to_path_buf()))
}

fn copy_dir(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for e in fs::read_dir(src)? {
        let e = e?;
        let m = e.file_type()?;
        let to = dst.join(e.file_name());
        if m.is_dir() {
            copy_dir(&e.path(), &to)?;
        } else if m.is_symlink() {
            std::os::unix::fs::symlink(fs::read_link(e.path())?, &to)?;
        } else {
            fs::copy(e.path(), &to)?;
        }
    }
    Ok(())
}

/// Where a trash entry goes back to in the folder.
pub fn original(root: &Path, e: &TrashEntry) -> Option<PathBuf> {
    RelPath::new(&e.path).ok().map(|r| r.to_path(root))
}

/// Label for listings.
pub fn kind_label(k: FileKind) -> &'static str {
    match k {
        FileKind::File => "file",
        FileKind::Dir => "dir",
        FileKind::Symlink => "symlink",
        FileKind::Tombstone => "?",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expire_and_restore() {
        let t = tempfile::tempdir().unwrap();
        let trash = t.path().join("trash");
        let root = t.path().join("root");
        fs::create_dir_all(trash.join("20261101T1000/a")).unwrap();
        fs::create_dir_all(trash.join("20261201T1000/a")).unwrap();
        fs::create_dir_all(trash.join("20250101T0000/legacy")).unwrap();
        fs::write(trash.join("20261101T1000/a/x"), b"old").unwrap();
        fs::write(trash.join("20261201T1000/a/x"), b"new").unwrap();
        fs::create_dir_all(&root).unwrap();
        let mut idx = Index::open_in_memory().unwrap();
        let entry = |tp: &str, at: i64| TrashEntry {
            trash_path: tp.into(),
            path: "a/x".into(),
            at_ns: at,
            kind: FileKind::File,
            size: 3,
            content_hash: None,
        };
        const S: i64 = 1_000_000_000;
        let (old_ns, new_ns, cutoff) = (1_793_500_000 * S, 1_796_100_000 * S, 1_796_000_000 * S);
        idx.write(|w| {
            w.trash_add(&entry("20261101T1000/a/x", old_ns), false)?;
            w.trash_add(&entry("20261201T1000/a/x", new_ns), false)
        })
        .unwrap();
        // Newest at or before a time.
        assert_eq!(latest(&idx, "a", cutoff).unwrap()[0].trash_path, "20261101T1000/a/x");
        assert_eq!(latest(&idx, "", i64::MAX).unwrap()[0].trash_path, "20261201T1000/a/x");
        assert!(latest(&idx, "b", i64::MAX).unwrap().is_empty());
        // Restore, and refuse to overwrite.
        let e = &latest(&idx, "a/x", i64::MAX).unwrap()[0];
        let dest = original(&root, e).unwrap();
        assert_eq!(restore_entry(&trash, e, &dest).unwrap(), Restored::Done(dest.clone()));
        assert_eq!(fs::read(&dest).unwrap(), b"new");
        assert_eq!(restore_entry(&trash, e, &dest).unwrap(), Restored::Exists(dest.clone()));
        // Expire the first: its file and row go, the empty stamp dir and the untracked
        // legacy dir (older than the cutoff) are removed too.
        let ex = expire(&mut idx, &trash, cutoff).unwrap();
        assert_eq!(ex.entries, 1);
        assert!(!trash.join("20261101T1000").exists());
        assert!(trash.join("20261201T1000/a/x").exists());
        assert!(!trash.join("20250101T0000").exists());
    }
}
