//! The folder's trash (docs/internals/sync-model.md, "Trash and version history"):
//! everything sync replaced or deleted, under `trash/<YYYYMMDDTHHMM>/<path>`.
//!
//! The applier moves things there and the index records each entry (with its chunk
//! layout, so the content can be reused, e.g. for the new side of a rename). This
//! module expires old entries and restores them.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use wormdrive_core::{FileKind, RelPath};
use wormdrive_index::{Index, TrashEntry};

use crate::apply::trash_file;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Expired {
    pub entries: u64,
    pub bytes: u64,
}

/// How long what git or sync replaced in a repository that's still there is kept: its
/// history is in the repository.
const GIT_KEEP_NS: i64 = 86_400 * 1_000_000_000;

/// What's older than this goes, when `days` are kept. Any number is fine: a huge one
/// keeps everything.
pub fn cutoff_ns(now_ns: i64, days: u64) -> i64 {
    let keep = i64::try_from(days).unwrap_or(i64::MAX).saturating_mul(86_400 * 1_000_000_000);
    now_ns.saturating_sub(keep).max(0)
}

/// Delete trash entries older than `cutoff_ns`, plus stamp directories older than
/// that which the index doesn't know about, and empty ones.
pub fn expire(idx: &mut Index, trash: &Path, cutoff_ns: i64) -> Result<Expired, crate::Error> {
    let mut out = Expired::default();
    let mut old = idx.trash_before(cutoff_ns, wormdrive_core::now_ns() - GIT_KEEP_NS)?;
    let mut alive: HashMap<String, bool> = HashMap::new();
    old.retain(|e| {
        e.at_ns < cutoff_ns
            || wormdrive_git::split(&e.path).is_some_and(|(repo, _)| {
                let head = format!("{}/HEAD", wormdrive_git::git_dir(repo));
                *alive
                    .entry(head)
                    .or_insert_with_key(|h| idx.get_file(h).is_ok_and(|r| r.is_some_and(|r| r.kind == FileKind::File)))
            })
    });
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
    let tracked: HashSet<String> =
        idx.trash_under("")?.iter().filter_map(|t| Some(t.trash_path.split_once('/')?.0.to_string())).collect();
    if let Ok(rd) = fs::read_dir(trash) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if !is_stamp(&name) {
                continue;
            }
            let p = e.path();
            if name < cutoff_stamp {
                // Untracked old trash: whatever is left in it has expired.
                if !tracked.contains(&name) {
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

/// For each path at or below `path`, its newest trash entry, or with `at_ns` the version
/// that was in place then. An entry's time is when it was *replaced*, so that's the first
/// one replaced after `at_ns`. A path with none hasn't changed since.
pub fn versions(idx: &Index, path: &str, at_ns: Option<i64>) -> Result<Vec<TrashEntry>, crate::Error> {
    let mut by_path: std::collections::BTreeMap<String, TrashEntry> = Default::default();
    // Oldest first.
    for e in idx.trash_under(path)? {
        match at_ns {
            None => _ = by_path.insert(e.path.clone(), e),
            Some(at) if e.at_ns > at => _ = by_path.entry(e.path.clone()).or_insert(e),
            Some(_) => {}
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
    match crate::rename::no_replace(&tmp, dest) {
        Ok(()) => Ok(Restored::Done(dest.to_path_buf())),
        Err(e) => {
            let _ = remove_any(&tmp);
            // Made while we were copying.
            if e.kind() == io::ErrorKind::AlreadyExists { Ok(Restored::Exists(dest.to_path_buf())) } else { Err(e) }
        }
    }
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
        // The newest, and what was there at a time: before both were replaced, between
        // them, and after (nothing has changed since).
        let at = |p: &str, t: Option<i64>| versions(&idx, p, t).unwrap().pop().map(|e| e.trash_path);
        assert_eq!(at("", None).as_deref(), Some("20261201T1000/a/x"));
        assert_eq!(at("a", Some(old_ns - S)).as_deref(), Some("20261101T1000/a/x"));
        assert_eq!(at("a", Some(old_ns + S)).as_deref(), Some("20261201T1000/a/x"));
        assert_eq!(at("a", Some(new_ns + S)), None);
        assert_eq!(at("b", None), None);
        // Restore, and refuse to overwrite.
        let e = &versions(&idx, "a/x", None).unwrap()[0];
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

    /// "Keep forever" as a big number of days used to overflow into the future, which
    /// deleted everything.
    #[test]
    fn huge_trash_days_keep_everything() {
        let now = wormdrive_core::now_ns();
        const DAY: i64 = 86_400 * 1_000_000_000;
        assert_eq!(cutoff_ns(now, 30), now - 30 * DAY);
        assert_eq!(cutoff_ns(now, 0), now);
        for days in [106_752, 200_000, 365_000, 999_999, 9_999_999, u64::MAX] {
            assert_eq!(cutoff_ns(now, days), 0, "{days}");
        }
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("20250101T0000");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("x"), "x").unwrap();
        let mut idx = Index::open_in_memory().unwrap();
        assert_eq!(expire(&mut idx, t.path(), cutoff_ns(now, u64::MAX)).unwrap().entries, 0);
        assert!(dir.join("x").exists(), "what the index doesn't know of stays too");
    }

    /// What's replaced in a repository that's still there goes after a day.
    #[test]
    fn git_trash_expires_sooner() {
        let t = tempfile::tempdir().unwrap();
        let mut idx = Index::open_in_memory().unwrap();
        const DAY: i64 = 86_400 * 1_000_000_000;
        let now = wormdrive_core::now_ns();
        let entry = |path: &str, days: i64| TrashEntry {
            trash_path: format!("20261101T1000/{path}"),
            path: path.into(),
            at_ns: now - days * DAY,
            kind: FileKind::File,
            size: 1,
            content_hash: None,
        };
        let head = wormdrive_index::FileRow {
            path: "live/.git/HEAD".into(),
            kind: FileKind::File,
            size: 1,
            mtime_ns: 1,
            ctime_ns: 0,
            inode: 1,
            mode: 0o644,
            content_hash: None,
            symlink_target: None,
            local_state: wormdrive_index::LocalState::InSync,
            racy: false,
        };
        idx.write(|w| {
            w.upsert_file(&head)?;
            let all =
                [entry("live/.git/index", 2), entry("live/.git/new", 0), entry("gone/.git/index", 2), entry("a", 2)];
            all.iter().try_for_each(|e| w.trash_add(e, false))
        })
        .unwrap();
        assert_eq!(expire(&mut idx, t.path(), now - 30 * DAY).unwrap().entries, 1);
        let left: Vec<String> = idx.trash_under("").unwrap().into_iter().map(|e| e.path).collect();
        assert!(!left.contains(&"live/.git/index".to_string()) && left.len() == 3, "{left:?}");
    }
}
