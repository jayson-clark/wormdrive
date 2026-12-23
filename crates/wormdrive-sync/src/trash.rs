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

use crate::apply::{copy_tree, keep_mtime, trash_dest, trash_file};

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

/// When the file in trash was last written.
pub fn written_ns(trash: &Path, e: &TrashEntry) -> Option<i64> {
    use std::os::unix::fs::MetadataExt;
    let m = fs::symlink_metadata(trash_file(trash, &e.trash_path)?).ok().filter(|m| !m.is_dir())?;
    Some(m.mtime() * 1_000_000_000 + m.mtime_nsec())
}

/// What [`restore_entry`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum Restored {
    Done(PathBuf),
    /// The same, and what was there is in trash now. The entry is still to be recorded.
    Replaced(PathBuf, TrashEntry),
    /// What's there is that version.
    Same(PathBuf),
    /// Something is already at the destination.
    Exists(PathBuf),
    /// A parent directory is a symlink now: that would be outside the folder.
    BelowLink(PathBuf),
    /// The trash entry's file is gone.
    Missing,
}

/// Copy a trash entry back to its place below `root` (atomically, via a temp file next to
/// it). The daemon sees a new file there and syncs it like any local change. With `replace`,
/// a file or link that's there goes to trash; otherwise it stays.
pub fn restore_entry(trash: &Path, e: &TrashEntry, root: &Path, replace: bool) -> io::Result<Restored> {
    let (Some(src), Ok(rel)) = (trash_file(trash, &e.trash_path), RelPath::new(&e.path)) else {
        return Ok(Restored::Missing);
    };
    let Ok(md) = fs::symlink_metadata(&src) else { return Ok(Restored::Missing) };
    let dest = rel.to_path(root);
    let is_link = |p: &Path| fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink());
    if dest.ancestors().skip(1).take_while(|p| *p != root).any(is_link) {
        return Ok(Restored::BelowLink(dest));
    }
    let there = fs::symlink_metadata(&dest).ok();
    if let Some(m) = &there {
        if same(&src, &dest)? {
            return Ok(Restored::Same(dest));
        }
        if !replace || m.is_dir() || md.is_dir() {
            return Ok(Restored::Exists(dest));
        }
    }
    if let Some(p) = dest.parent() {
        fs::create_dir_all(p)?;
    }
    let mut rnd = [0u8; 8];
    wormdrive_core::ids::getrandom_fill(&mut rnd);
    let tmp = dest.with_file_name(format!(".~wd-{}.tmp", wormdrive_core::ids::hex(&rnd)));
    if let Err(e) = copy_tree(&src, &tmp) {
        let _ = remove_any(&tmp);
        return Err(e);
    }
    if there.is_some() {
        return replace_with(&tmp, &dest, &e.path, trash).map(|e| Restored::Replaced(dest, e));
    }
    match crate::rename::no_replace(&tmp, &dest) {
        Ok(()) => Ok(Restored::Done(dest)),
        Err(e) => {
            let _ = remove_any(&tmp);
            // Made while we were copying.
            if e.kind() == io::ErrorKind::AlreadyExists { Ok(Restored::Exists(dest)) } else { Err(e) }
        }
    }
}

/// Put `tmp` in place of `dest`, which goes to trash. On an error, `dest` is as it was and
/// `tmp` is gone.
fn replace_with(tmp: &Path, dest: &Path, path: &str, trash: &Path) -> io::Result<TrashEntry> {
    let at_ns = wormdrive_core::now_ns();
    let kept = trash_dest(&trash.join(wormdrive_core::record::utc_minute(at_ns).replace('-', "T")), path);
    let give_up = |e| {
        let _ = fs::remove_file(tmp);
        Err(e)
    };
    if let Err(e) = fs::create_dir_all(kept.parent().unwrap_or(trash)) {
        return give_up(e);
    }
    let keep = |from: &Path| {
        let m = fs::symlink_metadata(from)?;
        copy_tree(from, &kept)?;
        keep_mtime(&m, &kept);
        Ok::<_, io::Error>(())
    };
    match crate::rename::swap(tmp, dest) {
        // From here `tmp` is what was there, whatever was saved in the meantime.
        Ok(()) => {
            let moved = fs::rename(tmp, &kept).or_else(|e| match e.raw_os_error() {
                Some(libc::EXDEV) => keep(tmp).and_then(|_| fs::remove_file(tmp)),
                _ => Err(e),
            });
            if let Err(e) = moved {
                return match crate::rename::swap(tmp, dest) {
                    Ok(()) => give_up(e),
                    // It's the only copy.
                    Err(_) => Err(io::Error::other(format!("{e}. What was there is now {}", tmp.display()))),
                };
            }
        }
        Err(e) if crate::rename::unsupported(&e) => {
            if let Err(e) = keep(dest).and_then(|_| fs::rename(tmp, dest)) {
                return give_up(e);
            }
        }
        Err(e) => return give_up(e),
    }
    let m = fs::symlink_metadata(&kept)?;
    let link = m.file_type().is_symlink();
    Ok(TrashEntry {
        trash_path: kept.strip_prefix(trash).unwrap_or(&kept).to_string_lossy().into_owned(),
        path: path.to_string(),
        at_ns,
        kind: if link { FileKind::Symlink } else { FileKind::File },
        size: if link { 0 } else { m.len() },
        content_hash: None,
    })
}

/// Are these the same file or link, in content and permissions?
fn same(a: &Path, b: &Path) -> io::Result<bool> {
    use std::io::BufRead;
    use std::os::unix::fs::PermissionsExt;
    let (ma, mb) = (fs::symlink_metadata(a)?, fs::symlink_metadata(b)?);
    if ma.file_type().is_symlink() && mb.file_type().is_symlink() {
        return Ok(fs::read_link(a)? == fs::read_link(b)?);
    }
    if !ma.is_file() || !mb.is_file() || ma.len() != mb.len() || ma.permissions().mode() != mb.permissions().mode() {
        return Ok(false);
    }
    let open = |p| Ok::<_, io::Error>(io::BufReader::with_capacity(1 << 20, fs::File::open(p)?));
    let (mut a, mut b) = (open(a)?, open(b)?);
    loop {
        let (x, y) = (a.fill_buf()?, b.fill_buf()?);
        let n = x.len().min(y.len());
        if n == 0 || x[..n] != y[..n] {
            return Ok(x.len() == y.len() && n == 0);
        }
        a.consume(n);
        b.consume(n);
    }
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
    use std::os::unix::fs::PermissionsExt;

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
        let dest = root.join("a/x");
        assert_eq!(restore_entry(&trash, e, &root, false).unwrap(), Restored::Done(dest.clone()));
        assert_eq!(fs::read(&dest).unwrap(), b"new");
        assert_eq!(restore_entry(&trash, e, &root, true).unwrap(), Restored::Same(dest.clone()));
        fs::write(&dest, b"mine").unwrap();
        assert_eq!(restore_entry(&trash, e, &root, false).unwrap(), Restored::Exists(dest.clone()));
        assert_eq!(fs::read(&dest).unwrap(), b"mine");
        // Or replace it, and keep it.
        let Restored::Replaced(_, kept) = restore_entry(&trash, e, &root, true).unwrap() else { panic!() };
        assert_eq!(fs::read(&dest).unwrap(), b"new");
        assert_eq!((kept.path.as_str(), kept.size), ("a/x", 4));
        assert_eq!(fs::read(trash_file(&trash, &kept.trash_path).unwrap()).unwrap(), b"mine");
        assert_eq!(fs::read_dir(root.join("a")).unwrap().count(), 1, "no temp file left");
        // It can't be kept: then it stays where it is.
        fs::write(&dest, b"mine").unwrap();
        let no_trash = t.path().join("no-trash");
        fs::create_dir_all(no_trash.join("20261201T1000/a")).unwrap();
        fs::write(no_trash.join("20261201T1000/a/x"), b"new").unwrap();
        fs::set_permissions(&no_trash, fs::Permissions::from_mode(0o500)).unwrap();
        let root_user = fs::write(no_trash.join("t"), b"").is_ok();
        let res = restore_entry(&no_trash, e, &root, true);
        fs::set_permissions(&no_trash, fs::Permissions::from_mode(0o700)).unwrap();
        if !root_user {
            assert!(res.is_err());
            assert_eq!(fs::read(&dest).unwrap(), b"mine");
            assert_eq!(fs::read_dir(root.join("a")).unwrap().count(), 1);
        }
        // Nor if that only shows once they're swapped.
        let mode = |m| {
            for at in [0, 60 * S] {
                let stamp = wormdrive_core::record::utc_minute(wormdrive_core::now_ns() + at).replace('-', "T");
                let dir = no_trash.join(stamp).join("a");
                fs::create_dir_all(&dir).unwrap();
                fs::set_permissions(&dir, fs::Permissions::from_mode(m)).unwrap();
            }
        };
        mode(0o500);
        let res = restore_entry(&no_trash, e, &root, true);
        mode(0o700);
        if !root_user {
            assert!(res.is_err());
            assert_eq!(fs::read(&dest).unwrap(), b"mine");
            assert_eq!(fs::read_dir(root.join("a")).unwrap().count(), 1);
        }
        // A directory isn't replaced by a file, and nothing is written through a link.
        fs::remove_file(&dest).unwrap();
        fs::create_dir(&dest).unwrap();
        assert_eq!(restore_entry(&trash, e, &root, true).unwrap(), Restored::Exists(dest.clone()));
        fs::remove_dir_all(root.join("a")).unwrap();
        let outside = t.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("x"), b"theirs").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("a")).unwrap();
        assert_eq!(restore_entry(&trash, e, &root, true).unwrap(), Restored::BelowLink(dest));
        assert_eq!(fs::read(outside.join("x")).unwrap(), b"theirs");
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
