//! What isn't a deletion: paths that can't be looked at, and a root that's another
//! directory (an unmounted disk's mount point).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use wormdrive_chunk::ChunkKey;
use wormdrive_core::{FileKind, RelPath};
use wormdrive_ignore::{IgnoreConfig, IgnoreEngine, IgnoreTree};
use wormdrive_index::Index;
use wormdrive_scan::{Error, LiveScanner, root};

fn live(root: &Path) -> LiveScanner {
    let idx = Index::open_in_memory().unwrap();
    let key = ChunkKey::derive(&idx.dev_folder_key().unwrap());
    let tree = IgnoreTree::new(Arc::new(IgnoreEngine::new(root, IgnoreConfig::hermetic())));
    LiveScanner::new(Arc::new(tree), idx, key)
}

fn rel(s: &str) -> RelPath {
    RelPath::new(s).unwrap()
}

fn mode(p: &Path, m: u32) {
    fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap()
}

#[test]
fn unreadable_is_not_deleted() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path().canonicalize().unwrap();
    fs::create_dir_all(r.join("d/sub")).unwrap();
    for f in ["d/f", "d/sub/g", "h"] {
        fs::write(r.join(f), "x").unwrap();
    }
    let mut s = live(&r);
    s.scan(&[], &[RelPath::root()]).unwrap();
    mode(&r.join("d"), 0o0);
    if fs::read_dir(r.join("d")).is_ok() {
        mode(&r.join("d"), 0o755);
        return; // root reads anything
    }
    // As a changed file, as a changed directory, and while looking for what's gone.
    let paths = [(rel("d/f"), Instant::now()), (rel("d/sub"), Instant::now()), (rel("h"), Instant::now())];
    fs::remove_file(r.join("h")).unwrap();
    let a = s.scan(&paths, &[]).unwrap();
    let b = s.scan(&[], &[rel("d/sub")]).unwrap();
    let c = s.scan(&[], &[RelPath::root()]).unwrap();
    mode(&r.join("d"), 0o755);
    assert_eq!((a.counts.deleted, b.counts.deleted, c.counts.deleted), (1, 0, 0), "only h is gone");
    assert!(a.walk.is_failed(&rel("d/f")) && b.walk.is_failed(&rel("d/sub")), "reported, to look again");
    for f in ["d/f", "d/sub/g"] {
        assert_eq!(s.index().get_file(f).unwrap().unwrap().kind, FileKind::File, "{f}");
    }
}

#[test]
fn another_root_deletes_nothing() {
    let t = tempfile::tempdir().unwrap();
    let base = t.path().canonicalize().unwrap();
    let (r, away) = (base.join("root"), base.join("away"));
    fs::create_dir(&r).unwrap();
    for i in 0..50 {
        fs::write(r.join(format!("f{i}")), "x").unwrap();
    }
    let mut s = live(&r);
    root::accept(&r, s.index()).unwrap();
    s.scan(&[], &[RelPath::root()]).unwrap();
    let live_files = |s: &LiveScanner| s.index().stats().unwrap().files;

    // Another directory, then none at all.
    fs::rename(&r, &away).unwrap();
    fs::create_dir(&r).unwrap();
    fs::write(r.join("written to the mount point"), "x").unwrap();
    let paths = [(rel("f1"), Instant::now())];
    for gone in [false, true] {
        if gone {
            fs::remove_dir_all(&r).unwrap();
        }
        match s.scan(&[], &[RelPath::root()]) {
            Ok(r) => assert!(gone && r.walk.is_failed(&RelPath::root()) && r.changes.is_empty()),
            Err(e) => assert!(!gone && matches!(e, Error::Root(_))),
        }
        assert!(matches!(s.scan(&paths, &[]), Err(Error::Root(_))));
        assert!(matches!(root::accept(&r, s.index()), Err(Error::Root(_))));
        assert_eq!(live_files(&s), 50);
    }

    // Back: fine, and deletions there count, even all of them.
    fs::rename(&away, &r).unwrap();
    root::accept(&r, s.index()).unwrap();
    for i in 0..50 {
        fs::remove_file(r.join(format!("f{i}"))).unwrap();
    }
    assert_eq!(s.scan(&[], &[RelPath::root()]).unwrap().counts.deleted, 50);
}

#[test]
fn a_copy_of_the_folder_or_a_confirmed_one_is_accepted() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path().canonicalize().unwrap().join("root");
    let fill = |n: usize| {
        let _ = fs::remove_dir_all(&r);
        fs::create_dir(&r).unwrap();
        (0..n).for_each(|i| fs::write(r.join(format!("f{i}")), "x").unwrap());
    };
    fill(20);
    let mut s = live(&r);
    root::accept(&r, s.index()).unwrap();
    s.scan(&[], &[RelPath::root()]).unwrap();
    // Restored from an older backup.
    fill(15);
    root::accept(&r, s.index()).unwrap();
    assert_eq!(s.scan(&[], &[RelPath::root()]).unwrap().counts.deleted, 5);
    fill(3);
    assert!(root::accept(&r, s.index()).is_err());
    assert!(root::trust(&r, s.index()).unwrap());
    assert!(!root::trust(&r, s.index()).unwrap(), "already");
    root::accept(&r, s.index()).unwrap();
    assert_eq!(s.scan(&[], &[RelPath::root()]).unwrap().counts.deleted, 12);
}

/// The same directory as far as anyone can tell, with nothing of the folder in it: a disk
/// that was formatted again.
#[test]
fn an_empty_folder_waits_for_a_word() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path().canonicalize().unwrap();
    let mut s = live(&r);
    root::accept(&r, s.index()).unwrap();
    let fill = |s: &mut LiveScanner| {
        for i in 0..300 {
            fs::write(r.join(format!("f{i}")), "x").unwrap();
        }
        s.scan(&[], &[RelPath::root()]).unwrap();
    };
    let clear = |but: usize| (but..300).for_each(|i| fs::remove_file(r.join(format!("f{i}"))).unwrap());
    fill(&mut s);
    // Some left: they were deleted.
    clear(10);
    root::accept(&r, s.index()).unwrap();
    assert_eq!(s.scan(&[], &[RelPath::root()]).unwrap().counts.deleted, 290);
    // None left, but for what a new filesystem has.
    fill(&mut s);
    clear(0);
    fs::create_dir(r.join("lost+found")).unwrap();
    let e = root::accept(&r, s.index()).unwrap_err().to_string();
    assert!(e.contains("none of the folder's files") && e.contains("worm folder remove"), "{e}");
    // The word counts until the deletions are recorded, and only once.
    assert!(root::trust(&r, s.index()).unwrap());
    root::accept(&r, s.index()).unwrap();
    root::accept(&r, s.index()).unwrap();
    assert_eq!(s.scan(&[], &[RelPath::root()]).unwrap().counts.deleted, 300);
    root::accept(&r, s.index()).unwrap();
    fill(&mut s);
    clear(0);
    fs::remove_dir(r.join("lost+found")).unwrap();
    assert!(root::accept(&r, s.index()).is_err());
}

/// On some network mounts, the same directory has another inode number each time.
#[test]
fn a_root_whose_inode_number_changes() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path().canonicalize().unwrap().join("root");
    let mut old = Vec::new();
    let mut fill = |n: usize| {
        // (Kept, so that no number is used twice.)
        let to = t.path().join(format!("old{}", old.len()));
        if fs::rename(&r, &to).is_ok() {
            old.push(to);
        }
        fs::create_dir(&r).unwrap();
        (0..n).for_each(|i| fs::write(r.join(format!("f{i}")), "x").unwrap());
    };
    fill(5);
    let mut s = live(&r);
    root::accept(&r, s.index()).unwrap();
    s.scan(&[], &[RelPath::root()]).unwrap();
    for _ in 0..3 {
        fill(5);
        assert!(root::check(&r, s.index()).is_err(), "it could be another one");
        root::accept(&r, s.index()).unwrap();
        root::accept(&r, s.index()).unwrap();
    }
    fill(4);
    root::check(&r, s.index()).unwrap();
    assert_eq!(s.scan(&[], &[RelPath::root()]).unwrap().counts.deleted, 1);
    // The files still have to be there.
    fill(0);
    assert!(root::check(&r, s.index()).is_err() && root::accept(&r, s.index()).is_err());
}

/// A small disk mounted at `dir`, unmounted when dropped. None if that's not possible here
/// (Linux: without root; `unshare -Urm` is enough).
struct Mounted<'a>(&'a Path);

fn run(cmd: &str, args: &[&str], dir: &Path) -> bool {
    std::process::Command::new(cmd).args(args).arg(dir).output().is_ok_and(|o| o.status.success())
}

fn mounted<'a>(dir: &'a Path, image: &Path) -> Option<Mounted<'a>> {
    let ok = if cfg!(target_os = "macos") {
        let image = image.with_extension("dmg");
        let make = ["create", "-size", "8m", "-fs", "ExFAT", "-volname", "wdtest", "-quiet"];
        (image.exists() || run("hdiutil", &make, &image))
            && run("hdiutil", &["attach", "-nobrowse", "-quiet", &image.to_string_lossy(), "-mountpoint"], dir)
    } else {
        run("mount", &["-t", "tmpfs", "tmpfs"], dir)
    };
    ok.then_some(Mounted(dir))
}

impl Drop for Mounted<'_> {
    fn drop(&mut self) {
        let _ = if cfg!(target_os = "macos") {
            run("hdiutil", &["detach", "-force", "-quiet"], self.0)
        } else {
            run("umount", &[], self.0)
        };
    }
}

/// What's on a disk mounted inside the folder isn't deleted when that disk is gone.
#[test]
fn an_unmounted_disk_in_the_folder() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path().join("root");
    fs::create_dir_all(r.join("disk")).unwrap();
    let (r, image) = (r.canonicalize().unwrap(), t.path().join("image"));
    let dir = r.join("disk");
    let Some(disk) = mounted(&dir, &image) else { return };
    fs::create_dir(dir.join("sub")).unwrap();
    fs::write(dir.join("sub/f"), "x").unwrap();
    fs::write(r.join("g"), "x").unwrap();
    let mut s = live(&r);
    s.scan(&[], &[RelPath::root()]).unwrap();
    assert_eq!(s.index().mounts().unwrap(), ["disk"]);
    drop(disk);
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    fs::remove_file(r.join("g")).unwrap();
    // As a whole, and as one file changed right before.
    for (paths, trees) in [(vec![(rel("disk/sub/f"), Instant::now())], vec![]), (vec![], vec![RelPath::root()])] {
        let rep = s.scan(&paths, &trees).unwrap();
        assert!(rep.walk.failed.iter().any(|(p, why)| *p == rel("disk") && why.contains("isn't connected")));
    }
    let kind = |s: &LiveScanner, p: &str| s.index().get_file(p).unwrap().unwrap().kind;
    assert_eq!((kind(&s, "disk/sub/f"), kind(&s, "g")), (FileKind::File, FileKind::Tombstone));
    // Its files are deleted if the user says so.
    fs::remove_dir(&dir).unwrap();
    s.scan(&[], &[RelPath::root()]).unwrap();
    assert_eq!(kind(&s, "disk/sub/f"), FileKind::Tombstone);
    assert!(s.index().mounts().unwrap().is_empty());
}
