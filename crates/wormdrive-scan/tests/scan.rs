use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use wormdrive_chunk::ChunkKey;
use wormdrive_core::{FileKind, RelPath};
use wormdrive_ignore::{IgnoreConfig, IgnoreEngine, IgnoreTree};
use wormdrive_index::{Index, LocalState};
use wormdrive_scan::{ChangeKind, Counts, LiveScanner, ScanReport, Scanner};

fn write(root: &Path, rel: &str, body: &[u8]) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(&p, body).unwrap();
    age(&p);
}

/// Set an old mtime, as a checkout or an archive does.
fn age(p: &Path) {
    let f = fs::File::options().write(true).open(p).unwrap();
    f.set_modified(SystemTime::now() - Duration::from_secs(60)).unwrap();
}

/// Let what was just written get old enough for its stat to be trusted.
fn settle() {
    std::thread::sleep(Duration::from_millis(30));
}

fn scan(root: &Path, idx: &mut Index) -> ScanReport {
    let engine = IgnoreEngine::new(root, IgnoreConfig::hermetic());
    let key = ChunkKey::derive(&idx.dev_folder_key().unwrap());
    let r = Scanner::new(&engine, key).scan(idx).unwrap();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    r
}

fn fixture() -> tempfile::TempDir {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    write(r, "Cargo.toml", b"[package]");
    write(r, "src/main.rs", b"fn main() {}");
    write(r, "src/lib.rs", b"");
    write(r, "target/debug/app", &[0u8; 4096]);
    write(r, "web/node_modules/x/index.js", b"x");
    write(r, "web/app.js", b"app");
    write(r, ".gitignore", b".env\n");
    write(r, ".env", b"SECRET=1");
    write(r, ".DS_Store", b"junk");
    settle();
    t
}

#[test]
fn first_scan_then_unchanged_rescan() {
    let t = fixture();
    let mut idx = Index::open_in_memory().unwrap();
    let r = scan(t.path(), &mut idx);
    assert!(r.first_scan);
    // files: Cargo.toml, main.rs, lib.rs, app.js, .gitignore, .env; dirs: src, web
    assert_eq!((r.counts.files, r.counts.dirs), (6, 2), "{:?}", r.counts);
    assert_eq!(r.counts.added, 8);
    // target/, node_modules/, .DS_Store
    assert_eq!(r.counts.ignored, 3);
    assert_eq!(r.walk.rescued.iter().map(|p| p.as_str()).collect::<Vec<_>>(), vec![".env"]);

    let r = scan(t.path(), &mut idx);
    assert!(!r.first_scan);
    assert_eq!(r.counts.unchanged, 8);
    assert_eq!(r.counts.hashed_files, 0, "unchanged rescan must not hash");
    assert_eq!(
        Counts { unchanged: 8, files: 6, dirs: 2, ignored: 3, bytes: r.counts.bytes, ..Default::default() },
        r.counts
    );
}

#[test]
fn detects_modify_touch_delete_and_chmod() {
    let t = fixture();
    let r = t.path();
    let mut idx = Index::open_in_memory().unwrap();
    scan(r, &mut idx);
    let before = idx.get_file("src/main.rs").unwrap().unwrap();

    write(r, "src/main.rs", b"fn main() { println!(); }"); // content change
    fs::write(r.join("src/lib.rs"), b"").unwrap(); // same content, new mtime
    age(&r.join("src/lib.rs"));
    let f = fs::File::options().write(true).open(r.join("src/lib.rs")).unwrap();
    f.set_modified(SystemTime::now() - Duration::from_secs(30)).unwrap();
    fs::remove_file(r.join("web/app.js")).unwrap();
    fs::set_permissions(r.join("Cargo.toml"), fs::Permissions::from_mode(0o755)).unwrap();
    write(r, "new.txt", b"hello");

    let rep = scan(r, &mut idx);
    let c = &rep.counts;
    assert_eq!((c.modified, c.meta_only, c.deleted, c.added), (2, 1, 1, 1), "{c:?}");

    let after = idx.get_file("src/main.rs").unwrap().unwrap();
    assert_ne!(after.content_hash, before.content_hash);
    assert_eq!(after.local_state, LocalState::LocalNewer);
    let gone = idx.get_file("web/app.js").unwrap().unwrap();
    assert_eq!(gone.kind, FileKind::Tombstone);
    assert!(idx.chunks_of("web/app.js").unwrap().is_empty());
    assert_eq!(idx.chunks_of("new.txt").unwrap().len(), 1);
}

#[test]
fn newly_ignored_is_not_a_deletion() {
    let t = fixture();
    let r = t.path();
    let mut idx = Index::open_in_memory().unwrap();
    scan(r, &mut idx);
    write(r, ".wormignore", b"web/\n");
    let rep = scan(r, &mut idx);
    assert_eq!(rep.counts.deleted, 0);
    assert_eq!(rep.counts.newly_ignored, 2); // web/ and web/app.js
    assert_eq!(idx.get_file("web/app.js").unwrap().unwrap().local_state, LocalState::Ignored);
    assert_eq!(idx.get_file("web/app.js").unwrap().unwrap().kind, FileKind::File);

    // Un-ignoring brings it back as a new path.
    fs::remove_file(r.join(".wormignore")).unwrap();
    let rep = scan(r, &mut idx);
    assert_eq!(rep.counts.added, 2);
    assert_eq!(idx.get_file("web/app.js").unwrap().unwrap().local_state, LocalState::LocalNewer);
}

#[test]
fn unreadable_dir_does_not_look_deleted() {
    let t = fixture();
    let r = t.path();
    let mut idx = Index::open_in_memory().unwrap();
    scan(r, &mut idx);
    fs::set_permissions(r.join("src"), fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read_dir(r.join("src")).is_ok() {
        return; // root reads anything
    }
    let rep = scan(r, &mut idx);
    fs::set_permissions(r.join("src"), fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(rep.counts.deleted, 0, "{:?}", rep.counts);
    assert_eq!(rep.counts.newly_ignored, 0);
    assert_eq!(rep.walk.failed.len(), 1);
    assert_eq!(idx.get_file("src/main.rs").unwrap().unwrap().kind, FileKind::File);
}

#[test]
fn symlinks_are_tracked_by_target() {
    let t = fixture();
    let r = t.path();
    std::os::unix::fs::symlink("src/main.rs", r.join("link")).unwrap();
    let mut idx = Index::open_in_memory().unwrap();
    scan(r, &mut idx);
    let l = idx.get_file("link").unwrap().unwrap();
    assert_eq!(l.kind, FileKind::Symlink);
    assert_eq!(l.symlink_target.as_deref(), Some(&b"src/main.rs"[..]));

    fs::remove_file(r.join("link")).unwrap();
    std::os::unix::fs::symlink("src/lib.rs", r.join("link")).unwrap();
    assert_eq!(scan(r, &mut idx).counts.modified, 1);
}

#[test]
fn racy_files_are_rehashed() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let mut idx = Index::open_in_memory().unwrap();
    // Changed just now: racy. A busy machine can take too long to get to the scan.
    let racy = (0..100).any(|i| {
        fs::write(r.join("fresh.txt"), format!("{i:03}")).unwrap();
        scan(r, &mut idx);
        idx.get_file("fresh.txt").unwrap().unwrap().racy
    });
    assert!(racy);
    // Same size, and possibly the same mtime: only a re-hash can see this.
    fs::write(r.join("fresh.txt"), b"two").unwrap();
    let rep = scan(r, &mut idx);
    assert_eq!(rep.counts.hashed_files, 1);
    assert_eq!(rep.counts.modified, 1);
}

#[test]
fn large_file_chunks() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let mut x = 1u64;
    let data: Vec<u8> = (0..3_000_000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect();
    write(r, "blob.bin", &data);
    let mut idx = Index::open_in_memory().unwrap();
    let rep = scan(r, &mut idx);
    assert_eq!(rep.counts.hashed_bytes, 3_000_000);
    let chunks = idx.chunks_of("blob.bin").unwrap();
    assert!(chunks.len() > 10, "{}", chunks.len());
    assert_eq!(chunks.iter().map(|c| c.len as u64).sum::<u64>(), 3_000_000);
}

/// A live scanner, with the folder scanned once.
fn live(root: &Path) -> LiveScanner {
    let idx = Index::open_in_memory().unwrap();
    let key = ChunkKey::derive(&idx.dev_folder_key().unwrap());
    let tree = IgnoreTree::new(Arc::new(IgnoreEngine::new(root, IgnoreConfig::hermetic())));
    let mut s = LiveScanner::new(Arc::new(tree), idx, key);
    s.scan(&[], &[RelPath::root()]).unwrap();
    s
}

/// Scan `paths`, as if events had arrived for them.
fn dirty(s: &mut LiveScanner, paths: &[&str]) -> Vec<(String, ChangeKind)> {
    let at = Instant::now() - Duration::from_secs(10);
    let paths: Vec<_> = paths.iter().map(|p| (RelPath::new(p).unwrap(), at)).collect();
    let mut c: Vec<_> = s.scan(&paths, &[]).unwrap().changes.into_iter().map(|c| (c.path, c.kind)).collect();
    c.sort_by(|a, b| a.0.cmp(&b.0));
    c
}

/// On a case-insensitive filesystem, the old name must not stay tracked.
#[test]
fn case_only_rename() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    write(r, "Foo.txt", b"foo");
    write(r, "Dir/a.txt", b"a");
    let mut s = live(r);
    fs::rename(r.join("Foo.txt"), r.join("foo.txt")).unwrap();
    fs::rename(r.join("Dir"), r.join("dir")).unwrap();
    let got = dirty(&mut s, &["Foo.txt", "foo.txt", "Dir", "dir"]);
    let want = |p: &str, k| (p.to_string(), k);
    use ChangeKind::*;
    assert_eq!(
        got,
        vec![
            want("Dir", Deleted),
            want("Dir/a.txt", Deleted),
            want("Foo.txt", Deleted),
            want("dir", Added),
            want("dir/a.txt", Added),
            want("foo.txt", Added)
        ]
    );
    // The whole-folder scan agrees.
    assert!(s.scan(&[], &[RelPath::root()]).unwrap().changes.is_empty());
}

/// What was in a directory isn't "ignored" because a symlink to it is there now.
#[test]
fn directory_replaced_by_a_symlink() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path().join("folder");
    write(&r, "data/f", b"f");
    let mut s = live(&r);
    fs::rename(r.join("data"), t.path().join("moved")).unwrap();
    std::os::unix::fs::symlink("../moved", r.join("data")).unwrap();
    let got = dirty(&mut s, &["data"]);
    assert_eq!(got, vec![("data".into(), ChangeKind::Modified), ("data/f".into(), ChangeKind::Deleted)]);
    assert_eq!(s.index().get_file("data").unwrap().unwrap().kind, FileKind::Symlink);
}

/// `a-b` sorts between `a` and `a/c`.
#[test]
fn overlapping_subtrees_are_scanned_once() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    for p in ["a/c/x", "a-b/x"] {
        write(r, p, b"x");
    }
    let mut s = live(r);
    write(r, "a/c/new", b"new");
    let sub: Vec<_> = ["a", "a-b", "a/c"].iter().map(|p| RelPath::new(p).unwrap()).collect();
    assert_eq!(s.scan(&[], &sub).unwrap().counts.added, 1);
}

/// What hasn't changed since it last synced isn't a new version once it's no longer ignored.
#[test]
fn ignored_and_back() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    write(r, "data/f", b"f");
    let mut s = live(r);
    write(r, ".wormignore", b"data/\n");
    s.tree().invalidate_subtree(&RelPath::root());
    s.scan(&[], &[RelPath::root()]).unwrap();
    assert_eq!(s.index().get_file("data/f").unwrap().unwrap().local_state, LocalState::Ignored);
    fs::remove_file(r.join(".wormignore")).unwrap();
    s.tree().invalidate_subtree(&RelPath::root());
    s.scan(&[], &[RelPath::root()]).unwrap();
    // Never published: still to be.
    assert_eq!(s.index().get_file("data/f").unwrap().unwrap().local_state, LocalState::LocalNewer);
}
