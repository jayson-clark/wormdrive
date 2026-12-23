//! A directory that's a symlink on one device: what others put in it isn't written to where
//! it points, and isn't lost for them either.

mod common;

use std::fs;
use std::path::Path;
use std::time::Duration;

use common::*;

const T: Duration = Duration::from_secs(40);

fn has(dir: &Path, text: &str) -> bool {
    fs::read_dir(dir).unwrap().flatten().any(|e| {
        let p = e.path();
        if p.is_symlink() {
            return false;
        }
        if p.is_dir() { has(&p, text) } else { fs::read_to_string(&p).is_ok_and(|s| s == text) }
    })
}

#[test]
fn a_directory_moved_away_and_linked() {
    let tmp = tempfile::tempdir().unwrap();
    let (a, mut b) = paired(tmp.path(), |d| {
        fs::create_dir_all(d.join("a/b")).unwrap();
        fs::write(d.join("a/b/keep"), "k").unwrap();
    });
    wait_for("sync", T, &[&a, &b], || b.folder.join("a/b/keep").exists());
    std::thread::sleep(Duration::from_secs(1));
    b.stop();
    let out = tmp.path().join("outside");
    fs::create_dir_all(&out).unwrap();
    fs::rename(b.folder.join("a"), out.join("a")).unwrap();
    std::os::unix::fs::symlink(out.join("a"), b.folder.join("a")).unwrap();
    fs::write(a.folder.join("a/b/new.txt"), "from the other one").unwrap();
    std::thread::sleep(Duration::from_secs(1));
    b.start_with(&["-v"]);
    fs::write(a.folder.join("after"), "x").unwrap();
    wait_for("the rest syncs", T, &[&a, &b], || b.folder.join("after").exists());
    // Long enough to try the file that waits a few times, on both.
    std::thread::sleep(Duration::from_secs(5));
    b.stop();
    b.start_with(&["-v"]);
    std::thread::sleep(Duration::from_secs(3));
    assert!(!out.join("a/b/new.txt").exists(), "written outside the folder");
    assert_eq!(fs::read_to_string(out.join("a/b/keep")).unwrap(), "k");
    assert!(has(&a.folder, "from the other one"), "the author's copy is gone\n{}\n{}", a.log(), b.log());
}
