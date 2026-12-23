//! A folder whose root is suddenly an empty directory, as when its disk isn't mounted:
//! nothing is deleted anywhere, and nothing is written into the mount point.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use common::*;

const T: Duration = Duration::from_secs(40);
const N: usize = 20;

fn count(d: &Path) -> usize {
    fs::read_dir(d).unwrap().filter(|e| !e.as_ref().unwrap().file_name().to_string_lossy().starts_with('.')).count()
}

/// Both have the files, and nothing is happening.
fn synced(tmp: &Path) -> (Dev, Dev) {
    let (a, b) = paired(tmp, |d| (0..N).for_each(|i| fs::write(d.join(format!("f{i}")), "x").unwrap()));
    wait_for("sync", T, &[&a, &b], || b.folder.is_dir() && count(&b.folder) == N);
    std::thread::sleep(Duration::from_secs(1));
    (a, b)
}

/// "Unmount" a folder; returns where its files are now.
fn unmount(d: &Dev) -> PathBuf {
    let away = d.home.join("away");
    fs::rename(&d.folder, &away).unwrap();
    fs::create_dir(&d.folder).unwrap();
    away
}

fn mount(d: &Dev, away: &Path) {
    fs::remove_dir(&d.folder).expect("the mount point is still empty");
    fs::rename(away, &d.folder).unwrap();
}

#[test]
fn unmounted_at_startup() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut a, b) = synced(tmp.path());
    a.stop();
    let away = unmount(&a);
    a.start_with(&["-v"]);
    wait_for("the folder is skipped", T, &[&a], || a.log().contains("another directory than before"));
    fs::write(b.folder.join("new"), "from the desktop").unwrap();
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(count(&b.folder), N + 1, "deleted on the other device");
    assert!(a.worm_ok(&["status"]).contains("worm allow"), "says what to do");
    mount(&a, &away);
    wait_for("it syncs again", T, &[&a, &b], || a.folder.join("new").exists());
    assert_eq!((count(&a.folder), count(&b.folder)), (N + 1, N + 1));
}

#[test]
fn unmounted_while_running() {
    let tmp = tempfile::tempdir().unwrap();
    let (a, b) = synced(tmp.path());
    let away = unmount(&a);
    fs::write(b.folder.join("new"), "from the desktop").unwrap();
    wait_for("the folder is skipped", T, &[&a], || a.log().contains("wormdrived: skipping"));
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(count(&b.folder), N + 1, "deleted on the other device");
    mount(&a, &away);
    wait_for("it syncs again", T, &[&a, &b], || a.folder.join("new").exists());
    // And notices changes: it's watched again.
    fs::write(a.folder.join("newer"), "from the laptop").unwrap();
    wait_for("a change after that", T, &[&a, &b], || b.folder.join("newer").exists());
    assert_eq!((count(&a.folder), count(&b.folder)), (N + 2, N + 2));
}

#[test]
fn deleted_and_confirmed() {
    let tmp = tempfile::tempdir().unwrap();
    let (a, b) = synced(tmp.path());
    unmount(&a);
    wait_for("the folder is skipped", T, &[&a], || a.log().contains("wormdrived: skipping"));
    a.worm_ok(&["allow", &a.folder.to_string_lossy()]);
    wait_for("the files are deleted", T, &[&a, &b], || count(&b.folder) == 0);
}

/// Emptied while the daemon wasn't running: it may be a disk that was erased.
#[test]
fn empty_at_startup() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut a, b) = synced(tmp.path());
    a.stop();
    (0..N).for_each(|i| fs::remove_file(a.folder.join(format!("f{i}"))).unwrap());
    a.start_with(&["-v"]);
    wait_for("the folder is skipped", T, &[&a], || a.log().contains("wormdrived: skipping"));
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(count(&b.folder), N, "deleted on the other device");
    a.worm_ok(&["allow", &a.folder.to_string_lossy()]);
    wait_for("the files are deleted", T, &[&a, &b], || count(&b.folder) == 0);
}

/// While it's running, deleting everything is just that.
#[test]
fn emptied_while_running() {
    let tmp = tempfile::tempdir().unwrap();
    let (a, b) = synced(tmp.path());
    (0..N).for_each(|i| fs::remove_file(a.folder.join(format!("f{i}"))).unwrap());
    wait_for("the files are deleted", T, &[&a, &b], || count(&b.folder) == 0);
}
