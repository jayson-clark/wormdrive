//! Content that can't be had right now.

mod common;

use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

use common::*;

/// While one file's content is unavailable, other saves arrive as fast as ever, and
/// the file itself arrives once it can be read.
#[test]
fn one_unavailable_file_holds_up_no_other() {
    let tmp = tempfile::tempdir().unwrap();
    let (a, mut b) = paired(tmp.path(), |d| fs::write(d.join("first"), b"x").unwrap());
    wait_for("the first file", Duration::from_secs(30), &[&a, &b], || b.folder.join("first").exists());
    b.stop();
    let stuck = a.folder.join("stuck");
    fs::write(&stuck, (0..300_000u32).flat_map(|i| i.to_le_bytes()).collect::<Vec<_>>()).unwrap();
    wait_for("the scan", Duration::from_secs(20), &[&a], || a.log().contains("stuck"));
    fs::set_permissions(&stuck, Permissions::from_mode(0o0)).unwrap();
    if fs::read(&stuck).is_ok() {
        return; // root
    }
    b.start_with(&["-v"]);
    wait_for("a failed try", Duration::from_secs(30), &[&a, &b], || b.log().contains("can't get stuck yet"));

    let mut worst = Duration::ZERO;
    for i in 0..8 {
        let name = format!("save-{i}");
        let start = Instant::now();
        fs::write(a.folder.join(&name), b"y").unwrap();
        wait_for("a save", Duration::from_secs(10), &[&a, &b], || b.folder.join(&name).exists());
        worst = worst.max(start.elapsed());
        std::thread::sleep(Duration::from_millis(300));
    }
    assert!(worst < Duration::from_secs(1), "{worst:?}");
    assert!(!b.folder.join("stuck").exists());

    fs::set_permissions(&stuck, Permissions::from_mode(0o644)).unwrap();
    wait_for("the stuck file", Duration::from_secs(30), &[&a, &b], || {
        fs::read(b.folder.join("stuck")).is_ok_and(|d| d.len() == 1_200_000)
    });
}

/// With no one to ask, a file isn't tried again and again. It is once someone is there.
#[test]
fn nothing_is_retried_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut a, mut b) = paired(tmp.path(), |d| fs::write(d.join("first"), b"x").unwrap());
    wait_for("the first file", Duration::from_secs(30), &[&a, &b], || b.folder.join("first").exists());
    b.stop();
    let stuck = a.folder.join("stuck");
    fs::write(&stuck, (0..300_000u32).flat_map(|i| i.to_le_bytes()).collect::<Vec<_>>()).unwrap();
    wait_for("the scan", Duration::from_secs(20), &[&a], || a.log().contains("stuck"));
    fs::set_permissions(&stuck, Permissions::from_mode(0o0)).unwrap();
    if fs::read(&stuck).is_ok() {
        return; // root
    }
    b.start_with(&["-v"]);
    let tries = |b: &Dev| b.log().matches("can't get stuck yet").count();
    wait_for("a failed try", Duration::from_secs(30), &[&a, &b], || tries(&b) > 0);
    a.stop();
    // The one that was due anyway, and no more. (It would be after 4, 8 or 16 s.)
    let before = tries(&b);
    wait_for("the last try", Duration::from_secs(40), &[&b], || tries(&b) > before);
    let last = tries(&b);
    std::thread::sleep(Duration::from_secs(25));
    assert_eq!(tries(&b), last, "{}", b.log());
    fs::set_permissions(&stuck, Permissions::from_mode(0o644)).unwrap();
    a.start();
    wait_for("the stuck file", Duration::from_secs(30), &[&a, &b], || b.folder.join("stuck").exists());
}

const N: usize = 600;

/// The laptop has `N` files in `d`, each with content of its own, too big to come inline.
/// The desktop is paired and stopped, and has none of them.
fn many_files_while_away(tmp: &Path) -> (Dev, Dev) {
    let (a, mut b) = paired(tmp, |d| fs::write(d.join("first"), b"x").unwrap());
    wait_for("the first file", Duration::from_secs(30), &[&a, &b], || b.folder.join("first").exists());
    b.stop();
    let dir = a.folder.join("d");
    fs::create_dir(&dir).unwrap();
    for i in 0..N as u32 {
        fs::write(dir.join(format!("f{i}")), i.to_le_bytes().repeat(5000)).unwrap();
    }
    let id = fs::read_dir(a.home.join("data/folders")).unwrap().next().unwrap().unwrap().path();
    wait_for("the scan", Duration::from_secs(20), &[&a], || {
        let idx = wormdrive_index::Index::open_readonly(&id.join("index.db")).unwrap();
        idx.stats().unwrap().files == N as u64 + 1 && !idx.has_local_newer().unwrap()
    });
    (a, b)
}

fn arrived(d: &Dev) -> usize {
    (0..N).filter(|i| d.folder.join(format!("d/f{i}")).exists()).count()
}

fn no_file_errors(d: &Dev) {
    let log = d.log();
    let bad: Vec<&str> = log.lines().filter(|l| l.contains("Too many open") || l.contains("unable to open")).collect();
    assert!(bad.is_empty(), "{} times, first: {}", bad.len(), bad[0]);
}

/// More files wait for content nobody has than the daemon may have open.
#[test]
fn waiting_files_arent_kept_open() {
    let tmp = tempfile::tempdir().unwrap();
    let (a, mut b) = many_files_while_away(tmp.path());
    let all = |mode| {
        for i in 0..N {
            fs::set_permissions(a.folder.join(format!("d/f{i}")), Permissions::from_mode(mode)).unwrap();
        }
    };
    all(0o0);
    if fs::read(a.folder.join("d/f1")).is_ok() {
        return; // root
    }
    b.start_limited(&["-v"], Some((256, 256)));
    wait_for("all to be tried", Duration::from_secs(30), &[&a, &b], || b.log().matches("can't get d/f").count() >= N);
    all(0o644);
    wait_for("all of them", Duration::from_secs(60), &[&a, &b], || arrived(&b) == N);
    no_file_errors(&b);
}
