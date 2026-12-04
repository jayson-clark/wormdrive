//! Content that can't be had right now.

mod common;

use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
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
