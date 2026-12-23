//! What a blind peer deletes when devices come back after its 7 days of grace: only what
//! a device that's up to date says isn't needed.

mod common;

use std::fs;
use std::path::Path;
use std::time::Duration;

use common::*;

const T: Duration = Duration::from_secs(40);
const DAY: i64 = 86_400 * 1_000_000_000;

fn db(blind: &Dev) -> rusqlite::Connection {
    let dir = fs::read_dir(blind.home.join("data/folders")).unwrap().next().unwrap().unwrap().path();
    let c = rusqlite::Connection::open(dir.join("index.db")).unwrap();
    c.busy_timeout(Duration::from_secs(5)).unwrap();
    c
}

fn chunks(blind: &Dev) -> i64 {
    db(blind).query_row("SELECT count(*) FROM sealed", [], |r| r.get(0)).unwrap()
}

/// As if what the blind peer stores had been there for 8 days. (Its daemon is stopped.)
fn a_week_later(blind: &Dev) {
    db(blind).execute("UPDATE sealed SET stored_ns = stored_ns - ?1", [8 * DAY]).unwrap();
}

/// The laptop has old.txt, and its content is on the blind peer. The desktop is paired and
/// has never run.
fn setup(tmp: &Path) -> (Dev, Dev, Dev) {
    let mut laptop = Dev::new(tmp, "laptop");
    let desktop = Dev::new(tmp, "desktop");
    let mut blind = Dev::new(tmp, "blind");
    fs::create_dir_all(&laptop.folder).unwrap();
    fs::write(laptop.folder.join("old.txt"), vec![b'x'; 50_000]).unwrap();
    laptop.worm_ok(&["folder", "create", &laptop.folder.to_string_lossy()]);
    laptop.start_with(&["-v"]);
    wait_for("the first scan", T, &[&laptop], || laptop.log().contains("scanned in"));
    pair(&laptop, &blind, &["--blind"]);
    blind.start_with(&["--blind", "-v"]);
    pair(&laptop, &desktop, &["--to", &desktop.folder.to_string_lossy()]);
    desktop.knows(&blind);
    wait_for("content on the blind peer", T, &[&laptop, &blind], || chunks(&blind) == 1);
    std::thread::sleep(Duration::from_secs(1));
    (laptop, desktop, blind)
}

/// A new device meets only the blind peer.
#[test]
fn a_new_device_deletes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut laptop, mut desktop, mut blind) = setup(tmp.path());
    laptop.stop();
    blind.stop();
    a_week_later(&blind);
    blind.start_with(&["--blind", "-v"]);
    desktop.start_with(&["-v"]);
    wait_for("the desktop gets the file", T, &[&desktop, &blind], || desktop.folder.join("old.txt").exists());
    assert!(blind.log().contains("live set from desktop"));
    assert_eq!(chunks(&blind), 1);
}

/// So does one that was away while the laptop changed something and went offline too.
#[test]
fn a_device_that_was_away_deletes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut laptop, mut desktop, mut blind) = setup(tmp.path());
    desktop.start_with(&["-v"]);
    wait_for("the desktop is in sync", T, &[&desktop], || desktop.folder.join("old.txt").exists());
    std::thread::sleep(Duration::from_secs(1));
    desktop.stop();
    fs::write(laptop.folder.join("new.txt"), vec![b'z'; 60_000]).unwrap();
    wait_for("new.txt on the blind peer", T, &[&laptop, &blind], || chunks(&blind) == 2);
    std::thread::sleep(Duration::from_secs(1));
    laptop.stop();
    blind.stop();
    a_week_later(&blind);
    blind.start_with(&["--blind", "-v"]);
    desktop.start_with(&["-v"]);
    wait_for("the desktop gets new.txt", T, &[&desktop, &blind], || desktop.folder.join("new.txt").exists());
    assert_eq!(chunks(&blind), 2);
}

/// Garbage does go, also when another device's clock was far ahead.
#[test]
fn an_up_to_date_device_clears_garbage() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut laptop, _desktop, mut blind) = setup(tmp.path());
    fs::write(laptop.folder.join("new.txt"), vec![b'z'; 60_000]).unwrap();
    wait_for("new.txt on the blind peer", T, &[&laptop, &blind], || chunks(&blind) == 2);
    fs::remove_file(laptop.folder.join("old.txt")).unwrap();
    std::thread::sleep(Duration::from_secs(2));
    laptop.stop();
    blind.stop();
    a_week_later(&blind);
    let ahead = (wormdrive_core::now_ns() + 365 * DAY).to_le_bytes();
    db(&blind).execute("UPDATE meta SET value = ?1 WHERE key = 'liveset_at'", [&ahead[..]]).unwrap();
    blind.start_with(&["--blind", "-v"]);
    laptop.start_with(&["-v"]);
    wait_for("old.txt's content goes", T, &[&laptop, &blind], || chunks(&blind) == 1);
}
