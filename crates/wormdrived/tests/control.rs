//! The control socket (docs/internals/service.md), through the real `worm` and
//! `wormdrived` binaries: what the menu bar app relies on.

mod common;

use std::fs;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::time::Duration;

use common::*;
use wormdrive_core::control::{FolderState, Status};

fn status(d: &Dev) -> Status {
    serde_json::from_str(&d.worm_ok(&["status", "--json"])).unwrap()
}

const T: Duration = Duration::from_secs(20);

#[test]
fn reload_alerts_and_stop() {
    let tmp = tempfile::tempdir().unwrap();
    let mut d = Dev::new(tmp.path(), "laptop");
    assert!(!status(&d).running);
    // With nothing to sync the daemon waits for a folder.
    d.start();
    wait_for("the daemon", T, &[&d], || status(&d).running);
    let pid = status(&d).pid;

    // Only one per data directory.
    let second = d.cmd(env!("CARGO_BIN_EXE_wormdrived").as_ref()).output().unwrap();
    assert!(!second.status.success());
    assert!(String::from_utf8_lossy(&second.stderr).contains("already running"));

    // A new folder is picked up without restarting anything by hand.
    let mut watch = d.cmd(&worm_bin()).args(["status", "--json", "--watch"]).stdout(Stdio::piped()).spawn().unwrap();
    fs::create_dir_all(&d.folder).unwrap();
    fs::write(d.folder.join("a.txt"), "a").unwrap();
    d.worm_ok(&["folder", "create", &d.folder.to_string_lossy()]);
    wait_for("the folder", T, &[&d], || {
        let s = status(&d);
        s.running && s.ready && s.folders.len() == 1 && s.folders[0].state == FolderState::UpToDate
    });
    assert_eq!(status(&d).pid, pid, "a reload keeps the process");

    // Changes and things that need attention show up.
    fs::write(d.folder.join("b.txt.conflict-desktop-20261201-2204-3fa91c"), "b").unwrap();
    wait_for("the conflict", T, &[&d], || status(&d).alerts.iter().any(|a| a.kind == "conflict"));
    assert!(status(&d).folders[0].recent.iter().any(|r| r.path.starts_with("b.txt") && r.from.is_none()));

    // The watcher sees it too, across the reload. (Before stopping: it takes a moment to
    // connect again.)
    let lines = BufReader::new(watch.stdout.take().unwrap()).lines().map_while(Result::ok);
    let mut seen = lines.map(|l| serde_json::from_str::<Status>(&l).unwrap());
    assert!(seen.any(|s| !s.alerts.is_empty()));

    // `worm stop` ends it for good: exit status 0 tells launchd and systemd so. (The
    // request itself: `worm stop` would also look for a service.)
    let socket = d.home.join("data/control.sock");
    let mut s = std::os::unix::net::UnixStream::connect(socket).unwrap();
    std::io::Write::write_all(&mut s, b"{\"cmd\":\"stop\"}\n").unwrap();
    assert!(wait_exit(&mut d.daemon.take().unwrap(), T).success());

    // And the watcher sees the end.
    assert!(seen.any(|s| !s.running));
    let _ = watch.kill();
    let _ = watch.wait();
}

#[test]
fn missing_folder_is_reported_and_retried() {
    let tmp = tempfile::tempdir().unwrap();
    let mut d = Dev::new(tmp.path(), "laptop");
    fs::create_dir_all(&d.folder).unwrap();
    fs::write(d.folder.join("keep.txt"), "keep").unwrap();
    d.worm_ok(&["folder", "create", &d.folder.to_string_lossy()]);
    let away = d.home.join("away");
    fs::rename(&d.folder, &away).unwrap();
    d.start_with(&["--service"]);
    wait_for("the error", T, &[&d], || status(&d).alerts.iter().any(|a| a.kind == "folder"));
    fs::rename(&away, &d.folder).unwrap();
    wait_for("the folder to be back", Duration::from_secs(40), &[&d], || {
        status(&d).folders.first().is_some_and(|f| f.state == FolderState::UpToDate)
    });
    assert!(d.folder.join("keep.txt").exists());

    // As a service, being killed isn't a reason to stay stopped.
    let mut child = d.daemon.take().unwrap();
    assert!(Command::new("kill").arg(child.id().to_string()).status().unwrap().success());
    assert_eq!(wait_exit(&mut child, T).code(), Some(143));
}

/// `worm restart` is done when the daemon is back, and says so if it isn't. The daemon says
/// when the recovery kit lacks something.
#[test]
fn a_restart_that_fails_is_an_error() {
    let tmp = tempfile::tempdir().unwrap();
    let mut d = Dev::new(tmp.path(), "laptop");
    // A copy, to break later.
    let bin = tmp.path().join("wormdrived");
    fs::copy(env!("CARGO_BIN_EXE_wormdrived"), &bin).unwrap();
    let log = || fs::File::options().create(true).append(true).open(tmp.path().join("laptop/daemon.log")).unwrap();
    d.daemon = Some(d.cmd(&bin).stdout(log()).stderr(log()).spawn().unwrap());
    wait_for("the daemon", T, &[&d], || status(&d).running);
    let before = status(&d);
    d.worm_ok(&["restart"]);
    let now = status(&d);
    assert!(now.running && now.pid == before.pid && now.started_ns > before.started_ns, "{before:?}\n{now:?}");

    let second = d.home.join("second");
    for (dir, note) in [(&d.folder, "no recovery kit yet"), (&second, "doesn't have the newest keys of")] {
        fs::create_dir_all(dir).unwrap();
        d.worm_ok(&["folder", "create", &dir.to_string_lossy()]);
        wait_for(note, T, &[&d], || d.log().contains(note));
        d.worm_ok(&["recovery-kit", "--out", &dir.with_extension("kit").to_string_lossy()]);
    }
    let from = d.log().len();
    d.worm_ok(&["restart"]);
    wait_for("the folders", T, &[&d], || status(&d).ready);
    assert!(!d.log_since(from).contains("recovery kit"), "{}", d.log_since(from));

    let broken = tmp.path().join("broken");
    fs::write(&broken, "not a program").unwrap();
    fs::rename(&broken, &bin).unwrap();
    let out = d.worm(&["restart"]);
    assert!(!out.status.success());
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("didn't come back"), "{said}");
}
