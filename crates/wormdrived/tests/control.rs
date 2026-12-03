//! The control socket (docs/09-app-and-service.md), through the real `worm` and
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

    // `worm stop` ends it for good: exit status 0 tells launchd and systemd so. (The
    // request itself: `worm stop` would also look for a service.)
    let socket = d.home.join("data/control.sock");
    let mut s = std::os::unix::net::UnixStream::connect(socket).unwrap();
    std::io::Write::write_all(&mut s, b"{\"cmd\":\"stop\"}\n").unwrap();
    assert!(wait_exit(&mut d.daemon.take().unwrap(), T).success());

    // The watcher saw it all, across the reload, and then the end.
    let lines = BufReader::new(watch.stdout.take().unwrap()).lines();
    let mut seen = (false, false);
    for l in lines.map_while(Result::ok) {
        let st: Status = serde_json::from_str(&l).unwrap();
        seen.0 |= !st.alerts.is_empty();
        if seen.0 && !st.running {
            seen.1 = true;
            break;
        }
    }
    let _ = watch.kill();
    let _ = watch.wait();
    assert_eq!(seen, (true, true));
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
