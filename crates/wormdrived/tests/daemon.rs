//! What the daemon does about its surroundings: unreadable files, floods of new ones,
//! and a config that changes under it.

mod common;

use std::fs::{self, Permissions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use common::*;
use wormdrive_core::control::Status;

const T: Duration = Duration::from_secs(30);

fn status(d: &Dev) -> Status {
    serde_json::from_slice(&d.worm(&["status", "--json"]).stdout).unwrap()
}

fn chmod(p: &Path, mode: u32) {
    fs::set_permissions(p, Permissions::from_mode(mode)).unwrap();
}

/// A file that can't be read is named in the status, and syncs once it can be.
#[test]
fn unreadable_files_are_reported_and_retried() {
    let t = tempfile::tempdir().unwrap();
    let (a, b) = paired(t.path(), |f| {
        fs::write(f.join("locked"), "x").unwrap();
        chmod(&f.join("locked"), 0);
    });
    let locked = a.folder.join("locked");
    if fs::read(&locked).is_ok() {
        return; // root
    }
    wait_for("the report", T, &[&a, &b], || {
        status(&a).folders.iter().any(|f| f.problems.iter().any(|p| p.contains("locked")))
    });
    chmod(&locked, 0o644);
    wait_for("the file", T, &[&a, &b], || b.folder.join("locked").exists());
    wait_for("the report to go", T, &[&a, &b], || status(&a).folders.iter().all(|f| f.problems.is_empty()));
}

/// The guard holds a new flood of files even if the rules at the root change with it.
#[test]
fn the_guard_works_when_the_root_is_rescanned() {
    let t = tempfile::tempdir().unwrap();
    let mut a = Dev::new(t.path(), "laptop");
    fs::create_dir_all(&a.folder).unwrap();
    let cfg = a.home.join("config/config.toml");
    fs::write(&cfg, fs::read_to_string(&cfg).unwrap() + "[guard]\nfiles = 50\n").unwrap();
    a.worm_ok(&["folder", "create", &a.folder.to_string_lossy()]);
    a.start_with(&["-v"]);
    wait_for("the first scan", T, &[&a], || status(&a).ready);
    let out = t.path().join("out");
    fs::create_dir(&out).unwrap();
    (0..200).for_each(|i| fs::write(out.join(i.to_string()), "x").unwrap());
    fs::write(a.folder.join(".gitignore"), "*.o\n").unwrap();
    fs::rename(&out, a.folder.join("out")).unwrap();
    wait_for("the guard", T, &[&a], || status(&a).folders[0].held.iter().any(|h| h.path == "out"));
}

/// A commit with an object that can't be read isn't published without it.
#[test]
fn refs_wait_for_unreadable_objects() {
    let t = tempfile::tempdir().unwrap();
    let git = |dir: &Path, args: &[&str]| {
        let id = ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "maintenance.auto=false"];
        let o = Command::new("git").arg("-C").arg(dir).args(id).args(args).output().unwrap();
        assert!(o.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    };
    let (mut a, b) = paired(t.path(), |f| {
        git(f, &["init", "-q", "-b", "main"]);
        git(f, &["commit", "-q", "--allow-empty", "-m", "one"]);
    });
    let branch = b.folder.join(".git/refs/heads/main");
    wait_for("the repository", T, &[&a, &b], || branch.exists());
    let first = fs::read_to_string(&branch).unwrap();
    // Commit with the daemon off, so it finds the object already unreadable.
    a.stop();
    git(&a.folder, &["commit", "-q", "--allow-empty", "-m", "two"]);
    let new = git(&a.folder, &["rev-parse", "HEAD"]);
    let object = a.folder.join(".git/objects").join(&new[..2]).join(&new[2..]);
    chmod(&object, 0);
    if fs::read(&object).is_ok() {
        return; // root
    }
    a.start_with(&["-v"]);
    wait_for("the daemon to notice", T, &[&a, &b], || a.log().contains("can't read"));
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(fs::read_to_string(&branch).unwrap(), first);
    chmod(&object, 0o444);
    wait_for("the commit", T, &[&a, &b], || fs::read_to_string(&branch).unwrap().trim() == new);
    assert_eq!(git(&b.folder, &["rev-parse", "HEAD"]), new);
}

/// Folders created while the daemon starts sync too.
#[test]
fn folders_created_during_startup_are_picked_up() {
    let t = tempfile::tempdir().unwrap();
    let mut a = Dev::new(t.path(), "laptop");
    worm_bin();
    a.start_with(&["-v"]);
    for i in 0..4 {
        let f = t.path().join(format!("f{i}"));
        fs::create_dir_all(&f).unwrap();
        a.worm_ok(&["folder", "create", &f.to_string_lossy()]);
    }
    wait_for("all four", T, &[&a], || status(&a).folders.len() == 4);
}

/// Recovered folders sync without a restart.
#[test]
fn recovery_reaches_the_running_daemon() {
    let t = tempfile::tempdir().unwrap();
    let a = Dev::new(t.path(), "alpha");
    let mut n = Dev::new(t.path(), "newmac");
    fs::create_dir_all(&a.folder).unwrap();
    a.worm_ok(&["folder", "create", &a.folder.to_string_lossy()]);
    let kit = t.path().join("kit.txt");
    let text = a.worm_ok(&["recovery-kit", "--out", &kit.to_string_lossy()]);
    let words: Vec<&str> = text
        .lines()
        .filter(|l| l.trim_start().starts_with(|c: char| c.is_ascii_digit()))
        .flat_map(|l| l.split_whitespace().filter(|w| !w.ends_with('.')))
        .collect();
    n.start();
    wait_for("the daemon", T, &[&n], || status(&n).running);
    let mut c = n.cmd(&worm_bin()).args(["recover", &kit.to_string_lossy()]).stdin(Stdio::piped()).spawn().unwrap();
    c.stdin.take().unwrap().write_all(format!("{}\n", words.join(" ")).as_bytes()).unwrap();
    assert!(c.wait().unwrap().success());
    wait_for("the folder", T, &[&n], || status(&n).folders.len() == 1);
}

/// A blind device that pairs again as a trusted one is refused, and gets no keys.
#[test]
fn a_blind_device_gets_no_keys() {
    let t = tempfile::tempdir().unwrap();
    let a = Dev::new(t.path(), "laptop");
    let b = Dev::new(t.path(), "server");
    fs::create_dir_all(&a.folder).unwrap();
    a.worm_ok(&["folder", "create", &a.folder.to_string_lossy()]);
    pair(&a, &b, &["--blind"]);
    let tcp = free_tcp_port();
    let (mut child, code) = start_pair(&a, tcp);
    let from = format!("127.0.0.1:{tcp}");
    let out = b.worm(&["join", &code, "--from", &from, "--to", &b.folder.to_string_lossy()]);
    let _ = child.kill();
    let _ = child.wait();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("another role"));
    assert!(fs::read_dir(b.home.join("data/keys")).map_or(0, |d| d.count()) == 0);
}
