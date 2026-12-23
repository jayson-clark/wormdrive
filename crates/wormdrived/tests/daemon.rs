//! What the daemon does about its surroundings: unreadable files, floods of new ones,
//! and a config that changes under it.

mod common;

use std::fs::{self, Permissions};
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use common::*;
use wormdrive_core::control::{FolderState, Status};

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
    // A repository's own files aren't held: they're synced whatever their number.
    let objects = t.path().join("objects");
    fs::create_dir(&objects).unwrap();
    (0..200).for_each(|i| fs::write(objects.join(i.to_string()), "x").unwrap());
    fs::create_dir_all(a.folder.join("repo/.git")).unwrap();
    fs::rename(&objects, a.folder.join("repo/.git/objects")).unwrap();
    fs::write(a.folder.join(".gitignore"), "*.o\n").unwrap();
    fs::rename(&out, a.folder.join("out")).unwrap();
    wait_for("the guard", T, &[&a], || status(&a).folders[0].held.iter().any(|h| h.path == "out"));
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(status(&a).folders[0].held.len(), 1, "{}", a.log());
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

/// A folder can be around wormdrive's own files (a home directory): keys, indexes and the
/// config stay out of it.
#[test]
fn a_folder_around_wormdrives_own_files() {
    let t = tempfile::tempdir().unwrap();
    let (mut a, mut b) = (Dev::new(t.path(), "laptop"), Dev::new(t.path(), "desktop"));
    a.folder = a.home.clone();
    fs::write(a.home.join(".wormignore"), "daemon.log\n").unwrap();
    fs::write(a.home.join("doc"), "x").unwrap();
    a.worm_ok(&["folder", "create", &a.folder.to_string_lossy()]);
    pair(&a, &b, &["--to", &b.folder.to_string_lossy()]);
    a.start_with(&["-v"]);
    b.start_with(&["-v"]);
    wait_for("the document", T, &[&a, &b], || b.folder.join("doc").exists());
    fs::create_dir(a.home.join("last")).unwrap();
    wait_for("what came last", T, &[&a, &b], || b.folder.join("last").exists());
    for d in ["data", "config"] {
        assert!(a.home.join(d).exists() && !b.folder.join(d).exists(), "{d} was synced");
    }
    for (d, sub) in [(&a, "data"), (&a, "config"), (&b, "data/folders")] {
        let out = d.worm(&["folder", "create", &d.home.join(sub).to_string_lossy()]);
        assert!(!out.status.success(), "{sub}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("wormdrive's own"), "{out:?}");
    }
}

/// A directory deleted elsewhere stays if another folder is in it. The device that deleted it
/// can't see that one.
#[test]
fn a_folder_in_a_deleted_directory_stays() {
    let t = tempfile::tempdir().unwrap();
    let (a, mut b) = paired(t.path(), |f| {
        fs::create_dir_all(f.join("proj/deep")).unwrap();
        fs::write(f.join("proj/readme"), "r").unwrap();
    });
    wait_for("the project", T, &[&a, &b], || {
        b.folder.join("proj/readme").exists() && b.folder.join("proj/deep").exists()
    });
    b.stop();
    let nested = b.folder.join("proj/deep/nested");
    fs::create_dir_all(&nested).unwrap();
    fs::write(nested.join("thesis"), "only here").unwrap();
    b.worm_ok(&["folder", "create", &nested.to_string_lossy()]);
    b.start_with(&["-v"]);
    wait_for("both folders", T, &[&a, &b], || status(&b).folders.len() == 2 && status(&b).ready);
    fs::remove_dir_all(a.folder.join("proj")).unwrap();
    wait_for("the deletion", T, &[&a, &b], || !b.folder.join("proj/readme").exists());
    // What's left of it comes back.
    wait_for("the directories", T, &[&a, &b], || a.folder.join("proj/deep").exists());
    assert_eq!(fs::read(nested.join("thesis")).unwrap(), b"only here");
    assert!(!a.folder.join("proj/deep/nested").exists());
    wait_for("nothing to do", T, &[&a, &b], || status(&b).folders.iter().all(|f| f.problems.is_empty()));
}

/// What's wrong with one folder is that folder's problem: the others are synced, the status
/// tells, and it's tried again.
#[test]
fn a_broken_folder_stops_no_other() {
    let t = tempfile::tempdir().unwrap();
    let mut a = Dev::new(t.path(), "laptop");
    let mut ids = Vec::new();
    for name in ["good", "no-key", "bad-index"] {
        let dir = a.home.join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("f"), "x").unwrap();
        a.worm_ok(&["folder", "create", &dir.to_string_lossy()]);
        let known = fs::read_dir(a.home.join("data/folders")).unwrap().map(|e| e.unwrap().path());
        let new: Vec<PathBuf> = known.filter(|p| !ids.contains(p)).collect();
        ids.extend(new);
    }
    let id = |p: &Path| p.file_name().unwrap().to_string_lossy().to_string();
    let of = |i: &String| {
        fs::read_dir(a.home.join("data/keys")).unwrap().map(|e| e.unwrap().path()).find(|p| id(p).contains(&i[..]))
    };
    let key = of(&id(&ids[1])).expect("its key");
    let away = a.home.join("key");
    fs::rename(&key, &away).unwrap();
    for f in ["index.db-wal", "index.db-shm"] {
        let _ = fs::remove_file(ids[2].join(f));
    }
    fs::write(ids[2].join("index.db"), [7; 50_000]).unwrap();
    a.start_with(&["-v"]);
    let state =
        |n: &str| status(&a).folders.into_iter().find(|f| f.name == n).map(|f| (f.state, f.error)).unwrap_or_default();
    wait_for("the good one", T, &[&a], || state("good").0 == FolderState::UpToDate);
    for (n, why) in [("no-key", "key"), ("bad-index", "index.db")] {
        let (s, e) = state(n);
        assert!(s == FolderState::Error && e.as_ref().is_some_and(|e| e.contains(why)), "{n}: {e:?}");
    }
    fs::rename(&away, &key).unwrap();
    wait_for("the one whose key is back", 2 * T, &[&a], || state("no-key").0 == FolderState::UpToDate);
    assert!(state("bad-index").0 == FolderState::Error);
}

/// Take a UDP port for IPv6, and leave it free for IPv4. None without IPv6.
fn only_v6(port: u16) -> Option<OwnedFd> {
    // SAFETY: `fd` is a new socket that nothing else owns; the pointers are to live values of
    // the sizes given.
    unsafe {
        let fd = libc::socket(libc::AF_INET6, libc::SOCK_DGRAM, 0);
        if fd < 0 {
            return None;
        }
        let fd = OwnedFd::from_raw_fd(fd);
        let on: libc::c_int = 1;
        let mut addr: libc::sockaddr_in6 = std::mem::zeroed();
        addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        addr.sin6_port = port.to_be();
        let len = |n: usize| n as libc::socklen_t;
        let (on, addr) = ((&raw const on).cast(), (&raw const addr).cast());
        let ok =
            libc::setsockopt(fd.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, on, len(size_of::<libc::c_int>()))
                == 0
                && libc::bind(fd.as_raw_fd(), addr, len(size_of::<libc::sockaddr_in6>())) == 0;
        ok.then_some(fd)
    }
}

/// The configured port counts for IPv4 also if IPv6 can't have it (or isn't there). If it's
/// taken altogether, the status says so.
#[test]
fn a_port_that_is_taken() {
    let t = tempfile::tempdir().unwrap();
    let mut a = Dev::new(t.path(), "laptop");
    fs::create_dir_all(&a.folder).unwrap();
    a.worm_ok(&["folder", "create", &a.folder.to_string_lossy()]);
    let Some(v6) = only_v6(a.port) else { return };
    a.start_with(&["-v"]);
    wait_for("the daemon", T, &[&a], || status(&a).ready);
    assert_eq!(status(&a).other_port, None);
    a.stop();
    drop(v6);
    let _v4 = std::net::UdpSocket::bind(("0.0.0.0", a.port)).unwrap();
    a.start_with(&["-v"]);
    wait_for("the note", T, &[&a], || status(&a).other_port.is_some_and(|n| n.contains(&a.port.to_string())));
    assert!(a.worm_ok(&["status"]).contains("is taken"));
}

/// A log that can't be written (its disk is full, whoever read it is gone) doesn't end the
/// daemon.
#[test]
fn a_log_that_cant_be_written() {
    let t = tempfile::tempdir().unwrap();
    let a = Dev::new(t.path(), "laptop");
    fs::create_dir_all(&a.folder).unwrap();
    a.worm_ok(&["folder", "create", &a.folder.to_string_lossy()]);
    let mut daemon = a.cmd(Path::new(env!("CARGO_BIN_EXE_wormdrived")));
    let mut c = daemon.arg("-v").stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    drop((c.stdout.take(), c.stderr.take()));
    wait_for("the daemon", T, &[], || status(&a).ready);
    fs::write(a.folder.join("f"), "x").unwrap();
    std::thread::sleep(Duration::from_secs(1));
    assert!(c.try_wait().unwrap().is_none(), "it ended");
    c.kill().unwrap();
    c.wait().unwrap();
}

/// As long as `.wormignore` can't be read, nothing it's about is published.
#[test]
fn nothing_is_published_without_its_rules() {
    let t = tempfile::tempdir().unwrap();
    let (a, b) = paired(t.path(), |f| {
        fs::create_dir_all(f.join("sub/dir")).unwrap();
        fs::write(f.join("sub/.wormignore"), "secret\n").unwrap();
        fs::write(f.join("sub/dir/secret"), "s").unwrap();
        fs::write(f.join("sub/other"), "o").unwrap();
        fs::write(f.join("outside"), "x").unwrap();
        chmod(&f.join("sub/.wormignore"), 0);
    });
    let rules = a.folder.join("sub/.wormignore");
    if fs::read(&rules).is_ok() {
        return; // root
    }
    wait_for("the rest", T, &[&a, &b], || b.folder.join("outside").exists());
    let told = |a: &Dev| status(a).folders.iter().any(|f| f.problems.iter().any(|p| p.contains(".wormignore")));
    wait_for("the report", T, &[&a, &b], || told(&a));
    // Also not what changes now.
    fs::write(a.folder.join("sub/dir/secret"), "s2").unwrap();
    fs::write(a.folder.join("sub/dir/new"), "n").unwrap();
    fs::write(a.folder.join("outside2"), "x").unwrap();
    wait_for("a later file", T, &[&a, &b], || b.folder.join("outside2").exists());
    assert!(!b.folder.join("sub/other").exists() && !b.folder.join("sub/dir").exists());
    chmod(&rules, 0o644);
    wait_for("the other files", T, &[&a, &b], || {
        b.folder.join("sub/other").exists() && b.folder.join("sub/dir/new").exists()
    });
    wait_for("the report to go", T, &[&a, &b], || !told(&a));
    assert!(!b.folder.join("sub/dir/secret").exists(), "published");
}

/// Other users of the machine can't look into the data directory (file names, keys), also if
/// it was there before with other permissions.
#[test]
fn the_data_directory_is_private() {
    let t = tempfile::tempdir().unwrap();
    let mode = |d: &Dev| fs::metadata(d.home.join("data")).unwrap().permissions().mode() & 0o777;
    let a = Dev::new(t.path(), "laptop");
    fs::create_dir_all(&a.folder).unwrap();
    a.worm_ok(&["folder", "create", &a.folder.to_string_lossy()]);
    assert_eq!(mode(&a), 0o700, "made by worm");
    chmod(&a.home.join("data"), 0o755);
    let mut a = a;
    a.start();
    wait_for("the daemon", T, &[&a], || status(&a).running);
    assert_eq!(mode(&a), 0o700, "found by the daemon");
}

/// A daemon that replaced itself waits for its lock: a program it was just starting can still
/// have a copy. Any other one says at once that there's one running.
#[test]
fn a_reload_waits_for_the_lock() {
    let t = tempfile::tempdir().unwrap();
    let a = Dev::new(t.path(), "laptop");
    fs::create_dir_all(a.home.join("data")).unwrap();
    let lock = fs::File::create(a.home.join("data/daemon.lock")).unwrap();
    lock.lock().unwrap();
    let daemon = || a.cmd(Path::new(env!("CARGO_BIN_EXE_wormdrived")));
    let out = daemon().output().unwrap();
    assert!(String::from_utf8_lossy(&out.stderr).contains("already running"));
    let mut c = daemon().env("WORMDRIVE_RELOADED", "1").stderr(Stdio::null()).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(500));
    assert!(c.try_wait().unwrap().is_none(), "gave up");
    drop(lock);
    wait_for("the daemon", T, &[], || status(&a).running);
    c.kill().unwrap();
    c.wait().unwrap();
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

/// A device whose data directory comes from a backup: it goes on where the others are, and
/// what it changes from then on reaches them.
#[test]
fn a_restored_data_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut a, mut b) = paired(tmp.path(), |d| fs::write(d.join("one.txt"), b"1").unwrap());
    let has = |d: &Dev, f: &str, what: &[u8]| fs::read(d.folder.join(f)).is_ok_and(|x| x == what);
    wait_for("the first file", Duration::from_secs(30), &[&a, &b], || has(&b, "one.txt", b"1"));
    a.stop();
    let (data, backup) = (a.home.join("data"), a.home.join("backup"));
    let copy = |from: &Path, to: &Path| {
        assert!(Command::new("cp").arg("-R").args([from, to]).status().unwrap().success());
    };
    copy(&data, &backup);
    a.start();
    fs::write(a.folder.join("two.txt"), b"2").unwrap();
    fs::write(a.folder.join("one.txt"), b"1, changed").unwrap();
    wait_for("what came after the backup", Duration::from_secs(30), &[&a, &b], || {
        has(&b, "two.txt", b"2") && has(&b, "one.txt", b"1, changed")
    });
    a.stop();
    fs::remove_dir_all(&data).unwrap();
    copy(&backup, &data);
    // Apart, so that nothing tells it what it had sent.
    b.stop();
    // (Before it starts: if it saw the old content of `two.txt` first, there'd be no conflict.)
    fs::write(a.folder.join("three.txt"), b"3").unwrap();
    fs::write(a.folder.join("two.txt"), b"2, changed").unwrap();
    a.start();
    std::thread::sleep(Duration::from_secs(2));
    b.start();
    wait_for("what came after it was restored", Duration::from_secs(30), &[&a, &b], || {
        has(&b, "three.txt", b"3") && has(&b, "two.txt", b"2, changed")
    });
    // The backup doesn't know what `two.txt` was changed from, so what the others have is
    // kept as well. `one.txt` is the same everywhere.
    for d in [&a, &b] {
        assert!(has(d, "one.txt", b"1, changed"));
        let names = || fs::read_dir(&d.folder).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap());
        wait_for("the conflict copy", Duration::from_secs(15), &[&a, &b], || names().count() == 4);
        let copy = names().find(|n| n.starts_with("two") && n.contains(".conflict-"));
        let copy = copy.unwrap_or_else(|| panic!("no copy of two.txt: {:?}", names().collect::<Vec<_>>()));
        assert!(has(d, &copy, b"2"));
    }
}
