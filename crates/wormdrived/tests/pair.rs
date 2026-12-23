//! The M4 exit criterion (docs/development/milestones.md): pair a fresh device with a code and
//! it syncs. Runs the real `worm` and `wormdrived` binaries on localhost: `worm
//! folder create` and `worm pair` on one device (its daemon already running), `worm
//! join` on a fresh one, then files go both ways. Also: a wrong code fails on both
//! sides, and the right one still works after.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use common::*;

#[test]
fn pair_a_fresh_device_and_sync() {
    let tmp = tempfile::tempdir().unwrap();
    let mut a = Dev::new(tmp.path(), "alpha");
    let mut b = Dev::new(tmp.path(), "beta");
    fs::create_dir_all(&a.folder).unwrap();
    fs::write(a.folder.join("hello.txt"), b"hello from alpha").unwrap();
    fs::create_dir_all(a.folder.join("src")).unwrap();
    fs::write(a.folder.join("src/big.bin"), vec![7u8; 3 << 20]).unwrap();
    let folder = a.folder.to_string_lossy().to_string();
    assert!(a.worm(&["folder", "create", &folder]).status.success());
    // The folder's daemon runs while pairing: it must pick up the new member.
    a.start();
    wait_for("alpha's first scan", Duration::from_secs(20), &[&a], || a.log().contains("scanned in"));

    let tcp = free_tcp_port();
    let (mut pair, code) = start_pair(&a, tcp);
    let b_folder = b.folder.to_string_lossy().to_string();
    let from = format!("127.0.0.1:{tcp}");
    let out = b.worm(&["join", &code, "--from", &from, "--to", &b_folder]);
    assert!(out.status.success());
    assert!(wait_exit(&mut pair, Duration::from_secs(10)).success(), "worm pair failed");
    // Keys never go into the config file.
    let cfg = fs::read_to_string(b.home.join("config/config.toml")).unwrap();
    assert!(cfg.contains("root = ") && !cfg.contains("key = "), "{cfg}");

    b.start();
    let t = wait_for("alpha's files on beta", Duration::from_secs(30), &[&a, &b], || {
        fs::read(b.folder.join("hello.txt")).ok().as_deref() == Some(b"hello from alpha")
            && fs::metadata(b.folder.join("src/big.bin")).map(|m| m.len()).ok() == Some(3 << 20)
    });
    eprintln!("beta has alpha's files {:.1} s after starting", t.as_secs_f64());
    // And back.
    fs::write(b.folder.join("from-beta.txt"), b"hi alpha").unwrap();
    wait_for("beta's file on alpha", Duration::from_secs(15), &[&a, &b], || {
        fs::read(a.folder.join("from-beta.txt")).ok().as_deref() == Some(b"hi alpha")
    });
    assert!(a.log().contains("beta") && a.log().contains("is now a member"), "{}", a.log());

    // `worm status` on beta lists both members.
    let st = b.worm(&["status"]);
    let st = String::from_utf8_lossy(&st.stdout);
    assert!(st.contains("members   alpha, beta (this device)"), "{st}");
}

#[test]
fn wrong_code_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let a = Dev::new(tmp.path(), "alpha");
    let b = Dev::new(tmp.path(), "beta");
    let c = Dev::new(tmp.path(), "gamma");
    fs::create_dir_all(&a.folder).unwrap();
    assert!(a.worm(&["folder", "create", &a.folder.to_string_lossy()]).status.success());
    let tcp = free_tcp_port();
    let (mut pair, code) = start_pair(&a, tcp);
    let wrong = format!("{}{}", if code.starts_with('0') { "1" } else { "0" }, &code[1..]);
    let from = format!("127.0.0.1:{tcp}");
    let out = b.worm(&["join", &wrong, "--from", &from, "--to", &b.folder.to_string_lossy()]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("didn't match"), "{}", String::from_utf8_lossy(&out.stderr));
    // Nothing was set up on the joiner.
    assert!(!fs::read_to_string(b.home.join("config/config.toml")).unwrap().contains("[[folder]]"));
    assert!(!b.home.join("data/keys").exists());
    // The right code still works, once.
    let join =
        |d: &Dev| d.worm(&["join", &code, "--from", &from, "--to", &d.folder.to_string_lossy()]).status.success();
    assert!(join(&c));
    assert!(wait_exit(&mut pair, Duration::from_secs(10)).success());
    assert!(!join(&b));
}

/// `worm recovery-kit`: the kit file, and the phrase.
fn make_kit(d: &Dev, dir: &Path) -> (PathBuf, String) {
    let kit = dir.join("kit.txt");
    let text = d.worm_ok(&["recovery-kit", "--out", &kit.to_string_lossy()]);
    // The numbered words, in order.
    let words: Vec<&str> = text
        .lines()
        .filter(|l| l.trim_start().starts_with(|c: char| c.is_ascii_digit()))
        .flat_map(|l| l.split_whitespace().filter(|w| !w.ends_with('.')))
        .collect();
    (kit, words.join(" "))
}

fn recover(d: &Dev, kit: &Path, phrase: &str) -> std::process::Output {
    use std::io::Write;
    let mut c = d
        .cmd(&worm_bin())
        .args(["recover", &kit.to_string_lossy()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(format!("{phrase}\n").as_bytes()).unwrap();
    c.wait_with_output().unwrap()
}

/// The lines of a device's key file (it's in one folder).
fn keys(d: &Dev) -> Vec<String> {
    let f = fs::read_dir(d.home.join("data/keys")).unwrap().next().unwrap().unwrap().path();
    fs::read_to_string(f).unwrap().lines().filter(|l| !l.starts_with('#')).map(String::from).collect()
}

#[test]
fn recovery_kit_restores_keys_on_a_new_device() {
    let tmp = tempfile::tempdir().unwrap();
    let a = Dev::new(tmp.path(), "alpha");
    let n = Dev::new(tmp.path(), "newmac");
    fs::create_dir_all(&a.folder).unwrap();
    a.worm_ok(&["folder", "create", &a.folder.to_string_lossy(), "--git", "ignore"]);
    let (kit, phrase) = make_kit(&a, tmp.path());
    let words: Vec<&str> = phrase.split(' ').collect();
    assert_eq!(words.len(), 24, "{phrase}");
    assert!(!fs::read_to_string(&kit).unwrap().contains(words[0]) || words[0].len() < 4, "phrase isn't in the kit");

    // A wrong phrase doesn't open it.
    let mut wrong: Vec<&str> = words.clone();
    wrong.swap(0, 1);
    assert!(!recover(&n, &kit, &wrong.join(" ")).status.success());
    let out = recover(&n, &kit, &phrase);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(fs::read_to_string(n.home.join("config/config.toml")).unwrap().contains("git = \"ignore\""));
    // Same folder, same key, and a new one: whoever has the old device can't read what's
    // written from now on.
    let (old, new) = (keys(&a), keys(&n));
    assert_eq!((old.len(), new.len()), (1, 2));
    assert_eq!(old[0], new[0]);
    assert!(new[1].starts_with("1 "));
    let name = fs::read_dir(a.home.join("data/keys")).unwrap().next().unwrap().unwrap().file_name();
    let cfg = fs::read_to_string(n.home.join("config/config.toml")).unwrap();
    assert!(cfg.contains(&name.to_string_lossy().to_string()), "{cfg}");
}

/// Someone with a code that leaked takes the keys and hangs up. That device has to be on the
/// list, or there would be nothing to remove, and it would keep the key in use.
#[test]
fn a_device_that_takes_the_keys_and_hangs_up_is_a_member() {
    use wormdrive_crypto::{DeviceKey, pair};
    let tmp = tempfile::tempdir().unwrap();
    let a = Dev::new(tmp.path(), "laptop");
    fs::create_dir_all(&a.folder).unwrap();
    a.worm_ok(&["folder", "create", &a.folder.to_string_lossy()]);
    let tcp = free_tcp_port();
    let (mut child, code) = start_pair(&a, tcp);
    let thief = DeviceKey::generate();
    let mut s = std::net::TcpStream::connect(("127.0.0.1", tcp)).unwrap();
    let mut got = 0;
    let res = pair::join(&mut s, &pair::Code::parse(&code).unwrap(), &thief, "thief", 1, false, |g| {
        got = g.folders[0].keys.len();
        Err("bye".into())
    });
    drop(s);
    assert!(res.is_err() && got == 1, "{got} key(s)");
    assert!(!wait_exit(&mut child, Duration::from_secs(10)).success(), "it says something is wrong");
    let list = a.worm_ok(&["device", "list"]);
    assert!(list.contains("thief"), "{list}");
    // The id it's shown with will do. Then there's a new key.
    a.worm_ok(&["device", "remove", &thief.id().fmt_short()]);
    assert_eq!(keys(&a).len(), 2);
}

/// Pairing again brings back a member list that was lost, and what the device missed.
#[test]
fn pairing_again_repairs() {
    let tmp = tempfile::tempdir().unwrap();
    let a = Dev::new(tmp.path(), "laptop");
    let b = Dev::new(tmp.path(), "desktop");
    let c = Dev::new(tmp.path(), "tablet");
    fs::create_dir_all(&a.folder).unwrap();
    a.worm_ok(&["folder", "create", &a.folder.to_string_lossy()]);
    pair(&a, &b, &["--to", &b.folder.to_string_lossy()]);
    pair(&a, &c, &["--to", &c.folder.to_string_lossy()]);
    a.worm_ok(&["device", "remove", "tablet"]);
    let folders = b.home.join("data/folders");
    let id = fs::read_dir(b.home.join("data/keys")).unwrap().next().unwrap().unwrap().file_name();
    fs::remove_dir_all(folders.join(&id)).unwrap();
    assert_eq!((keys(&a).len(), keys(&b).len()), (2, 1));

    pair(&a, &b, &[]);
    assert_eq!(keys(&b), keys(&a));
    let list = b.worm_ok(&["device", "list"]);
    assert!(list.contains("laptop") && list.contains("desktop") && list.contains("removed"), "{list}");
    let cfg = fs::read_to_string(b.home.join("config/config.toml")).unwrap();
    assert_eq!(cfg.matches("[[folder]]").count(), 1, "{cfg}");
}

/// A folder recovered on a new device has a new member list. A device that still had it says
/// what to do, instead of that all is well, and then joins with the files it has. A device
/// that was in the old list doesn't come back with it.
#[test]
fn a_survivor_joins_the_list_of_a_recovered_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let mut a = Dev::new(tmp.path(), "laptop");
    let lost = Dev::new(tmp.path(), "stolen");
    let mut n = Dev::new(tmp.path(), "newmac");
    fs::create_dir_all(&a.folder).unwrap();
    fs::write(a.folder.join("a.txt"), b"still here").unwrap();
    let folder = a.folder.to_string_lossy().to_string();
    a.worm_ok(&["folder", "create", &folder]);
    pair(&a, &lost, &["--to", &lost.folder.to_string_lossy()]);
    let (kit, phrase) = make_kit(&a, tmp.path());
    let out = recover(&n, &kit, &phrase);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

    let join = |a: &Dev, n: &Dev| {
        let tcp = free_tcp_port();
        let (mut child, code) = start_pair(n, tcp);
        let out = a.worm(&["join", &code, "--from", &format!("127.0.0.1:{tcp}"), "--to", &folder]);
        (out, wait_exit(&mut child, Duration::from_secs(10)))
    };
    let (out, inviter) = join(&a, &n);
    let err = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(!out.status.success() && !inviter.success() && err.contains("worm folder remove --purge"), "{err}");
    a.worm_ok(&["folder", "remove", "--purge", &folder]);
    let (out, inviter) = join(&a, &n);
    assert!(out.status.success() && inviter.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(keys(&a), keys(&n));
    for d in [&a, &n] {
        let list = d.worm_ok(&["device", "list"]);
        assert!(list.contains("laptop") && list.contains("newmac") && !list.contains("stolen"), "{list}");
    }
    a.start();
    n.start();
    let got = PathBuf::from(folder_of(&n)).join("a.txt");
    wait_for("the laptop's file on the new device", Duration::from_secs(30), &[&a, &n], || {
        fs::read(&got).is_ok_and(|b| b == b"still here")
    });
}

/// The path of a device's folder, from its config.
fn folder_of(d: &Dev) -> String {
    let cfg = fs::read_to_string(d.home.join("config/config.toml")).unwrap();
    let line = cfg.lines().find(|l| l.starts_with("path = ")).unwrap();
    line.trim_start_matches("path = ").trim_matches('"').to_string()
}

/// Sharing a second folder with a device that has the first. Connections that say nothing
/// don't hold up pairing.
#[test]
fn share_a_second_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let a = Dev::new(tmp.path(), "laptop");
    let b = Dev::new(tmp.path(), "desktop");
    let two = a.home.join("two");
    for d in [&a.folder, &two] {
        fs::create_dir_all(d).unwrap();
    }
    a.worm_ok(&["folder", "create", &a.folder.to_string_lossy()]);
    pair(&a, &b, &["--to", &b.folder.to_string_lossy()]);
    a.worm_ok(&["folder", "create", &two.to_string_lossy()]);

    let tcp = free_tcp_port();
    let (mut child, code) = start_pair(&a, tcp);
    let _idle: Vec<_> = (0..3).map(|_| std::net::TcpStream::connect(("127.0.0.1", tcp)).unwrap()).collect();
    let start = std::time::Instant::now();
    let to = b.home.join("two").to_string_lossy().to_string();
    b.worm_ok(&["join", &code, "--from", &format!("127.0.0.1:{tcp}"), "--to", &to]);
    assert!(wait_exit(&mut child, Duration::from_secs(10)).success());
    assert!(start.elapsed() < Duration::from_secs(15), "{:?}", start.elapsed());
    let cfg = fs::read_to_string(b.home.join("config/config.toml")).unwrap();
    assert_eq!(cfg.matches("[[folder]]").count(), 2, "{cfg}");
}

/// Removing a device takes out those it added, unless told to keep them. A removed
/// device pairs again with a new identity, once nothing of its old one is left.
#[test]
fn remove_and_pair_again() {
    let tmp = tempfile::tempdir().unwrap();
    let mut a = Dev::new(tmp.path(), "laptop");
    let mut b = Dev::new(tmp.path(), "desktop");
    let c = Dev::new(tmp.path(), "tablet");
    fs::create_dir_all(&a.folder).unwrap();
    a.worm_ok(&["folder", "create", &a.folder.to_string_lossy()]);
    pair(&a, &b, &["--to", &b.folder.to_string_lossy()]);
    pair(&b, &c, &["--to", &c.folder.to_string_lossy()]);
    // The laptop learns of the tablet from the desktop.
    a.start();
    b.start();
    wait_for("the tablet on the laptop's list", Duration::from_secs(20), &[&a, &b], || {
        a.worm_ok(&["device", "list"]).contains("tablet")
    });
    b.stop();

    assert!(!c.worm(&["device", "remove", "desktop"]).status.success(), "it added the tablet");
    assert!(!a.worm(&["device", "remove", "desktop"]).status.success(), "nobody to ask");
    assert!(!a.worm_ok(&["device", "list"]).contains("removed"), "nothing changed");
    let out = a.worm_ok(&["device", "remove", "desktop", "--keep", "tablet"]);
    assert!(
        out.contains("kept: tablet") && out.contains("for: laptop, tablet") || out.contains("for: tablet, laptop"),
        "{out}"
    );

    assert!(!b.worm(&["device", "reset"]).status.success(), "it still has the folder");
    let folder = b.folder.to_string_lossy().to_string();
    b.worm_ok(&["folder", "remove", &folder]);
    assert!(!b.worm(&["device", "reset"]).status.success(), "and its keys");
    let id = fs::read_dir(b.home.join("data/keys")).unwrap().next().unwrap().unwrap().file_name();
    let blind = b.cmd(std::path::Path::new(env!("CARGO_BIN_EXE_wormdrived"))).arg("--blind").output().unwrap();
    assert!(!blind.status.success() && String::from_utf8_lossy(&blind.stderr).contains("still has the keys"));
    b.worm_ok(&["folder", "remove", "--purge", &id.to_string_lossy()]);
    let old = b.id();
    b.worm_ok(&["device", "reset"]);
    assert_ne!(b.id(), old);
    pair(&a, &b, &["--to", &folder]);
}

/// A kit made after a removal: the removed device stays removed.
#[test]
fn recovery_kit_keeps_removals() {
    let tmp = tempfile::tempdir().unwrap();
    let a = Dev::new(tmp.path(), "laptop");
    let b = Dev::new(tmp.path(), "stolen");
    fs::create_dir_all(&a.folder).unwrap();
    let folder = a.folder.to_string_lossy().to_string();
    a.worm_ok(&["folder", "create", &folder]);
    pair(&a, &b, &["--to", &b.folder.to_string_lossy()]);
    a.worm_ok(&["device", "remove", "stolen"]);
    let (before, list) = (keys(&a), a.worm_ok(&["device", "list"]));
    assert!(before.len() == 2 && list.contains("removed"), "{list}");

    let (kit, phrase) = make_kit(&a, tmp.path());
    a.worm_ok(&["folder", "remove", "--purge", &folder]);
    let out = recover(&a, &kit, &phrase);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!((keys(&a), a.worm_ok(&["device", "list"])), (before, list));
}

/// Anyone can give their device the name of another. Then only an id will do.
#[test]
fn a_name_that_two_devices_have() {
    let tmp = tempfile::tempdir().unwrap();
    let a = Dev::new(tmp.path(), "laptop");
    let (b, c) = (Dev::new(tmp.path(), "phone"), Dev::new(tmp.path(), "other"));
    let config = c.home.join("config/config.toml");
    fs::write(&config, fs::read_to_string(&config).unwrap().replace("\"other\"", "\"phone\"")).unwrap();
    fs::create_dir_all(&a.folder).unwrap();
    a.worm_ok(&["folder", "create", &a.folder.to_string_lossy()]);
    pair(&a, &b, &["--to", &b.folder.to_string_lossy()]);
    pair(&a, &c, &["--to", &c.folder.to_string_lossy()]);

    let out = a.worm(&["device", "remove", "phone"]);
    let err = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(!out.status.success() && err.contains(&b.id()) && err.contains(&c.id()), "{err}");
    // The same if they're in different folders.
    let two = a.home.join("two");
    fs::create_dir_all(&two).unwrap();
    a.worm_ok(&["folder", "create", &two.to_string_lossy()]);
    pair(&a, &c, &[]);
    a.worm_ok(&["device", "remove", &c.id()[..8], "--folder", &a.folder.to_string_lossy()]);
    assert!(!a.worm(&["device", "remove", "phone"]).status.success());
    let out = a.worm(&["device", "remove", &c.id()[..8], "--keep", "phone"]);
    assert!(out.status.success(), "only one is left that it can mean");
    a.worm_ok(&["device", "remove", "phone"]);
}

/// Two devices each remove another one before they hear of each other. Each hands its new
/// key to the one that the other removed, so they need yet another.
#[test]
fn removals_at_the_same_time() {
    let tmp = tempfile::tempdir().unwrap();
    let mut a = Dev::new(tmp.path(), "laptop");
    let mut b = Dev::new(tmp.path(), "desktop");
    let mut c = Dev::new(tmp.path(), "phone");
    let mut d = Dev::new(tmp.path(), "tablet");
    fs::create_dir_all(&a.folder).unwrap();
    a.worm_ok(&["folder", "create", &a.folder.to_string_lossy()]);
    for x in [&c, &d, &b] {
        pair(&a, x, &["--to", &x.folder.to_string_lossy()]);
    }
    a.worm_ok(&["device", "remove", "phone"]);
    b.worm_ok(&["device", "remove", "tablet"]);
    let theirs = [keys(&a)[1].clone(), keys(&b)[1].clone()];
    let key = |l: &str| l.split(' ').nth(1).unwrap().to_string();
    // The key that shuts out both.
    let out = [format!(" -{}", c.id()), format!(" -{}", d.id())];
    let shut = |x: &Dev| keys(x).into_iter().find(|l| out.iter().all(|o| l.contains(o)));
    for x in [&mut a, &mut b, &mut c, &mut d] {
        x.start_with(&["-v"]);
    }
    wait_for("a key for just the two of them", Duration::from_secs(60), &[&a, &b, &c, &d], || {
        shut(&a).is_some_and(|k| shut(&b).is_some_and(|o| key(&o) == key(&k)))
    });
    let new = key(&shut(&a).unwrap());
    assert!(theirs.iter().all(|k| key(k) != new));
    fs::write(a.folder.join("secret"), b"for two").unwrap();
    wait_for("the file", Duration::from_secs(30), &[&a, &b], || b.folder.join("secret").exists());
    for x in [&c, &d] {
        assert!(!keys(x).iter().any(|k| key(k) == new), "{} has the new key", x.name);
        assert!(!x.folder.join("secret").exists(), "{} has the file", x.name);
    }
}
