//! The M4 exit criterion (docs/development/milestones.md): pair a fresh device with a code and
//! it syncs. Runs the real `worm` and `wormdrived` binaries on localhost: `worm
//! folder create` and `worm pair` on one device (its daemon already running), `worm
//! join` on a fresh one, then files go both ways. Also: a wrong code fails on both
//! sides, and the right one still works after.

mod common;

use std::fs;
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

#[test]
fn recovery_kit_restores_keys_on_a_new_device() {
    let tmp = tempfile::tempdir().unwrap();
    let a = Dev::new(tmp.path(), "alpha");
    let n = Dev::new(tmp.path(), "newmac");
    fs::create_dir_all(&a.folder).unwrap();
    assert!(a.worm(&["folder", "create", &a.folder.to_string_lossy()]).status.success());
    let kit = tmp.path().join("kit.txt");
    let out = a.worm(&["recovery-kit", "--out", &kit.to_string_lossy()]);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    // The numbered words, in order.
    let words: Vec<&str> = text
        .lines()
        .filter(|l| l.trim_start().starts_with(|c: char| c.is_ascii_digit()))
        .flat_map(|l| l.split_whitespace().filter(|w| !w.ends_with('.')))
        .collect();
    assert_eq!(words.len(), 24, "{text}");
    assert!(!fs::read_to_string(&kit).unwrap().contains(words[0]) || words[0].len() < 4, "phrase isn't in the kit");

    // A wrong phrase doesn't open it.
    let mut wrong: Vec<&str> = words.clone();
    wrong.swap(0, 1);
    let run = |phrase: String| {
        let mut c = n
            .cmd(&worm_bin())
            .args(["recover", &kit.to_string_lossy()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        c.stdin.take().unwrap().write_all(format!("{phrase}\n").as_bytes()).unwrap();
        c.wait_with_output().unwrap()
    };
    assert!(!run(wrong.join(" ")).status.success());
    let out = run(words.join(" "));
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    // Same folder, same keys.
    let keys_a: Vec<_> = fs::read_dir(a.home.join("data/keys")).unwrap().map(|e| e.unwrap()).collect();
    assert_eq!(keys_a.len(), 1);
    let name = keys_a[0].file_name();
    assert_eq!(fs::read(keys_a[0].path()).unwrap(), fs::read(n.home.join("data/keys").join(&name)).unwrap());
    let cfg = fs::read_to_string(n.home.join("config/config.toml")).unwrap();
    assert!(cfg.contains(&name.to_string_lossy().to_string()), "{cfg}");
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
