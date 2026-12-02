//! The M5 exit criterion (docs/08-roadmap.md): the laptop edits while the desktop
//! is off; the desktop boots later and gets everything from the blind peer; and the
//! blind peer's disk holds no plaintext (a grep over its whole home: data dir,
//! config, packs, index, WAL files).
//!
//! Three real daemons on localhost, LAN-only, with static addresses. The laptop is
//! off by the time the desktop comes back, so the blind peer is the only source.

mod common;

use std::fs;
use std::path::Path;
use std::time::Duration;

use common::*;

/// Strings that are in the folder's file names and contents. None may appear on
/// the blind peer's disk.
const MARKERS: &[&str] =
    &["secret-plan-QZX", "private-dir-WVK", "PLAINTEXT-MARKER-JJQ", "small-contents-KPF", "edited-while-away-HHT"];

/// Join `joiner` to `inviter`'s folders with a code; `extra` goes to `worm join`.
fn pair(inviter: &Dev, joiner: &Dev, extra: &[&str]) {
    let tcp = free_tcp_port();
    let (mut child, code) = start_pair(inviter, tcp);
    let from = format!("127.0.0.1:{tcp}");
    let mut args = vec!["join", &code, "--from", &from];
    args.extend_from_slice(extra);
    let out = joiner.worm(&args);
    assert!(out.status.success(), "join failed");
    assert!(wait_exit(&mut child, Duration::from_secs(10)).success(), "worm pair failed");
}

/// Files under `dir` that contain any marker, and which.
fn plaintext_on_disk(dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap().map(|e| e.unwrap()) {
            let p = e.path();
            let name = e.file_name().to_string_lossy().to_string();
            for m in MARKERS {
                if name.contains(m) {
                    found.push(format!("{} (name)", p.display()));
                }
            }
            if e.file_type().unwrap().is_dir() {
                stack.push(p);
                continue;
            }
            let bytes = fs::read(&p).unwrap_or_default();
            for m in MARKERS {
                if bytes.windows(m.len()).any(|w| w == m.as_bytes()) {
                    found.push(format!("{}: {m}", p.display()));
                }
            }
        }
    }
    found
}

fn big_text(tag: &str, size: usize) -> Vec<u8> {
    // Compressible on purpose: sealing must not leave it readable after
    // compression either. Numbered lines so chunks differ.
    let mut v = Vec::with_capacity(size + 64);
    let mut i = 0u64;
    while v.len() < size {
        v.extend_from_slice(format!("{tag} line {i} PLAINTEXT-MARKER-JJQ\n").as_bytes());
        i += 1;
    }
    v
}

#[test]
fn desktop_catches_up_from_the_blind_peer() {
    let tmp = tempfile::tempdir().unwrap();
    let mut laptop = Dev::new(tmp.path(), "laptop");
    let mut desktop = Dev::new(tmp.path(), "desktop");
    let mut blind = Dev::new(tmp.path(), "blind");

    fs::create_dir_all(laptop.folder.join("private-dir-WVK")).unwrap();
    fs::write(laptop.folder.join("secret-plan-QZX.txt"), b"small-contents-KPF v1").unwrap();
    fs::write(laptop.folder.join("private-dir-WVK/report.txt"), big_text("first", 2 << 20)).unwrap();
    fs::write(laptop.folder.join("gone-soon.txt"), b"delete me PLAINTEXT-MARKER-JJQ").unwrap();
    laptop.worm_ok(&["folder", "create", &laptop.folder.to_string_lossy()]);
    laptop.start_with(&["-v"]);
    wait_for("laptop's first scan", Duration::from_secs(20), &[&laptop], || laptop.log().contains("scanned in"));

    let d_folder = desktop.folder.to_string_lossy().to_string();
    pair(&laptop, &desktop, &["--to", &d_folder]);
    pair(&laptop, &blind, &["--blind"]);
    let st = blind.worm_ok(&["folder", "list"]);
    assert!(st.contains("blind peer"), "{st}");
    // Nothing of the folder's keys reached the blind peer.
    assert!(!blind.home.join("data/keys").exists(), "blind peer has a keys dir");
    // The desktop learns the blind peer's address (in real life: discovery, or
    // the address the blind peer advertises).
    desktop.knows(&blind);

    blind.start_with(&["--blind", "-v"]);
    desktop.start_with(&["-v"]);
    wait_for("desktop has the folder", Duration::from_secs(30), &[&laptop, &desktop, &blind], || {
        fs::read(desktop.folder.join("secret-plan-QZX.txt")).ok().as_deref() == Some(b"small-contents-KPF v1")
            && fs::metadata(desktop.folder.join("private-dir-WVK/report.txt")).map(|m| m.len()).ok()
                == Some(big_text("first", 2 << 20).len() as u64)
    });
    wait_for("the desktop talks to the blind peer", Duration::from_secs(30), &[&desktop, &blind], || {
        desktop.log().contains("connected to blind")
    });

    // The desktop goes off. The laptop edits.
    desktop.stop();
    let mark = laptop.log().len();
    fs::write(laptop.folder.join("secret-plan-QZX.txt"), b"small-contents-KPF v2 edited-while-away-HHT").unwrap();
    fs::write(laptop.folder.join("private-dir-WVK/new-while-away.bin"), big_text("second", 3 << 20)).unwrap();
    fs::remove_file(laptop.folder.join("gone-soon.txt")).unwrap();
    // Wait until the laptop has pushed the new content and the blind peer holds
    // it (the status reads the blind peer's index).
    wait_for("the laptop pushes to the blind peer", Duration::from_secs(40), &[&laptop, &blind], || {
        let since = laptop.log_since(mark);
        since.contains("pushed") && since.contains("published")
    });
    std::thread::sleep(Duration::from_secs(2));
    laptop.stop();
    let st = blind.worm_ok(&["status"]);
    eprintln!("blind status after the laptop's edits:\n{st}");

    // The desktop boots; only the blind peer is up.
    let dmark = desktop.log().len();
    desktop.start_with(&["-v"]);
    let t = wait_for("desktop catches up from the blind peer", Duration::from_secs(60), &[&desktop, &blind], || {
        fs::read(desktop.folder.join("secret-plan-QZX.txt")).ok().as_deref()
            == Some(b"small-contents-KPF v2 edited-while-away-HHT")
            && fs::read(desktop.folder.join("private-dir-WVK/new-while-away.bin")).ok()
                == Some(big_text("second", 3 << 20))
            && !desktop.folder.join("gone-soon.txt").exists()
    });
    eprintln!("desktop caught up {:.1} s after starting, with the laptop off", t.as_secs_f64());
    let dlog = desktop.log_since(dmark);
    assert!(dlog.contains("connected to blind"), "{dlog}");
    assert!(!dlog.contains("connected to laptop"), "the laptop was off: {dlog}");

    // And the blind peer's disk holds no plaintext.
    blind.stop();
    let found = plaintext_on_disk(&blind.home);
    assert!(found.is_empty(), "plaintext on the blind peer:\n{}", found.join("\n"));
    // The grep test can find plaintext: the desktop's disk has it.
    assert!(!plaintext_on_disk(&desktop.home).is_empty());
}

/// Removing a device: the laptop removes the tablet while the desktop is off, and
/// writes a file under the new key. The desktop gets the removal, the new key and
/// the file from the blind peer; the tablet gets nothing new.
#[test]
fn removal_rotates_the_key_and_reaches_offline_devices() {
    let tmp = tempfile::tempdir().unwrap();
    let mut laptop = Dev::new(tmp.path(), "laptop");
    let mut desktop = Dev::new(tmp.path(), "desktop");
    let mut tablet = Dev::new(tmp.path(), "tablet");
    let mut blind = Dev::new(tmp.path(), "blind");
    fs::create_dir_all(&laptop.folder).unwrap();
    fs::write(laptop.folder.join("before.txt"), b"everyone sees this").unwrap();
    laptop.worm_ok(&["folder", "create", &laptop.folder.to_string_lossy()]);
    laptop.start_with(&["-v"]);
    wait_for("laptop's first scan", Duration::from_secs(20), &[&laptop], || laptop.log().contains("scanned in"));
    pair(&laptop, &desktop, &["--to", &desktop.folder.to_string_lossy()]);
    pair(&laptop, &tablet, &["--to", &tablet.folder.to_string_lossy()]);
    pair(&laptop, &blind, &["--blind"]);
    desktop.knows(&blind);
    tablet.knows(&blind);
    blind.start_with(&["--blind", "-v"]);
    desktop.start_with(&["-v"]);
    tablet.start_with(&["-v"]);
    let all = [&laptop, &desktop, &tablet, &blind];
    wait_for("everyone has before.txt", Duration::from_secs(30), &all, || {
        [&desktop, &tablet].iter().all(|d| fs::read(d.folder.join("before.txt")).is_ok())
    });
    wait_for("desktop and blind are connected", Duration::from_secs(30), &all, || {
        desktop.log().contains("connected to blind")
    });

    // The desktop and the tablet go off; the laptop removes the tablet.
    desktop.stop();
    tablet.stop();
    let out = laptop.worm_ok(&["device", "remove", "tablet"]);
    assert!(out.contains("Removed tablet") && out.contains("epoch 1"), "{out}");
    let list = laptop.worm_ok(&["device", "list"]);
    assert!(list.contains("removed") && list.contains("tablet"), "{list}");
    wait_for("the laptop's daemon takes the new key", Duration::from_secs(20), &[&laptop, &blind], || {
        laptop.log().contains("got the folder key for epoch 1")
    });
    let mark = laptop.log().len();
    fs::write(laptop.folder.join("after.txt"), b"only for the remaining members").unwrap();
    wait_for("the laptop pushes after.txt", Duration::from_secs(30), &[&laptop, &blind], || {
        let since = laptop.log_since(mark);
        since.contains("published") && since.contains("pushed")
    });
    std::thread::sleep(Duration::from_secs(2));
    laptop.stop();

    // The desktop comes back: only the blind peer is up.
    desktop.start_with(&["-v"]);
    wait_for("desktop gets after.txt", Duration::from_secs(60), &[&desktop, &blind], || {
        fs::read(desktop.folder.join("after.txt")).ok().as_deref() == Some(b"only for the remaining members")
    });
    assert!(desktop.log().contains("got the folder key for epoch 1"), "{}", desktop.log());
    let st = desktop.worm_ok(&["status"]);
    assert!(st.contains("epoch 1") && !st.contains("tablet"), "{st}");

    // The tablet comes back: the blind peer and the desktop refuse it.
    let tmark = tablet.log().len();
    tablet.start_with(&["-v"]);
    std::thread::sleep(Duration::from_secs(8));
    assert!(!tablet.folder.join("after.txt").exists(), "the removed tablet got the new file");
    let tlog = tablet.log_since(tmark);
    assert!(!tlog.contains("connected to"), "{tlog}");
}
