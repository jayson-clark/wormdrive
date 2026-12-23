//! The `worm` command on its own, without a daemon.

use std::path::Path;
use std::process::Command;

fn worm(home: &Path, cwd: &Path, args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_worm"))
        .args(args)
        .current_dir(cwd)
        .env("WORMDRIVE_DATA_DIR", home.join("data"))
        .env("WORMDRIVE_CONFIG_DIR", home.join("config"))
        .env("WORMDRIVE_TAILSCALE", "off")
        .env("HOME", home)
        .output()
        .unwrap();
    let text = [out.stdout, out.stderr].concat();
    (out.status.success(), String::from_utf8_lossy(&text).into_owned())
}

/// Inside a repository in a synced folder, the folder's rules count, as they do for
/// the daemon.
#[test]
fn check_ignore_uses_the_synced_folders_rules() {
    let t = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(t.path()).unwrap();
    let repo = home.join("code/api");
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    std::fs::create_dir_all(repo.join("secret")).unwrap();
    std::fs::write(home.join("code/.wormignore"), "secret/\n").unwrap();
    let state = |p: &str| worm(&home, &repo, &["check-ignore", p]).1;
    assert!(state("secret/x").contains("SYNCED"), "not a synced folder yet");
    let code = home.join("code");
    assert!(worm(&home, &home, &["folder", "create", code.to_str().unwrap()]).0);
    assert!(state("secret/x").contains("IGNORED"), "{}", state("secret/x"));

    // `[folder.ignore]` counts too.
    let cfg = home.join("config/config.toml");
    let text = std::fs::read_to_string(&cfg).unwrap();
    std::fs::write(&cfg, format!("{text}\n[folder.ignore]\nrules = [\"*.iso\"]\n")).unwrap();
    assert!(state("a.iso").contains("IGNORED"), "{}", state("a.iso"));
    assert!(state("a.txt").contains("SYNCED"), "{}", state("a.txt"));
}

/// A synced folder inside another is its own.
#[test]
fn nested_folders_are_excluded() {
    let t = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(t.path()).unwrap();
    let (outer, inner) = (home.join("code"), home.join("code/app"));
    std::fs::create_dir_all(&inner).unwrap();
    for f in [&outer, &inner] {
        assert!(worm(&home, &home, &["folder", "create", f.to_str().unwrap()]).0);
    }
    assert!(worm(&home, &outer, &["check-ignore", "app"]).1.contains("IGNORED"));
    assert!(worm(&home, &outer, &["check-ignore", "lib"]).1.contains("SYNCED"));
}

/// `worm scan` has rules of its own, so it stays out of the index the daemon
/// publishes from.
#[test]
fn scan_leaves_the_synced_index_alone() {
    let t = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(t.path()).unwrap();
    let code = home.join("code");
    std::fs::create_dir_all(&code).unwrap();
    std::fs::write(code.join(".gitignore"), "out\n").unwrap();
    std::fs::write(code.join("out"), "built").unwrap();
    assert!(worm(&home, &home, &["folder", "create", code.to_str().unwrap()]).0);
    let (ok, text) = worm(&home, &code, &["scan", "--no-gitignore"]);
    assert!(ok, "{text}");
    let id = std::fs::read_dir(home.join("data/keys")).unwrap().next().unwrap().unwrap().file_name();
    let idx = home.join("data/folders").join(id).join("index.db");
    let idx = wormdrive_index::Index::open(&idx).unwrap();
    assert!(idx.load_files().unwrap().is_empty());
}

/// Whoever creates the device's key first, everyone gets the same whole one.
#[test]
fn device_key_is_created_once() {
    let t = tempfile::tempdir().unwrap();
    let ids: Vec<(bool, String)> = std::thread::scope(|s| {
        let all: Vec<_> = (0..12).map(|_| s.spawn(|| worm(t.path(), t.path(), &["id"]))).collect();
        all.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert!(ids[0].0, "{}", ids[0].1);
    assert!(ids.iter().all(|i| *i == ids[0]), "{ids:?}");
}

/// `--at` brings back what was there at the time, not what had been replaced by then.
#[test]
fn restore_at_a_time() {
    let t = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(t.path()).unwrap();
    let code = home.join("code");
    std::fs::create_dir_all(&code).unwrap();
    assert!(worm(&home, &home, &["folder", "create", code.to_str().unwrap()]).0);
    let id = std::fs::read_dir(home.join("data/keys")).unwrap().next().unwrap().unwrap().file_name();
    let dir = home.join("data/folders").join(id);
    let mut idx = wormdrive_index::Index::open(&dir.join("index.db")).unwrap();
    // v1 was replaced three hours ago, v2 ten minutes ago (by a bad change).
    for (name, text, mins) in [("20260101T0000", "v1", 180), ("20260101T0001", "v2", 10)] {
        std::fs::create_dir_all(dir.join("trash").join(name)).unwrap();
        std::fs::write(dir.join("trash").join(name).join("notes"), text).unwrap();
        let e = wormdrive_index::TrashEntry {
            trash_path: format!("{name}/notes"),
            path: "notes".into(),
            at_ns: wormdrive_core::now_ns() - mins * 60 * 1_000_000_000,
            kind: wormdrive_core::FileKind::File,
            size: 2,
            content_hash: None,
        };
        idx.write(|w| w.trash_add(&e, false)).unwrap();
    }
    for (at, want) in [("4h", "v1"), ("1h", "v2"), ("11m", "v2")] {
        let to = home.join(at);
        let (ok, text) = worm(&home, &code, &["restore", "notes", "--at", at, "--to", to.to_str().unwrap()]);
        assert!(ok, "{at}: {text}");
        assert_eq!(std::fs::read_to_string(to.join("notes")).unwrap(), want, "{at}");
    }
    let (ok, text) = worm(&home, &code, &["restore", "notes", "--at", "5m"]);
    assert!(!ok && text.contains("since then"), "{text}");
    assert!(worm(&home, &code, &["restore", "notes", "--at", "1h", "--list"]).1.lines().count() == 1);
}
