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
    let ago = |f: &std::path::Path, mins: u64| {
        let t = std::time::SystemTime::now() - std::time::Duration::from_secs(mins * 60);
        std::fs::File::open(f).unwrap().set_modified(t).unwrap();
    };
    for (name, text, written, mins) in [("20260101T0000", "v1", 300, 180), ("20260101T0001", "v2", 180, 10)] {
        std::fs::create_dir_all(dir.join("trash").join(name)).unwrap();
        let f = dir.join("trash").join(name).join("notes");
        std::fs::write(&f, text).unwrap();
        ago(&f, written);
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
    // Six hours ago there was no v1 yet, so that's not what was there.
    let (ok, text) = worm(&home, &code, &["restore", "notes", "--at", "6h"]);
    assert!(!ok && text.contains("isn't in trash"), "{text}");
    assert!(!code.join("notes").exists());
    let notes = || std::fs::read_to_string(code.join("notes")).unwrap();
    std::fs::write(code.join("notes"), "v3").unwrap();
    // A whole directory: only what's missing, and that's nothing.
    let (ok, text) = worm(&home, &code, &["restore", "."]);
    assert!(!ok && text.contains("--to") && text.contains("nothing was restored"), "{text}");
    assert_eq!(notes(), "v3");
    // The file itself, or a time: what's there goes to trash, so doing it again undoes it.
    for (args, want) in [
        (&["restore", "notes"][..], "v2"),
        (&["restore", "notes"], "v3"),
        (&["restore", ".", "--at", "4h"], "v1"),
        (&["restore", "notes"], "v3"),
    ] {
        let (ok, text) = worm(&home, &code, args);
        assert!(ok && text.contains("is in trash"), "{args:?}: {text}");
        assert_eq!(notes(), want, "{args:?}");
    }
}

/// A repository's files aren't replaced one by one.
#[test]
fn restore_leaves_a_repository_alone() {
    let t = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(t.path()).unwrap();
    let code = home.join("code");
    std::fs::create_dir_all(code.join("r/.git")).unwrap();
    std::fs::write(code.join("r/.git/HEAD"), "new").unwrap();
    assert!(worm(&home, &home, &["folder", "create", code.to_str().unwrap()]).0);
    let id = std::fs::read_dir(home.join("data/keys")).unwrap().next().unwrap().unwrap().file_name();
    let dir = home.join("data/folders").join(id);
    let mut idx = wormdrive_index::Index::open(&dir.join("index.db")).unwrap();
    std::fs::create_dir_all(dir.join("trash/20260101T0000/r/.git")).unwrap();
    let old = dir.join("trash/20260101T0000/r/.git/HEAD");
    std::fs::write(&old, "old").unwrap();
    let written = std::time::SystemTime::now() - std::time::Duration::from_secs(7200);
    std::fs::File::open(&old).unwrap().set_modified(written).unwrap();
    let e = wormdrive_index::TrashEntry {
        trash_path: "20260101T0000/r/.git/HEAD".into(),
        path: "r/.git/HEAD".into(),
        at_ns: wormdrive_core::now_ns(),
        kind: wormdrive_core::FileKind::File,
        size: 3,
        content_hash: None,
    };
    idx.write(|w| w.trash_add(&e, false)).unwrap();
    for args in [&["restore", "r/.git/HEAD"][..], &["restore", "r", "--at", "1h"]] {
        let (ok, text) = worm(&home, &code, args);
        assert!(!ok && text.contains("part of a repository"), "{text}");
    }
    assert_eq!(std::fs::read_to_string(code.join("r/.git/HEAD")).unwrap(), "new");
}

/// Commands that change the config at the same time all count, and a config that's a link
/// into someone's dotfiles stays one.
#[test]
fn config_changes_at_the_same_time() {
    let t = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(t.path()).unwrap();
    let real = home.join("dotfiles/wormdrive.toml");
    std::fs::create_dir_all(home.join("dotfiles")).unwrap();
    std::fs::create_dir_all(home.join("config")).unwrap();
    std::fs::write(&real, "# mine\n[device]\nname = \"x\"\n").unwrap();
    std::os::unix::fs::symlink("../dotfiles/wormdrive.toml", home.join("config/config.toml")).unwrap();
    std::thread::scope(|s| {
        for i in 0..12 {
            let (home, dir) = (&home, home.join(format!("d{i}")));
            std::fs::create_dir(&dir).unwrap();
            s.spawn(move || assert!(worm(home, home, &["folder", "create", dir.to_str().unwrap()]).0));
        }
    });
    let text = std::fs::read_to_string(&real).unwrap();
    assert!(text.starts_with("# mine\n") && text.matches("[[folder]]").count() == 12, "{text}");
    assert!(home.join("config/config.toml").symlink_metadata().unwrap().is_symlink());
    assert_eq!(std::fs::read_dir(home.join("config")).unwrap().count(), 1);
    assert_eq!(std::fs::read_dir(home.join("dotfiles")).unwrap().count(), 1);
}

/// What a purge couldn't delete can be deleted later, by id, and so can a blind folder's
/// data. `worm device reset` says what's in its way, which a `worm scan` isn't.
#[test]
fn a_purge_that_failed_is_repeated() {
    use std::os::unix::fs::PermissionsExt;
    let t = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(t.path()).unwrap();
    let code = home.join("code");
    std::fs::create_dir_all(&code).unwrap();
    let run = |args: &[&str]| worm(&home, &home, args);
    assert!(run(&["scan", code.to_str().unwrap()]).0);
    assert!(run(&["folder", "create", code.to_str().unwrap()]).0);
    let id = std::fs::read_dir(home.join("data/keys")).unwrap().next().unwrap().unwrap().file_name();
    let (state, id) = (home.join("data/folders").join(&id), id.into_string().unwrap());
    let stuck = state.join("trash/x");
    std::fs::create_dir_all(&stuck).unwrap();
    std::fs::write(stuck.join("f"), "").unwrap();
    let mode = |m| std::fs::set_permissions(&stuck, std::fs::Permissions::from_mode(m)).unwrap();
    mode(0o500);
    let (ok, text) = run(&["folder", "remove", "--purge", code.to_str().unwrap()]);
    mode(0o700);
    if !ok {
        // (root deletes it all the same.)
        assert!(text.contains(&format!("worm folder remove --purge {}", &id[..8])), "{text}");
        let (ok, text) = run(&["device", "reset"]);
        assert!(!ok && text.contains(&id[..8]), "{text}");
        let (ok, text) = run(&["folder", "remove", "--purge", &id[..8]]);
        assert!(ok, "{text}");
    }
    assert!(!state.exists() && !home.join("data/keys").join(&id).exists());

    let blind = "ab".repeat(16);
    std::fs::create_dir_all(home.join("data/folders").join(&blind).join("packs")).unwrap();
    assert!(!run(&["device", "reset"]).0);
    assert!(run(&["folder", "remove", "--purge", &blind[..8]]).0);
    let (ok, text) = run(&["device", "reset"]);
    assert!(ok, "{text}");
}

#[test]
fn a_kit_replaces_no_file() {
    let t = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(t.path()).unwrap();
    std::fs::create_dir_all(home.join("code")).unwrap();
    assert!(worm(&home, &home, &["folder", "create", "code"]).0);
    std::fs::write(home.join("notes"), "mine").unwrap();
    let (ok, text) = worm(&home, &home, &["recovery-kit", "--out", "notes"]);
    assert!(!ok && text.contains("exists already"), "{text}");
    assert_eq!(std::fs::read_to_string(home.join("notes")).unwrap(), "mine");
}

/// `worm … | head -1`
#[test]
fn a_reader_that_stops_reading() {
    let t = tempfile::tempdir().unwrap();
    let (r, w) = std::io::pipe().unwrap();
    drop(r);
    let mut c = Command::new(env!("CARGO_BIN_EXE_worm"));
    c.args(["folder", "list"]).env("WORMDRIVE_DATA_DIR", t.path()).env("WORMDRIVE_CONFIG_DIR", t.path());
    let out = c.stdout(w).stderr(std::process::Stdio::piped()).output().unwrap();
    assert_eq!((out.status.code(), String::from_utf8_lossy(&out.stderr).as_ref()), (Some(141), ""));
}
