//! End-to-end: real OS watcher → settle → live scan → index.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use wormdrive_chunk::ChunkKey;
use wormdrive_core::FileKind;
use wormdrive_ignore::{IgnoreConfig, IgnoreEngine, IgnoreTree};
use wormdrive_index::{Index, LocalState};
use wormdrive_scan::{Change, ChangeKind, LiveScanner, LiveSink};
use wormdrive_watch::{WatchConfig, Watcher};

struct Committed {
    changes: Vec<Change>,
    burst: bool,
    /// (event span, quiet before emit, raw events), for diagnosing splits.
    timing: (Duration, Duration, usize),
}

struct Harness {
    root: PathBuf,
    index_path: PathBuf,
    rx: Receiver<Committed>,
    _watcher: Watcher,
    _dir: tempfile::TempDir,
}

impl Harness {
    fn new(setup: impl FnOnce(&Path)) -> Harness {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap().join("folder");
        fs::create_dir(&root).unwrap();
        setup(&root);
        let index_path = dir.path().join("index.db");
        let index = Index::open(&index_path).unwrap();
        let key = ChunkKey::derive(&index.dev_folder_key().unwrap());
        let tree = Arc::new(IgnoreTree::new(Arc::new(IgnoreEngine::new(&root, IgnoreConfig::hermetic()))));
        let (tx, rx) = mpsc::channel();
        let sink = LiveSink::new(
            LiveScanner::new(tree.clone(), index, key),
            Box::new(move |batch, res, _| {
                let r = res.as_ref().expect("scan failed");
                let timing = (batch.last_event - batch.first_event, batch.ready_at - batch.last_event, batch.events);
                let _ = tx.send(Committed { changes: r.changes.clone(), burst: batch.burst, timing });
            }),
        );
        let cfg = WatchConfig { rewatch: Duration::from_millis(200), ..WatchConfig::default() };
        let watcher = Watcher::start(tree, sink, cfg).unwrap();
        let h = Harness { root, index_path, rx, _watcher: watcher, _dir: dir };
        h.next(); // startup scan
        // FSEvents can replay events from just before the stream started: let them pass.
        std::thread::sleep(Duration::from_millis(100));
        while h.rx.try_recv().is_ok() {}
        h
    }

    fn next(&self) -> Committed {
        self.rx.recv_timeout(Duration::from_secs(5)).expect("no commit within 5 s")
    }

    /// Collect commits until `pred` holds for the accumulated changes.
    fn until(&self, pred: impl Fn(&[Change]) -> bool) -> Vec<Change> {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut all = Vec::new();
        while !pred(&all) {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.rx.recv_timeout(left) {
                Ok(c) => all.extend(c.changes),
                Err(_) => panic!("condition not met; changes so far: {all:?}"),
            }
        }
        all
    }

    /// No commit touching any path for `d`.
    fn quiet_for(&self, d: Duration) -> Vec<Change> {
        let deadline = Instant::now() + d;
        let mut all = Vec::new();
        while let Ok(c) = self.rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            all.extend(c.changes);
        }
        all
    }

    fn index(&self) -> Index {
        Index::open(&self.index_path).unwrap()
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }
}

fn has(changes: &[Change], path: &str, kind: ChangeKind) -> bool {
    changes.iter().any(|c| c.path == path && c.kind == kind)
}

#[test]
fn save_create_delete() {
    let h = Harness::new(|r| fs::write(r.join("a.txt"), "one").unwrap());

    fs::write(h.p("a.txt"), "two!").unwrap();
    h.until(|c| has(c, "a.txt", ChangeKind::Modified));

    fs::write(h.p("b.txt"), "new").unwrap();
    h.until(|c| has(c, "b.txt", ChangeKind::Added));

    fs::remove_file(h.p("a.txt")).unwrap();
    h.until(|c| has(c, "a.txt", ChangeKind::Deleted));
    assert_eq!(h.index().get_file("a.txt").unwrap().unwrap().kind, FileKind::Tombstone);
}

#[test]
fn atomic_rename_save() {
    let h = Harness::new(|r| fs::write(r.join("main.rs"), "fn main() {}").unwrap());
    fs::write(h.p(".main.rs.swp~"), "fn main() { /* edited */ }").unwrap(); // `*~` is ignored by default
    fs::rename(h.p(".main.rs.swp~"), h.p("main.rs")).unwrap();
    let c = h.until(|c| has(c, "main.rs", ChangeKind::Modified));
    assert!(!c.iter().any(|c| c.path.contains("swp")), "{c:?}");
}

#[test]
fn new_and_removed_directories() {
    let h = Harness::new(|_| {});
    fs::create_dir_all(h.p("pkg/src")).unwrap();
    fs::write(h.p("pkg/src/lib.rs"), "").unwrap();
    fs::write(h.p("pkg/README"), "hi").unwrap();
    h.until(|c| has(c, "pkg/src/lib.rs", ChangeKind::Added) && has(c, "pkg/README", ChangeKind::Added));

    fs::remove_dir_all(h.p("pkg")).unwrap();
    h.until(|c| has(c, "pkg/src/lib.rs", ChangeKind::Deleted) && has(c, "pkg", ChangeKind::Deleted));

    // A directory moved in from outside the folder arrives with its contents.
    let outside = h.root.parent().unwrap().join("outside");
    fs::create_dir_all(outside.join("deep/er")).unwrap();
    fs::write(outside.join("deep/er/x"), "x").unwrap();
    fs::rename(&outside, h.p("moved")).unwrap();
    h.until(|c| has(c, "moved/deep/er/x", ChangeKind::Added));
}

#[test]
fn ignored_trees_cost_nothing() {
    let h = Harness::new(|r| fs::write(r.join("package.json"), "{}").unwrap());
    fs::create_dir_all(h.p("node_modules/react")).unwrap();
    for i in 0..50 {
        fs::write(h.p(&format!("node_modules/react/{i}.js")), "x").unwrap();
    }
    fs::write(h.p("index.js"), "x").unwrap();
    let c = h.until(|c| has(c, "index.js", ChangeKind::Added));
    let more = h.quiet_for(Duration::from_millis(300));
    assert!(!c.iter().chain(&more).any(|c| c.path.starts_with("node_modules")), "{c:?} {more:?}");
}

#[test]
fn rule_file_changes_reevaluate_the_subtree() {
    let h = Harness::new(|r| {
        fs::create_dir_all(r.join("data")).unwrap();
        fs::write(r.join("data/big.csv"), "1,2,3").unwrap();
    });
    fs::write(h.p(".wormignore"), "data/\n").unwrap();
    let c = h.until(|c| has(c, "data/big.csv", ChangeKind::NewlyIgnored));
    assert!(!c.iter().any(|c| c.kind == ChangeKind::Deleted), "ignoring must not delete: {c:?}");
    assert_eq!(h.index().get_file("data/big.csv").unwrap().unwrap().local_state, LocalState::Ignored);

    // Events inside the now-ignored dir are dropped.
    fs::write(h.p("data/more.csv"), "4").unwrap();
    let more = h.quiet_for(Duration::from_millis(300));
    assert!(!more.iter().any(|c| c.path.starts_with("data/")), "{more:?}");

    fs::remove_file(h.p(".wormignore")).unwrap();
    h.until(|c| has(c, "data/big.csv", ChangeKind::Added) && has(c, "data/more.csv", ChangeKind::Added));
}

#[test]
fn marker_file_flips_conditional_default() {
    let h = Harness::new(|r| {
        fs::create_dir_all(r.join("target")).unwrap();
        fs::write(r.join("target/notes.md"), "not a build dir yet").unwrap();
    });
    fs::write(h.p("Cargo.toml"), "[package]").unwrap();
    h.until(|c| has(c, "target/notes.md", ChangeKind::NewlyIgnored));
}

/// On a busy machine, whoever writes the files can be held up for longer than a burst's
/// pauses may be: then it isn't one, and that's right.
fn in_one_of_three(test: fn() -> Result<(), String>) {
    let failed: Vec<String> = (0..3).map_while(|_| test().err()).collect();
    assert!(failed.len() < 3, "{failed:#?}");
}

#[test]
fn burst_commits_as_one_batch() {
    in_one_of_three(burst_commits_as_one_batch_once);
}

fn burst_commits_as_one_batch_once() -> Result<(), String> {
    let h = Harness::new(|_| {});
    fs::create_dir(h.p("gen")).unwrap();
    for i in 0..1500 {
        fs::write(h.p(&format!("gen/f{i:04}.rs")), format!("// {i}")).unwrap();
    }
    let first = h.next();
    let mut batches = vec![first];
    let deadline = Instant::now() + Duration::from_millis(800);
    while let Ok(c) = h.rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        batches.push(c);
    }
    let summary: Vec<String> = batches
        .iter()
        .map(|b| {
            format!(
                "{} paths burst={} span={:?} quiet={:?} events={}",
                b.changes.len(),
                b.burst,
                b.timing.0,
                b.timing.1,
                b.timing.2
            )
        })
        .collect();
    let added = |b: &Committed| b.changes.iter().filter(|c| c.kind == ChangeKind::Added).count();
    assert_eq!(batches.iter().map(added).sum::<usize>(), 1501, "batches: {summary:#?}");
    // The first few files can go out before there are enough of them to see a burst.
    let main = batches.iter().max_by_key(|b| added(b)).unwrap();
    if main.burst && added(main) >= 1350 { Ok(()) } else { Err(format!("batches: {summary:#?}")) }
}

fn git(dir: &Path, args: &[&str]) {
    let out = std::process::Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"])
        .args(args)
        .current_dir(dir)
        .output()
        .expect("git");
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn git_checkout_is_one_batch() {
    in_one_of_three(git_checkout_is_one_batch_once);
}

fn git_checkout_is_one_batch_once() -> Result<(), String> {
    if std::process::Command::new("git").arg("--version").output().is_err() {
        eprintln!("skipping: git not installed");
        return Ok(());
    }
    // Branch `a`: 2,000 files. Branch `b`: every other file changed, 500 removed, 500 added.
    let h = Harness::new(|r| {
        git(r, &["init", "-q", "-b", "a"]);
        for d in 0..20 {
            fs::create_dir_all(r.join(format!("src/m{d:02}"))).unwrap();
            for f in 0..100 {
                fs::write(r.join(format!("src/m{d:02}/f{f:03}.rs")), format!("// a {d} {f}\n")).unwrap();
            }
        }
        git(r, &["add", "-A"]);
        git(r, &["commit", "-q", "-m", "a"]);
        git(r, &["checkout", "-q", "-b", "b"]);
        for d in 0..20 {
            for f in (0..100).step_by(2) {
                fs::write(r.join(format!("src/m{d:02}/f{f:03}.rs")), format!("// b {d} {f}\n")).unwrap();
            }
        }
        for d in 15..20 {
            fs::remove_dir_all(r.join(format!("src/m{d:02}"))).unwrap();
            fs::create_dir_all(r.join(format!("lib/n{d:02}"))).unwrap();
            for f in 0..100 {
                fs::write(r.join(format!("lib/n{d:02}/g{f:03}.rs")), "// new\n").unwrap();
            }
        }
        git(r, &["add", "-A"]);
        git(r, &["commit", "-q", "-m", "b"]);
        git(r, &["checkout", "-q", "a"]);
    });

    let t = Instant::now();
    git(&h.root, &["checkout", "-q", "b"]);
    let git_took = t.elapsed();
    let mut batches = vec![h.next()];
    let deadline = Instant::now() + Duration::from_millis(1000);
    while let Ok(c) = h.rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        batches.push(c);
    }
    let worktree = |b: &Committed| b.changes.iter().filter(|c| !c.path.starts_with(".git/")).count();
    let summary: Vec<String> = batches
        .iter()
        .map(|b| {
            format!("{} changes ({} worktree) burst={} span={:?}", b.changes.len(), worktree(b), b.burst, b.timing.0)
        })
        .collect();
    // Batches with no worktree changes (e.g. git's short-lived index.lock) are fine, and
    // the first few files can go out before there are enough of them to see a burst.
    // 750 modified + 500 deleted files + 5 dirs + 500 added files + 6 dirs
    let b = batches.iter().max_by_key(|b| worktree(b)).unwrap();
    let ok = worktree(b) >= 1580 && b.burst;
    if ok { Ok(()) } else { Err(format!("checkout took {git_took:?}; batches: {summary:#?}")) }
}

/// A directory that couldn't be read at first is watched once it can be. (On macOS, all are
/// always watched.)
#[test]
#[cfg(target_os = "linux")]
fn directories_that_become_readable() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &Path, m| fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
    let h = Harness::new(|r| {
        fs::create_dir_all(r.join("d/sub")).unwrap();
        fs::write(r.join("d/f"), "x").unwrap();
        mode(&r.join("d"), 0);
    });
    if fs::read_dir(h.root.join("d")).is_ok() {
        return; // root reads anything
    }
    mode(&h.root.join("d"), 0o755);
    h.until(|c| c.iter().any(|c| c.path == "d/f"));
    std::thread::sleep(Duration::from_millis(300));
    fs::write(h.root.join("d/sub/new"), "x").unwrap();
    h.until(|c| c.iter().any(|c| c.path == "d/sub/new"));
}

/// A disk mounted in the folder while it's watched. (Needs `unshare -Urm`, or root.)
#[test]
#[cfg(target_os = "linux")]
fn a_disk_mounted_later() {
    let h = Harness::new(|r| fs::create_dir(r.join("disk")).unwrap());
    let dir = h.root.join("disk");
    let run = |cmd: &str, args: &[&str]| {
        std::process::Command::new(cmd).args(args).arg(&dir).output().is_ok_and(|o| o.status.success())
    };
    if !run("mount", &["-t", "tmpfs", "tmpfs"]) {
        return;
    }
    std::thread::sleep(Duration::from_millis(500));
    fs::write(dir.join("f"), "x").unwrap();
    h.until(|c| c.iter().any(|c| c.path == "disk/f"));
    assert!(run("umount", &[]));
    std::thread::sleep(Duration::from_millis(500));
    fs::write(dir.join("g"), "x").unwrap();
    h.until(|c| c.iter().any(|c| c.path == "disk/g"));
}
