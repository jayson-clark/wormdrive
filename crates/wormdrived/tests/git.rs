//! Git-aware sync (docs/internals/git.md) with real daemons on localhost: a repository
//! syncs as a unit, commits go both ways, `git gc` is fine, and history that
//! diverged while a device was off comes back with the losing branch kept under
//! `refs/wormdrive/conflicts/`. `git fsck` is clean on both sides throughout.

mod common;

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use common::*;

/// Leave git's automatic maintenance in the background, as users have it?
fn background_maintenance() -> bool {
    std::env::var_os("WD_GIT_DETACH").is_some()
}

pub fn git(dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new("git")
        .env("GIT_CONFIG_COUNT", if background_maintenance() { "0" } else { "2" })
        .env("GIT_CONFIG_KEY_0", "maintenance.autoDetach")
        .env("GIT_CONFIG_VALUE_0", "false")
        .env("GIT_CONFIG_KEY_1", "gc.autoDetach")
        .env("GIT_CONFIG_VALUE_1", "false")
        .current_dir(dir)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@example.com")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@example.com")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .output()
        .expect("running git")
}

pub fn git_ok(dir: &Path, args: &[&str]) -> String {
    let out = git(dir, args);
    assert!(
        out.status.success(),
        "git {args:?} in {} failed:\n{}{}",
        dir.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// `git fsck --strict`, with whatever it said if it failed.
pub fn fsck(dir: &Path) -> Result<(), String> {
    let out = git(dir, &["fsck", "--strict", "--no-progress"]);
    let err = String::from_utf8_lossy(&out.stderr).to_string();
    // Dangling objects are normal (amended commits, rebases); errors aren't.
    if out.status.success() && !err.contains("error") && !err.contains("missing") {
        Ok(())
    } else {
        Err(format!("{}{err}", String::from_utf8_lossy(&out.stdout)))
    }
}

/// Every ref and what it points at.
pub fn refs(dir: &Path) -> String {
    git_ok(dir, &["for-each-ref", "--format=%(refname) %(objectname)"])
}

pub fn head(dir: &Path) -> String {
    git(dir, &["rev-parse", "HEAD"]).stdout.iter().map(|&b| b as char).collect::<String>().trim().to_string()
}

/// Two paired devices syncing `repo` (a git repository with one commit).
pub fn two_devices(tmp: &Path) -> (Dev, Dev) {
    let mut laptop = Dev::new(tmp, "laptop");
    let mut desktop = Dev::new(tmp, "desktop");
    let repo = laptop.folder.join("repo");
    fs::create_dir_all(&repo).unwrap();
    git_ok(&repo, &["init", "-q", "-b", "main"]);
    git_ok(&repo, &["config", "gc.auto", "0"]);
    fs::write(repo.join("README.md"), "hello\n").unwrap();
    git_ok(&repo, &["add", "-A"]);
    git_ok(&repo, &["commit", "-qm", "first"]);
    laptop.worm_ok(&["folder", "create", &laptop.folder.to_string_lossy()]);
    laptop.start_with(&["-v"]);
    wait_for("laptop's first scan", Duration::from_secs(20), &[&laptop], || laptop.log().contains("scanned in"));
    let d_folder = desktop.folder.to_string_lossy().to_string();
    pair(&laptop, &desktop, &["--to", &d_folder]);
    desktop.start_with(&["-v"]);
    let d_repo = desktop.folder.join("repo");
    wait_for("desktop has the repository", Duration::from_secs(30), &[&laptop, &desktop], || {
        d_repo.join(".git/HEAD").exists() && head(&d_repo) == head(&repo)
    });
    (laptop, desktop)
}

pub fn same_repo(a: &Path, b: &Path) -> bool {
    head(a) == head(b) && refs(a) == refs(b)
}

#[test]
fn repository_syncs_as_a_unit() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut laptop, mut desktop) = two_devices(tmp.path());
    let (l, d) = (laptop.folder.join("repo"), desktop.folder.join("repo"));
    fsck(&d).unwrap();
    git_ok(&d, &["status", "--porcelain"]);

    // Commits each way.
    for i in 0..5 {
        let (from, to) = if i % 2 == 0 { (&l, &d) } else { (&d, &l) };
        fs::write(from.join(format!("f{i}.txt")), format!("{i}\n")).unwrap();
        git_ok(from, &["add", "-A"]);
        git_ok(from, &["commit", "-qm", &format!("c{i}")]);
        let t = Instant::now();
        wait_for(&format!("commit {i} arrives"), Duration::from_secs(20), &[&laptop, &desktop], || {
            same_repo(from, to) && to.join(format!("f{i}.txt")).exists()
        });
        eprintln!("commit {i}: on the other side in {} ms", t.elapsed().as_millis());
        fsck(to).unwrap();
        fsck(from).unwrap();
    }
    // A branch, a checkout, a gc (packs objects and refs, deletes loose objects).
    git_ok(&l, &["checkout", "-qb", "feature"]);
    fs::write(l.join("feature.txt"), "x\n").unwrap();
    git_ok(&l, &["add", "-A"]);
    git_ok(&l, &["commit", "-qm", "feature"]);
    git_ok(&l, &["gc", "-q"]);
    wait_for("branch, checkout and gc arrive", Duration::from_secs(20), &[&laptop, &desktop], || {
        same_repo(&l, &d) && git(&d, &["rev-parse", "--abbrev-ref", "HEAD"]).stdout.starts_with(b"feature")
    });
    fsck(&d).unwrap();
    assert!(d.join(".git/packed-refs").exists());
    // The other side's `git status` (a refreshed index) isn't sent back.
    std::thread::sleep(Duration::from_millis(500));
    let mark = laptop.log().len();
    git_ok(&d, &["status", "--porcelain"]);
    std::thread::sleep(Duration::from_secs(2));
    let since = laptop.log_since(mark);
    assert!(!since.contains("← git"), "a refreshed index came back:\n{since}");

    // Diverging history: the desktop is off; both commit on main.
    git_ok(&l, &["checkout", "-q", "main"]);
    wait_for("checkout arrives", Duration::from_secs(20), &[&laptop, &desktop], || same_repo(&l, &d));
    std::thread::sleep(Duration::from_millis(500));
    desktop.stop();
    fs::write(l.join("laptop.txt"), "laptop\n").unwrap();
    git_ok(&l, &["add", "-A"]);
    git_ok(&l, &["commit", "-qm", "on the laptop"]);
    let l_commit = head(&l);
    fs::write(d.join("desktop.txt"), "desktop\n").unwrap();
    git_ok(&d, &["add", "-A"]);
    git_ok(&d, &["commit", "-qm", "on the desktop"]);
    let d_commit = head(&d);
    std::thread::sleep(Duration::from_millis(500));
    desktop.start_with(&["-v"]);
    wait_for("diverged history converges", Duration::from_secs(30), &[&laptop, &desktop], || {
        same_repo(&l, &d) && refs(&l).contains("refs/wormdrive/conflicts/")
    });
    fsck(&l).unwrap();
    fsck(&d).unwrap();
    // Both commits are on a ref: main, or the conflict ref.
    let all = refs(&l);
    assert!(all.contains(&l_commit) && all.contains(&d_commit), "{all}");
    eprintln!("refs after the conflict:\n{all}");
    if std::env::var_os("WD_GIT_LOGS").is_some() {
        eprintln!("---- laptop ----\n{}\n---- desktop ----\n{}", laptop.log(), desktop.log());
    }
    // The notice is logged once the install is committed, just after the refs appear.
    wait_for("the diverged-history notice", Duration::from_secs(10), &[&laptop, &desktop], || {
        laptop.log().contains("diverging git history") || desktop.log().contains("diverging git history")
    });
    laptop.stop();
}

/// A small deterministic RNG (xorshift64*), seeded from `WD_SEED` or the clock.
struct Rng(u64);

impl Rng {
    fn new() -> (Rng, u64) {
        let seed = std::env::var("WD_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or_else(|| {
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64
        });
        (Rng(seed | 1), seed)
    }
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn chance(&mut self, p: f64) -> bool {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64 <= p
    }
}

/// Run git, retrying while another process (wormdrive applying, or git) holds a
/// lock. Returns whether it succeeded in the end.
fn git_retry(dir: &Path, args: &[&str]) -> bool {
    for _ in 0..40 {
        let out = git(dir, args);
        if out.status.success() {
            return true;
        }
        let err = String::from_utf8_lossy(&out.stderr);
        if !(err.contains(".lock") || err.contains("another git process")) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    false
}

fn branches(dir: &Path) -> Vec<String> {
    let out = git(dir, &["for-each-ref", "--format=%(refname:short)", "refs/heads/"]);
    String::from_utf8_lossy(&out.stdout).lines().map(str::to_string).collect()
}

/// One random git operation in `dir`; a description of what was tried.
fn random_op(rng: &mut Rng, dir: &Path, step: usize) -> String {
    let bs = branches(dir);
    let other = if bs.is_empty() { "main".to_string() } else { bs[rng.below(bs.len() as u64) as usize].clone() };
    match rng.below(100) {
        0..=39 => {
            for _ in 0..=rng.below(3) {
                let f = dir.join(format!("f{}.txt", rng.below(8)));
                let mut c = fs::read_to_string(&f).unwrap_or_default();
                c.push_str(&format!("step {step} {}\n", rng.next()));
                fs::write(&f, c).unwrap();
            }
            git_retry(dir, &["add", "-A"]);
            git_retry(dir, &["commit", "-qm", &format!("step {step}")]);
            "commit".into()
        }
        40..=49 => {
            let name = format!("b{}", rng.below(5));
            if !git_retry(dir, &["checkout", "-q", &name]) {
                git_retry(dir, &["checkout", "-qb", &name]);
            }
            format!("checkout {name}")
        }
        50..=59 => {
            git_retry(dir, &["add", "-A"]);
            git_retry(dir, &["commit", "-qm", &format!("wip {step}")]);
            if !git_retry(dir, &["rebase", "-q", &other]) {
                git_retry(dir, &["rebase", "--abort"]);
            }
            format!("rebase onto {other}")
        }
        60..=67 => {
            git_retry(dir, &["add", "-A"]);
            git_retry(dir, &["commit", "-qm", &format!("wip {step}")]);
            if !git_retry(dir, &["merge", "-q", "--no-edit", &other]) {
                git_retry(dir, &["merge", "--abort"]);
            }
            format!("merge {other}")
        }
        68..=75 => {
            git_retry(dir, &["gc", "-q"]);
            "gc".into()
        }
        76..=81 => {
            git_retry(dir, &["add", "-A"]);
            git_retry(dir, &["commit", "-q", "--amend", "-m", &format!("amended {step}")]);
            "amend".into()
        }
        82..=87 => {
            git_retry(dir, &["reset", "-q", "--hard", "HEAD~1"]);
            "reset --hard HEAD~1".into()
        }
        88..=91 => {
            let cur = git_ok(dir, &["rev-parse", "--abbrev-ref", "HEAD"]);
            if other != cur {
                git_retry(dir, &["branch", "-D", &other]);
            }
            format!("branch -D {other}")
        }
        92..=95 => {
            git_retry(dir, &["pack-refs", "--all"]);
            "pack-refs".into()
        }
        _ => {
            git_retry(dir, &["repack", "-adq"]);
            // `repack` drops commits without updating the commit-graph that lists
            // them, which fsck reports with or without wormdrive.
            git_retry(dir, &["commit-graph", "write", "--reachable"]);
            "repack -ad".into()
        }
    }
}

/// `kill`, systemd and launchd stop the daemon with SIGTERM: it shuts down cleanly.
#[test]
fn sigterm_is_a_clean_stop() {
    let tmp = tempfile::tempdir().unwrap();
    let mut d = Dev::new(tmp.path(), "laptop");
    fs::create_dir_all(&d.folder).unwrap();
    d.worm_ok(&["folder", "create", &d.folder.to_string_lossy()]);
    d.start();
    wait_for("the first scan", Duration::from_secs(20), &[&d], || d.log().contains("scanned in"));
    let mut child = d.daemon.take().unwrap();
    assert!(Command::new("kill").arg(child.id().to_string()).status().unwrap().success());
    assert!(wait_exit(&mut child, Duration::from_secs(10)).success());
    assert!(d.log().contains("shutting down"));
}

/// The M6 exit criterion (docs/development/milestones.md): two devices running random
/// commit / checkout / rebase / merge / amend / reset / gc loops, with random
/// partitions (a daemon stopped, so both sides change the repository at once).
/// `git fsck` stays clean on both throughout, and they converge at the end.
/// `WD_GIT_STEPS` (default 80) sets the length, `WD_SEED` replays a run,
/// `WD_GIT_DETACH=1` lets git's maintenance run in the background.
#[test]
fn torture() {
    let steps: usize = std::env::var("WD_GIT_STEPS").ok().and_then(|s| s.parse().ok()).unwrap_or(80);
    let (mut rng, seed) = Rng::new();
    eprintln!("torture: {steps} steps, WD_SEED={seed}");
    let tmp = tempfile::tempdir().unwrap();
    let (mut laptop, mut desktop) = two_devices(tmp.path());
    let dirs = [laptop.folder.join("repo"), desktop.folder.join("repo")];
    let mut up = [true, true];
    let mut ops: Vec<String> = Vec::new();
    // Every line HEAD's reflog ever had, on either device: what `git reflog` can
    // bring back must not be lost by merging.
    let reflog = |which: usize| fs::read_to_string(dirs[which].join(".git/logs/HEAD")).unwrap_or_default();
    let written = std::cell::RefCell::new(std::collections::BTreeMap::<String, String>::new());
    let check = |which: usize, step: usize, ops: &[String], devs: [&Dev; 2]| {
        // Holding `index.lock` keeps the daemon from applying meanwhile. fsck lists
        // the objects first and reads the reflogs after, so any writer beside it (a
        // plain `git commit` too) can make it report objects that are there. A
        // background repack takes no lock: with one, it has 5 s to come clean.
        let lock = dirs[which].join(".git/index.lock");
        wait_for("index.lock to be free", Duration::from_secs(10), &devs, || fs::File::create_new(&lock).is_ok());
        let t = Instant::now();
        let mut res = fsck(&dirs[which]);
        while res.is_err() && background_maintenance() && t.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(200));
            res = fsck(&dirs[which]);
        }
        for l in reflog(which).lines() {
            written.borrow_mut().entry(l.to_string()).or_insert_with(|| format!("step {step}, {}", devs[which].name));
        }
        fs::remove_file(&lock).unwrap();
        if let Err(e) = res {
            // Transient (caught mid-install) or lasting? And what's on disk.
            std::thread::sleep(Duration::from_secs(2));
            let again = fsck(&dirs[which]).err().unwrap_or_else(|| "clean".into());
            let gd = dirs[which].join(".git");
            let mut seen = String::new();
            for oid in e.split_whitespace().filter(|w| w.len() == 40 && w.bytes().all(|b| b.is_ascii_hexdigit())) {
                let loose = gd.join("objects").join(&oid[..2]).join(&oid[2..]);
                let t = git(&dirs[which], &["cat-file", "-t", oid]);
                seen.push_str(&format!(
                    "{oid}: loose {} cat-file {}{}\n",
                    loose.exists(),
                    String::from_utf8_lossy(&t.stdout).trim(),
                    String::from_utf8_lossy(&t.stderr).trim()
                ));
            }
            eprintln!("fsck 2 s later on {}: {again}\nobjects:\n{seen}", devs[which].name);
            for d in devs {
                eprintln!("---- {} log ----\n{}", d.name, d.log());
            }
            panic!("step {step}: fsck failed on {} (WD_SEED={seed}):\n{e}\nops: {ops:?}", devs[which].name);
        }
    };
    for step in 0..steps {
        // Partitions: stop a daemon now and then (never both), start it later.
        if rng.chance(0.08) {
            let i = rng.below(2) as usize;
            let d = if i == 0 { &mut laptop } else { &mut desktop };
            if up[i] && up[1 - i] {
                d.stop();
                // A crash while applying: the daemon removes its lock when it's back,
                // and until then git says how.
                let lock = dirs[i].join(".git/index.lock");
                if wormdrive_git::is_our_lock(&lock) {
                    fs::remove_file(&lock).unwrap();
                }
                up[i] = false;
                ops.push(format!("{} off", d.name));
            } else if !up[i] {
                d.start_with(&["-v"]);
                up[i] = true;
                ops.push(format!("{} on", d.name));
            }
        }
        let side = rng.below(2) as usize;
        let what = random_op(&mut rng, &dirs[side], step);
        ops.push(format!("{}: {what}", if side == 0 { "laptop" } else { "desktop" }));
        // Let sync run a little, sometimes not at all.
        std::thread::sleep(Duration::from_millis(rng.below(300)));
        check(0, step, &ops, [&laptop, &desktop]);
        check(1, step, &ops, [&laptop, &desktop]);
    }
    // Heal: both up, and wait for the same refs on both sides.
    for (i, d) in [&mut laptop, &mut desktop].into_iter().enumerate() {
        if !up[i] {
            d.start_with(&["-v"]);
        }
    }
    let t = Instant::now();
    wait_for("the repositories converge", Duration::from_secs(90), &[&laptop, &desktop], || {
        same_repo(&dirs[0], &dirs[1])
            && git(&dirs[0], &["symbolic-ref", "-q", "HEAD"]).stdout
                == git(&dirs[1], &["symbolic-ref", "-q", "HEAD"]).stdout
    });
    eprintln!("converged {} ms after healing", t.elapsed().as_millis());
    // And stay converged: nothing is still going back and forth.
    std::thread::sleep(Duration::from_secs(2));
    assert!(same_repo(&dirs[0], &dirs[1]), "diverged again after converging");
    check(0, steps, &ops, [&laptop, &desktop]);
    check(1, steps, &ops, [&laptop, &desktop]);
    for (which, dev) in [&laptop, &desktop].into_iter().enumerate() {
        let now = reflog(which);
        let now: std::collections::HashSet<&str> = now.lines().collect();
        let written = written.borrow();
        let lost: Vec<_> = written.iter().filter(|(l, _)| !now.contains(l.as_str())).collect();
        assert!(lost.is_empty(), "{}: HEAD reflog lines lost (and where first seen): {lost:#?}", dev.name);
    }
    let conflicts = refs(&dirs[0]).lines().filter(|l| l.contains("refs/wormdrive/conflicts/")).count();
    eprintln!("final refs ({conflicts} conflict refs):\n{}", refs(&dirs[0]));
    eprintln!("ops: {ops:?}");
}

/// Each device keeps its own filesystem settings in `.git/config`. And a device that joins
/// later gets the repository, even if no device has the index on disk as published any more.
#[test]
fn config_stays_local_and_late_joiners_get_the_index() {
    let t = tempfile::tempdir().unwrap();
    let (a, b) = two_devices(t.path());
    let (ra, rb) = (a.folder.join("repo"), b.folder.join("repo"));
    git_ok(&rb, &["config", "core.filemode", "false"]);
    // Its own settings reach no one else, and survive changes from there.
    std::thread::sleep(Duration::from_secs(2));
    git_ok(&ra, &["config", "test.x", "1"]);
    wait_for("the setting", Duration::from_secs(20), &[&a, &b], || git(&rb, &["config", "test.x"]).stdout == b"1\n");
    assert_eq!(git_ok(&rb, &["config", "core.filemode"]).trim(), "false");
    assert_eq!(git_ok(&ra, &["config", "core.filemode"]).trim(), "true");

    for r in [&ra, &rb] {
        fs::File::options()
            .write(true)
            .open(r.join("README.md"))
            .unwrap()
            .set_modified(std::time::SystemTime::now())
            .unwrap();
        git_ok(r, &["status"]);
    }
    std::thread::sleep(Duration::from_secs(2));
    let mut c = Dev::new(t.path(), "third");
    pair(&a, &c, &["--to", &c.folder.to_string_lossy()]);
    c.start_with(&["-v"]);
    let rc = c.folder.join("repo");
    wait_for("the third device has the repository", Duration::from_secs(30), &[&a, &b, &c], || {
        rc.join(".git/index").exists() && head(&rc) == head(&ra)
    });
    assert_eq!(git_ok(&rc, &["status", "--short"]), "");
}

/// A commit adding `text` to `file`; returns its id.
fn commit(dir: &Path, file: &str, text: &str) -> String {
    let p = dir.join(file);
    let old = fs::read_to_string(&p).unwrap_or_default();
    fs::write(&p, format!("{old}{text}\n")).unwrap();
    git_ok(dir, &["add", "-A"]);
    git_ok(dir, &["commit", "-qm", text]);
    head(dir)
}

/// `feature` is a file under `refs/heads` where `feature/y` needs a directory.
#[test]
fn a_branch_can_become_a_directory_of_branches() {
    let t = tempfile::tempdir().unwrap();
    let (a, b) = two_devices(t.path());
    let (l, d) = (a.folder.join("repo"), b.folder.join("repo"));
    let same = |what: &str| {
        wait_for(what, Duration::from_secs(20), &[&a, &b], || same_repo(&l, &d));
    };
    git_ok(&l, &["branch", "feature"]);
    same("the branch");
    git_ok(&l, &["branch", "-m", "feature", "feature/y"]);
    same("feature -> feature/y");
    commit(&l, "later", "after the rename");
    same("a commit after the rename");
    git_ok(&l, &["branch", "-m", "feature/y", "feature"]);
    same("feature/y -> feature");
    assert!(refs(&d).contains("refs/heads/feature "));
}

/// The laptop's branch loses twice before anyone merges: both commits stay reachable.
#[test]
fn a_second_divergence_keeps_the_first_ones_commit() {
    let t = tempfile::tempdir().unwrap();
    let (a, mut b) = two_devices(t.path());
    let (l, d) = (a.folder.join("repo"), b.folder.join("repo"));
    let mut lost = Vec::new();
    for i in 0..2 {
        b.stop();
        lost.push(commit(&l, "l", &format!("laptop {i}")));
        std::thread::sleep(Duration::from_millis(1200));
        let won = commit(&d, "d", &format!("desktop {i}")); // later, so it wins
        b.start_with(&["-v"]);
        wait_for("the desktop's commit", Duration::from_secs(30), &[&a, &b], || {
            same_repo(&l, &d) && git_ok(&l, &["rev-parse", "main"]) == won
        });
        for dir in [&l, &d] {
            for c in &lost {
                let on = git_ok(dir, &["for-each-ref", "--contains", c, "--format=%(refname)"]);
                assert!(!on.is_empty(), "{c} is on no ref in {} after round {i}:\n{}", dir.display(), refs(dir));
            }
        }
    }
}

/// A `packed-refs` that lost a conflict can name anything; only refs are kept from it.
#[test]
fn packed_refs_cant_name_files_outside_the_repository() {
    let t = tempfile::tempdir().unwrap();
    let (a, mut b) = two_devices(t.path());
    let (l, d) = (a.folder.join("repo"), b.folder.join("repo"));
    for r in ["old", "keep"] {
        git_ok(&l, &["branch", r]);
    }
    git_ok(&l, &["pack-refs", "--all"]);
    wait_for("the branches", Duration::from_secs(20), &[&a, &b], || same_repo(&l, &d));
    let victims = [t.path().join("victim"), a.home.join("victim"), b.home.join("victim"), a.folder.join("victim")];
    for v in &victims {
        fs::write(v, "precious\n").unwrap();
    }
    b.stop();
    let p = l.join(".git/packed-refs");
    let mut s = fs::read_to_string(&p).unwrap();
    for up in 4..12 {
        s += &format!("{} refs/heads/{}victim\n", "ab".repeat(20), "../".repeat(up));
    }
    fs::remove_file(&p).unwrap();
    fs::write(&p, s).unwrap();
    std::thread::sleep(Duration::from_millis(1200));
    git_ok(&d, &["branch", "-D", "old"]); // later, so its packed-refs wins
    b.start_with(&["-v"]);
    wait_for("the conflict to settle", Duration::from_secs(30), &[&a, &b], || {
        fs::read(l.join(".git/packed-refs")).unwrap() == fs::read(d.join(".git/packed-refs")).unwrap()
    });
    std::thread::sleep(Duration::from_secs(2)); // the losing side is merged after that
    for v in &victims {
        assert_eq!(fs::read_to_string(v).unwrap(), "precious\n", "{} was overwritten", v.display());
    }
    fsck(&d).unwrap();
}

/// `feature` here and `feature/x` there can't both exist. The one that goes is kept as a
/// conflict ref, also when the name for that is taken the same way.
#[test]
fn a_branch_and_a_directory_of_branches_conflict() {
    let t = tempfile::tempdir().unwrap();
    let (a, mut b) = two_devices(t.path());
    let (l, d) = (a.folder.join("repo"), b.folder.join("repo"));
    git_ok(&l, &["branch", "feature/x"]);
    wait_for("the branch", Duration::from_secs(20), &[&a, &b], || same_repo(&l, &d));
    b.stop();
    git_ok(&l, &["branch", "-m", "feature/x", "feature"]);
    git_ok(&l, &["checkout", "-q", "feature"]);
    let lost = commit(&l, "l", "laptop work");
    git_ok(&l, &["checkout", "-q", "main"]);
    std::thread::sleep(Duration::from_millis(1200));
    git_ok(&d, &["checkout", "-q", "feature/x"]);
    let won = commit(&d, "d", "desktop work");
    git_ok(&d, &["checkout", "-q", "main"]);
    b.start_with(&["-v"]);
    wait_for("the merge", Duration::from_secs(30), &[&a, &b], || {
        same_repo(&l, &d) && refs(&l).contains("refs/wormdrive/conflicts/")
    });
    for c in [&lost, &won] {
        let on = git_ok(&d, &["for-each-ref", "--contains", c, "--format=%(refname)"]);
        assert!(!on.is_empty(), "{c} is on no ref:\n{}", refs(&d));
    }
    assert!(refs(&d).contains("refs/heads/feature/x"), "{}", refs(&d));

    // `conflicts/laptop/heads/feature` is in the way of `…/feature/x`.
    b.stop();
    git_ok(&l, &["checkout", "-q", "feature/x"]);
    let lost2 = commit(&l, "l2", "more laptop work");
    std::thread::sleep(Duration::from_millis(1200));
    git_ok(&d, &["checkout", "-q", "feature/x"]);
    let won2 = commit(&d, "d2", "more desktop work");
    b.start_with(&["-v"]);
    wait_for("the second merge", Duration::from_secs(30), &[&a, &b], || {
        same_repo(&l, &d) && git_ok(&l, &["rev-parse", "feature/x"]) == won2
    });
    for c in [&lost, &lost2, &won2] {
        let on = git_ok(&l, &["for-each-ref", "--contains", c, "--format=%(refname)"]);
        assert!(!on.is_empty(), "{c} is on no ref:\n{}", refs(&l));
    }
    fsck(&l).unwrap();
}
