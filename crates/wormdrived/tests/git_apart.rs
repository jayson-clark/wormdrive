//! Two devices that change the same repository while they can't reach each other
//! (docs/internals/git.md, "Conflicts"). Git's state spans files, so whatever wins, it has to
//! be a repository that git can go on with, and no commit may be lost.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use common::git::*;
use common::*;

struct Pair {
    laptop: Dev,
    desktop: Dev,
    _tmp: tempfile::TempDir,
}

impl Pair {
    fn new() -> Pair {
        let tmp = tempfile::tempdir().unwrap();
        let (laptop, desktop) = two_devices(tmp.path());
        Pair { laptop, desktop, _tmp: tmp }
    }

    fn repos(&self) -> (PathBuf, PathBuf) {
        (self.laptop.folder.join("repo"), self.desktop.folder.join("repo"))
    }

    fn wait(&self, what: &str, f: impl FnMut() -> bool) {
        wait_for(what, Duration::from_secs(40), &[&self.laptop, &self.desktop], f);
    }

    /// `before` on the laptop goes to both. Then, apart, `laptop` does one thing and,
    /// later, `desktop` another: where they conflict, the desktop's is the newer.
    fn apart(before: impl Fn(&Path), laptop: impl Fn(&Path), desktop: impl Fn(&Path)) -> Pair {
        let mut p = Pair::new();
        let (l, d) = p.repos();
        before(&l);
        settle(&p, &l, &d);
        p.desktop.stop();
        laptop(&l);
        std::thread::sleep(Duration::from_millis(1100));
        desktop(&d);
        p.desktop.start_with(&["-v"]);
        p
    }
}

/// The two are the same, and stay so for a moment.
fn settle(p: &Pair, l: &Path, d: &Path) {
    let mut same = 0;
    p.wait("both the same", || {
        same = if same_git(l, d) { same + 1 } else { 0 };
        same > 15
    });
}

/// Same refs, `HEAD`, staged files and state of a merge or rebase?
fn same_git(l: &Path, d: &Path) -> bool {
    let state = |r: &Path| {
        let mut names: Vec<String> = fs::read_dir(r.join(".git"))
            .map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect())
            .unwrap_or_default();
        // Per device, or for a moment.
        names.retain(|n| !["gc.log", "index.lock"].contains(&n.as_str()) && !n.starts_with(".~wd"));
        names.sort();
        (names, fs::read_to_string(r.join(".git/HEAD")).ok(), git(r, &["ls-files", "-s"]).stdout)
    };
    state(l) == state(d) && git(l, &["for-each-ref"]).stdout == git(d, &["for-each-ref"]).stdout
}

/// Is `commit` on some ref?
fn on_a_ref(r: &Path, commit: &str) -> bool {
    !git_ok(r, &["for-each-ref", "--contains", commit]).is_empty()
}

/// A damaged object on one device is repaired from the other, not spread.
#[test]
fn a_damaged_object_is_repaired() {
    let p = Pair::new();
    let (l, d) = p.repos();
    commit(&l, "x", "content");
    settle(&p, &l, &d);
    let oid = git_ok(&l, &["rev-parse", "HEAD:x"]);
    let object = format!(".git/objects/{}/{}", &oid[..2], &oid[2..]);
    let good = fs::read(d.join(&object)).unwrap();
    // Zero bytes, as a power cut leaves it.
    fs::remove_file(l.join(&object)).unwrap();
    fs::write(l.join(&object), "").unwrap();
    p.wait("the laptop's is repaired", || fs::read(l.join(&object)).is_ok_and(|b| b == good));
    assert_eq!(fs::read(d.join(&object)).unwrap(), good);
    fsck(&l).unwrap();
    fsck(&d).unwrap();
}

/// A repository deleted here while the other device commits in it stays, all of it.
#[test]
fn a_repository_deleted_while_the_other_commits() {
    let p = Pair::apart(
        |r| {
            git_ok(r, &["branch", "other"]);
            commit(r, "w", "1");
            git_ok(r, &["pack-refs", "--all"]);
        },
        |r| fs::remove_dir_all(r).unwrap(),
        |r| _ = commit(r, "new", "on the desktop"),
    );
    let (l, d) = p.repos();
    let refs_there = refs(&d);
    p.wait("the repository is back", || l.join(".git/HEAD").exists() && fsck(&l).is_ok() && refs(&l) == refs_there);
    settle(&p, &l, &d);
    assert_eq!(refs(&d), refs_there);
    assert!(refs_there.contains("refs/heads/other"));
    fsck(&d).unwrap();
}

/// The same when the other device only switched to another branch: `HEAD` is what changed.
#[test]
fn a_repository_deleted_while_the_other_switches_branches() {
    let p = Pair::apart(
        |r| {
            commit(r, "w", "1");
            git_ok(r, &["branch", "other"]);
            git_ok(r, &["branch", "third"]);
        },
        |r| fs::remove_dir_all(r).unwrap(),
        |r| _ = git_ok(r, &["checkout", "-q", "other"]),
    );
    let (l, d) = p.repos();
    let refs_there = refs(&d);
    p.wait("the repository is back", || l.join(".git/HEAD").exists() && fsck(&l).is_ok() && refs(&l) == refs_there);
    settle(&p, &l, &d);
    assert_eq!(refs(&d), refs_there);
    assert!(refs_there.contains("refs/heads/third"));
    for r in [&l, &d] {
        assert!(r.join(".git/config").exists());
        assert_eq!(git_ok(r, &["symbolic-ref", "HEAD"]).trim(), "refs/heads/other");
        fsck(r).unwrap();
    }
}

/// `git gc` right after a commit moves the branch into `packed-refs`, at its new value. To
/// the other device, that's a deletion of the branch it has checked out.
#[test]
fn a_commit_packed_at_once_arrives() {
    let p = Pair::apart(
        |r| _ = commit(r, "a", "1"),
        |r| {
            commit(r, "a", "2");
            git_ok(r, &["pack-refs", "--all"]);
        },
        |_| {},
    );
    let (l, d) = p.repos();
    let tip = git_ok(&l, &["log", "-1", "--format=%H", "--all"]);
    p.wait("the desktop has the commit", || head(&d) == tip);
    settle(&p, &l, &d);
    assert_eq!(head(&l), tip);
}

/// Someone deletes a branch that's checked out here and is in `packed-refs`.
#[test]
fn a_packed_branch_checked_out_here_stays() {
    let p = Pair::apart(
        |r| {
            git_ok(r, &["checkout", "-qb", "topic"]);
            commit(r, "t", "topic work");
            git_ok(r, &["checkout", "-q", "main"]);
            git_ok(r, &["pack-refs", "--all"]);
        },
        |r| _ = git_ok(r, &["branch", "-D", "topic"]),
        |r| _ = git_ok(r, &["checkout", "-q", "topic"]),
    );
    let (l, d) = p.repos();
    let tip = head(&d);
    p.wait("the laptop has it checked out", || head(&l) == tip);
    settle(&p, &l, &d);
    assert_eq!(head(&d), tip);
    assert_eq!(git_ok(&d, &["symbolic-ref", "HEAD"]), "refs/heads/topic");
}

/// A branch made, checked out and packed here is in no `packed-refs` that wins.
#[test]
fn a_new_packed_branch_keeps_its_name() {
    let p = Pair::apart(
        |r| {
            git_ok(r, &["branch", "old"]);
            git_ok(r, &["pack-refs", "--all"]);
        },
        |r| {
            git_ok(r, &["checkout", "-qb", "topic"]);
            commit(r, "t", "topic work");
            git_ok(r, &["gc", "-q"]);
        },
        |r| _ = git_ok(r, &["branch", "-D", "old"]),
    );
    let (l, d) = p.repos();
    let tip = git_ok(&l, &["rev-parse", "topic"]);
    p.wait("the desktop has the branch", || {
        git(&d, &["rev-parse", "refs/heads/topic"]).stdout.starts_with(tip.as_bytes())
    });
    settle(&p, &l, &d);
    assert_eq!(head(&l), tip);
    fsck(&d).unwrap();
}

/// A new branch that's only in the `packed-refs` that loses has commits nothing else has: it
/// stays, and under its own name.
#[test]
fn a_new_branch_in_the_packed_refs_that_lose_keeps_its_name() {
    let p = Pair::apart(
        |r| _ = git_ok(r, &["pack-refs", "--all"]),
        |r| {
            let made = git_ok(r, &["commit-tree", "HEAD^{tree}", "-p", "HEAD", "-m", "topic work"]);
            git_ok(r, &["branch", "topic", &made]);
            git_ok(r, &["pack-refs", "--all"]);
        },
        |r| {
            commit(r, "d", "desktop work");
            git_ok(r, &["pack-refs", "--all"]);
        },
    );
    let (l, d) = p.repos();
    let (topic, tip) = (git_ok(&l, &["rev-parse", "topic"]), head(&d));
    p.wait("the laptop has the commit", || head(&l) == tip);
    settle(&p, &l, &d);
    for r in [&l, &d] {
        assert_eq!(head(r), tip);
        assert_eq!(git_ok(r, &["rev-parse", "refs/heads/topic"]), topic);
        assert_eq!(git_ok(r, &["for-each-ref", "refs/wormdrive"]), "");
        fsck(r).unwrap();
    }
}

/// Deleting some branch elsewhere only changes `packed-refs`: that's no reason to take back
/// a commit made here, even if it's in `packed-refs` too.
#[test]
fn a_packed_commit_wins_over_a_branch_deleted_elsewhere() {
    let p = Pair::apart(
        |r| {
            git_ok(r, &["branch", "old"]);
            git_ok(r, &["pack-refs", "--all"]);
        },
        |r| {
            commit(r, "t", "more work");
            git_ok(r, &["gc", "-q"]);
        },
        |r| _ = git_ok(r, &["branch", "-D", "old"]),
    );
    let (l, d) = p.repos();
    let tip = git_ok(&l, &["rev-parse", "main"]);
    p.wait("the desktop has the commit", || head(&d) == tip);
    settle(&p, &l, &d);
    assert_eq!(head(&l), tip);
    assert_eq!(git_ok(&d, &["symbolic-ref", "HEAD"]), "refs/heads/main");
    // Nothing staged that the commit doesn't have, on either.
    for r in [&l, &d] {
        assert_eq!(git_ok(r, &["diff", "--cached", "--name-only"]), "");
        fsck(r).unwrap();
    }
}

/// A worktree is at a path of one device. To the others it looks gone, and pruning it
/// there must not break it.
#[test]
fn a_worktree_pruned_elsewhere_stays() {
    let p = Pair::new();
    let (l, d) = p.repos();
    let (wt, away) = (p.laptop.home.join("wt"), p.laptop.home.join("away"));
    git_ok(&l, &["worktree", "add", "-q", "--detach", &wt.to_string_lossy()]);
    let c = commit(&wt, "w", "only in the worktree");
    fs::write(wt.join("staged"), "s").unwrap();
    git_ok(&wt, &["add", "staged"]);
    settle(&p, &l, &d);
    // On another machine, the path isn't there.
    fs::rename(&wt, &away).unwrap();
    git_ok(&d, &["worktree", "prune"]);
    assert!(!d.join(".git/worktrees/wt").exists());
    fs::rename(&away, &wt).unwrap();
    p.wait("it's back on the desktop", || d.join(".git/worktrees/wt/HEAD").exists());
    settle(&p, &l, &d);
    assert_eq!(head(&wt), c);
    assert_eq!(git_ok(&wt, &["status", "--short"]), "A  staged");
}

/// `git status` rewrites the index of a submodule too, on each device in its own way.
#[test]
fn a_submodules_refreshed_index_isnt_published() {
    let p = Pair::new();
    let (l, d) = p.repos();
    let sub = p._tmp.path().join("subsrc");
    fs::create_dir(&sub).unwrap();
    git_ok(&sub, &["init", "-q", "-b", "main"]);
    commit(&sub, "s", "sub");
    git_ok(&l, &["-c", "protocol.file.allow=always", "submodule", "add", "-q", &sub.to_string_lossy(), "sub"]);
    git_ok(&l, &["commit", "-qm", "sub"]);
    settle(&p, &l, &d);
    // The first one has the other side's times in it.
    for r in [&l, &d] {
        git_ok(r, &["status", "--short"]);
    }
    std::thread::sleep(Duration::from_secs(2));
    let (la, da) = (p.laptop.log().len(), p.desktop.log().len());
    for _ in 0..4 {
        for r in [&l, &d] {
            // As an editor's saves do.
            fs::write(r.join("sub/s"), "sub\n").unwrap();
            git_ok(r, &["status", "--short"]);
            std::thread::sleep(Duration::from_millis(600));
        }
    }
    let sent = p.laptop.log_since(la) + &p.desktop.log_since(da);
    assert_eq!(sent.matches("→ git").count(), 0, "{sent}");
}

/// Both fetch into a shallow clone: each side's cut-off commits are still cut off.
#[test]
fn shallow_clones_that_both_fetched() {
    let mut p = Pair::new();
    let up = p._tmp.path().join("up");
    fs::create_dir(&up).unwrap();
    git_ok(&up, &["init", "-q", "-b", "main"]);
    let more = |n: std::ops::Range<u32>| n.for_each(|i| _ = commit(&up, "u", &i.to_string()));
    more(0..5);
    let (l, d) = (p.laptop.folder.join("sh"), p.desktop.folder.join("sh"));
    git_ok(&p.laptop.folder, &["clone", "-q", "--depth", "1", &format!("file://{}", up.display()), "sh"]);
    p.wait("the clone", || d.join(".git/HEAD").exists());
    settle(&p, &l, &d);
    p.desktop.stop();
    more(5..8);
    git_ok(&l, &["fetch", "-q", "--depth", "1"]);
    std::thread::sleep(Duration::from_millis(1100));
    more(8..11);
    git_ok(&d, &["fetch", "-q", "--depth", "1"]);
    p.desktop.start_with(&["-v"]);
    std::thread::sleep(Duration::from_secs(2));
    settle(&p, &l, &d);
    for r in [&l, &d] {
        fsck(r).unwrap();
        git_ok(r, &["log", "--oneline", "--all"]);
    }
}

/// A rebase stopped at a conflict, then given up here and continued there.
#[test]
fn a_rebase_aborted_here_and_continued_there() {
    let p = Pair::apart(
        |r| {
            commit(r, "f", "base");
            git_ok(r, &["checkout", "-qb", "topic"]);
            for (f, t) in [("f", "t1"), ("g", "t2"), ("f", "t3")] {
                commit(r, f, t);
            }
            git_ok(r, &["checkout", "-q", "main"]);
            commit(r, "f", "m1");
            git_ok(r, &["checkout", "-q", "topic"]);
            assert!(!git(r, &["rebase", "main"]).status.success());
        },
        |r| _ = git_ok(r, &["rebase", "--abort"]),
        |r| {
            fs::write(r.join("f"), "resolved").unwrap();
            git_ok(r, &["add", "f"]);
            // The next commit conflicts.
            assert!(!git(r, &["-c", "core.editor=true", "rebase", "--continue"]).status.success());
        },
    );
    let (l, d) = p.repos();
    let on = head(&d);
    std::thread::sleep(Duration::from_secs(2));
    settle(&p, &l, &d);
    // The desktop's is the newer, so the rebase goes on, on both.
    for r in [&l, &d] {
        assert_eq!(head(r), on);
        assert!(r.join(".git/rebase-merge/onto").exists() && r.join(".git/rebase-merge/head-name").exists());
    }
    git_ok(&l, &["rebase", "--abort"]);
    assert_eq!(git_ok(&l, &["symbolic-ref", "HEAD"]), "refs/heads/topic");
}

/// The other way around: continued here first, given up there later. No rebase is left.
#[test]
fn a_rebase_continued_here_and_aborted_there() {
    let p = Pair::apart(
        |r| {
            commit(r, "f", "base");
            git_ok(r, &["checkout", "-qb", "topic"]);
            commit(r, "f", "t1");
            commit(r, "f", "t2");
            git_ok(r, &["checkout", "-q", "main"]);
            commit(r, "f", "m1");
            git_ok(r, &["checkout", "-q", "topic"]);
            assert!(!git(r, &["rebase", "main"]).status.success());
        },
        |r| {
            fs::write(r.join("f"), "resolved").unwrap();
            git_ok(r, &["add", "f"]);
            assert!(!git(r, &["-c", "core.editor=true", "rebase", "--continue"]).status.success());
        },
        |r| _ = git_ok(r, &["rebase", "--abort"]),
    );
    let (l, d) = p.repos();
    let on = head(&d);
    std::thread::sleep(Duration::from_secs(2));
    settle(&p, &l, &d);
    for r in [&l, &d] {
        assert_eq!(head(r), on);
        assert!(!r.join(".git/rebase-merge").exists());
        assert_eq!(git_ok(r, &["symbolic-ref", "HEAD"]), "refs/heads/topic");
    }
}

/// The laptop commits, the desktop commits later, and later still the laptop stages a
/// file. Its index doesn't go with the desktop's commit: committing it would undo that. A
/// commit counts for more than a staged file.
#[test]
fn branch_and_index_have_the_same_winner() {
    let mut p = Pair::new();
    let (l, d) = p.repos();
    settle(&p, &l, &d);
    p.desktop.stop();
    let ours = commit(&l, "laptop.txt", "work\n");
    std::thread::sleep(Duration::from_millis(1100));
    let theirs = commit(&d, "desktop.txt", "work\n");
    std::thread::sleep(Duration::from_millis(1100));
    fs::write(l.join("later"), "x").unwrap();
    git_ok(&l, &["add", "later"]);
    std::thread::sleep(Duration::from_millis(1100));
    p.desktop.start_with(&["-v"]);
    std::thread::sleep(Duration::from_secs(2));
    settle(&p, &l, &d);
    for r in [&l, &d] {
        assert_eq!(head(r), theirs, "the side with the newest commit");
        assert_eq!(git_ok(r, &["diff", "--cached", "--name-status"]), "");
        assert!(on_a_ref(r, &ours));
        fsck(r).unwrap();
    }
}

/// Both pulled, the desktop a bit later and further: nothing is lost with the laptop's
/// value, so there's no conflict ref. Nor for what the remote had, which can be fetched.
#[test]
fn both_pulled() {
    let commits = |r: &Path| {
        fs::create_dir_all(r).unwrap();
        git(r, &["init", "-q", "-b", "main"]);
        for i in 0..3 {
            fs::write(r.join("f"), i.to_string()).unwrap();
            git(r, &["add", "f"]);
            git(r, &["commit", "-qm", &i.to_string()]);
        }
        git(r, &["branch", "up"]);
        git(r, &["reset", "-q", "--hard", "up~2"]);
    };
    let laptop = |r: &Path| {
        git(r, &["reset", "-q", "--hard", "up~1"]);
        git(r, &["update-ref", "refs/remotes/origin/x", "up"]);
    };
    let desktop = |r: &Path| {
        git(r, &["reset", "-q", "--hard", "up"]);
        git(r, &["update-ref", "refs/remotes/origin/x", "up~2"]);
    };
    let p = Pair::apart(commits, laptop, desktop);
    let (l, d) = p.repos();
    settle(&p, &l, &d);
    let at = |r: &Path, what: &str| git(r, &["rev-parse", what]).stdout;
    for r in [&l, &d] {
        assert_eq!(at(r, "main"), at(r, "up"));
        assert_eq!(at(r, "origin/x"), at(r, "up~2"));
        let kept = git(r, &["for-each-ref", "refs/wormdrive"]).stdout;
        assert!(kept.is_empty(), "{}", String::from_utf8_lossy(&kept));
    }
}
