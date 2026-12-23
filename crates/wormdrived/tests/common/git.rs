//! Running git in tests, and two devices syncing a repository.

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use super::*;

/// Leave git's automatic maintenance in the background, as users have it?
pub fn background_maintenance() -> bool {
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

/// A commit adding `text` to `file`; returns its id.
pub fn commit(dir: &Path, file: &str, text: &str) -> String {
    let p = dir.join(file);
    let old = fs::read_to_string(&p).unwrap_or_default();
    fs::write(&p, format!("{old}{text}\n")).unwrap();
    git_ok(dir, &["add", "-A"]);
    git_ok(dir, &["commit", "-qm", text]);
    head(dir)
}
