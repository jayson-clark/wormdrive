//! Ignore rules and odd renames, between two real daemons.

mod common;

use std::fs;
use std::path::Path;
use std::time::Duration;

use common::*;

fn write(root: &Path, rel: &str, body: &str) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(&p, body).unwrap();
}

fn read(root: &Path, rel: &str) -> Option<String> {
    fs::read_to_string(root.join(rel)).ok()
}

const SOON: Duration = Duration::from_secs(20);

/// Records for paths that look ignored are kept, and apply once the rules that
/// came with them do. Then a case-only rename and a directory turned symlink.
#[test]
fn unignored_files_arrive() {
    let t = tempfile::tempdir().unwrap();
    let (a, b) = paired(t.path(), |f| {
        write(f, ".wormignore", "data/\n!coverage/\n");
        write(f, "coverage/report.txt", "87%");
        write(f, "data/one", "1");
        write(f, "Readme.txt", "hi");
        write(f, "dir/f", "f");
    });
    let devs = [&a, &b];
    // `coverage/` is ignored by default: only the rule that comes along allows it.
    wait_for("coverage/", SOON, &devs, || read(&b.folder, "coverage/report.txt").is_some());
    assert!(!b.folder.join("data").exists());

    write(&a.folder, ".wormignore", "!coverage/\n");
    wait_for("data/", SOON, &devs, || read(&b.folder, "data/one").as_deref() == Some("1"));

    fs::rename(a.folder.join("Readme.txt"), a.folder.join("README.txt")).unwrap();
    let names = |f: &Path| -> Vec<String> {
        let mut v: Vec<_> = fs::read_dir(f).unwrap().flatten().map(|e| e.file_name().into_string().unwrap()).collect();
        v.sort();
        v
    };
    wait_for("the new name", SOON, &devs, || {
        let n = names(&b.folder);
        n.contains(&"README.txt".into()) && !n.contains(&"Readme.txt".into())
    });

    fs::rename(a.folder.join("dir"), t.path().join("moved")).unwrap();
    std::os::unix::fs::symlink(t.path().join("moved"), a.folder.join("dir")).unwrap();
    wait_for("the symlink", SOON, &devs, || b.folder.join("dir").is_symlink());
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(names(&a.folder), names(&b.folder));
    assert_eq!(read(&a.folder, "README.txt").as_deref(), Some("hi"));
    assert_eq!(read(&t.path().join("moved"), "f").as_deref(), Some("f"));
}

/// What's committed arrives even where a rule ignores it, so `git status` is clean.
#[test]
fn committed_files_arrive_despite_rules() {
    let t = tempfile::tempdir().unwrap();
    let git = |dir: &Path, args: &[&str]| {
        let id = ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "maintenance.auto=false"];
        let o = std::process::Command::new("git").arg("-C").arg(dir).args(id).args(args).output().unwrap();
        assert!(o.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8_lossy(&o.stdout).into_owned()
    };
    let (a, b) = paired(t.path(), |f| {
        write(f, "app/package.json", "{}");
        write(f, "app/.gitignore", "*.log\nbuild/\n");
        for p in ["build/icon.png", "build/junk.js", "src/coverage/mod.rs", "keep.log", "other.log"] {
            write(f, &format!("app/{p}"), p);
        }
        git(&f.join("app"), &["init", "-q"]);
        git(&f.join("app"), &["add", "-f", "build/icon.png", "src/coverage", "keep.log"]);
        git(&f.join("app"), &["add", "-A"]);
        git(&f.join("app"), &["commit", "-qm", "one"]);
    });
    let (ra, rb) = (a.folder.join("app"), b.folder.join("app"));
    let clean = |dir: &Path| dir.join(".git/index").exists() && !git(dir, &["status", "--short"]).contains(" D");
    let has = |p: &str| read(&rb, p).is_some();
    wait_for("committed files", SOON, &[&a, &b], || {
        has("build/icon.png") && has("src/coverage/mod.rs") && has("keep.log") && clean(&rb)
    });
    git(&ra, &["add", "-f", "other.log"]);
    git(&ra, &["commit", "-qm", "two"]);
    wait_for("a newly committed file", SOON, &[&a, &b], || has("other.log") && clean(&rb));
    assert!(!has("build/junk.js"));
}
