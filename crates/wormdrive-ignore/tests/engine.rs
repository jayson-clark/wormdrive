use std::fs;
use std::path::Path;

use wormdrive_core::RelPath;
use wormdrive_ignore::{GitMode, IgnoreConfig, IgnoreEngine, Source};

fn write(root: &Path, rel: &str, body: &str) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, body).unwrap();
}

fn mkdir(root: &Path, rel: &str) {
    fs::create_dir_all(root.join(rel)).unwrap();
}

fn engine(root: &Path) -> IgnoreEngine {
    IgnoreEngine::new(root, IgnoreConfig::hermetic())
}

fn check(e: &IgnoreEngine, rel: &str) -> wormdrive_ignore::Check {
    e.check(&RelPath::new(rel).unwrap(), false)
}

fn ignored(e: &IgnoreEngine, rel: &str) -> bool {
    check(e, rel).decision.ignored
}

#[test]
fn unconditional_defaults() {
    let t = tempfile::tempdir().unwrap();
    mkdir(t.path(), "web/node_modules/react");
    mkdir(t.path(), "py/__pycache__");
    write(t.path(), "src/main.rs", "");
    let e = engine(t.path());
    assert!(ignored(&e, "web/node_modules"));
    assert!(ignored(&e, "web/node_modules/react"));
    assert!(ignored(&e, "py/__pycache__"));
    assert!(!ignored(&e, "src/main.rs"));
    assert_eq!(check(&e, "src/main.rs").decision.source, Source::None);
}

/// On a Mac, what's in `.GIT` would land in `.git`, without the care taken there.
#[test]
fn names_that_some_disks_take_for_git() {
    let t = tempfile::tempdir().unwrap();
    let e = engine(t.path());
    for p in [".GIT", "repo/.Git", "repo/.GIT/config", "repo/.g\u{200c}it/hooks/post-checkout", "git~1/config"] {
        assert!(ignored(&e, p), "{p:?}");
    }
    for p in ["repo/.git/config", "repo/.gitignore", "repo/git", "repo/.git/refs/heads/GIT"] {
        assert!(!ignored(&e, p), "{p:?}");
    }
}

#[test]
fn marker_conditioned_defaults() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "rust/Cargo.toml", "");
    mkdir(t.path(), "rust/target/debug");
    mkdir(t.path(), "notes/target");
    mkdir(t.path(), "app/build");
    write(t.path(), "app/build.gradle.kts", "");
    mkdir(t.path(), "docs/build");
    let e = engine(t.path());

    let c = check(&e, "rust/target");
    assert!(c.decision.ignored);
    assert_eq!(c.decision.source, Source::Defaults);
    assert_eq!(c.decision.rule.unwrap().marker.as_deref(), Some("Cargo.toml"));
    assert!(ignored(&e, "rust/target/debug"));
    assert!(!ignored(&e, "notes/target"), "no Cargo.toml next to it");
    assert!(ignored(&e, "app/build"));
    assert!(!ignored(&e, "docs/build"));
}

#[test]
fn rescue_beats_gitignore_but_not_wormignore() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), ".gitignore", ".env*\n*.local\n");
    write(t.path(), ".wormignore", ".env.production\n");
    for f in [".env", ".env.local", ".env.production", "settings.local"] {
        write(t.path(), f, "x");
    }
    let e = engine(t.path());

    let env = check(&e, ".env").decision;
    assert!(!env.ignored);
    assert_eq!(env.source, Source::Rescue);
    assert!(env.rescued);
    assert!(!ignored(&e, ".env.local"));
    assert!(!ignored(&e, "settings.local"));

    let prod = check(&e, ".env.production").decision;
    assert!(prod.ignored);
    assert_eq!(prod.source, Source::WormIgnore);
    assert_eq!(prod.rule.unwrap().line(), Some(1));
}

#[test]
fn rescue_can_be_disabled() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), ".gitignore", ".env\n");
    write(t.path(), ".env", "x");
    let e = IgnoreEngine::new(t.path(), IgnoreConfig { rescue: false, ..IgnoreConfig::hermetic() });
    assert_eq!(check(&e, ".env").decision.source, Source::GitIgnore);
    assert!(ignored(&e, ".env"));
}

#[test]
fn rescue_without_lower_ignore_is_not_rescued() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), ".env", "x");
    let e = engine(t.path());
    let d = check(&e, ".env").decision;
    assert!(!d.ignored && !d.rescued);
}

#[test]
fn reinclude_under_ignored_parent_is_explained() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), ".gitignore", "# local stuff\nnode_stuff/\n\n\nconfig/\n");
    write(t.path(), ".wormignore", "!config/local.yml\n");
    write(t.path(), "config/local.yml", "");
    let e = engine(t.path());

    let c = check(&e, "config/local.yml");
    assert!(c.decision.ignored);
    assert_eq!(c.ignored_parent.as_ref().unwrap().as_str(), "config");
    assert_eq!(c.decision.source, Source::GitIgnore);
    assert_eq!(c.decision.rule.as_ref().unwrap().line(), Some(5));
    assert!(c.reinclude_blocked());
}

#[test]
fn reinclude_done_right() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), ".gitignore", "config/\n");
    write(t.path(), ".wormignore", "!config/\nconfig/*\n!config/local.yml\n");
    write(t.path(), "config/local.yml", "");
    write(t.path(), "config/prod.yml", "");
    let e = engine(t.path());
    assert!(!ignored(&e, "config"));
    assert!(!ignored(&e, "config/local.yml"));
    assert!(ignored(&e, "config/prod.yml"));
}

#[test]
fn deeper_rule_files_win() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), ".gitignore", "*.txt\n");
    write(t.path(), "sub/.gitignore", "!keep.txt\n");
    write(t.path(), "sub/keep.txt", "");
    write(t.path(), "sub/drop.txt", "");
    let e = engine(t.path());
    assert!(!ignored(&e, "sub/keep.txt"));
    assert!(ignored(&e, "sub/drop.txt"));
}

#[test]
fn anchored_patterns_are_relative_to_their_file() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "pkg/.gitignore", "/gen\n");
    mkdir(t.path(), "pkg/gen");
    mkdir(t.path(), "pkg/src/gen");
    mkdir(t.path(), "gen");
    let e = engine(t.path());
    assert!(ignored(&e, "pkg/gen"));
    assert!(!ignored(&e, "pkg/src/gen"));
    assert!(!ignored(&e, "gen"));
}

#[test]
fn nested_repo_does_not_inherit_parent_gitignore() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), ".gitignore", "*.log\n");
    mkdir(t.path(), "vendor/lib/.git");
    write(t.path(), "vendor/lib/.git/info/exclude", "secret.txt\n");
    write(t.path(), "a.log", "");
    write(t.path(), "vendor/lib/b.log", "");
    write(t.path(), "vendor/lib/secret.txt", "");
    let e = engine(t.path());
    assert!(ignored(&e, "a.log"));
    assert!(!ignored(&e, "vendor/lib/b.log"));
    let c = check(&e, "vendor/lib/secret.txt");
    assert!(c.decision.ignored);
    assert_eq!(c.decision.source, Source::GitExclude);
}

#[test]
fn git_dir_follows_its_own_rules() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), ".gitignore", "*\n");
    write(t.path(), ".git/HEAD", "ref: refs/heads/main\n");
    write(t.path(), ".git/index.lock", "");
    write(t.path(), ".git/refs/heads/main.lock", "");
    write(t.path(), ".git/objects/pack/tmp_pack_x", "");
    write(t.path(), ".git/gc.pid", "");
    write(t.path(), ".git/objects/pack/.tmp-123-pack-ab.pack", "");
    write(t.path(), ".git/objects/ab/tmp_obj_x", "");
    write(t.path(), ".git/objects/ab/cdef", "");
    write(t.path(), ".git/objects/info/commit-graphs/tmp_graph_x", "");
    let e = engine(t.path());
    assert!(!ignored(&e, ".git"), "user rules don't apply to .git");
    assert!(!ignored(&e, ".git/HEAD"));
    assert!(ignored(&e, ".git/index.lock"));
    assert!(ignored(&e, ".git/refs/heads/main.lock"));
    assert!(ignored(&e, ".git/objects/pack/tmp_pack_x"));
    assert!(ignored(&e, ".git/gc.pid"));
    assert!(ignored(&e, ".git/objects/pack/.tmp-123-pack-ab.pack"));
    assert!(ignored(&e, ".git/objects/ab/tmp_obj_x"));
    assert!(!ignored(&e, ".git/objects/ab/cdef"));
    assert!(ignored(&e, ".git/objects/info/commit-graphs/tmp_graph_x"));
    assert_eq!(check(&e, ".git/HEAD").decision.source, Source::GitInternal);

    let e = IgnoreEngine::new(t.path(), IgnoreConfig { git_mode: GitMode::Ignore, ..IgnoreConfig::hermetic() });
    assert!(ignored(&e, ".git"));
    assert!(ignored(&e, ".git/HEAD"));
}

#[test]
fn git_file_is_a_normal_file() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "wt/.git", "gitdir: /somewhere\n");
    let e = engine(t.path());
    let d = check(&e, "wt/.git").decision;
    assert!(!d.ignored);
    assert_eq!(d.source, Source::None);
}

#[test]
fn hard_excludes_cannot_be_overridden() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), ".wormignore", "!.DS_Store\n!._*\n");
    write(t.path(), "a/.DS_Store", "");
    write(t.path(), "._foo", "");
    write(t.path(), ".~wd-123.tmp", "");
    let e = engine(t.path());
    for p in ["a/.DS_Store", "._foo", ".~wd-123.tmp"] {
        let d = check(&e, p).decision;
        assert!(d.ignored, "{p}");
        assert_eq!(d.source, Source::Hard);
    }
}

#[test]
fn idea_rescued_but_caches_ignored() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), ".gitignore", ".idea/\n");
    write(t.path(), ".idea/workspace.xml", "");
    mkdir(t.path(), ".idea/caches");
    let e = engine(t.path());
    let d = check(&e, ".idea").decision;
    assert!(!d.ignored && d.rescued);
    assert!(!ignored(&e, ".idea/workspace.xml"));
    assert!(ignored(&e, ".idea/caches"));
}

#[test]
fn device_local_sources() {
    let t = tempfile::tempdir().unwrap();
    let global = t.path().join("global-ignore");
    fs::write(&global, "*.bak\n").unwrap();
    let root = t.path().join("folder");
    write(&root, ".gitignore", "data/\n");
    mkdir(&root, "data");
    write(&root, "x.bak", "");
    write(&root, "big.iso", "");
    let cfg = IgnoreConfig {
        folder_rules: vec!["*.iso".into(), "!data/".into()],
        global_rules_file: Some(global),
        ..IgnoreConfig::hermetic()
    };
    let e = IgnoreEngine::new(&root, cfg);
    assert_eq!(check(&e, "big.iso").decision.source, Source::FolderConfig);
    assert!(ignored(&e, "big.iso"));
    assert_eq!(check(&e, "x.bak").decision.source, Source::GlobalUser);
    let d = check(&e, "data").decision;
    assert!(!d.ignored);
    assert_eq!(d.source, Source::FolderConfig);
}

#[test]
fn nested_wormdrive_folder() {
    let t = tempfile::tempdir().unwrap();
    mkdir(t.path(), "other");
    let cfg = IgnoreConfig { nested_roots: vec![RelPath::new("other").unwrap()], ..IgnoreConfig::hermetic() };
    let e = IgnoreEngine::new(t.path(), cfg);
    assert_eq!(check(&e, "other").decision.source, Source::NestedFolder);
}

#[test]
fn bad_rule_lines_are_reported_not_fatal() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), ".gitignore", "a{b\n[z-a]\n*.o\n");
    write(t.path(), "a.o", "");
    let e = engine(t.path());
    assert!(ignored(&e, "a.o"));
    assert_eq!(e.take_warnings().len(), 2);
}

/// The rescue of `.env` is for the file, not for a virtualenv of that name.
#[test]
fn rescues_files_not_directories() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), ".gitignore", ".env\n.vscode\n");
    write(t.path(), "a/.env", "SECRET=1");
    write(t.path(), "b/.env/lib/site.py", "");
    write(t.path(), ".vscode/settings.json", "");
    let e = engine(t.path());
    assert!(!ignored(&e, "a/.env") && !ignored(&e, ".vscode/settings.json"));
    assert!(ignored(&e, "b/.env") && ignored(&e, "b/.env/lib/site.py"));
}

fn git(dir: &Path, args: &[&str]) {
    let s = std::process::Command::new("git").arg("-C").arg(dir).args(args).output().unwrap();
    assert!(s.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&s.stderr));
}

/// As in git, rules don't apply to what's committed.
#[test]
fn files_tracked_by_git_are_not_ignored() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path().canonicalize().unwrap();
    write(&r, "app/.gitignore", "*.log\n");
    write(&r, "app/package.json", "{}");
    for f in ["build/icon.png", "build/out.js", "build/sub/x", "src/coverage/mod.rs", "keep.log", "other.log"] {
        write(&r, &format!("app/{f}"), "");
    }
    let app = r.join("app");
    git(&app, &["init", "-q"]);
    git(&app, &["add", "-f", "build/icon.png", "src/coverage/mod.rs", "keep.log"]);
    let e = engine(&r);
    for f in ["build", "build/icon.png", "src/coverage", "src/coverage/mod.rs", "keep.log"] {
        assert!(!ignored(&e, &format!("app/{f}")), "{f}");
    }
    for f in ["build/out.js", "build/sub", "build/sub/x", "other.log"] {
        assert!(ignored(&e, &format!("app/{f}")), "{f}");
    }

    // Added later: the tree says which paths are affected.
    let tree = wormdrive_ignore::IgnoreTree::new(std::sync::Arc::new(e));
    let rel = |p: &str| RelPath::new(p).unwrap();
    assert!(tree.lookup(&rel("app/build/sub/x"), false).is_ignored());
    git(&app, &["add", "-f", "build/sub/x"]);
    assert_eq!(tree.index_changed(&rel("app/.git/index")), vec![rel("app/build/sub/x")]);
    assert!(!tree.lookup(&rel("app/build/sub/x"), false).is_ignored());
    assert!(tree.lookup(&rel("app/build/out.js"), false).is_ignored());
}

/// The rest of the file stays as it is, and special characters are literal.
#[test]
fn added_rules() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    fs::write(r.join(".wormignore"), b"caf\xe9\nsecrets/").unwrap();
    for d in ["web/[id]", "web/i", "{a,b}", "a", "what?", "end "] {
        mkdir(r, d);
    }
    for d in ["web/[id]", "{a,b}", "what?", "end "] {
        assert!(wormdrive_ignore::add_rule(r, &RelPath::new(d).unwrap()).unwrap().1);
        assert!(!wormdrive_ignore::add_rule(r, &RelPath::new(d).unwrap()).unwrap().1);
        assert!(ignored(&engine(r), d), "{d}");
    }
    assert!(!ignored(&engine(r), "web/i") && !ignored(&engine(r), "a"));
    assert!(fs::read(r.join(".wormignore")).unwrap().starts_with(b"caf\xe9\nsecrets/\n"));
}
