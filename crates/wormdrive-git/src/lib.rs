//! Git-aware handling of `.git` directories (docs/internals/git.md).
//!
//! Everything here is about one question: which state of a `.git` directory is safe
//! to publish, and in which order must its files be written on the other side so
//! that git never sees a ref pointing at an object that isn't there?
//!
//! - [`split`]: is a folder path inside a repository's `.git`, and which one.
//! - [`apply_rank`]: the order a batch's files are written in (objects, refs,
//!   reflogs, other files, `HEAD`, `index`, then deletions).
//! - [`find_lock`]: is git running in a repository right now (a `*.lock` file).
//! - [`index_digest`]: the content of a `.git/index` that matters, without the stat
//!   data git rewrites on every `git status` on every machine.
//! - Refs: [`packed_refs`], [`effective_ref`], [`conflict_ref`], [`is_ancestor`],
//!   and [`merge_reflogs`], for conflicts (docs/internals/git.md, "Conflicts").

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use wormdrive_core::FileKind;

mod config_file;
mod index_file;
mod lock;
mod objects;
mod refs;

pub use config_file::localize_config;
pub use index_file::{IndexEntry, index_digest, oid_len, read_index};
pub use lock::{IndexLock, find_lock, is_our_lock};
pub use objects::{connected, is_damaged, missing_objects, stale_caches, stale_commit_graphs};
use refs::is_hex;
pub use refs::{
    checked_out, drop_missing_reflog_entries, effective_ref, is_ancestor, is_ref_name, lost_refs, merge_reflogs,
    merge_shallow, on_a_ref, packed_refs, relink_stash_log,
};

/// Would some disk take this name for `.git`, though it's another? On a Mac, `.GIT` is
/// the same as `.git`, and so is one with invisible characters in it. git refuses these
/// names too.
pub fn poses_as_git_dir(name: &str) -> bool {
    // What HFS+ ignores in names (git's `is_hfs_dotgit`).
    let hidden =
        |c: char| matches!(c, '\u{200c}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{206a}'..='\u{206f}' | '\u{feff}');
    let plain: String = name.chars().filter(|c| !hidden(*c)).flat_map(char::to_lowercase).collect();
    name != GIT_DIR && (plain == GIT_DIR || plain == "git~1")
}

/// The name of a git directory.
pub const GIT_DIR: &str = ".git";

/// What wormdrive writes into an `index.lock` it holds, so a stale one left by a
/// crash is recognized as ours at startup.
pub const LOCK_MARKER: &[u8] = b"wormdrive: applying synced changes\n";

/// Where the losing side of a ref conflict is kept, under `refs/`.
pub const CONFLICT_REFS: &str = "wormdrive/conflicts";

/// Split a folder path inside a repository's `.git` directory into the repository
/// root (`""` for the folder root) and the path inside `.git`. `a/.git/refs/x` →
/// `("a", "refs/x")`. The `.git` directory itself, and a `.git` *file* (a worktree),
/// aren't inside one: `None`.
pub fn split(path: &str) -> Option<(&str, &str)> {
    let mut start = 0;
    loop {
        let rest = &path[start..];
        let end = rest.find('/').map(|i| start + i)?;
        if &path[start..end] == GIT_DIR {
            let repo = if start == 0 { "" } else { &path[..start - 1] };
            let inner = &path[end + 1..];
            return (!inner.is_empty()).then_some((repo, inner));
        }
        start = end + 1;
    }
}

/// Is `path` inside some repository's `.git` directory?
pub fn is_git_path(path: &str) -> bool {
    split(path).is_some()
}

/// The `.git` directory of a repository root, as a folder path.
pub fn git_dir(repo: &str) -> String {
    if repo.is_empty() { GIT_DIR.to_string() } else { format!("{repo}/{GIT_DIR}") }
}

/// A path inside `.git` with any submodule prefixes (`modules/<name>/`) removed:
/// submodules keep a whole git directory there, ordered by the same rules.
fn strip_modules(mut inner: &str) -> &str {
    const TOP: &[&str] = &[
        "objects",
        "refs",
        "logs",
        "HEAD",
        "index",
        "packed-refs",
        "config",
        "info",
        "hooks",
        "modules",
        "worktrees",
        "shallow",
        "rebase-merge",
        "rebase-apply",
        "sequencer",
        "AUTO_MERGE",
        "SQUASH_MSG",
    ];
    while let Some(rest) = inner.strip_prefix("modules/") {
        // The submodule's name may contain slashes: its git directory starts at the
        // first component that looks like one.
        let mut found = None;
        let mut i = 0;
        while let Some(j) = rest[i..].find('/') {
            let next = &rest[i + j + 1..];
            let first = next.split('/').next().unwrap_or("");
            if TOP.contains(&first) || first.ends_with("_HEAD") || is_state_name(first) {
                found = Some(next);
                break;
            }
            i += j + 1;
        }
        match found {
            Some(n) => inner = n,
            None => return inner,
        }
    }
    inner
}

/// Split a path inside `.git` into the submodule prefix (`modules/<name>/`, or
/// `""`) and the path inside that (sub)module's git directory.
pub fn split_modules(inner: &str) -> (&str, &str) {
    let rest = strip_modules(inner);
    (&inner[..inner.len() - rest.len()], rest)
}

/// Is this path inside `.git` an `index`: the repository's, a submodule's or a
/// worktree's?
pub fn is_index(inner: &str) -> bool {
    let p = strip_modules(inner);
    p == "index" || worktree_of(p).is_some_and(|(_, rest)| rest == "index")
}

/// `worktrees/<name>/<rest>` → the worktree's name, and the path in its directory.
fn worktree_of(p: &str) -> Option<(&str, &str)> {
    p.strip_prefix("worktrees/")?.split_once('/')
}

/// Is `inner` part of a worktree that's there on this device? Its directory in `.git`
/// names its place, which is on one device only: to the others it looks gone.
pub fn in_live_worktree(git_dir: &Path, inner: &str) -> bool {
    let (prefix, p) = split_modules(inner);
    let name = worktree_of(p).map(|(n, _)| n).or(p.strip_prefix("worktrees/"));
    name.is_some_and(|n| {
        let at = git_dir.join(prefix).join("worktrees").join(n);
        fs::read_to_string(at.join("gitdir")).is_ok_and(|s| Path::new(s.trim()).exists())
    })
}

fn is_state_name(name: &str) -> bool {
    name.starts_with("MERGE_") || name.starts_with("BISECT_")
}

/// If `inner` is part of what is checked out somewhere, or of a merge or rebase going on
/// there: the checkout (the prefix of its files inside `.git`: `""`, a submodule's, a
/// worktree's), and the path after that. These files only make sense together. Branches
/// (also packed ones) belong to the repository's own checkout, in case `HEAD` names them.
pub fn checkout_state(inner: &str) -> Option<(&str, &str)> {
    let (_, p) = split_modules(inner);
    let p = match worktree_of(p) {
        Some((_, rest)) => rest,
        None => p,
    };
    let top = p.split('/').next().unwrap_or("");
    // `git fetch` writes `FETCH_HEAD`, and editors run that all the time.
    let state = match top {
        "HEAD" | "index" | "AUTO_MERGE" | "SQUASH_MSG" | "packed-refs" => p == top,
        "rebase-merge" | "rebase-apply" | "sequencer" => true,
        "FETCH_HEAD" => false,
        _ if p == top => top.ends_with("_HEAD") || is_state_name(top),
        _ => p.starts_with("refs/heads/"),
    };
    state.then(|| (&inner[..inner.len() - p.len()], p))
}

/// A loose object's path inside `.git` (`objects/ab/cdef…`, in a submodule too):
/// the submodule prefix and the object id.
pub fn loose_object(inner: &str) -> Option<(&str, String)> {
    let (prefix, p) = split_modules(inner);
    let mut parts = p.split('/');
    let (Some("objects"), Some(dir), Some(rest), None) = (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let hex = |s: &str| s.bytes().all(|b| b.is_ascii_hexdigit());
    (dir.len() == 2 && hex(dir) && (rest.len() == 38 || rest.len() == 62) && hex(rest))
        .then(|| (prefix, format!("{dir}{rest}")))
}

/// Sort key for writing a batch of `.git` changes (docs/internals/git.md, "Applying changes"):
/// a reader that looks at the repository between any two steps sees refs that point
/// only to objects that exist. Directories first; objects (loose, then each `.pack`
/// before its `.idx`, then the rest); `packed-refs` and refs; reflogs; other files;
/// `HEAD` and the other `*_HEAD`s; `index` last. Deletions come after all of that,
/// objects last of all (after the refs that pointed at them have moved), each
/// `.pack` after its `.idx`, and directories after their contents.
pub fn apply_rank(inner: &str, kind: FileKind) -> (u8, u8, std::cmp::Reverse<usize>) {
    let p = strip_modules(inner);
    let depth = std::cmp::Reverse(inner.matches('/').count());
    let top = p.split('/').next().unwrap_or("");
    let ext = p.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    let in_pack = p.starts_with("objects/pack/");
    // Caches naming packs (`multi-pack-index`, its `.rev` / `.bitmap`) and
    // commits (`commit-graph`): written after what they name, deleted before.
    let cache = p.starts_with("objects/pack/multi-pack-index") || p.starts_with("objects/info/");
    if kind == FileKind::Tombstone {
        let r = if top == "objects" {
            // The `.idx` first: it's what makes a pack visible to git.
            if cache {
                1
            } else if in_pack {
                match ext {
                    "pack" => 5,
                    "idx" => 3,
                    _ => 4,
                }
            } else {
                2
            }
        } else {
            0
        };
        return (20, r, depth);
    }
    if kind == FileKind::Dir {
        return (0, 0, std::cmp::Reverse(usize::MAX - depth.0));
    }
    let r = match top {
        // As git writes a pack: the data, then `.rev` / `.bitmap` / `.mtimes`,
        // then the `.idx` that makes it visible.
        "objects" if cache => 5,
        // Before the refs, whose history it says is cut off.
        "shallow" => 5,
        "objects" if in_pack => match ext {
            "pack" => 2,
            "idx" => 4,
            _ => 3,
        },
        "objects" => 1,
        "packed-refs" => 6,
        "refs" => 7,
        "logs" => 8,
        "index" if p == "index" => 11,
        _ if !p.contains('/') && (p == "HEAD" || p.ends_with("_HEAD")) => 10,
        _ => 9,
    };
    (1, r, std::cmp::Reverse(0))
}

/// What kind of file a path inside `.git` is, for conflict handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Content-addressed (or derived from it): both sides' are kept.
    Object,
    /// A loose ref under `refs/`: the loser is kept as a conflict ref.
    Ref,
    /// A conflict ref we made: the loser just loses.
    ConflictRef,
    /// `packed-refs`: refs only the loser had are kept as conflict refs.
    PackedRefs,
    /// A reflog: both sides' entries are kept.
    Reflog,
    /// `shallow`, the commits a shallow clone has no parents of: both sides' are kept,
    /// as both sides' refs are.
    Shallow,
    /// `HEAD`, `index`, `config`, …: the winner's version; the loser's in trash.
    Other,
}

pub fn role(inner: &str) -> Role {
    let p = strip_modules(inner);
    if p.starts_with("objects/") {
        Role::Object
    } else if p.starts_with(&format!("refs/{CONFLICT_REFS}/")) {
        Role::ConflictRef
    } else if p.starts_with("refs/") {
        Role::Ref
    } else if p == "packed-refs" {
        Role::PackedRefs
    } else if p.starts_with("logs/") {
        Role::Reflog
    } else if p == "shallow" {
        Role::Shallow
    } else {
        Role::Other
    }
}

/// Where the losing value of loose ref `inner` (a path inside `.git`, such as
/// `refs/heads/main`) written by `device` is kept:
/// `refs/wormdrive/conflicts/<device>/heads/main` (docs/internals/git.md, "Conflicts"). `None`
/// for anything that isn't a ref, for our own conflict refs, and for remote-tracking ones.
pub fn conflict_ref(inner: &str, device: &str) -> Option<String> {
    let p = strip_modules(inner);
    let prefix = &inner[..inner.len() - p.len()];
    let rest = p.strip_prefix("refs/")?;
    // (What a remote had is one `git fetch` away.)
    if rest.starts_with(&format!("{CONFLICT_REFS}/")) || rest.starts_with("remotes/") {
        return None;
    }
    let dev: String =
        device.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' }).collect();
    let dev = if dev.is_empty() { "device".to_string() } else { dev };
    Some(format!("{prefix}refs/{CONFLICT_REFS}/{dev}/{rest}"))
}

/// The name to keep a losing value under: `cref` (from [`conflict_ref`]), or with
/// `-<tag>` after the part that's taken by a value kept earlier and not merged yet.
/// That can be a directory's: `heads/feature` is in the way of `heads/feature/x`.
/// `taken(path, last)`: is something at `path` that a directory (or if `last`, this
/// value) can't go to?
pub fn free_conflict_ref(cref: &str, tag: &str, taken: impl Fn(&str, bool) -> bool) -> String {
    let start = cref.find(CONFLICT_REFS).map_or(0, |i| i + CONFLICT_REFS.len() + 1);
    let (mut out, rest) = (cref[..start].to_string(), &cref[start..]);
    let n = rest.split('/').count();
    for (i, name) in rest.split('/').enumerate() {
        if i > 0 {
            out.push('/');
        }
        out.push_str(name);
        // Not the device's directory: only we write there.
        if i > 0 && taken(&out, i + 1 == n) {
            out.push_str(&format!("-{tag}"));
        }
    }
    out
}

/// A git command on a repository: only that one, whatever this process's environment
/// says, and never over the network (a partial clone would fetch what's missing).
fn git(git_dir: &Path) -> Command {
    let mut c = Command::new("git");
    for (k, _) in std::env::vars_os().filter(|(k, _)| k.as_encoded_bytes().starts_with(b"GIT_")) {
        c.env_remove(k);
    }
    c.arg("--git-dir").arg(git_dir);
    // The repository's config is synced: nothing in it gets to run here.
    c.args(["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null"]);
    c.env("GIT_NO_LAZY_FETCH", "1").env("GIT_TERMINAL_PROMPT", "0").env("GIT_OPTIONAL_LOCKS", "0");
    c.stdin(Stdio::null()).stderr(Stdio::null());
    c
}

/// Worktrees of this git directory whose working tree isn't where it says
/// (`worktrees/<name>/gitdir` holds an absolute path, valid on one machine only).
pub fn misplaced_worktrees(git_dir: &Path) -> Vec<String> {
    let Ok(rd) = fs::read_dir(git_dir.join("worktrees")) else { return Vec::new() };
    let mut out = Vec::new();
    for e in rd.flatten() {
        let Ok(s) = fs::read_to_string(e.path().join("gitdir")) else { continue };
        let p = Path::new(s.trim());
        if !p.exists() {
            out.push(s.trim().to_string());
        }
    }
    out
}

/// What about this git directory won't work right on other devices, if anything: to tell the
/// user, once.
pub fn unportable(git_dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let bad = misplaced_worktrees(git_dir);
    if !bad.is_empty() {
        out.push(format!(
            "has worktrees at {}, which don't exist here. Worktrees only work when the folder is at the same path on \
             every device",
            bad.join(", ")
        ));
    }
    let alternates = fs::read_to_string(git_dir.join("objects/info/alternates")).unwrap_or_default();
    let from: Vec<&str> = alternates.lines().filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
    if !from.is_empty() {
        out.push(format!(
            "borrows objects from {} (`git clone --shared` or `--reference`). Other devices can't read it without \
             them: `git repack -a -d`, then delete .git/objects/info/alternates",
            from.join(", ")
        ));
    }
    if git_dir.join("reftable").is_dir() {
        out.push(
            "keeps its refs in the reftable format, which wormdrive can't merge: if two devices commit at the same \
             time, one side's branches are lost. `git refs migrate --ref-format=files` changes that"
                .into(),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_keeps_local_filesystem_settings() {
        let remote = b"[core]\n\tbare = false\n\tignorecase = true\n\tprecomposeunicode = true\n\tfilemode = true\n[remote \"o\"]\n\turl = x\n";
        let local = b"[core]\n\tfilemode = false\n\tbare = true\n";
        let got = String::from_utf8(localize_config(remote, Some(local), false).unwrap()).unwrap();
        assert_eq!(got, "[core]\n\tfilemode = false\n\tbare = false\n[remote \"o\"]\n\turl = x\n");
        assert_eq!(localize_config(got.as_bytes(), Some(local), false), None);
        let new = localize_config(b"[user]\n\tname = x", None, true).unwrap();
        assert!(String::from_utf8(new).unwrap().contains("ignorecase = true"));
    }

    #[test]
    fn splits() {
        assert_eq!(split(".git/HEAD"), Some(("", "HEAD")));
        assert_eq!(split("a/b/.git/refs/heads/main"), Some(("a/b", "refs/heads/main")));
        assert_eq!(split("a/.git"), None);
        assert_eq!(split(".git"), None);
        assert_eq!(split("a/.gitignore"), None);
        assert_eq!(split("a/.git/"), None);
        assert_eq!(split("x.git/HEAD"), None);
        assert_eq!(git_dir(""), ".git");
        assert_eq!(git_dir("a/b"), "a/b/.git");
    }

    #[test]
    fn names_posing_as_git_dir() {
        for n in [".GIT", ".Git", "GIT~1", "git~1", ".g\u{200c}it", "\u{feff}.git", ".GI\u{206f}T"] {
            assert!(poses_as_git_dir(n), "{n:?}");
        }
        for n in [".git", "git", ".gitignore", ".gitmodules", "git~2", "x.git", ".gït"] {
            assert!(!poses_as_git_dir(n), "{n:?}");
        }
    }

    #[test]
    fn parts_of_a_checkout() {
        for (inner, want) in [
            ("HEAD", Some(("", "HEAD"))),
            ("index", Some(("", "index"))),
            ("MERGE_MSG", Some(("", "MERGE_MSG"))),
            ("CHERRY_PICK_HEAD", Some(("", "CHERRY_PICK_HEAD"))),
            ("BISECT_LOG", Some(("", "BISECT_LOG"))),
            ("rebase-merge", Some(("", "rebase-merge"))),
            ("rebase-merge/done", Some(("", "rebase-merge/done"))),
            ("refs/heads/a/b", Some(("", "refs/heads/a/b"))),
            ("packed-refs", Some(("", "packed-refs"))),
            ("modules/lib/sub/HEAD", Some(("modules/lib/sub/", "HEAD"))),
            ("modules/lib/sub/MERGE_MSG", Some(("modules/lib/sub/", "MERGE_MSG"))),
            ("modules/lib/rebase-merge/done", Some(("modules/lib/", "rebase-merge/done"))),
            ("worktrees/wt/index", Some(("worktrees/wt/", "index"))),
            ("modules/lib/worktrees/wt/HEAD", Some(("modules/lib/worktrees/wt/", "HEAD"))),
            ("FETCH_HEAD", None),
            ("COMMIT_EDITMSG", None),
            ("config", None),
            ("refs/tags/v1", None),
            ("refs/remotes/origin/HEAD", None),
            ("logs/HEAD", None),
            ("logs/refs/heads/main", None),
            ("objects/ab/cd", None),
            ("worktrees/wt", None),
        ] {
            assert_eq!(checkout_state(inner), want, "{inner}");
        }
        for (inner, want) in [
            ("index", true),
            ("modules/lib/index", true),
            ("worktrees/wt/index", true),
            ("rebase-merge/index", false),
            ("logs/index", false),
        ] {
            assert_eq!(is_index(inner), want, "{inner}");
        }
    }

    /// At no point does git see something that names what isn't there yet.
    #[test]
    fn files_are_written_after_what_they_name() {
        let order = [
            "objects/ab/cdef",
            "objects/pack/pack-1.pack",
            "objects/pack/pack-1.rev",
            "objects/pack/pack-1.idx",
            "shallow",
            "packed-refs",
            "refs/heads/main",
            "HEAD",
            "index",
        ];
        for prefix in ["", "modules/lib/"] {
            let ranks = order.map(|p| apply_rank(&format!("{prefix}{p}"), FileKind::File));
            assert!(ranks.is_sorted_by(|a, b| a < b), "{ranks:?}");
        }
    }

    #[test]
    fn shallow_files_are_merged() {
        let (a, b, c) = ("a".repeat(40), "b".repeat(40), "c".repeat(40));
        let got = merge_shallow(format!("{c}\n{a}\n").as_bytes(), format!("{b}\n{a}\nnot a commit\n").as_bytes());
        assert_eq!(String::from_utf8(got).unwrap(), format!("{a}\n{b}\n{c}\n"));
        assert_eq!(role("shallow"), Role::Shallow);
        assert_eq!(role("modules/lib/shallow"), Role::Shallow);
    }

    #[test]
    fn damaged_objects() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        git(d, &["init", "-q", "-b", "main"]);
        fs::write(d.join("f"), "content\n".repeat(100)).unwrap();
        fs::write(d.join("g"), "other").unwrap();
        git(d, &["add", "."]);
        git(d, &["commit", "-qm", "one"]);
        let gd = d.join(".git");
        let object = |what: &str| {
            let out = Command::new("git").current_dir(d).args(["rev-parse", what]).output().unwrap();
            let oid = String::from_utf8(out.stdout).unwrap().trim().to_string();
            format!("objects/{}/{}", &oid[..2], &oid[2..])
        };
        let bad = d.join("bad");
        let says = |inner: &str, data: &[u8]| {
            fs::write(&bad, data).unwrap();
            is_damaged(&gd, inner, &bad)
        };
        for what in ["HEAD", "HEAD^{tree}", "HEAD:f"] {
            let inner = object(what);
            let good = fs::read(gd.join(&inner)).unwrap();
            assert!(!says(&inner, &good), "{what}");
            assert!(says(&inner, b""), "{what}: empty");
            assert!(says(&inner, &vec![0; good.len()]), "{what}: zeros");
            assert!(says(&inner, &good[..good.len() / 2]), "{what}: cut short");
            // Sound, but another object.
            assert!(says(&inner, &fs::read(gd.join(object("HEAD:g"))).unwrap()), "{what}: another");
        }
        git(d, &["repack", "-adq"]);
        for f in fs::read_dir(gd.join("objects/pack")).unwrap().flatten() {
            let inner = format!("objects/pack/{}", f.file_name().to_str().unwrap());
            let good = fs::read(f.path()).unwrap();
            assert!(!says(&inner, &good), "{inner}");
            assert!(says(&inner, &vec![0; good.len()]), "{inner}: zeros");
            if inner.ends_with(".pack") {
                let mut flipped = good.clone();
                flipped[good.len() / 2] ^= 0x55;
                assert!(says(&inner, &flipped), "{inner}: a changed byte");
            }
        }
    }

    /// The config is synced: what it says to run doesn't run here.
    #[test]
    fn commands_in_the_config_dont_run() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        git(d, &["init", "-q", "-b", "main"]);
        fs::write(d.join("f"), "x").unwrap();
        git(d, &["add", "f"]);
        let (script, ran) = (d.join("run"), d.join("ran"));
        fs::write(&script, format!("#!/bin/sh\ntouch '{}'\n", ran.display())).unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        git(d, &["config", "core.fsmonitor", script.to_str().unwrap()]);
        let status = |mut c: Command| c.arg("--work-tree").arg(d).arg("status").output().unwrap().status.success();
        let mut plain = Command::new("git");
        plain.arg("--git-dir").arg(d.join(".git"));
        assert!(status(plain) && ran.exists(), "git runs it");
        fs::remove_file(&ran).unwrap();
        assert!(status(super::git(&d.join(".git"))));
        assert!(!ran.exists());
    }

    #[test]
    fn stale_commit_graph() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        git(d, &["init", "-q", "-b", "main"]);
        git(d, &["commit", "-q", "--allow-empty", "-m", "one"]);
        git(d, &["checkout", "-qb", "b"]);
        git(d, &["commit", "-q", "--allow-empty", "-m", "two"]);
        let gd = d.join(".git");
        for split in [&["--reachable"][..], &["--reachable", "--split"]] {
            let _ = fs::remove_file(gd.join("objects/info/commit-graph"));
            git(d, &[&["commit-graph", "write"], split].concat());
            assert!(stale_commit_graphs(&gd).is_empty());
            let oid = fs::read_to_string(gd.join("refs/heads/b")).unwrap();
            let obj = gd.join("objects").join(&oid[..2]).join(oid[2..].trim());
            fs::rename(&obj, d.join("aside")).unwrap();
            assert_eq!(stale_commit_graphs(&gd).len(), 1, "{split:?}");
            fs::rename(d.join("aside"), &obj).unwrap();
        }
    }

    /// Incoming refs and reflogs whose objects are staged, here, or nowhere.
    #[test]
    fn connectivity() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        std::fs::create_dir(&a).unwrap();
        git(&a, &["init", "-q", "-b", "main"]);
        std::fs::write(a.join("f"), "one").unwrap();
        git(&a, &["add", "f"]);
        git(&a, &["commit", "-qm", "one"]);
        git(tmp.path(), &["clone", "-q", "a", "b"]);
        std::fs::write(a.join("f"), "two").unwrap();
        git(&a, &["commit", "-qam", "two"]);
        let (ga, gb) = (a.join(".git"), b.join(".git"));
        let mut objects = Vec::new();
        for d in std::fs::read_dir(ga.join("objects")).unwrap().flatten() {
            let d = d.file_name().into_string().unwrap();
            for f in std::fs::read_dir(ga.join("objects").join(&d)).unwrap().flatten() {
                let inner = format!("objects/{d}/{}", f.file_name().to_str().unwrap());
                if d.len() == 2 && !gb.join(&inner).exists() {
                    objects.push((inner, f.path()));
                }
            }
        }
        assert_eq!(objects.len(), 3, "a commit, a tree, a blob");
        for name in ["refs/heads/main", "logs/HEAD", "index"] {
            let at = ga.join(name);
            let mut files: Vec<(&str, &Path)> = vec![(name, &at)];
            assert!(!connected(&gb, &files), "{name}: nothing it names is here");
            files.extend(objects.iter().map(|(i, p)| (i.as_str(), p.as_path())));
            assert!(connected(&gb, &files), "{name}: all staged");
            assert!(connected(&ga, &files[..1]), "{name}: all here");
        }
        // Each one of the three is needed.
        let at = ga.join("refs/heads/main");
        for skip in 0..3 {
            let mut files: Vec<(&str, &Path)> = vec![("refs/heads/main", &at)];
            files.extend(
                objects.iter().enumerate().filter(|(i, _)| *i != skip).map(|(_, (i, p))| (i.as_str(), p.as_path())),
            );
            assert!(!connected(&gb, &files), "without {}", objects[skip].0);
        }
    }

    #[test]
    fn order() {
        let f = FileKind::File;
        let t = FileKind::Tombstone;
        let mut paths = vec![
            ("index", f),
            ("HEAD", f),
            ("refs/heads/main", f),
            ("objects/pack/pack-1.idx", f),
            ("objects/pack/pack-1.pack", f),
            ("objects/ab/cdef", f),
            ("logs/HEAD", f),
            ("config", f),
            ("ORIG_HEAD", f),
            ("packed-refs", f),
            ("objects/pack/pack-0.pack", t),
            ("objects/pack/pack-0.idx", t),
            ("objects/12/3456", t),
            ("refs/heads/old", t),
            ("objects/info/commit-graph", f),
            ("modules/sub/objects/aa/bb", f),
            ("modules/sub/refs/heads/main", f),
            ("objects/ab", FileKind::Dir),
            ("objects/pack/multi-pack-index", f),
            ("objects/pack/multi-pack-index-1.bitmap", t),
        ];
        paths.sort_by_key(|(p, k)| apply_rank(p, *k));
        let order: Vec<&str> = paths.iter().map(|(p, _)| *p).collect();
        let pos = |p: &str| order.iter().position(|x| *x == p).unwrap();
        assert_eq!(order[0], "objects/ab");
        assert!(pos("objects/ab/cdef") < pos("refs/heads/main"));
        assert!(pos("modules/sub/objects/aa/bb") < pos("modules/sub/refs/heads/main"));
        assert!(pos("objects/pack/pack-1.pack") < pos("objects/pack/pack-1.idx"));
        assert!(pos("objects/pack/pack-1.idx") < pos("objects/info/commit-graph"));
        assert!(pos("objects/info/commit-graph") < pos("packed-refs"));
        assert!(pos("packed-refs") < pos("refs/heads/main"));
        assert!(pos("refs/heads/main") < pos("logs/HEAD"));
        assert!(pos("logs/HEAD") < pos("config"));
        assert!(pos("config") < pos("HEAD"));
        assert!(pos("ORIG_HEAD") < pos("index"));
        assert!(pos("index") < pos("refs/heads/old"));
        assert!(pos("refs/heads/old") < pos("objects/12/3456"));
        assert!(pos("objects/pack/pack-0.idx") < pos("objects/pack/pack-0.pack"));
        assert_eq!(*order.last().unwrap(), "objects/pack/pack-0.pack");
        // A multi-pack-index after the packs it names, gone before them.
        assert!(pos("objects/pack/pack-1.idx") < pos("objects/pack/multi-pack-index"));
        assert!(pos("objects/pack/multi-pack-index") < pos("packed-refs"));
        assert!(pos("objects/pack/multi-pack-index-1.bitmap") < pos("objects/12/3456"));
        assert!(pos("objects/pack/multi-pack-index-1.bitmap") < pos("objects/pack/pack-0.idx"));
    }

    #[test]
    fn roles_and_conflict_refs() {
        assert_eq!(role("objects/ab/cd"), Role::Object);
        let oid = "cdef".repeat(9) + "01";
        assert_eq!(loose_object(&format!("objects/ab/{oid}")), Some(("", format!("ab{oid}"))));
        assert_eq!(loose_object(&format!("modules/s/objects/ab/{oid}")), Some(("modules/s/", format!("ab{oid}"))));
        assert_eq!(loose_object("objects/pack/pack-1.idx"), None);
        assert_eq!(loose_object("objects/ab/cd"), None);
        assert_eq!(role("refs/heads/main"), Role::Ref);
        assert_eq!(role("refs/wormdrive/conflicts/laptop/heads/main"), Role::ConflictRef);
        assert_eq!(role("packed-refs"), Role::PackedRefs);
        assert_eq!(role("logs/refs/heads/main"), Role::Reflog);
        assert_eq!(role("HEAD"), Role::Other);
        assert_eq!(role("modules/sub/refs/heads/x"), Role::Ref);
        assert_eq!(
            conflict_ref("refs/heads/main", "my laptop").as_deref(),
            Some("refs/wormdrive/conflicts/my-laptop/heads/main")
        );
        assert_eq!(
            conflict_ref("modules/sub/refs/tags/v1", "desk").as_deref(),
            Some("modules/sub/refs/wormdrive/conflicts/desk/tags/v1")
        );
        assert_eq!(conflict_ref("refs/wormdrive/conflicts/a/heads/main", "b"), None);
        let free = |c: &str, used: &'static str| free_conflict_ref(c, "1a", move |p, _| p == used);
        let c = "modules/s/refs/wormdrive/conflicts/a/heads/f/x";
        assert_eq!(free(c, ""), c);
        assert_eq!(free(c, c), format!("{c}-1a"));
        let dir = "modules/s/refs/wormdrive/conflicts/a/heads/f";
        assert_eq!(free(c, dir), format!("{dir}-1a/x"));
        assert_eq!(conflict_ref("HEAD", "b"), None);
    }

    #[test]
    fn reflog_union() {
        let a = b"0 1 A <a@x> 100 +0000\tcommit: one\n0 2 A <a@x> 300 +0000\tcommit: three\n";
        let b = b"0 1 A <a@x> 100 +0000\tcommit: one\n0 3 B <b@x> 200 -0500\tcommit: two\n";
        let m = merge_reflogs(a, b);
        assert_eq!(merge_reflogs(b, a), m);
        let s = String::from_utf8(m).unwrap();
        let msgs: Vec<&str> = s.lines().map(|l| l.split('\t').nth(1).unwrap()).collect();
        assert_eq!(msgs, ["commit: one", "commit: two", "commit: three"]);
    }

    #[test]
    fn reflog_entries_for_missing_objects() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        if !git(d, &["init", "-q", "-b", "main"]) {
            return;
        }
        fs::write(d.join("f"), "x").unwrap();
        assert!(git(d, &["add", "f"]));
        assert!(git(d, &["commit", "-qm", "x"]));
        let gd = d.join(".git");
        let ours = fs::read(gd.join("logs/refs/heads/main")).unwrap();
        let z = "0".repeat(40);
        let gone = format!("{z} {} t <t@example.com> 1700000000 +0000\tcommit: gone\n", "ab".repeat(20));
        let mut merged = ours.clone();
        merged.extend_from_slice(gone.as_bytes());
        assert_eq!(drop_missing_reflog_entries(&gd, &merged, &ours), ours);
        // Entries that were ours stay even if their objects are gone.
        assert_eq!(drop_missing_reflog_entries(&gd, &merged, &merged), merged);
    }

    /// Looking for an object never fetches it.
    #[test]
    fn a_partial_clone_is_left_partial() {
        let t = tempfile::tempdir().unwrap();
        let (from, to) = (t.path().join("from"), t.path().join("to"));
        fs::create_dir(&from).unwrap();
        if !git(&from, &["init", "-q", "-b", "main"]) {
            return;
        }
        fs::write(from.join("f"), "x").unwrap();
        assert!(git(&from, &["add", "f"]) && git(&from, &["commit", "-qm", "x"]));
        assert!(git(&from, &["config", "uploadpack.allowFilter", "true"]));
        let url = format!("file://{}", from.display());
        assert!(git(t.path(), &["clone", "-q", "--no-checkout", "--filter=blob:none", &url, "to"]));
        let out = Command::new("git").current_dir(&from).args(["rev-parse", "HEAD:f"]).output().unwrap();
        let blob = String::from_utf8(out.stdout).unwrap().trim().to_string();
        // git before 2.45 gives up instead of saying it's missing.
        let missing = missing_objects(&to.join(".git"), std::slice::from_ref(&blob));
        assert!(missing.is_none_or(|m| m.contains(&blob)));
    }

    #[test]
    fn stale_multi_pack_index() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        if !git(d, &["init", "-q", "-b", "main"]) {
            return;
        }
        for i in 0..3 {
            fs::write(d.join("f"), format!("{i}")).unwrap();
            assert!(git(d, &["add", "f"]));
            assert!(git(d, &["commit", "-qm", "x"]));
            assert!(git(d, &["repack", "-q"]));
        }
        assert!(git(d, &["multi-pack-index", "write"]));
        assert!(git(d, &["commit-graph", "write", "--reachable", "--split"]));
        let gd = d.join(".git");
        assert!(gd.join("objects/pack/multi-pack-index").exists());
        assert_eq!(stale_caches(&gd), Vec::<PathBuf>::new());
        // A pack the index names goes away.
        let idx = fs::read_dir(gd.join("objects/pack"))
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().is_some_and(|e| e == "idx"))
            .unwrap();
        fs::remove_file(idx.with_extension("pack")).unwrap();
        fs::remove_file(&idx).unwrap();
        assert_eq!(stale_caches(&gd), vec![gd.join("objects/pack/multi-pack-index")]);
        let chain = gd.join("objects/info/commit-graphs/commit-graph-chain");
        if chain.exists() {
            let g = fs::read_dir(gd.join("objects/info/commit-graphs"))
                .unwrap()
                .flatten()
                .find(|e| e.file_name().to_string_lossy().ends_with(".graph"))
                .unwrap();
            fs::remove_file(g.path()).unwrap();
            assert!(stale_caches(&gd).contains(&chain));
        }
    }

    #[test]
    fn packed() {
        let p = b"# pack-refs with: peeled fully-peeled sorted \n\
            1111111111111111111111111111111111111111 refs/heads/main\n\
            2222222222222222222222222222222222222222 refs/tags/v1\n\
            ^3333333333333333333333333333333333333333\n";
        let m = packed_refs(p);
        for bad in
            ["../x", "refs/heads/../../x", "refs/heads/.x", "refs//x", "refs/x.lock", "refs/a b", "/etc/x", "refs/x/"]
        {
            let line = format!("{} {bad}\n", "ab".repeat(20));
            assert!(packed_refs(line.as_bytes()).is_empty(), "{bad}");
        }
        assert_eq!(m.len(), 2);
        assert_eq!(m["refs/tags/v1"], "2222222222222222222222222222222222222222");
    }

    fn git(dir: &Path, args: &[&str]) -> bool {
        Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            // No detached auto-gc holding locks the next command wants.
            .env("GIT_CONFIG_COUNT", "2")
            .env("GIT_CONFIG_KEY_0", "gc.auto")
            .env("GIT_CONFIG_VALUE_0", "0")
            .env("GIT_CONFIG_KEY_1", "maintenance.auto")
            .env("GIT_CONFIG_VALUE_1", "false")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@t")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@t")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    /// The digest ignores what `git status` refreshes, and sees what `git add` changes.
    #[test]
    fn index_digest_ignores_stat_data() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        if !git(d, &["init", "-q", "-b", "main"]) {
            eprintln!("git not available; skipping");
            return;
        }
        for version in ["2", "3", "4"] {
            fs::write(d.join("a.txt"), "one").unwrap();
            fs::create_dir_all(d.join("dir/sub")).unwrap();
            fs::write(d.join("dir/sub/b.txt"), "two").unwrap();
            fs::write(d.join("dir/c.txt"), "three").unwrap();
            assert!(git(d, &["add", "-A"]));
            assert!(git(d, &["update-index", "--index-version", version]));
            let gd = d.join(".git");
            let len = oid_len(&gd);
            let before = fs::read(gd.join("index")).unwrap();
            let d1 = index_digest(&before, len).expect("parses");
            // Touch every file: new stat data, same content. `git status` refreshes.
            // (A minute apart: git may compare whole seconds.)
            let then = std::time::SystemTime::now() - std::time::Duration::from_secs(60);
            for f in ["a.txt", "dir/sub/b.txt", "dir/c.txt"] {
                fs::File::options().write(true).open(d.join(f)).unwrap().set_modified(then).unwrap();
            }
            assert!(git(d, &["status", "--porcelain"]));
            let after = fs::read(gd.join("index")).unwrap();
            assert_ne!(before, after, "v{version}: status should have rewritten the index");
            assert_eq!(index_digest(&after, len), Some(d1), "v{version}");
            // A real change.
            fs::write(d.join("dir/c.txt"), format!("changed {version}")).unwrap();
            assert!(git(d, &["add", "dir/c.txt"]));
            let changed = fs::read(gd.join("index")).unwrap();
            assert_ne!(index_digest(&changed, len), Some(d1), "v{version}");
            assert!(git(d, &["commit", "-qm", version]));
        }
        assert_eq!(index_digest(b"DIRC\0\0\0\x09", 20), None);
    }

    /// With a split index, `git rm --cached` can change only the extension.
    #[test]
    fn a_split_index_has_no_digest() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        if !git(d, &["init", "-q", "-b", "main"]) {
            return;
        }
        for f in ["a", "b", "c"] {
            fs::write(d.join(f), f).unwrap();
        }
        assert!(git(d, &["add", "-A"]));
        let digest = || index_digest(&fs::read(d.join(".git/index")).unwrap(), 20);
        assert!(digest().is_some());
        assert!(git(d, &["update-index", "--split-index"]));
        assert_eq!(digest(), None);
    }

    /// Two first stashes: git finds each under its number after the merge.
    #[test]
    fn stashes_of_two_sides() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        if !git(d, &["init", "-q", "-b", "main"]) {
            return;
        }
        fs::write(d.join("f"), "0").unwrap();
        assert!(git(d, &["add", "-A"]) && git(d, &["commit", "-qm", "0"]));
        let log = d.join(".git/logs/refs/stash");
        let mut sides = Vec::new();
        for (text, at) in [("one", 1_700_000_000i64), ("two", 1_700_000_100)] {
            let _ = fs::remove_file(&log);
            git(d, &["update-ref", "-d", "refs/stash"]);
            fs::write(d.join("f"), text).unwrap();
            assert!(git(d, &["stash", "push", "-q", "-m", text]));
            // At another time each.
            let line = fs::read_to_string(&log).unwrap();
            let (head, msg) = line.split_once('\t').unwrap();
            let mut w: Vec<&str> = head.split(' ').collect();
            let (n, at) = (w.len(), at.to_string());
            w[n - 2] = &at;
            sides.push(format!("{}\t{msg}", w.join(" ")));
        }
        let merge = |a: &str, b: &str| relink_stash_log(&merge_reflogs(a.as_bytes(), b.as_bytes()));
        let merged = merge(&sides[0], &sides[1]);
        assert_eq!(merge(&sides[1], &sides[0]), merged);
        // The one side's old log with the merged one: nothing twice.
        assert_eq!(merge(&sides[1], std::str::from_utf8(&merged).unwrap()), merged);
        fs::write(&log, &merged).unwrap();
        let shows = |n: &str| {
            let out =
                Command::new("git").arg("-C").arg(d).args(["show", &format!("stash@{{{n}}}:f")]).output().unwrap();
            String::from_utf8(out.stdout).unwrap()
        };
        assert_eq!((shows("0").as_str(), shows("1").as_str()), ("two", "one"));
    }

    #[test]
    fn what_other_devices_cant_use() {
        let t = tempfile::tempdir().unwrap();
        let gd = t.path();
        fs::create_dir_all(gd.join("objects/info")).unwrap();
        assert!(unportable(gd).is_empty());
        fs::write(gd.join("objects/info/alternates"), "/elsewhere/.git/objects\n").unwrap();
        fs::create_dir_all(gd.join("worktrees/wt")).unwrap();
        fs::write(gd.join("worktrees/wt/gitdir"), "/nowhere/wt/.git\n").unwrap();
        fs::create_dir(gd.join("reftable")).unwrap();
        let all = unportable(gd);
        assert_eq!(all.len(), 3);
        assert!(all[0].contains("/nowhere") && all[1].contains("/elsewhere") && all[2].contains("reftable"));
    }

    #[test]
    fn locks_and_ancestry() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        if !git(d, &["init", "-q", "-b", "main"]) {
            return;
        }
        let gd = d.join(".git");
        assert_eq!(find_lock(&gd), None);
        fs::create_dir_all(gd.join("refs/heads/feature")).unwrap();
        fs::write(gd.join("refs/heads/feature/x.lock"), "").unwrap();
        assert_eq!(find_lock(&gd), Some(gd.join("refs/heads/feature/x.lock")));
        fs::remove_file(gd.join("refs/heads/feature/x.lock")).unwrap();
        fs::write(gd.join("objects/pack/multi-pack-index.lock"), "").unwrap();
        assert!(find_lock(&gd).is_some());
        fs::remove_file(gd.join("objects/pack/multi-pack-index.lock")).unwrap();
        // Loose objects aren't walked; a stray `.lock` there isn't git's.
        fs::create_dir_all(gd.join("objects/ab")).unwrap();
        fs::write(gd.join("objects/ab/x.lock"), "").unwrap();
        assert_eq!(find_lock(&gd), None);

        let lock = IndexLock::take(&gd).unwrap().unwrap();
        assert!(IndexLock::take(&gd).unwrap().is_none());
        assert_eq!(find_lock(&gd), Some(gd.join("index.lock")));
        assert!(is_our_lock(lock.path()));
        drop(lock);
        assert_eq!(find_lock(&gd), None);

        fs::write(d.join("f"), "1").unwrap();
        assert!(git(d, &["add", "f"]));
        assert!(git(d, &["commit", "-qm", "1"]));
        let one = effective_ref(&gd, "refs/heads/main").unwrap();
        fs::write(d.join("f"), "2").unwrap();
        assert!(git(d, &["commit", "-qam", "2"]));
        let two = effective_ref(&gd, "refs/heads/main").unwrap();
        assert!(is_ancestor(&gd, &one, &two));
        assert!(!is_ancestor(&gd, &two, &one));
        assert!(git(d, &["pack-refs", "--all"]));
        assert!(!gd.join("refs/heads/main").exists());
        assert_eq!(effective_ref(&gd, "refs/heads/main").as_deref(), Some(two.as_str()));
    }
}
