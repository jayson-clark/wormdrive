//! Git-aware handling of `.git` directories (docs/07-git.md).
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
//!   and [`merge_reflogs`], for conflicts (docs/07, "Conflicts").

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use wormdrive_core::FileKind;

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
    const TOP: &[&str] =
        &["objects", "refs", "logs", "HEAD", "index", "packed-refs", "config", "info", "hooks", "modules"];
    while let Some(rest) = inner.strip_prefix("modules/") {
        // The submodule's name may contain slashes: its git directory starts at the
        // first component that looks like one.
        let mut found = None;
        let mut i = 0;
        while let Some(j) = rest[i..].find('/') {
            let next = &rest[i + j + 1..];
            let first = next.split('/').next().unwrap_or("");
            if TOP.contains(&first) || first.ends_with("_HEAD") {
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

/// Sort key for writing a batch of `.git` changes (docs/07, "Applying changes"):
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
    } else {
        Role::Other
    }
}

/// Where the losing value of loose ref `inner` (a path inside `.git`, such as
/// `refs/heads/main`) written by `device` is kept:
/// `refs/wormdrive/conflicts/<device>/heads/main` (docs/07, "Conflicts"). `None`
/// for anything that isn't a ref, and for our own conflict refs.
pub fn conflict_ref(inner: &str, device: &str) -> Option<String> {
    let p = strip_modules(inner);
    let prefix = &inner[..inner.len() - p.len()];
    let rest = p.strip_prefix("refs/")?;
    if rest.starts_with(&format!("{CONFLICT_REFS}/")) {
        return None;
    }
    let dev: String =
        device.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' }).collect();
    let dev = if dev.is_empty() { "device".to_string() } else { dev };
    Some(format!("{prefix}refs/{CONFLICT_REFS}/{dev}/{rest}"))
}

/// Is git in the middle of something in this git directory? Returns the first lock
/// file found. Looks everywhere git takes locks (`index.lock`, `HEAD.lock`,
/// `packed-refs.lock`, `refs/**/*.lock`, `config.lock`, commit-graph and
/// multi-pack-index locks, the same in submodules), without walking the object
/// directories.
pub fn find_lock(git_dir: &Path) -> Option<PathBuf> {
    fn walk(dir: &Path, depth: usize) -> Option<PathBuf> {
        // A git directory (the repository's, a submodule's, a worktree's).
        let git_like = dir.join("HEAD").is_file();
        for e in fs::read_dir(dir).ok()?.flatten() {
            let name = e.file_name();
            let name = name.to_string_lossy();
            if !e.file_type().is_ok_and(|t| t.is_dir()) {
                if name.ends_with(".lock") {
                    return Some(e.path());
                }
                continue;
            }
            if git_like && name == "lfs" || depth > 32 {
                continue;
            }
            if git_like && name == "objects" {
                // No locks among loose objects; only in info/ and pack/.
                for sub in ["info", "info/commit-graphs", "pack"] {
                    let found = fs::read_dir(e.path().join(sub)).ok().and_then(|rd| {
                        rd.flatten().find(|f| f.file_name().to_string_lossy().ends_with(".lock")).map(|f| f.path())
                    });
                    if found.is_some() {
                        return found;
                    }
                }
                continue;
            }
            if let Some(l) = walk(&e.path(), depth + 1) {
                return Some(l);
            }
        }
        None
    }
    walk(git_dir, 0)
}

/// Is this lock file one wormdrive left behind (a crash while applying)?
pub fn is_our_lock(path: &Path) -> bool {
    fs::read(path).is_ok_and(|b| b == LOCK_MARKER)
}

/// Holds `<git dir>/index.lock`, git's own mutual exclusion: while it's held, git
/// commands that would write the index (or most others) fail fast with "another
/// git process seems to be running". Released on drop.
pub struct IndexLock {
    path: PathBuf,
}

impl IndexLock {
    /// Take the lock. `Ok(None)` if someone else holds it.
    pub fn take(git_dir: &Path) -> io::Result<Option<IndexLock>> {
        let path = git_dir.join("index.lock");
        match fs::OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut f) => {
                use std::io::Write;
                f.write_all(LOCK_MARKER)?;
                Ok(Some(IndexLock { path }))
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for IndexLock {
    fn drop(&mut self) {
        if is_our_lock(&self.path) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Length of an object id in this git directory: 20 (SHA-1) or 32 (SHA-256).
pub fn oid_len(git_dir: &Path) -> usize {
    let config = fs::read_to_string(git_dir.join("config")).unwrap_or_default();
    let sha256 = config.lines().any(|l| {
        let l = l.trim().to_ascii_lowercase().replace(' ', "");
        l == "objectformat=sha256"
    });
    if sha256 { 32 } else { 20 }
}

/// A digest of what a `.git/index` says, leaving out what changes when the same
/// index is refreshed on another machine: each entry's stat data (times, device,
/// inode, uid, gid, size), and the extensions (cache tree, untracked cache,
/// fsmonitor, offsets), which git rebuilds. Two indexes with the same digest stage
/// the same content at the same paths. `None` if it doesn't parse.
pub fn index_digest(data: &[u8], oid_len: usize) -> Option<[u8; 32]> {
    let be32 = |b: &[u8], at: usize| -> Option<u32> { Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?)) };
    if data.get(..4)? != b"DIRC" {
        return None;
    }
    let version = be32(data, 4)?;
    if !(2..=4).contains(&version) {
        return None;
    }
    let n = be32(data, 8)? as usize;
    let mut h = blake3::Hasher::new_derive_key("wormdrive 2026-12-02 git index digest v1");
    h.update(&version.to_be_bytes());
    h.update(&(n as u64).to_le_bytes());
    let mut at = 12usize;
    let mut prev: Vec<u8> = Vec::new();
    for _ in 0..n {
        let start = at;
        let mode = be32(data, at + 24)?;
        let oid = data.get(at + 40..at + 40 + oid_len)?;
        at += 40 + oid_len;
        let flags = u16::from_be_bytes(data.get(at..at + 2)?.try_into().ok()?);
        at += 2;
        let mut ext_flags = 0u16;
        if flags & 0x4000 != 0 {
            if version < 3 {
                return None;
            }
            ext_flags = u16::from_be_bytes(data.get(at..at + 2)?.try_into().ok()?);
            at += 2;
        }
        let name = if version == 4 {
            // Prefix-compressed: strip N bytes off the previous name, append.
            let mut strip = 0usize;
            let mut b = *data.get(at)? as usize;
            at += 1;
            strip = (strip << 7) | (b & 0x7f);
            while b & 0x80 != 0 {
                b = *data.get(at)? as usize;
                at += 1;
                strip = ((strip + 1) << 7) | (b & 0x7f);
            }
            let end = at + data.get(at..)?.iter().position(|&c| c == 0)?;
            let keep = prev.len().checked_sub(strip)?;
            let mut name = prev[..keep].to_vec();
            name.extend_from_slice(&data[at..end]);
            at = end + 1;
            name
        } else {
            let end = at + data.get(at..)?.iter().position(|&c| c == 0)?;
            let name = data[at..end].to_vec();
            // Entries are padded with 1–8 NULs to a multiple of 8 bytes.
            let len = end - start;
            at = start + (len + 8) / 8 * 8;
            name
        };
        h.update(&mode.to_be_bytes());
        h.update(oid);
        // Stage and the assume-valid bit, not the name length; skip-worktree and
        // intent-to-add.
        h.update(&(flags & 0xb000).to_be_bytes());
        h.update(&(ext_flags & 0x6000).to_be_bytes());
        h.update(&(name.len() as u64).to_le_bytes());
        h.update(&name);
        prev = name;
    }
    if at > data.len() {
        return None;
    }
    Some(*h.finalize().as_bytes())
}

/// The refs in a `packed-refs` file: name → object id. Peeled lines (`^…`) and the
/// header are skipped.
pub fn packed_refs(data: &[u8]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in String::from_utf8_lossy(data).lines() {
        if line.starts_with('#') || line.starts_with('^') {
            continue;
        }
        if let Some((oid, name)) = line.split_once(' ')
            && is_hex(oid)
            && !name.is_empty()
        {
            out.insert(name.to_string(), oid.to_string());
        }
    }
    out
}

fn is_hex(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A ref's value as git sees it: the loose ref if there is one, else its entry in
/// `packed-refs`. Symbolic refs come back as `ref: <target>`.
pub fn effective_ref(git_dir: &Path, name: &str) -> Option<String> {
    if let Ok(s) = fs::read_to_string(git_dir.join(name)) {
        return Some(s.trim().to_string());
    }
    let packed = fs::read(git_dir.join("packed-refs")).ok()?;
    packed_refs(&packed).remove(name)
}

/// Does `git` say commit `old` is an ancestor of (or equal to) `new` here? False if
/// git can't tell (or isn't installed): the caller then keeps `old` to be safe.
pub fn is_ancestor(git_dir: &Path, old: &str, new: &str) -> bool {
    if old == new {
        return true;
    }
    if !is_hex(old) || !is_hex(new) {
        return false;
    }
    Command::new("git")
        .arg("--git-dir")
        .arg(git_dir)
        .args(["merge-base", "--is-ancestor", old, new])
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Both sides' reflog entries, in time order, each once (docs/07, "Conflicts":
/// reflogs merge by union). Deterministic: any device merging the same two logs
/// writes the same bytes.
pub fn merge_reflogs(a: &[u8], b: &[u8]) -> Vec<u8> {
    fn time(line: &str) -> i64 {
        // `<old> <new> <name> <<email>> <time> <tz>\t<message>`
        let head = line.split('\t').next().unwrap_or(line);
        let mut it = head.rsplit(' ');
        let _tz = it.next();
        it.next().and_then(|t| t.parse().ok()).unwrap_or(0)
    }
    let text_a = String::from_utf8_lossy(a);
    let text_b = String::from_utf8_lossy(b);
    let mut lines: Vec<&str> = text_a.lines().chain(text_b.lines()).filter(|l| !l.is_empty()).collect();
    lines.sort_by(|x, y| time(x).cmp(&time(y)).then(x.cmp(y)));
    lines.dedup();
    let mut out = Vec::new();
    for l in lines {
        out.extend_from_slice(l.as_bytes());
        out.push(b'\n');
    }
    out
}

/// `merged` without the reflog entries that name an object this repository
/// doesn't have, except those already in `ours` (left as they were). Unchanged if
/// git can't be run.
pub fn drop_missing_reflog_entries(git_dir: &Path, merged: &[u8], ours: &[u8]) -> Vec<u8> {
    let ours: std::collections::HashSet<&[u8]> = ours.split_inclusive(|&b| b == b'\n').collect();
    let lines: Vec<&[u8]> = merged.split_inclusive(|&b| b == b'\n').collect();
    let oids_of = |l: &[u8]| -> Vec<String> {
        let text = String::from_utf8_lossy(l);
        text.split(' ').take(2).filter(|o| is_hex(o) && !o.bytes().all(|b| b == b'0')).map(str::to_string).collect()
    };
    let mut wanted: Vec<String> = lines.iter().filter(|l| !ours.contains(*l)).flat_map(|l| oids_of(l)).collect();
    wanted.sort();
    wanted.dedup();
    if wanted.is_empty() {
        return merged.to_vec();
    }
    let Some(missing) = missing_objects(git_dir, &wanted) else { return merged.to_vec() };
    lines
        .into_iter()
        .filter(|l| ours.contains(l) || !oids_of(l).iter().any(|o| missing.contains(o)))
        .flat_map(|l| l.iter().copied())
        .collect()
}

/// Would the repository hold everything `files` refer to, once they're in it? Each is
/// a path inside `git_dir` and where its new content is now. What the refs, reflogs,
/// `*_HEAD`s and `index` among them name must be complete, given the objects among
/// them and the ones already there. It's the check `git receive-pack` makes before
/// it accepts a push. `false` if it can't be told.
pub fn connected(git_dir: &Path, files: &[(&str, &Path)]) -> bool {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("wormdrive-objects-{}-{n}", std::process::id()));
    if std::fs::create_dir(&dir).is_err() {
        return false;
    }
    let res = connected_in(git_dir, files, &dir);
    let _ = std::fs::remove_dir_all(&dir);
    res.unwrap_or(false)
}

fn connected_in(git_dir: &Path, files: &[(&str, &Path)], dir: &Path) -> std::io::Result<bool> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let git_dir = git_dir.canonicalize()?;
    // The new objects, with the repository's own behind them.
    std::fs::create_dir_all(dir.join("info"))?;
    let mut alternates = git_dir.join("objects").into_os_string().into_encoded_bytes();
    alternates.push(b'\n');
    std::fs::write(dir.join("info/alternates"), alternates)?;
    let mut tips: std::collections::BTreeSet<String> = Default::default();
    for (inner, at) in files {
        let at = at.canonicalize()?;
        if let Some(obj) = inner.strip_prefix("objects/") {
            if obj.starts_with("info/") || obj.starts_with("pack/multi-pack-index") {
                continue;
            }
            let to = dir.join(obj);
            std::fs::create_dir_all(to.parent().unwrap_or(dir))?;
            std::os::unix::fs::symlink(&at, &to)?;
        } else if *inner == "index" {
            let out = Command::new("git")
                .arg("--git-dir")
                .arg(&git_dir)
                .args(["ls-files", "-s"])
                .env("GIT_INDEX_FILE", &at)
                .stderr(Stdio::null())
                .output()?;
            if !out.status.success() {
                return Ok(false);
            }
            // `<mode> <oid> <stage>\t<path>`; a submodule's commit is in its own repo.
            for l in String::from_utf8_lossy(&out.stdout).lines().filter(|l| !l.starts_with("160000")) {
                tips.extend(l.split(' ').nth(1).map(str::to_string));
            }
        } else if matches!(role(inner), Role::Ref | Role::ConflictRef | Role::PackedRefs | Role::Reflog)
            || inner.ends_with("HEAD")
        {
            let data = std::fs::read(&at)?;
            let is_oid = |w: &&str| matches!(w.len(), 40 | 64) && w.bytes().all(|b| b.is_ascii_hexdigit());
            for l in String::from_utf8_lossy(&data).lines() {
                // Reflog lines start with two object ids, the others with one.
                let l = l.strip_prefix('^').unwrap_or(l);
                let named = l.split([' ', '\t']).take(2).take_while(is_oid);
                tips.extend(named.filter(|o| o.bytes().any(|b| b != b'0')).map(str::to_string));
            }
        }
    }
    let mut child = Command::new("git")
        .arg("--git-dir")
        .arg(&git_dir)
        .args(["rev-list", "--objects", "--quiet", "--stdin"])
        .env("GIT_OBJECT_DIRECTORY", dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let mut input: String = tips.iter().map(|t| format!("{t}\n")).collect();
    input.push_str("--not\n--all\n");
    // It stops reading at the first object that isn't there.
    let _ = child.stdin.take().map(|mut i| i.write_all(input.as_bytes()));
    Ok(child.wait()?.success())
}

/// Which of `oids` the repository doesn't have (`git cat-file --batch-check`).
pub fn missing_objects(git_dir: &Path, oids: &[String]) -> Option<std::collections::HashSet<String>> {
    use std::io::Write;
    let mut child = std::process::Command::new("git")
        .arg("--git-dir")
        .arg(git_dir)
        .args(["cat-file", "--batch-check=%(objectname)"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let mut input = String::new();
    for o in oids {
        input.push_str(o);
        input.push('\n');
    }
    let mut stdin = child.stdin.take()?;
    let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let out = child.wait_with_output().ok()?;
    writer.join().ok()?.ok()?;
    if !out.status.success() {
        return None;
    }
    Some(
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| l.strip_suffix(" missing"))
            .map(str::to_string)
            .collect(),
    )
}

/// Caches in this git directory that name files which aren't there: a
/// `multi-pack-index` listing a pack that's gone, a commit-graph chain listing a
/// graph file that's gone. git fails to read the repository with them (`failed to
/// load pack`), and works without them (they're rebuilt by the next `git gc`).
/// Each is fine on the device that wrote it, but two devices' changes can combine
/// into one: a pack deleted by a `gc` here, a `multi-pack-index` written there.
pub fn stale_caches(git_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let pack = git_dir.join("objects/pack");
    let midx = pack.join("multi-pack-index");
    if let Ok(data) = fs::read(&midx) {
        // Pack names are stored as NUL-terminated `pack-<hash>.idx` strings (in
        // the PNAM chunk); look for each one, wherever it is.
        let names = data.windows(5).enumerate().filter(|(_, w)| *w == b"pack-").filter_map(|(i, _)| {
            let end = data[i..].iter().position(|&b| b == 0).map(|n| i + n)?;
            let t = std::str::from_utf8(&data[i..end]).ok()?;
            (t.ends_with(".idx") && is_hex(&t[5..t.len() - 4])).then_some(t)
        });
        let missing =
            names.into_iter().any(|t| !(pack.join(t).is_file() && pack.join(t.replace(".idx", ".pack")).is_file()));
        if missing {
            out.push(midx);
        }
    }
    let graphs = git_dir.join("objects/info/commit-graphs");
    let chain = graphs.join("commit-graph-chain");
    if let Ok(text) = fs::read_to_string(&chain)
        && text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .any(|h| !graphs.join(format!("graph-{h}.graph")).is_file())
    {
        out.push(chain);
    }
    out
}

/// The commit-graph files of this git directory, if they name a commit that isn't
/// there (`git fsck`: `failed to parse commit … for commit-graph`): a `gc` applied
/// from another device dropped it, and the graph written here still lists it. Like
/// [`stale_caches`], but it asks git about every commit in the graph, so it's only
/// worth it when objects were deleted or a graph was written.
pub fn stale_commit_graphs(git_dir: &Path) -> Vec<PathBuf> {
    let info = git_dir.join("objects/info");
    let mut files = vec![info.join("commit-graph")];
    if let Ok(chain) = fs::read_to_string(info.join("commit-graphs/commit-graph-chain")) {
        files.extend(chain.lines().map(|h| info.join(format!("commit-graphs/graph-{}.graph", h.trim()))));
    }
    files.retain(|f| f.is_file());
    let oids: Vec<String> = files.iter().filter_map(|f| commit_graph_oids(&fs::read(f).ok()?)).flatten().collect();
    if oids.is_empty() || missing_objects(git_dir, &oids).is_none_or(|m| m.is_empty()) {
        return Vec::new();
    }
    // A chain is named by its chain file: without it, its graphs aren't read.
    let single = info.join("commit-graph");
    let chain = info.join("commit-graphs/commit-graph-chain");
    [single, chain].into_iter().filter(|f| f.is_file()).collect()
}

/// The commits a commit-graph file lists (its `OIDL` chunk).
fn commit_graph_oids(data: &[u8]) -> Option<Vec<String>> {
    let len = match data.get(..8)? {
        [b'C', b'G', b'P', b'H', 1, 1, ..] => 20,
        [b'C', b'G', b'P', b'H', 1, 2, ..] => 32,
        _ => return None,
    };
    // The table of chunks: a 4-byte id and an 8-byte offset each, then one more
    // whose offset is the end of the last.
    let offset = |i: usize| -> Option<usize> {
        let at = 8 + i * 12 + 4;
        usize::try_from(u64::from_be_bytes(data.get(at..at + 8)?.try_into().ok()?)).ok()
    };
    let i = (0..data[6] as usize).find(|i| data.get(8 + i * 12..8 + i * 12 + 4) == Some(b"OIDL"))?;
    let list = data.get(offset(i)?..offset(i + 1)?)?;
    Some(list.chunks_exact(len).map(|o| o.iter().map(|b| format!("{b:02x}")).collect()).collect())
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

#[cfg(test)]
mod tests {
    use super::*;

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
            std::thread::sleep(std::time::Duration::from_millis(20));
            for f in ["a.txt", "dir/sub/b.txt", "dir/c.txt"] {
                let p = d.join(f);
                let c = fs::read(&p).unwrap();
                fs::remove_file(&p).unwrap();
                fs::write(&p, c).unwrap();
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
