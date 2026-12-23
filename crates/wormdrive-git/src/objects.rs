//! Which objects a repository has, and caches that went stale.

use super::*;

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

pub(super) fn connected_in(git_dir: &Path, files: &[(&str, &Path)], dir: &Path) -> std::io::Result<bool> {
    use std::io::Write;
    use std::process::Stdio;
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
            let out =
                git(&git_dir).args(["ls-files", "-s"]).env("GIT_INDEX_FILE", &at).stderr(Stdio::null()).output()?;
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
    let mut child = git(&git_dir)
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

/// Is this file, for `inner` under `objects/`, not what its name says it is? A loose object
/// and a pack can be checked. Of the others (indexes of packs, caches), only that there's
/// something in them: a power cut leaves files that are empty or all zeros. `false` if it
/// can't be told.
pub fn is_damaged(git_dir: &Path, inner: &str, file: &Path) -> bool {
    let Ok(data) = fs::File::open(file) else { return false };
    let zeros = std::io::BufReader::with_capacity(1 << 16, data);
    if std::io::Read::bytes(zeros).all(|b| b.is_ok_and(|b| b == 0)) {
        return true;
    }
    let tmp = std::env::temp_dir().join(format!("wormdrive-check-{}", wormdrive_core::ids::hex(&random())));
    if fs::create_dir(&tmp).is_err() {
        return false;
    }
    let res = check_object(git_dir, inner, file, &tmp);
    let _ = fs::remove_dir_all(&tmp);
    res.unwrap_or(false)
}

fn random() -> [u8; 8] {
    let mut r = [0; 8];
    wormdrive_core::ids::getrandom_fill(&mut r);
    r
}

fn check_object(git_dir: &Path, inner: &str, file: &Path, tmp: &Path) -> io::Result<bool> {
    let file = file.canonicalize()?;
    let git_dir = git_dir.join(split_modules(inner).0).canonicalize()?;
    if inner.contains("objects/pack/") && inner.ends_with(".pack") {
        let out = git(&git_dir).args(["index-pack", "-o"]).arg(tmp.join("x.idx")).arg(&file).output()?;
        return Ok(!out.status.success());
    }
    let Some((_, oid)) = loose_object(inner) else { return Ok(false) };
    // On its own, so that git doesn't find it elsewhere.
    let at = tmp.join(&oid[..2]);
    fs::create_dir(&at)?;
    std::os::unix::fs::symlink(&file, at.join(&oid[2..]))?;
    let alone = |args: &[&str]| git(&git_dir).env("GIT_OBJECT_DIRECTORY", tmp).args(args).output();
    let kind = alone(&["cat-file", "-t", &oid])?;
    let kind = String::from_utf8_lossy(&kind.stdout).trim().to_string();
    if kind.is_empty() {
        return Ok(true);
    }
    let content = alone(&["cat-file", &kind, &oid])?;
    if !content.status.success() {
        return Ok(true);
    }
    let plain = tmp.join("content");
    fs::write(&plain, &content.stdout)?;
    let mut hash = git(&git_dir);
    let said = hash.args(["hash-object", "--no-filters", "-t", &kind]).arg(&plain).output()?;
    Ok(said.status.success() && String::from_utf8_lossy(&said.stdout).trim() != oid)
}

/// Which of `oids` the repository doesn't have (`git cat-file --batch-check`).
pub fn missing_objects(git_dir: &Path, oids: &[String]) -> Option<std::collections::HashSet<String>> {
    use std::io::Write;
    let mut child = git(git_dir)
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
pub(super) fn commit_graph_oids(data: &[u8]) -> Option<Vec<String>> {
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
