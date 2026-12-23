//! Refs and reflogs.

use super::*;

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
            && is_ref_name(name)
        {
            out.insert(name.to_string(), oid.to_string());
        }
    }
    out
}

/// Is this the full name of a ref, by git's rules (`git check-ref-format`)? The names in
/// a file from elsewhere can be anything, and are used as paths.
pub fn is_ref_name(name: &str) -> bool {
    let bad = |c: char| c.is_ascii_control() || " ~^:?*[\\".contains(c);
    name.starts_with("refs/")
        && !name.contains(bad)
        && !name.contains("..")
        && !name.contains("@{")
        && !name.ends_with('.')
        && name.split('/').all(|c| !c.is_empty() && !c.starts_with('.') && !c.ends_with(".lock"))
}

pub(super) fn is_hex(s: &str) -> bool {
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

/// The branch `HEAD` names, and the commit it's at.
pub fn checked_out(git_dir: &Path) -> Option<(String, String)> {
    let head = fs::read_to_string(git_dir.join("HEAD")).ok()?;
    let branch = head.trim().strip_prefix("ref: ")?.to_string();
    let oid = is_ref_name(&branch).then(|| effective_ref(git_dir, &branch)).flatten()?;
    is_hex(&oid).then_some((branch, oid))
}

/// Does some ref contain this commit? False if git can't tell.
pub fn on_a_ref(git_dir: &Path, oid: &str) -> bool {
    let out = git(git_dir).args(["for-each-ref", "--count=1", "--format=x", "--contains", oid]).output();
    out.is_ok_and(|o| o.status.success() && !o.stdout.is_empty())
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
    git(git_dir)
        .args(["merge-base", "--is-ancestor", old, new])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Those of `refs` whose value isn't contained in what the ref says here.
pub fn lost_refs(git_dir: &Path, refs: BTreeMap<String, String>) -> Vec<(String, String)> {
    let packed = fs::read(git_dir.join("packed-refs")).map(|b| packed_refs(&b)).unwrap_or_default();
    let now = |name: &str| match fs::read_to_string(git_dir.join(name)) {
        Ok(s) => Some(s.trim().to_string()),
        Err(_) => packed.get(name).cloned(),
    };
    let differ: Vec<_> =
        refs.into_iter().map(|(n, oid)| (now(&n), n, oid)).filter(|(v, _, o)| v.as_ref() != Some(o)).collect();
    // A git process each, so a few at a time.
    let next = std::sync::atomic::AtomicUsize::new(0);
    let lost = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..differ.len().min(8) {
            s.spawn(|| {
                while let Some((now, name, oid)) = differ.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) {
                    if !now.as_ref().is_some_and(|n| is_ancestor(git_dir, oid, n)) {
                        lost.lock().expect("lost refs").push((name.clone(), oid.clone()));
                    }
                }
            });
        }
    });
    let mut lost = lost.into_inner().expect("lost refs");
    lost.sort();
    lost
}

/// The commits in either of two `shallow` files.
pub fn merge_shallow(a: &[u8], b: &[u8]) -> Vec<u8> {
    let (a, b) = (String::from_utf8_lossy(a), String::from_utf8_lossy(b));
    let all: std::collections::BTreeSet<&str> = a.lines().chain(b.lines()).filter(|l| is_hex(l)).collect();
    all.into_iter().flat_map(|l| [l, "\n"]).collect::<String>().into_bytes()
}

/// Both sides' reflog entries, in time order, each once (docs/internals/git.md, "Conflicts":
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

/// The stash's reflog after a merge, with each entry following from the one before. Git finds
/// `stash@{1}` by what the entry after it says it replaced, and with two sides' first stashes
/// that's nothing. The rest of an entry says which it is: the same one can come with another
/// predecessor, from an earlier merge.
pub fn relink_stash_log(log: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(log);
    let mut seen = std::collections::HashSet::new();
    let mut before: Option<&str> = None;
    let mut out = String::new();
    for (old, rest) in text.lines().filter_map(|l| l.split_once(' ')) {
        if !seen.insert(rest) {
            continue;
        }
        out.extend([before.unwrap_or(old), " ", rest, "\n"]);
        before = rest.split(' ').next();
    }
    out.into_bytes()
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
