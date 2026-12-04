//! Which paths git tracks. As in git, `.gitignore` and the like (and our defaults)
//! don't apply to a file that's committed or added: if it weren't synced while `.git`
//! is, it would look deleted on the other device.

use std::collections::HashMap;
use std::fs;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use wormdrive_core::RelPath;

/// Hashes of the paths in an index, and of the directories they're in. Sorted.
type Paths = Arc<Vec<u64>>;

struct Repo {
    /// The index file, and its stat when it was read.
    file: PathBuf,
    stamp: Option<(u64, i64, i64)>,
    paths: Paths,
    /// Paths that joined the index since the last [`Tracked::changed`].
    changed: Vec<RelPath>,
}

/// The indexes of a folder's repositories, read when first needed.
#[derive(Default)]
pub struct Tracked {
    repos: RwLock<HashMap<RelPath, Repo>>,
}

fn hash(path: &[u8]) -> u64 {
    let mut h = DefaultHasher::new();
    path.hash(&mut h);
    h.finish()
}

fn stamp(file: &Path) -> Option<(u64, i64, i64)> {
    fs::metadata(file).ok().map(|m| (m.ino(), m.mtime() * 1_000_000_000 + m.mtime_nsec(), m.len() as i64))
}

impl Tracked {
    /// Does the repository at `repo` track `rel` (or something in it)?
    pub fn contains(&self, root: &Path, repo: &RelPath, rel: &RelPath) -> bool {
        let inner = if repo.is_root() { rel.as_str() } else { &rel.as_str()[repo.as_str().len() + 1..] };
        let h = hash(inner.as_bytes());
        if let Some(r) = self.repos.read().expect("tracked").get(repo) {
            return r.paths.binary_search(&h).is_ok();
        }
        self.refresh(root, repo);
        self.repos.read().expect("tracked").get(repo).is_some_and(|r| r.paths.binary_search(&h).is_ok())
    }

    /// A walk is entering `repo`: if its index was read before and has changed, read it
    /// again.
    pub fn entering(&self, root: &Path, repo: &RelPath) {
        if self.repos.read().expect("tracked").get(repo).is_some_and(|r| r.stamp != stamp(&r.file)) {
            self.refresh(root, repo);
        }
    }

    /// The index `file` changed: the paths git started tracking.
    pub fn changed(&self, root: &Path, file: &Path) -> Vec<RelPath> {
        let repo = self.repos.read().expect("tracked").iter().find(|(_, r)| r.file == file).map(|(k, _)| k.clone());
        // Never read: so far, no rule has ignored anything there.
        let Some(repo) = repo else { return Vec::new() };
        self.entering(root, &repo);
        let mut repos = self.repos.write().expect("tracked");
        repos.get_mut(&repo).map(|r| std::mem::take(&mut r.changed)).unwrap_or_default()
    }

    fn refresh(&self, root: &Path, repo: &RelPath) {
        let git = repo.to_path(root).join(".git");
        let git = match fs::read_to_string(&git) {
            // A submodule or worktree: the directory is elsewhere.
            Ok(s) => git.with_file_name(s.trim().strip_prefix("gitdir: ").unwrap_or_default()),
            Err(_) => git,
        };
        let file = git.join("index");
        let file = match git.canonicalize() {
            Ok(g) => g.join("index"),
            Err(_) => file,
        };
        let stamp = stamp(&file);
        let data = fs::read(&file).unwrap_or_default();
        let mut paths: Vec<u64> = Vec::new();
        let mut names: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut repos = self.repos.write().expect("tracked");
        let old = repos.get(repo).map(|r| r.paths.clone());
        let mut last: Vec<u8> = Vec::new();
        let read = wormdrive_git::read_index(&data, wormdrive_git::oid_len(&git), |e| {
            for (i, _) in e.name.iter().enumerate().filter(|(_, b)| **b == b'/') {
                if last.get(..=i) != Some(&e.name[..=i]) {
                    paths.push(hash(&e.name[..i]));
                }
            }
            let h = hash(e.name);
            paths.push(h);
            if old.as_ref().is_some_and(|o| o.binary_search(&h).is_err()) {
                names.push((h, e.name.to_vec()));
            }
            last.clear();
            last.extend_from_slice(e.name);
        });
        if read.is_none() && !data.is_empty() {
            return; // being written, or a format we don't know: keep what we had
        }
        paths.sort_unstable();
        paths.dedup();
        let mut changed = repos.get_mut(repo).map(|r| std::mem::take(&mut r.changed)).unwrap_or_default();
        for (_, n) in names {
            if let Ok(inner) = std::str::from_utf8(&n)
                && let Ok(p) = RelPath::new(&format!("{repo}/{inner}"))
            {
                changed.push(p);
            }
        }
        repos.insert(repo.clone(), Repo { file, stamp, paths: Arc::new(paths), changed });
    }
}
