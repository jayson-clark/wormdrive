//! Locks in a git directory: git's, and ours.

use super::*;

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
    pub(super) path: PathBuf,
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
