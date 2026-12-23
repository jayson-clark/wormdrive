//! What's really on disk at a folder path.
//!
//! `lstat` alone can't say: on a case-insensitive filesystem it finds `foo.txt` under
//! the name `Foo.txt`, and it follows symlinks among the parent directories.

use std::collections::HashMap;
use std::fs::{Metadata, symlink_metadata};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use crate::RelPath;

/// Looks up paths under one root, remembering which directories are real.
pub struct Disk {
    root: PathBuf,
    dirs: HashMap<RelPath, bool>,
}

impl Disk {
    pub fn new(root: impl Into<PathBuf>) -> Disk {
        Disk { root: root.into(), dirs: HashMap::new() }
    }

    /// `lstat`, if there's something with exactly this name, in directories (not
    /// symlinks to them) with exactly these names. `None` only if there's nothing: a
    /// path that can't be looked at (no permission, a failing disk) is an error, not a
    /// deleted file.
    pub fn lstat(&mut self, rel: &RelPath) -> io::Result<Option<Metadata>> {
        let parent = rel.parent().unwrap_or_default();
        if !self.real_dir(&parent)? {
            return Ok(None);
        }
        match lstat(&rel.to_path(&self.root)) {
            Ok(m) => Ok(Some(m)),
            Err(e) if is_gone(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn real_dir(&mut self, dir: &RelPath) -> io::Result<bool> {
        if dir.is_root() {
            return Ok(true);
        }
        if let Some(r) = self.dirs.get(dir) {
            return Ok(*r);
        }
        let real = self.lstat(dir)?.is_some_and(|m| m.is_dir());
        self.dirs.insert(dir.clone(), real);
        Ok(real)
    }
}

/// Does this error mean that nothing is there? A file where a parent directory should be
/// is that too.
pub fn is_gone(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory)
}

/// Which directory is at `path`: its inode and when it was made. A mount point has
/// another one than what's mounted there. (The device number isn't in it: it can change
/// each time a disk is connected.)
pub fn dir_id(path: &Path) -> io::Result<[u8; 24]> {
    let md = std::fs::metadata(path)?;
    if !md.is_dir() {
        return Err(io::ErrorKind::NotADirectory.into());
    }
    Ok(id_of(&md))
}

/// Is another disk mounted at `dir`? None if `dir` isn't a directory.
pub fn is_mount(dir: &Path) -> Option<bool> {
    let md = symlink_metadata(dir).ok().filter(Metadata::is_dir)?;
    Some(symlink_metadata(dir.parent()?).ok()?.dev() != md.dev())
}

/// Is `dir`, where another disk was mounted, only its mount point now?
pub fn unmounted(dir: &Path) -> bool {
    let empty = || {
        // (Finder leaves those where it has looked.)
        let real = |e: std::fs::DirEntry| e.file_name() != ".DS_Store";
        std::fs::read_dir(dir).is_ok_and(|mut d| !d.any(|e| e.map_or(true, real)))
    };
    is_mount(dir) == Some(false) && empty()
}

/// [`dir_id`] for a file: a copy of it, or a restored backup, has another one.
pub fn file_id(path: &Path) -> io::Result<[u8; 24]> {
    Ok(id_of(&std::fs::metadata(path)?))
}

fn id_of(md: &Metadata) -> [u8; 24] {
    let made = md.created().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos());
    let mut id = [0; 24];
    id[..8].copy_from_slice(&md.ino().to_le_bytes());
    id[8..].copy_from_slice(&made.to_le_bytes());
    id
}

/// `lstat`, or `NotFound` if what's there is named differently (in case only).
pub fn lstat(path: &Path) -> io::Result<Metadata> {
    let md = symlink_metadata(path)?;
    if exact_name(path) { Ok(md) } else { Err(io::ErrorKind::NotFound.into()) }
}

#[cfg(target_os = "macos")]
fn exact_name(path: &Path) -> bool {
    use crate::path::nfc;
    use std::os::unix::ffi::OsStrExt;

    let Some(want) = path.file_name().and_then(|n| n.to_str()) else { return true };
    let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else { return true };
    let mut list = libc::attrlist {
        bitmapcount: libc::ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr: libc::ATTR_CMN_NAME,
        volattr: 0,
        dirattr: 0,
        fileattr: 0,
        forkattr: 0,
    };
    // Length (u32), then where the name is: its offset from here (i32) and length (u32).
    let mut buf = [0u8; 1024 + 12];
    // SAFETY: `c` and `list` outlive the call, which writes at most `buf.len()` bytes.
    let rc = unsafe {
        libc::getattrlist(c.as_ptr(), (&raw mut list).cast(), buf.as_mut_ptr().cast(), buf.len(), libc::FSOPT_NOFOLLOW)
    };
    let word = |at: usize| u32::from_ne_bytes(buf[at..at + 4].try_into().expect("4 bytes")) as usize;
    let (start, len) = (4 + word(4), word(8));
    let name = buf.get(start..(start + len).saturating_sub(1)).and_then(|b| std::str::from_utf8(b).ok());
    match name {
        Some(n) if rc == 0 && nfc(n) != nfc(want) => {
            // Another name for the same file? (A hard link is reported by any of them.)
            let dir = path.parent().unwrap_or(Path::new("."));
            std::fs::read_dir(dir)
                .map_or(true, |rd| rd.flatten().any(|e| e.file_name().to_str().is_some_and(|n| nfc(n) == nfc(want))))
        }
        _ => true,
    }
}

#[cfg(not(target_os = "macos"))]
fn exact_name(_: &Path) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn finds_only_exact_names_in_real_directories() {
        let t = std::env::temp_dir().join(format!("wd-disk-{}", std::process::id()));
        fs::create_dir_all(t.join("Dir")).unwrap();
        fs::write(t.join("Dir/a"), "").unwrap();
        fs::hard_link(t.join("Dir/a"), t.join("Dir/b")).unwrap();
        std::os::unix::fs::symlink("Dir", t.join("link")).unwrap();
        let mut d = Disk::new(&t);
        let mut there = |p: &str| d.lstat(&RelPath::new(p).unwrap()).unwrap().is_some();
        assert!(there("Dir/a") && there("Dir/b") && there("link"));
        assert!(!there("dir") && !there("Dir/A") && !there("dir/a") && !there("link/a") && !there("Dir/a/x"));
        fs::remove_dir_all(&t).unwrap();
    }
}
