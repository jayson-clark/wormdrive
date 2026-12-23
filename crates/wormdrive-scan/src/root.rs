//! Is the folder's root still the directory the index describes?
//!
//! When a disk isn't mounted, its mount point is usually an empty directory: scanned,
//! it says every file was deleted, and that would go to every device. So the index
//! remembers which directory the root was ([`disk::dir_id`]):
//!
//! - It's the same one: whatever is gone was deleted ([`check`], before each scan's
//!   results are committed).
//! - It's another one: when the folder is opened ([`accept`]), it has to have most of the
//!   files the index knows (a restored backup, a moved folder). Otherwise the folder
//!   waits, until the disk is back or `worm allow` says it's meant to be so ([`trust`]).
//! - It's the same one when the folder is opened, but has none of the files: it waits too.
//!
//! Some filesystems (network mounts, mostly) give a directory another inode number each time.
//! After a few such changes in a row, that says nothing any more ([`unstable`]): then the
//! files have to be there each time.

use std::path::Path;

use wormdrive_core::disk;
use wormdrive_index::Index;

use crate::Error;

const KEY: &str = "root_dir";
/// Set while the user's word that the files were deleted is still to be acted on.
const CONFIRMED: &str = "root_confirmed";
/// When the root was another directory that had the files, the last few times.
const CHANGES: &str = "root_changes";
const FEW: usize = 3;
const IN_A_ROW_NS: i64 = 3_600 * 1_000_000_000;
/// Files looked for when the root is another directory.
const SAMPLE: usize = 200;

fn current(root: &Path) -> Result<Vec<u8>, Error> {
    match disk::dir_id(root) {
        Ok(id) => Ok(id.to_vec()),
        Err(e) => Err(Error::Root(format!("{} can't be read: {e}", root.display()))),
    }
}

/// Is `root` the directory the index is of? Fine if the index doesn't say.
pub fn check(root: &Path, idx: &Index) -> Result<(), Error> {
    match idx.meta(KEY)? {
        Some(known) if known != current(root)? => {
            if unstable(idx)? && has_some(root, idx)? {
                return Ok(());
            }
            Err(Error::Root(format!("{} is another directory than before", root.display())))
        }
        _ => Ok(()),
    }
}

/// Does the root's inode number change without it being another directory?
pub fn unstable(idx: &Index) -> Result<bool, Error> {
    let at = changes(idx)?;
    Ok(at.len() == FEW && at[FEW - 1] - at[0] < IN_A_ROW_NS)
}

fn changes(idx: &Index) -> Result<Vec<i64>, Error> {
    let at = idx.meta(CHANGES)?.unwrap_or_default();
    Ok(at.as_chunks().0.iter().map(|b| i64::from_le_bytes(*b)).collect())
}

fn has_some(root: &Path, idx: &Index) -> Result<bool, Error> {
    Ok(idx.some_live(SAMPLE)?.iter().any(|p| is_there(root, p)))
}

fn is_there(root: &Path, path: &str) -> bool {
    std::fs::symlink_metadata(root.join(path)).is_ok()
}

/// Take `root` as the index's directory, if it is or has most of its files. Being the same
/// one isn't enough if none of them are there: a disk that was formatted again can have a
/// root with the same inode, and not every filesystem says when that was made.
pub fn accept(root: &Path, idx: &Index) -> Result<(), Error> {
    let now = current(root)?;
    let before = idx.meta(KEY)?;
    let same = before.as_ref() == Some(&now);
    if same && (idx.meta(CONFIRMED)?.is_some_and(|v| !v.is_empty()) || has_some(root, idx)?) {
        return Ok(());
    }
    let known = idx.sample_live(SAMPLE)?;
    let found = known.iter().filter(|p| is_there(root, p)).count();
    let fine = known.is_empty() || if same { found > 0 } else { found * 2 >= known.len() };
    if !fine {
        let what = if same {
            "has none of the folder's files any more"
        } else {
            "is another directory than before, and most of the folder's files aren't in it"
        };
        return Err(Error::Root(format!(
            "{} {what}. If they're on a disk that isn't connected, connect it. If the disk was erased, run `worm \
             folder remove {}`: other devices keep the files. Only if you want them deleted on your other devices too, \
             run `worm allow {}`",
            root.display(),
            root.display(),
            root.display()
        )));
    }
    if !same && before.is_some() {
        let mut at = changes(idx)?;
        at.push(wormdrive_core::now_ns());
        let last = &at[at.len().saturating_sub(FEW)..];
        idx.set_meta(CHANGES, &last.iter().flat_map(|t| t.to_le_bytes()).collect::<Vec<u8>>())?;
    }
    Ok(idx.set_meta(KEY, &now)?)
}

/// Take `root` as it is, files missing and all. Returns whether that was needed.
pub fn trust(root: &Path, idx: &Index) -> Result<bool, Error> {
    if accept(root, idx).is_ok() {
        return Ok(false);
    }
    idx.set_meta(KEY, &current(root)?)?;
    idx.set_meta(CONFIRMED, &[1])?;
    Ok(true)
}

/// The deletions [`trust`] was about are in the index: it doesn't count for later ones.
pub(crate) fn settled(idx: &Index) -> Result<(), Error> {
    if idx.meta(CONFIRMED)?.is_some_and(|v| !v.is_empty()) {
        idx.set_meta(CONFIRMED, &[])?;
    }
    Ok(())
}
