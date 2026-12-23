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

use std::path::Path;

use wormdrive_core::disk;
use wormdrive_index::Index;

use crate::Error;

const KEY: &str = "root_dir";
/// Set while the user's word that the files were deleted is still to be acted on.
const CONFIRMED: &str = "root_confirmed";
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
            Err(Error::Root(format!("{} is another directory than before", root.display())))
        }
        _ => Ok(()),
    }
}

/// Take `root` as the index's directory, if it is or has most of its files. Being the same
/// one isn't enough if none of them are there: a disk that was formatted again can have a
/// root with the same inode, and not every filesystem says when that was made.
pub fn accept(root: &Path, idx: &Index) -> Result<(), Error> {
    let now = current(root)?;
    let same = idx.meta(KEY)?.as_ref() == Some(&now);
    let there = |p: &String| std::fs::symlink_metadata(root.join(p)).is_ok();
    if same && (idx.meta(CONFIRMED)?.is_some_and(|v| !v.is_empty()) || idx.some_live(SAMPLE)?.iter().any(there)) {
        return Ok(());
    }
    let known = idx.sample_live(SAMPLE)?;
    let found = known.iter().filter(|p| there(p)).count();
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
