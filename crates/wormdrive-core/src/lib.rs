//! Core data model shared by every wormdrive crate.

pub mod path;

pub use path::{RelPath, RelPathError};

/// What a path is on disk (or was, for tombstones).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FileKind {
    File = 0,
    Dir = 1,
    Symlink = 2,
    /// The path was deleted.
    Tombstone = 3,
}

impl FileKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => Self::File,
            1 => Self::Dir,
            2 => Self::Symlink,
            3 => Self::Tombstone,
            _ => return None,
        })
    }
}
