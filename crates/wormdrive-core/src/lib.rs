//! Core data model shared by every wormdrive crate: paths, ids, version vectors,
//! records, envelopes and wire messages.

pub mod config;
pub mod control;
pub mod disk;
pub mod ids;
pub mod path;
pub mod record;
pub mod report;
pub mod update;
pub mod vv;
pub mod wire;

pub use ids::{DeviceId, DeviceKeys, FolderId, Identity, ListId, RootId, ShortId};
pub use path::{RelPath, RelPathError};
pub use record::{
    Dropped, Envelope, KeyGrant, MemberEntry, Record, Removal, conflict_copy_path, fingerprint, is_conflict_copy,
};
pub use report::{printable, report};
pub use vv::{Causal, VersionVector};

/// musl's own allocator makes scans several times slower: its threads wait for each other.
#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// What a path is on disk (or was, for tombstones).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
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

/// Wall clock in nanoseconds since the Unix epoch.
pub fn now_ns() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as i64).unwrap_or(0)
}
