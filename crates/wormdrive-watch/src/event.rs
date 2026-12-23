//! The one internal event type every backend emits (docs/internals/change-detection.md, "Platform watchers").
//! Events are hints: the scanner always reads the true state from disk.

use std::path::PathBuf;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawKind {
    Created,
    Modified,
    /// Permissions, timestamps, xattrs.
    Meta,
    Removed,
    /// Renamed (to or from this path; backends can't always tell which).
    Renamed,
    /// Closed after writing: the write is complete.
    Closed,
    Other,
}

#[derive(Debug)]
pub enum Msg {
    Event {
        path: PathBuf,
        kind: RawKind,
        at: Instant,
    },
    /// Events were lost: rescan `path` (or the whole folder).
    Rescan {
        path: Option<PathBuf>,
        reason: String,
        at: Instant,
    },
    /// A backend problem worth telling the user about.
    Error(String),
    /// Why some directories aren't watched, or that all are again.
    Unwatched(Option<String>),
    Stop,
}
