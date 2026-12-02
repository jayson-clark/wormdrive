//! Filesystem watching and the settle pipeline (docs/03-change-detection.md).

mod backend;
pub mod event;
pub mod pipeline;
pub mod settle;

pub use event::{Msg, RawKind};
pub use pipeline::{Sink, WatchConfig, Watcher};
pub use settle::{Batch, DirtyPath, Hint, Mode, SettleConfig, Settler};
