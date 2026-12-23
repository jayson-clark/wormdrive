//! The sync engine (docs/internals/sync-model.md): records, logs and version vectors
//! ([`replica`]), log exchange with peers ([`session`]), and a simulation harness
//! that runs it all against an in-memory network and filesystem ([`sim`]). A blind
//! peer runs the same log exchange over a [`blind::BlindLog`], with its sealed
//! chunks in a [`packs::PackStore`].
//!
//! Nothing here does I/O except through the index; the applier that writes the real
//! working tree lives in [`apply`].

pub mod apply;
pub mod blind;
pub mod gitapply;
pub mod log;
pub mod packs;
mod rename;
pub mod replica;
pub mod session;
pub mod sim;
pub mod trash;

pub use blind::BlindLog;
pub use log::{LogKey, Received, SyncLog};
pub use replica::{Base, Copy, GitHere, GitPlan, Job, Outcome, Published, Replica, Written};
pub use session::{Folder, Log, Outbox};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Index(#[from] wormdrive_index::Error),
    #[error("{0}")]
    Io(String),
}
