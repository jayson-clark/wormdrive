//! The sync engine (docs/04-sync-model.md): records, logs and version vectors
//! ([`replica`]), log exchange with peers ([`session`]), and a simulation harness
//! that runs it all against an in-memory network and filesystem ([`sim`]).
//!
//! Nothing here does I/O except through the index; the applier that writes the real
//! working tree lives in [`apply`].

pub mod apply;
pub mod replica;
pub mod session;
pub mod sim;
pub mod trash;

pub use replica::{Base, Copy, Job, Outcome, Received, Replica, Written};
pub use session::{Folder, Outbox};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Index(#[from] wormdrive_index::Error),
}
