//! A blind peer's side of a folder (docs/internals/networking.md, "Blind peers"): it holds
//! every member's log, sealed, and passes it on, without the folder key.
//!
//! It checks what it can without the key: the entry's origin is a trusted member
//! (or a removed one, within what its removal kept), the signature, and that a
//! replica belongs to one device. It can't read records, so it never applies
//! anything; content is the [`crate::packs`] store's business.

use std::ops::{Deref, DerefMut};

use wormdrive_core::wire::Frontier;
use wormdrive_core::{DeviceId, Envelope, FolderId, KeyGrant, RootId, ShortId};
use wormdrive_crypto::FolderKeys;
use wormdrive_index::Index;

use crate::Error;
use crate::log::{Received, Refused, SyncLog};
use crate::replica::NewKeys;
use crate::session::Log;

pub struct BlindLog(SyncLog);

impl BlindLog {
    pub fn open(idx: &Index, folder: FolderId, root: RootId, me: DeviceId) -> Result<BlindLog, Error> {
        Ok(BlindLog(SyncLog::open(idx, folder, root, me)?))
    }

    /// How many of the entries here a device that holds `theirs` doesn't know, and could.
    pub fn unknown_to(&self, theirs: &Frontier) -> u64 {
        let unknown = |(replica, seq): (&ShortId, &u64)| {
            let have = theirs.get(replica).copied().unwrap_or(0);
            // Nobody takes more of a removed device's than its removal kept.
            let takes = |d| self.members().accepts_entry(&d, *replica, have + 1);
            if self.device_of(*replica).is_none_or(takes) { seq.saturating_sub(have) } else { 0 }
        };
        self.frontier().iter().map(unknown).sum()
    }
}

impl Deref for BlindLog {
    type Target = SyncLog;
    fn deref(&self) -> &SyncLog {
        &self.0
    }
}

impl DerefMut for BlindLog {
    fn deref_mut(&mut self) -> &mut SyncLog {
        &mut self.0
    }
}

impl Log for BlindLog {
    fn receive(&mut self, idx: &mut Index, envs: Vec<Envelope>) -> Result<(Vec<Envelope>, Received), Error> {
        // Entries we hold that were superseded since: keep what's left of them.
        let mut dropped = Vec::new();
        for e in envs.iter().filter(|e| e.dropped.as_ref().is_some_and(|d| self.members().is_trusted(&d.by))) {
            if idx.log_get(e.replica, e.seq)?.is_some_and(|h| h.signature == e.signature && h.dropped != e.dropped)
                && FolderKeys::verify_envelope(e).is_ok()
            {
                dropped.push(e);
            }
        }
        if !dropped.is_empty() {
            idx.write(|w| dropped.iter().try_for_each(|e| w.log_drop(e, wormdrive_core::now_ns())))?;
        }
        self.0.receive_with(
            idx,
            envs,
            |e| FolderKeys::verify_envelope(e).map_err(|_| Refused::Invalid),
            |tx, e, ()| Ok(tx.w().log_insert_sealed(e.replica, e.seq, e)?),
        )
    }

    /// Kept to pass on: we can't open any.
    fn add_grants(&mut self, idx: &mut Index, grants: Vec<KeyGrant>) -> Result<(Vec<KeyGrant>, NewKeys), Error> {
        let fresh = self.0.fresh_grants(grants);
        self.0.keep_grants(idx, &fresh)?;
        Ok((fresh, Vec::new()))
    }
}
