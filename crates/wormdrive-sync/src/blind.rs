//! A blind peer's side of a folder (docs/05-networking.md, "Blind peers"): it holds
//! every member's log, sealed, and passes it on, without the folder key.
//!
//! It checks what it can without the key: the entry's origin is a trusted member
//! (or a removed one, within what its removal kept), the signature, and that a
//! replica belongs to one device. It can't read records, so it never applies
//! anything; content is the [`crate::packs`] store's business.

use std::collections::HashMap;

use rayon::prelude::*;
use wormdrive_core::wire::Frontier;
use wormdrive_core::{DeviceId, Envelope, FolderId, KeyGrant, MemberEntry, Removal, RootId, ShortId};
use wormdrive_crypto::{FolderKeys, Membership};
use wormdrive_index::Index;

use crate::Error;
use crate::replica::{Received, fresh_grants};

pub struct BlindLog {
    folder: FolderId,
    me: DeviceId,
    members: Membership,
    grants: Vec<KeyGrant>,
    frontier: Frontier,
    devices: HashMap<ShortId, DeviceId>,
}

impl BlindLog {
    pub fn open(idx: &mut Index, folder: FolderId, root: RootId, me: DeviceId) -> Result<BlindLog, Error> {
        let mut members = Membership::new(folder, root);
        members.add(idx.members()?);
        members.add_removals(idx.removals()?);
        let devices = idx.devices()?.into_iter().map(|(s, d, _)| (s, d)).collect();
        Ok(BlindLog { folder, me, members, grants: idx.grants()?, frontier: idx.frontier()?, devices })
    }

    pub fn folder(&self) -> FolderId {
        self.folder
    }

    pub fn me(&self) -> DeviceId {
        self.me
    }

    pub fn members(&self) -> &Membership {
        &self.members
    }

    pub fn frontier(&self) -> &Frontier {
        &self.frontier
    }

    pub fn grants(&self) -> &[KeyGrant] {
        &self.grants
    }

    pub fn add_members(&mut self, idx: &mut Index, entries: Vec<MemberEntry>) -> Result<Vec<MemberEntry>, Error> {
        let changed = self.members.add(entries);
        if !changed.is_empty() {
            idx.write(|w| {
                for e in &changed {
                    w.member_put(e)?;
                    w.name_device(&e.device, &e.name)?;
                }
                Ok(())
            })?;
        }
        Ok(changed)
    }

    pub fn add_removals(&mut self, idx: &mut Index, removals: Vec<Removal>) -> Result<Vec<Removal>, Error> {
        let changed = self.members.add_removals(removals);
        if !changed.is_empty() {
            idx.write(|w| changed.iter().try_for_each(|r| w.removal_put(r)))?;
        }
        Ok(changed)
    }

    /// Keep grants from trusted members, to pass on (we can't open any).
    pub fn add_grants(&mut self, idx: &mut Index, grants: Vec<KeyGrant>) -> Result<Vec<KeyGrant>, Error> {
        let fresh = fresh_grants(&self.members, &self.grants, self.folder, grants);
        if !fresh.is_empty() {
            idx.write(|w| fresh.iter().try_for_each(|g| w.grant_put(g)))?;
            self.grants.extend(fresh.iter().cloned());
        }
        Ok(fresh)
    }

    /// Store received entries that pass the checks we can make. Returns the ones
    /// new to us (to pass on).
    pub fn receive(&mut self, idx: &mut Index, envs: Vec<Envelope>) -> Result<(Vec<Envelope>, Received), Error> {
        let mut stats = Received::default();
        let mut candidates = Vec::new();
        for env in envs {
            let origin = env.replica;
            if env.folder != self.folder || env.seq == 0 || self.devices.get(&origin).is_some_and(|d| *d != env.origin)
            {
                stats.invalid += 1;
                stats.rejected.push((origin, env.seq));
                continue;
            }
            if idx.log_has(origin, env.seq)? {
                stats.duplicate += 1;
                continue;
            }
            if !self.members.accepts_entry(&env.origin, origin, env.seq) {
                stats.unknown += 1;
                stats.rejected.push((origin, env.seq));
                continue;
            }
            candidates.push(env);
        }
        let ok: Vec<bool> = if candidates.len() > 8 {
            candidates.par_iter().map(|e| FolderKeys::verify_envelope(e).is_ok()).collect()
        } else {
            candidates.iter().map(|e| FolderKeys::verify_envelope(e).is_ok()).collect()
        };
        let mut new = Vec::new();
        let tx = idx.tx()?;
        for (env, ok) in candidates.into_iter().zip(ok) {
            let origin = env.replica;
            if !ok || self.devices.get(&origin).is_some_and(|d| *d != env.origin) {
                stats.invalid += 1;
                stats.rejected.push((origin, env.seq));
                continue;
            }
            if !tx.w().log_insert_sealed(origin, env.seq, &env)? {
                stats.duplicate += 1;
                continue;
            }
            if let std::collections::hash_map::Entry::Vacant(v) = self.devices.entry(origin) {
                tx.w().upsert_device(origin, &env.origin, None)?;
                v.insert(env.origin);
            }
            let mut f = self.frontier.get(&origin).copied().unwrap_or(0);
            if env.seq == f + 1 {
                f += 1;
                while tx.log_has(origin, f + 1)? {
                    f += 1;
                }
                self.frontier.insert(origin, f);
                tx.w().set_frontier(origin, f)?;
            }
            stats.new += 1;
            new.push(env);
        }
        tx.commit()?;
        Ok((new, stats))
    }

    /// Entries a peer holding `theirs` is missing, oldest first per origin.
    pub fn entries_after(&self, idx: &Index, theirs: &Frontier, limit: usize) -> Result<Vec<Envelope>, Error> {
        let mut out = Vec::new();
        for (origin, head) in idx.log_heads()? {
            let have = theirs.get(&origin).copied().unwrap_or(0);
            if head > have && out.len() < limit {
                out.extend(idx.log_after(origin, have, limit - out.len())?);
            }
        }
        Ok(out)
    }
}
