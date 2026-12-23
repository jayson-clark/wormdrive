//! What every member keeps of a folder's log, trusted or blind (docs/internals/sync-model.md,
//! "Log exchange"): the entries themselves (in the index), who the members are, the
//! key grants to pass on, and the frontier.
//!
//! A trusted device's [`crate::Replica`] and a blind peer's [`crate::BlindLog`] are
//! both built on this; they differ in what they check and do with each entry.
//!
//! What's in memory changes only once it's on disk: after a failed write, we never
//! claim to hold something we don't.

use std::collections::{BTreeMap, BTreeSet};

use rayon::prelude::*;
use wormdrive_core::wire::{Frontier, Role};
use wormdrive_core::{DeviceId, Envelope, FolderId, KeyGrant, MemberEntry, Removal, RootId, ShortId};
use wormdrive_crypto::{FolderKey, Made, Membership, verify_grant};
use wormdrive_index::{Index, Tx};

use crate::Error;

/// A log entry's key: the replica whose log it's in, and its place there.
pub type LogKey = (ShortId, u64);

/// Counters for received log entries.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Received {
    pub new: usize,
    pub duplicate: usize,
    /// Failed a check: bad signature, didn't decrypt, malformed.
    pub invalid: usize,
    /// From a device that isn't (yet) a trusted member here, or sealed with a key we
    /// haven't been granted yet. Asked for again once that changes.
    pub unknown: usize,
    /// Log keys of the entries counted as invalid or unknown: the sender's view of
    /// what we hold mustn't advance over them.
    pub rejected: Vec<LogKey>,
    /// Membership entries that were new.
    pub members: usize,
    /// Removals that were new.
    pub removals: usize,
    /// Folder keys granted to this device that were new: `(epoch, key)`. The
    /// replica uses them already; the driver stores them.
    pub new_keys: Vec<u32>,
}

/// Why an entry wasn't taken.
pub(crate) enum Refused {
    Invalid,
    /// Not yet: see [`Received::unknown`].
    Unknown,
}

pub struct SyncLog {
    folder: FolderId,
    me: DeviceId,
    members: Membership,
    /// Key grants we know (to anyone): stored and passed on.
    grants: Vec<KeyGrant>,
    frontier: Frontier,
    /// Replica → the device it belongs to.
    devices: BTreeMap<ShortId, DeviceId>,
    /// What each member last said it holds.
    held: BTreeMap<DeviceId, Frontier>,
}

impl SyncLog {
    pub fn open(idx: &Index, folder: FolderId, root: RootId, me: DeviceId) -> Result<SyncLog, Error> {
        let mut members = Membership::new(folder, root);
        members.add(idx.members()?);
        members.add_removals(idx.removals()?);
        Ok(SyncLog {
            folder,
            me,
            members,
            grants: idx.grants()?,
            frontier: idx.frontier()?,
            devices: idx.devices()?.into_iter().map(|(s, d, _)| (s, d)).collect(),
            held: idx.member_frontiers()?,
        })
    }

    /// A member said what it holds.
    pub(crate) fn note_held(&mut self, idx: &mut Index, member: DeviceId, held: &Frontier) {
        if self.held.get(&member) != Some(held) && idx.set_member_frontier(&member, held).is_ok() {
            self.held.insert(member, held.clone());
        }
    }

    /// Do all other trusted members satisfy this, going by what they last said they hold?
    pub(crate) fn everyone(&self, f: impl Fn(&Frontier) -> bool) -> bool {
        let mut others = self.members.entries().filter(|m| m.role == Role::Trusted && m.device != self.me);
        others.all(|m| self.held.get(&m.device).is_some_and(&f))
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

    pub fn grants(&self) -> &[KeyGrant] {
        &self.grants
    }

    /// The grants that count: by and to members. Those of a device since removed say
    /// nothing about who has a key, because no one takes them any more.
    pub fn valid_grants(&self) -> impl Iterator<Item = &KeyGrant> {
        self.grants.iter().filter(|g| self.members.is_trusted(&g.by) && self.members.is_trusted(&g.to))
    }

    /// How a key was made: what came with it, and what its grants say.
    pub(crate) fn key_made(&self, key: &FolderKey) -> Made {
        let mut made = key.made.clone();
        let id = key.fingerprint();
        for g in self.valid_grants().filter(|g| g.key == id) {
            made.without.extend(&g.without);
            made.by.insert(g.by);
        }
        made
    }

    /// May entry `seq` of a log be accepted, going by whose log it is?
    pub(crate) fn accepts(&self, (replica, seq): LogKey) -> bool {
        self.device_of(replica).is_none_or(|d| self.members.accepts_entry(&d, replica, seq))
    }

    pub fn frontier(&self) -> &Frontier {
        &self.frontier
    }

    /// The frontier changed on disk (entries we wrote ourselves).
    pub(crate) fn set_frontier(&mut self, f: Frontier) {
        self.frontier = f;
    }

    /// The device a replica belongs to, if known.
    pub fn device_of(&self, replica: ShortId) -> Option<DeviceId> {
        self.devices.get(&replica).copied()
    }

    /// The name of the device a replica belongs to. From the membership list, so it's
    /// the same on every device (and so are conflict copies' names).
    pub fn name_of(&self, replica: ShortId) -> String {
        self.device_of(replica).and_then(|d| self.members.name(&d)).unwrap_or_else(|| replica.to_string())
    }

    /// Identifies the membership list, removals and grants we know: peers that agree
    /// on it needn't send each other any.
    pub fn digest(&self) -> [u8; 32] {
        let m = &self.members;
        let sigs: BTreeSet<&[u8]> = (m.all().map(|e| &e.signature[..]))
            .chain(m.all_removals().map(|r| &r.signature[..]))
            .chain(self.valid_grants().map(|g| &g.signature[..]))
            .collect();
        *blake3::hash(&sigs.into_iter().flatten().copied().collect::<Vec<u8>>()).as_bytes()
    }

    /// Add membership entries (received, or written by `worm pair`). Returns the
    /// ones that changed the list; they're stored.
    pub fn add_members(&mut self, idx: &mut Index, entries: Vec<MemberEntry>) -> Result<Vec<MemberEntry>, Error> {
        if entries.is_empty() {
            return Ok(entries);
        }
        let mut members = self.members.clone();
        let changed = members.add(entries);
        if !changed.is_empty() {
            idx.write(|w| {
                changed.iter().try_for_each(|e| {
                    w.member_put(e)?;
                    w.name_device(&e.device, &e.name)
                })
            })?;
        }
        self.members = members;
        Ok(changed)
    }

    /// Add removals (received, or written by `worm device remove`). Returns the new
    /// ones; they're stored. Grants to removed devices are dropped.
    pub fn add_removals(&mut self, idx: &mut Index, removals: Vec<Removal>) -> Result<Vec<Removal>, Error> {
        if removals.is_empty() {
            return Ok(removals);
        }
        let mut members = self.members.clone();
        let changed = members.add_removals(removals);
        if !changed.is_empty() {
            // What came past a gap in a log that ends before it: the gap is never filled, and a
            // repository would wait for that. (If a removal that keeps more turns up, it's asked
            // for again.)
            let mut cut: Vec<(ShortId, u64)> = Vec::new();
            for (log, head) in idx.log_heads()? {
                let held = self.frontier.get(&log).copied().unwrap_or(0);
                let device = self.device_of(log).filter(|_| head > held);
                if device.is_some_and(|d| !members.accepts_entry(&d, log, held + 1)) {
                    cut.push((log, held));
                }
            }
            let older = if cut.is_empty() { Vec::new() } else { replaced_by(idx, &cut)? };
            idx.write(|w| {
                changed.iter().try_for_each(|r| w.removal_put(r))?;
                cut.iter().try_for_each(|(log, held)| w.log_cut(*log, *held))?;
                older.iter().try_for_each(|(path, (log, seq))| w.pending_add(path, *log, *seq))
            })?;
        }
        self.members = members;
        Ok(changed)
    }

    /// Those of `grants` not known yet, for this folder, correctly signed by a
    /// trusted member. None for the first key: chunk ids depend on it, and whoever joins
    /// gets it when pairing.
    pub(crate) fn fresh_grants(&self, grants: Vec<KeyGrant>) -> Vec<KeyGrant> {
        let mut fresh: Vec<KeyGrant> = Vec::new();
        for g in grants {
            if g.list == self.members.list()
                && g.epoch > 0
                && !self.grants.iter().chain(&fresh).any(|k| k.signature == g.signature)
                && self.members.role(&g.to) == Some(Role::Trusted)
                && self.members.is_trusted(&g.by)
                && self.members.get(&g.by).is_some_and(|by| verify_grant(&g, &by.keys))
            {
                fresh.push(g);
            }
        }
        fresh
    }

    /// Store `fresh` grants.
    pub(crate) fn keep_grants(&mut self, idx: &mut Index, fresh: &[KeyGrant]) -> Result<(), Error> {
        if !fresh.is_empty() {
            idx.write(|w| fresh.iter().try_for_each(|g| w.grant_put(g)))?;
            self.grants.extend(fresh.iter().cloned());
        }
        Ok(())
    }

    /// Store received entries. `open` checks one (in parallel for bulk syncs) and
    /// returns what `store` needs to insert it; `store` returns false if the entry was
    /// there already. Returns the entries that were new to us, to pass on.
    pub(crate) fn receive_with<T: Send>(
        &mut self,
        idx: &mut Index,
        envs: Vec<Envelope>,
        open: impl Fn(&Envelope) -> Result<T, Refused> + Sync,
        store: impl Fn(&Tx<'_>, &Envelope, T) -> Result<bool, Error>,
    ) -> Result<(Vec<Envelope>, Received), Error> {
        let mut stats = Received::default();
        let refuse = |stats: &mut Received, env: &Envelope, why: Refused| {
            match why {
                Refused::Invalid => stats.invalid += 1,
                Refused::Unknown => stats.unknown += 1,
            }
            stats.rejected.push((env.replica, env.seq));
        };
        let mut candidates = Vec::new();
        for env in envs {
            // A replica belongs to one device.
            let other_device = self.devices.get(&env.replica).is_some_and(|d| *d != env.origin);
            if env.folder != self.folder || env.seq == 0 || other_device {
                refuse(&mut stats, &env, Refused::Invalid);
            } else if idx.log_has(env.replica, env.seq)? {
                stats.duplicate += 1;
            } else if !self.members.accepts_entry(&env.origin, env.replica, env.seq) {
                refuse(&mut stats, &env, Refused::Unknown);
            } else if env.dropped.as_ref().is_some_and(|d| !self.members.is_trusted(&d.by)) {
                // Someone else may have it whole, or signed again.
                refuse(&mut stats, &env, Refused::Unknown);
            } else {
                candidates.push(env);
            }
        }
        let opened: Vec<Result<T, Refused>> = if candidates.len() > 8 {
            candidates.par_iter().map(&open).collect()
        } else {
            candidates.iter().map(&open).collect()
        };
        let mut frontier = self.frontier.clone();
        let mut devices: BTreeMap<ShortId, DeviceId> = BTreeMap::new();
        let mut new = Vec::new();
        let tx = idx.tx()?;
        for (env, opened) in candidates.into_iter().zip(opened) {
            let origin = env.replica;
            let what = match opened {
                // The same replica claimed by two devices within one batch.
                _ if devices.get(&origin).is_some_and(|d| *d != env.origin) => Err(Refused::Invalid),
                o => o,
            };
            let what = match what {
                Ok(w) => w,
                Err(why) => {
                    refuse(&mut stats, &env, why);
                    continue;
                }
            };
            if !store(&tx, &env, what)? {
                stats.duplicate += 1;
                continue;
            }
            if !self.devices.contains_key(&origin) && devices.insert(origin, env.origin).is_none() {
                tx.w().upsert_device(origin, &env.origin, self.members.name(&env.origin).as_deref())?;
            }
            // Advance the frontier over any contiguous run this fills.
            let mut f = frontier.get(&origin).copied().unwrap_or(0);
            if env.seq == f + 1 {
                f += 1;
                while tx.log_has(origin, f + 1)? {
                    f += 1;
                }
                frontier.insert(origin, f);
                tx.w().set_frontier(origin, f)?;
            }
            stats.new += 1;
            new.push(env);
        }
        tx.commit()?;
        self.frontier = frontier;
        self.devices.extend(devices);
        Ok((new, stats))
    }

    /// The next entries after `cursor` (per log, oldest first), up to about `bytes` but
    /// at least one if there are any; `cursor` moves past them. A removed device's later
    /// entries are left out: no one accepts them.
    pub fn read_after(&self, idx: &Index, cursor: &mut Frontier, bytes: usize) -> Result<Vec<Envelope>, Error> {
        let mut out = Vec::new();
        let mut room = bytes;
        for &replica in self.devices.keys() {
            while room > 0 {
                let got = idx.log_after(replica, cursor.get(&replica).copied().unwrap_or(0), room)?;
                if got.is_empty() {
                    break;
                }
                for e in got {
                    cursor.insert(replica, e.seq);
                    if self.members.accepts_entry(&e.origin, replica, e.seq) {
                        room = room.saturating_sub(e.wire_size());
                        out.push(e);
                    }
                }
            }
        }
        Ok(out)
    }
}

/// Entries whose files also wait for one that's about to be cut (`cut`: logs, and the last
/// entry each keeps). They may have been put aside for that one, so they're looked at again.
fn replaced_by(idx: &Index, cut: &[(ShortId, u64)]) -> Result<Vec<(String, LogKey)>, Error> {
    let goes = |(log, seq): LogKey| cut.iter().any(|(l, last)| *l == log && seq > *last);
    let mut paths: BTreeSet<String> = BTreeSet::new();
    for path in idx.pending_paths(None, i64::MAX as usize)? {
        if idx.pending_for(&path)?.into_iter().any(goes) {
            paths.insert(path);
        }
    }
    let mut older = Vec::new();
    let mut at = (ShortId(0), 0);
    while !paths.is_empty() {
        let page = idx.log_page(at, 500)?;
        let Some((last, _)) = page.last() else { break };
        at = (last.replica, last.seq);
        for (env, record) in page {
            let key = (env.replica, env.seq);
            older.extend(record.filter(|r| paths.contains(&r.path) && !goes(key)).map(|r| (r.path, key)));
        }
    }
    Ok(older)
}
