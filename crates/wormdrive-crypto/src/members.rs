//! A folder's membership list (docs/06, "Membership").
//!
//! Each entry says "`device` is a member, with this role and name", signed by the
//! trusted member that added it. The list starts at the folder's root: the device
//! that created the folder, adding itself. An entry counts only if its signer is a
//! trusted member, so the valid entries form a tree from the root, whatever order
//! they arrive in.
//!
//! A [`Removal`] takes a device out (docs/06, "Revocation and key rotation"). The
//! list is recomputed from everything known, the same way on every device:
//!
//! 1. The devices ever added: the tree from the root, ignoring removals.
//! 2. Removals in a fixed order (the root's first, then by time and signature).
//!    One counts if its signer was ever a trusted member and isn't removed by one
//!    that counted before it. So a removed device can't remove the others back,
//!    unless it's the root (whose removals come first).
//! 3. The members: the tree again, without removed devices and without entries
//!    they signed. Whoever removes a device signs new entries for the members it
//!    had added, so they stay. If the root itself was removed, the device that
//!    removed it is the new root (it signs an entry adding itself, and entries for
//!    everyone else).

use std::collections::{BTreeMap, HashSet};

use wormdrive_core::wire::Role;
use wormdrive_core::{DeviceId, FolderId, MemberEntry, Removal, ShortId};

use crate::DeviceKey;

const MEMBER_SIG: &[u8] = b"wormdrive/v1/member";
const REMOVAL_SIG: &[u8] = b"wormdrive/v1/removal";
/// Correctly signed entries kept while their signer isn't known to be a member.
const MAX_ORPHANS: usize = 1024;

fn signed_bytes(e: &MemberEntry) -> Vec<u8> {
    let unsigned = MemberEntry { signature: Vec::new(), ..e.clone() };
    let mut m = MEMBER_SIG.to_vec();
    m.extend(postcard::to_stdvec(&unsigned).expect("serializing can't fail"));
    m
}

fn removal_bytes(r: &Removal) -> Vec<u8> {
    let unsigned = Removal { signature: Vec::new(), ..r.clone() };
    let mut m = REMOVAL_SIG.to_vec();
    m.extend(postcard::to_stdvec(&unsigned).expect("serializing can't fail"));
    m
}

/// `signer` adds `device` to `folder`.
pub fn sign_member(
    signer: &DeviceKey,
    folder: FolderId,
    device: DeviceId,
    name: &str,
    role: Role,
    at_ns: i64,
) -> MemberEntry {
    let mut e = MemberEntry {
        folder,
        device,
        name: name.to_string(),
        role,
        added_by: signer.id(),
        at_ns,
        signature: Vec::new(),
    };
    e.signature = signer.sign(&signed_bytes(&e)).to_vec();
    e
}

/// Is the entry signed by the device it names as `added_by`?
pub fn verify_member(e: &MemberEntry) -> bool {
    crate::verify(&e.added_by, &signed_bytes(e), &e.signature)
}

/// `signer` removes `device` from `folder`; of `device`'s log, entries up to `keep`
/// (per replica) are still accepted.
pub fn sign_removal(
    signer: &DeviceKey,
    folder: FolderId,
    device: DeviceId,
    keep: Vec<(ShortId, u64)>,
    at_ns: i64,
) -> Removal {
    let mut r = Removal { folder, device, by: signer.id(), at_ns, keep, signature: Vec::new() };
    r.signature = signer.sign(&removal_bytes(&r)).to_vec();
    r
}

pub fn verify_removal(r: &Removal) -> bool {
    crate::verify(&r.by, &removal_bytes(r), &r.signature)
}

#[derive(Debug, Clone)]
pub struct Membership {
    folder: FolderId,
    root: DeviceId,
    /// Every verified entry in the tree of devices ever added (by signature).
    known: BTreeMap<Vec<u8>, MemberEntry>,
    /// Verified removals (by signature).
    removals: BTreeMap<Vec<u8>, Removal>,
    /// Correctly signed entries whose signer isn't (yet) in the tree.
    orphans: Vec<MemberEntry>,
    /// Computed: the members, one entry per device.
    members: BTreeMap<DeviceId, MemberEntry>,
    /// Computed: removed devices, with the removal that counted.
    removed: BTreeMap<DeviceId, Removal>,
}

impl Membership {
    pub fn new(folder: FolderId, root: DeviceId) -> Membership {
        Membership {
            folder,
            root,
            known: BTreeMap::new(),
            removals: BTreeMap::new(),
            orphans: Vec::new(),
            members: BTreeMap::new(),
            removed: BTreeMap::new(),
        }
    }

    pub fn folder(&self) -> FolderId {
        self.folder
    }

    pub fn root(&self) -> DeviceId {
        self.root
    }

    /// Add entries. Returns the ones new to the tree, to store and pass on (the
    /// list of members itself may or may not have changed).
    pub fn add(&mut self, entries: impl IntoIterator<Item = MemberEntry>) -> Vec<MemberEntry> {
        let mut fresh = Vec::new();
        for e in entries {
            if e.folder != self.folder || self.known.contains_key(&e.signature) || !verify_member(&e) {
                continue;
            }
            if !self.orphans.contains(&e) {
                fresh.push(e);
            }
        }
        if fresh.is_empty() {
            return Vec::new();
        }
        // Entries join the tree once their signer is in it (or they're the root's
        // own); the rest wait.
        let mut pending: Vec<MemberEntry> = std::mem::take(&mut self.orphans);
        pending.extend(fresh);
        let mut added = Vec::new();
        loop {
            let ever = tree(self.root, self.known.values(), &HashSet::new());
            let (ready, rest): (Vec<_>, Vec<_>) = pending.into_iter().partition(|e| {
                (e.device == self.root && e.added_by == self.root && e.role == Role::Trusted)
                    || ever.get(&e.added_by).is_some_and(|m| m.role == Role::Trusted)
            });
            pending = rest;
            if ready.is_empty() {
                break;
            }
            for e in ready {
                self.known.insert(e.signature.clone(), e.clone());
                added.push(e);
            }
        }
        pending.truncate(MAX_ORPHANS);
        self.orphans = pending;
        if !added.is_empty() {
            self.recompute();
        }
        added
    }

    /// Add removals. Returns the ones new and correctly signed by a device that was
    /// ever a trusted member (to store and pass on).
    pub fn add_removals(&mut self, removals: impl IntoIterator<Item = Removal>) -> Vec<Removal> {
        let ever = tree(self.root, self.known.values(), &HashSet::new());
        let mut added = Vec::new();
        for r in removals {
            if r.folder != self.folder
                || self.removals.contains_key(&r.signature)
                || !ever.get(&r.by).is_some_and(|m| m.role == Role::Trusted)
                || !verify_removal(&r)
            {
                continue;
            }
            self.removals.insert(r.signature.clone(), r.clone());
            added.push(r);
        }
        if !added.is_empty() {
            self.recompute();
        }
        added
    }

    fn recompute(&mut self) {
        let ever = tree(self.root, self.known.values(), &HashSet::new());
        let mut order: Vec<&Removal> = self.removals.values().collect();
        order.sort_by(|a, b| {
            (a.by != self.root, a.at_ns, &a.signature).cmp(&(b.by != self.root, b.at_ns, &b.signature))
        });
        let mut removed: BTreeMap<DeviceId, Removal> = BTreeMap::new();
        for r in order {
            if r.device == r.by
                || removed.contains_key(&r.by)
                || removed.contains_key(&r.device)
                || !ever.get(&r.by).is_some_and(|m| m.role == Role::Trusted)
            {
                continue;
            }
            removed.insert(r.device, r.clone());
        }
        let out: HashSet<DeviceId> = removed.keys().copied().collect();
        let root = removed.get(&self.root).map(|r| r.by).unwrap_or(self.root);
        self.members = tree(root, self.known.values(), &out);
        self.removed = removed;
    }

    pub fn get(&self, device: &DeviceId) -> Option<&MemberEntry> {
        self.members.get(device)
    }

    pub fn role(&self, device: &DeviceId) -> Option<Role> {
        self.members.get(device).map(|m| m.role)
    }

    pub fn is_trusted(&self, device: &DeviceId) -> bool {
        self.role(device) == Some(Role::Trusted)
    }

    /// The removal that took `device` out, if it was removed.
    pub fn removed(&self, device: &DeviceId) -> Option<&Removal> {
        self.removed.get(device)
    }

    /// Removed devices.
    pub fn removed_devices(&self) -> impl Iterator<Item = &DeviceId> {
        self.removed.keys()
    }

    /// May a log entry by `origin` (replica, seq) be accepted? Members' always; a
    /// removed device's only up to what its removal kept.
    pub fn accepts_entry(&self, origin: &DeviceId, replica: ShortId, seq: u64) -> bool {
        if self.is_trusted(origin) {
            return true;
        }
        match self.removed.get(origin) {
            Some(r) => r.keep.iter().any(|(s, k)| *s == replica && seq <= *k),
            None => false,
        }
    }

    /// The members, one entry per device, in device order.
    pub fn entries(&self) -> impl Iterator<Item = &MemberEntry> {
        self.members.values()
    }

    /// Every entry in the tree, to send to peers (they recompute the same list).
    pub fn all(&self) -> impl Iterator<Item = &MemberEntry> {
        self.known.values()
    }

    pub fn all_removals(&self) -> impl Iterator<Item = &Removal> {
        self.removals.values()
    }

    pub fn len(&self) -> usize {
        self.members.len()
    }

    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }
}

/// The members reachable from the root through entries whose signer is a trusted
/// member, leaving out `removed` devices and what they signed. One entry per
/// device: the earliest, then the smallest signature (so names agree everywhere).
fn tree<'a>(
    root: DeviceId,
    entries: impl Iterator<Item = &'a MemberEntry> + Clone,
    removed: &HashSet<DeviceId>,
) -> BTreeMap<DeviceId, MemberEntry> {
    let mut members: BTreeMap<DeviceId, MemberEntry> = BTreeMap::new();
    loop {
        let mut grew = false;
        for e in entries.clone() {
            if removed.contains(&e.device) || removed.contains(&e.added_by) {
                continue;
            }
            let ok = if e.device == root && e.added_by == root {
                e.role == Role::Trusted
            } else {
                members.get(&e.added_by).is_some_and(|m| m.role == Role::Trusted)
            };
            if !ok {
                continue;
            }
            let better = match members.get(&e.device) {
                None => true,
                Some(old) => (e.at_ns, &e.signature) < (old.at_ns, &old.signature),
            };
            if better {
                members.insert(e.device, e.clone());
                grew = true;
            }
        }
        if !grew {
            return members;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const F: FolderId = FolderId([1; 16]);

    #[test]
    fn tree_from_root_in_any_order() {
        let (a, b, c) = (DeviceKey::generate(), DeviceKey::generate(), DeviceKey::generate());
        let ga = sign_member(&a, F, a.id(), "a", Role::Trusted, 1);
        let ab = sign_member(&a, F, b.id(), "b", Role::Trusted, 2);
        let bc = sign_member(&b, F, c.id(), "c", Role::Trusted, 3);
        let mut m = Membership::new(F, a.id());
        // c's entry first: its signer isn't known yet.
        assert!(m.add([bc.clone()]).is_empty());
        assert!(m.add([ab.clone()]).is_empty(), "the root itself isn't known yet");
        let changed = m.add([ga.clone()]);
        assert_eq!(changed.len(), 3);
        assert!(m.is_trusted(&c.id()));
        assert_eq!(m.get(&c.id()).unwrap().name, "c");
        // Again: nothing new.
        assert!(m.add([ga, ab, bc]).is_empty());
    }

    #[test]
    fn outsiders_and_forgeries_are_rejected() {
        let (a, x, y) = (DeviceKey::generate(), DeviceKey::generate(), DeviceKey::generate());
        let mut m = Membership::new(F, a.id());
        m.add([sign_member(&a, F, a.id(), "a", Role::Trusted, 1)]);
        // An outsider adding itself, or someone else.
        assert!(m.add([sign_member(&x, F, x.id(), "x", Role::Trusted, 2)]).is_empty());
        assert!(m.add([sign_member(&x, F, y.id(), "y", Role::Trusted, 2)]).is_empty());
        // An entry claiming the root added x, signed by x.
        let mut forged = sign_member(&x, F, x.id(), "x", Role::Trusted, 2);
        forged.added_by = a.id();
        assert!(m.add([forged]).is_empty());
        // A real entry, altered.
        let mut altered = sign_member(&a, F, y.id(), "y", Role::Trusted, 2);
        altered.device = x.id();
        assert!(m.add([altered]).is_empty());
        // Another folder's entry.
        assert!(m.add([sign_member(&a, FolderId([2; 16]), y.id(), "y", Role::Trusted, 2)]).is_empty());
        // A blind member can't add anyone, or remove anyone.
        m.add([sign_member(&a, F, y.id(), "nas", Role::Blind, 3)]);
        assert_eq!(m.role(&y.id()), Some(Role::Blind));
        assert!(m.add([sign_member(&y, F, x.id(), "x", Role::Trusted, 4)]).is_empty());
        assert!(m.get(&x.id()).is_none());
        assert!(m.add_removals([sign_removal(&y, F, a.id(), vec![], 5)]).is_empty());
        assert_eq!(m.len(), 2);
        // An outsider's removal, and an altered one.
        assert!(m.add_removals([sign_removal(&x, F, y.id(), vec![], 5)]).is_empty());
        let mut r = sign_removal(&a, F, y.id(), vec![], 5);
        r.device = a.id();
        assert!(m.add_removals([r]).is_empty());
        assert_eq!(m.len(), 2);
    }

    #[test]
    fn duplicate_entries_converge() {
        let (a, b, c) = (DeviceKey::generate(), DeviceKey::generate(), DeviceKey::generate());
        let ga = sign_member(&a, F, a.id(), "a", Role::Trusted, 1);
        let ab = sign_member(&a, F, b.id(), "b", Role::Trusted, 2);
        let ac = sign_member(&a, F, c.id(), "c", Role::Trusted, 3);
        let bc = sign_member(&b, F, c.id(), "c2", Role::Trusted, 4);
        let mut m1 = Membership::new(F, a.id());
        m1.add([ga.clone(), ab.clone(), ac.clone(), bc.clone()]);
        let mut m2 = Membership::new(F, a.id());
        m2.add([bc, ab, ga]);
        m2.add([ac]);
        assert_eq!(m1.get(&c.id()).unwrap().name, "c");
        assert_eq!(m2.get(&c.id()).unwrap().name, "c");
    }

    /// a adds b, b adds c and d; a removes b and re-signs c. b's entries stop
    /// counting: d is out with it, c stays. b's log up to what the removal kept is
    /// still accepted.
    #[test]
    fn removal_takes_out_the_device_and_what_only_it_vouched_for() {
        let (a, b, c, d) = (DeviceKey::generate(), DeviceKey::generate(), DeviceKey::generate(), DeviceKey::generate());
        let entries = vec![
            sign_member(&a, F, a.id(), "a", Role::Trusted, 1),
            sign_member(&a, F, b.id(), "b", Role::Trusted, 2),
            sign_member(&b, F, c.id(), "c", Role::Trusted, 3),
            sign_member(&b, F, d.id(), "d", Role::Trusted, 4),
        ];
        let mut m = Membership::new(F, a.id());
        assert_eq!(m.add(entries.clone()).len(), 4);
        let rm = sign_removal(&a, F, b.id(), vec![(ShortId(7), 10)], 10);
        let keep_c = sign_member(&a, F, c.id(), "c", Role::Trusted, 10);
        // Removal first, re-endorsement later: c drops out for a moment, then is back.
        assert_eq!(m.add_removals([rm.clone()]).len(), 1);
        assert!(!m.is_trusted(&b.id()) && !m.is_trusted(&c.id()) && !m.is_trusted(&d.id()));
        assert_eq!(m.add([keep_c.clone()]).len(), 1);
        assert!(m.is_trusted(&a.id()) && m.is_trusted(&c.id()));
        assert!(!m.is_trusted(&d.id()));
        assert_eq!(m.get(&c.id()).unwrap().name, "c");
        assert!(m.removed(&b.id()).is_some());
        assert!(m.accepts_entry(&b.id(), ShortId(7), 10));
        assert!(!m.accepts_entry(&b.id(), ShortId(7), 11));
        assert!(!m.accepts_entry(&b.id(), ShortId(8), 1));
        // b can't add anyone back, or remove a.
        assert_eq!(m.add([sign_member(&b, F, d.id(), "d", Role::Trusted, 20)]).len(), 1, "stored (b was a member)");
        assert!(!m.is_trusted(&d.id()));
        m.add_removals([sign_removal(&b, F, a.id(), vec![], 5)]);
        assert!(m.is_trusted(&a.id()));
        // Another device, in another order, ends up the same.
        let mut m2 = Membership::new(F, a.id());
        m2.add_removals([rm.clone()]);
        m2.add([keep_c.clone()]);
        m2.add(entries.into_iter().rev());
        m2.add_removals(m.all_removals().cloned().collect::<Vec<_>>());
        m2.add(m.all().cloned().collect::<Vec<_>>());
        let names = |m: &Membership| m.entries().map(|e| e.name.clone()).collect::<Vec<_>>();
        assert_eq!(names(&m), names(&m2));
    }

    /// The root removed: its remover is the new root, and the members it re-signed
    /// stay.
    #[test]
    fn removing_the_root_reroots() {
        let (a, b, c) = (DeviceKey::generate(), DeviceKey::generate(), DeviceKey::generate());
        let mut m = Membership::new(F, a.id());
        m.add([
            sign_member(&a, F, a.id(), "a", Role::Trusted, 1),
            sign_member(&a, F, b.id(), "b", Role::Trusted, 2),
            sign_member(&a, F, c.id(), "c", Role::Trusted, 3),
        ]);
        m.add_removals([sign_removal(&b, F, a.id(), vec![], 10)]);
        assert!(m.is_empty(), "b hasn't re-signed anyone yet");
        m.add([sign_member(&b, F, b.id(), "b", Role::Trusted, 10), sign_member(&b, F, c.id(), "c", Role::Trusted, 10)]);
        assert!(m.is_trusted(&b.id()) && m.is_trusted(&c.id()));
        assert!(!m.is_trusted(&a.id()));
    }

    /// Two devices remove each other: the root's removal wins whatever the times.
    #[test]
    fn root_removals_come_first() {
        let (a, b) = (DeviceKey::generate(), DeviceKey::generate());
        let mut m = Membership::new(F, a.id());
        m.add([sign_member(&a, F, a.id(), "a", Role::Trusted, 1), sign_member(&a, F, b.id(), "b", Role::Trusted, 2)]);
        m.add_removals([sign_removal(&b, F, a.id(), vec![], 1), sign_removal(&a, F, b.id(), vec![], 100)]);
        assert!(m.is_trusted(&a.id()));
        assert!(!m.is_trusted(&b.id()));
    }
}
