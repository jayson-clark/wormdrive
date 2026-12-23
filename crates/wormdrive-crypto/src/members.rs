//! A folder's membership list (docs/internals/security.md, "Membership").
//!
//! Each entry says "`device` is a member, with this role and name", signed by the
//! trusted member that added it. The list starts at the folder's root: the device
//! that created the folder, adding itself. An entry counts only if its signer is a
//! trusted member, so the valid entries form a tree from the root, whatever order
//! they arrive in.
//!
//! A [`Removal`] takes a device out (docs/internals/security.md, "Revocation and key rotation"). The
//! list is recomputed from everything known, the same way on every device:
//!
//! Entries carry their device's post-quantum keys, and are signed with the signer's.
//! The root's are pinned by fingerprint ([`RootId`]), so the whole tree is.
//!
//! 1. The devices ever added: the tree from the root, ignoring removals.
//! 2. Every removal signed by one that was trusted counts, always. Nothing the signer
//!    controls (a time, an order) can undo another, so a removed device can't get back
//!    in. The price: two devices that remove each other are both out, and whoever holds
//!    a stolen device's keys can take others out too. Those have to pair again.
//! 3. The members: the tree again, without removed devices and without entries they
//!    signed. Whoever removes a device signs new entries for the members it had added,
//!    so they stay. If the root itself was removed, the device that removed it is the
//!    new root (it signs an entry adding itself, and entries for everyone else). If
//!    several did, they're all roots, provided they vouch for each other. To remove a
//!    device that became the root this way, remove the first root again too.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use wormdrive_core::wire::Role;
use wormdrive_core::{DeviceId, DeviceKeys, FolderId, Identity, ListId, MemberEntry, Removal, RootId, ShortId};

use crate::keys::verify_classical_half;
use crate::{DeviceKey, Made, pq, verify_hybrid};

const MEMBER_SIG: &[u8] = b"wormdrive/v2/member";
const REMOVAL_SIG: &[u8] = b"wormdrive/v2/removal";
/// Correctly signed entries kept while their signer isn't known to be a member.
const MAX_ORPHANS: usize = 1024;
/// Entries, and removals, kept that a removed device has signed. More of them would only fill
/// everyone's disk.
const MAX_FROM_REMOVED: usize = 1000;
/// Longest device name, in bytes.
const MAX_NAME: usize = 255;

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

/// `signer` adds `device` to a folder's list.
pub fn sign_member(
    signer: &DeviceKey,
    list: ListId,
    device: &Identity,
    name: &str,
    role: Role,
    at_ns: i64,
) -> MemberEntry {
    let mut e = MemberEntry {
        list,
        device: device.device,
        keys: device.keys.clone(),
        name: name[..name.floor_char_boundary(MAX_NAME)].to_string(),
        role,
        added_by: signer.id(),
        at_ns,
        signature: Vec::new(),
    };
    e.signature = signer.sign_hybrid(&signed_bytes(&e));
    e
}

/// Is the entry signed by the device it names as `added_by`, whose keys are `keys`?
pub fn verify_member(e: &MemberEntry, keys: &DeviceKeys) -> bool {
    verify_hybrid(&e.added_by, keys, &signed_bytes(e), &e.signature)
}

/// `signer` removes `device` from a folder's list; of `device`'s log, entries up to `keep`
/// (per replica) are still accepted.
pub fn sign_removal(
    signer: &DeviceKey,
    list: ListId,
    device: DeviceId,
    keep: Vec<(ShortId, u64)>,
    at_ns: i64,
) -> Removal {
    let mut r = Removal { list, device, by: signer.id(), at_ns, keep, signature: Vec::new() };
    r.signature = signer.sign_hybrid(&removal_bytes(&r));
    r
}

/// `keys`: those of `r.by`.
pub fn verify_removal(r: &Removal, keys: &DeviceKeys) -> bool {
    verify_hybrid(&r.by, keys, &removal_bytes(r), &r.signature)
}

#[derive(Debug, Clone)]
pub struct Membership {
    folder: FolderId,
    root: RootId,
    /// Every verified entry in the tree of devices ever added (by signature).
    known: BTreeMap<Vec<u8>, MemberEntry>,
    /// Verified removals (by signature).
    removals: BTreeMap<Vec<u8>, Removal>,
    /// Correctly signed entries whose signer isn't (yet) in the tree.
    orphans: Vec<MemberEntry>,
    /// Computed: the members, one entry per device.
    members: BTreeMap<DeviceId, MemberEntry>,
    /// Computed: removed devices, with their removals.
    removed: BTreeMap<DeviceId, Vec<Removal>>,
}

impl Membership {
    pub fn new(folder: FolderId, root: RootId) -> Membership {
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

    /// The list made of these: what was stored, or sent as a whole.
    pub fn load(folder: FolderId, root: RootId, entries: Vec<MemberEntry>, removals: Vec<Removal>) -> Membership {
        let mut m = Membership::new(folder, root);
        m.add(entries.clone());
        // Which of two entries with different keys counts can depend on who was removed.
        if !m.add_removals(removals).is_empty() {
            m.add(entries);
        }
        m
    }

    pub fn folder(&self) -> FolderId {
        self.folder
    }

    pub fn root(&self) -> RootId {
        self.root
    }

    /// What entries, removals and grants for this list are signed for.
    pub fn list(&self) -> ListId {
        ListId { folder: self.folder, root: self.root }
    }

    /// Add entries. Returns the ones new to the tree, to store and pass on (the
    /// list of members itself may or may not have changed).
    pub fn add(&mut self, entries: impl IntoIterator<Item = MemberEntry>) -> Vec<MemberEntry> {
        let mut fresh = Vec::new();
        for e in entries {
            if e.list != self.list()
                || self.known.contains_key(&e.signature)
                || !pq::well_formed(&e.keys)
                || e.name.len() > MAX_NAME
            {
                continue;
            }
            // The rest of the signature is checked once the signer's keys are known.
            if !verify_classical_half(&e.added_by, &signed_bytes(&e), &e.signature) {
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
            let ever = self.ever();
            let (ready, rest): (Vec<_>, Vec<_>) = pending
                .into_iter()
                .partition(|e| self.is_genesis(e) || ever.get(&e.added_by).is_some_and(|m| m.role == Role::Trusted));
            pending = rest;
            if ready.is_empty() {
                break;
            }
            for e in ready {
                let signer = if self.is_genesis(&e) { Some(&e.keys) } else { ever.get(&e.added_by).map(|m| &m.keys) };
                // A device's keys never change, so an entry giving it other ones is
                // an attempt to take over its identity.
                if !signer.is_some_and(|k| verify_member(&e, k))
                    || self.full(&e.added_by, self.known.values().map(|k| &k.added_by))
                    || self.keys_conflict(&e)
                {
                    continue;
                }
                // What a removed device said about this one's keys.
                self.known.retain(|_, k| k.device != e.device || k.keys == e.keys);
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
        let ever = self.ever();
        let mut added = Vec::new();
        for r in removals {
            if r.list != self.list()
                || self.removals.contains_key(&r.signature)
                || !ever.get(&r.by).is_some_and(|m| m.role == Role::Trusted && verify_removal(&r, &m.keys))
                || self.full(&r.by, self.removals.values().map(|r| &r.by))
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

    /// The devices ever added, removals ignored.
    fn ever(&self) -> BTreeMap<DeviceId, MemberEntry> {
        tree(&[self.root.device], self.known.values(), &HashSet::new())
    }

    /// The root adding itself, with the keys pinned for it.
    fn is_genesis(&self, e: &MemberEntry) -> bool {
        e.device == self.root.device
            && e.added_by == self.root.device
            && e.role == Role::Trusted
            && crate::ct_eq(&e.keys.fingerprint(), &self.root.keys)
    }

    /// Does an entry give a device other keys than it has? A member's word counts for more
    /// than that of devices that aren't members any more: one of those could have made up keys
    /// for a device that the others didn't know yet.
    fn keys_conflict(&self, e: &MemberEntry) -> bool {
        let mut others = self.known.values().filter(|k| k.device == e.device && k.keys != e.keys);
        (e.device == self.root.device && e.keys.fingerprint() != self.root.keys)
            || others.any(|k| !self.is_trusted(&e.added_by) || self.is_trusted(&k.added_by))
    }

    /// Did a removed device sign too many of these?
    fn full<'a>(&self, by: &DeviceId, signers: impl Iterator<Item = &'a DeviceId>) -> bool {
        self.removed.contains_key(by) && signers.filter(|d| *d == by).count() >= MAX_FROM_REMOVED
    }

    fn recompute(&mut self) {
        let ever = self.ever();
        let mut removed: BTreeMap<DeviceId, Vec<Removal>> = BTreeMap::new();
        for r in self.removals.values() {
            if r.device != r.by && ever.get(&r.by).is_some_and(|m| m.role == Role::Trusted) {
                removed.entry(r.device).or_default().push(r.clone());
            }
        }
        self.removed = removed;
        self.members = self.without(&self.removed.keys().copied().collect());
    }

    /// The members if, of the removed devices, only `out` had been.
    fn without(&self, out: &HashSet<DeviceId>) -> BTreeMap<DeviceId, MemberEntry> {
        let roots = match self.removed.get(&self.root.device).filter(|_| out.contains(&self.root.device)) {
            None => vec![self.root.device],
            Some(by) => self.new_roots(by, out),
        };
        tree(&roots, self.known.values(), out)
    }

    /// Is a key out of reach of every removed device? It went at most to who was a trusted
    /// member when it was made: if a device removed since was one, it may have the key. What
    /// only removed devices say about a key doesn't count.
    pub fn shuts_out(&self, key: &Made) -> bool {
        let out: HashSet<DeviceId> = key.without.iter().filter(|d| self.removed.contains_key(d)).copied().collect();
        let then = self.without(&out);
        let trusted = |d: &DeviceId| then.get(d).is_some_and(|m| m.role == Role::Trusted);
        (out.is_empty() || key.by.iter().any(|d| self.is_trusted(d) && trusted(d))) && !self.removed.keys().any(trusted)
    }

    /// The root was removed: those who did it take its place, if they still stand
    /// without what removed devices vouched for, and all the others who did it (even
    /// those removed since) vouched for them. A device the old root slips in and has
    /// "remove" it can't get that.
    fn new_roots(&self, removals: &[Removal], out: &HashSet<DeviceId>) -> Vec<DeviceId> {
        let mut others = out.clone();
        others.remove(&self.root.device);
        let standing = tree(&[self.root.device], self.known.values(), &others);
        let by: BTreeSet<DeviceId> = removals.iter().map(|r| r.by).collect();
        let vouches = |a: &DeviceId, b: &DeviceId| {
            self.known.values().any(|e| e.added_by == *a && e.device == *b && e.role == Role::Trusted)
        };
        let stands = |d: &DeviceId| !out.contains(d) && standing.get(d).is_some_and(|m| m.role == Role::Trusted);
        by.iter().filter(|d| stands(d) && by.iter().all(|o| o == *d || vouches(o, d))).copied().collect()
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

    /// A device's name: from its membership, or (once removed) what it was called.
    pub fn name(&self, device: &DeviceId) -> Option<String> {
        let known = || self.known.values().filter(|e| e.device == *device).min_by_key(|e| (e.at_ns, &e.signature));
        self.get(device).or_else(known).map(|e| e.name.clone())
    }

    /// A removal of `device`, if it was removed: a current member's, if there's one.
    pub fn removed(&self, device: &DeviceId) -> Option<&Removal> {
        let r = self.removed.get(device)?;
        r.iter().find(|r| self.members.contains_key(&r.by)).or(r.first())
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
        let Some(removals) = self.removed.get(origin) else { return false };
        let keeps = |r: &Removal| r.keep.iter().any(|(s, k)| *s == replica && seq <= *k);
        // Members decide; with none of them left, all removals have to agree.
        let mut theirs = removals.iter().filter(|r| self.members.contains_key(&r.by)).peekable();
        if theirs.peek().is_some() { theirs.any(keeps) } else { removals.iter().all(keeps) }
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

/// The members reachable from the roots through entries whose signer is a trusted
/// member, leaving out `removed` devices and what they signed. One entry per
/// device: a trusted one, then the earliest, then the smallest signature (so names
/// agree everywhere). Trusted first, because whoever signs an entry picks its time: a
/// removed device could otherwise make its remover a blind member after the fact, and
/// so void its own removal. It also means trust only grows in here, so the order the
/// entries are looked at doesn't matter.
fn tree<'a>(
    roots: &[DeviceId],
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
            let ok = if e.device == e.added_by && roots.contains(&e.device) {
                e.role == Role::Trusted
            } else {
                members.get(&e.added_by).is_some_and(|m| m.role == Role::Trusted)
            };
            if !ok {
                continue;
            }
            let better = match members.get(&e.device) {
                None => true,
                Some(old) => {
                    let rank = |m: &MemberEntry| (m.role != Role::Trusted, m.at_ns);
                    (rank(e), &e.signature) < (rank(old), &old.signature)
                }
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

    fn list(root: &DeviceKey) -> ListId {
        ListId { folder: F, root: root.root_id() }
    }

    #[test]
    fn tree_from_root_in_any_order() {
        let (a, b, c) = (DeviceKey::generate(), DeviceKey::generate(), DeviceKey::generate());
        let ga = sign_member(&a, list(&a), &a.identity(), "a", Role::Trusted, 1);
        let ab = sign_member(&a, list(&a), &b.identity(), "b", Role::Trusted, 2);
        let bc = sign_member(&b, list(&a), &c.identity(), "c", Role::Trusted, 3);
        let mut m = Membership::new(F, a.root_id());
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

    /// A removed device can still sign entries dated before its removal. Making its
    /// remover a blind member must not void what that did.
    #[test]
    fn a_removed_device_cant_demote_its_remover() {
        let (a, b, t) = (DeviceKey::generate(), DeviceKey::generate(), DeviceKey::generate());
        for (remover, evil_role) in [(&a, Role::Blind), (&b, Role::Blind)] {
            let mut m = Membership::new(F, a.root_id());
            m.add([
                sign_member(&a, list(&a), &a.identity(), "a", Role::Trusted, 1),
                sign_member(&a, list(&a), &b.identity(), "b", Role::Trusted, 2),
                sign_member(&a, list(&a), &t.identity(), "t", Role::Trusted, 3),
            ]);
            m.add_removals([sign_removal(remover, list(&a), t.id(), vec![], 10)]);
            assert!(!m.is_trusted(&t.id()));
            m.add([sign_member(&t, list(&a), &remover.identity(), "x", evil_role, 0)]);
            assert!(!m.is_trusted(&t.id()), "back in");
            assert!(m.is_trusted(&remover.id()), "demoted");
            // The other way around: the entry is known before the removal arrives.
            let mut m2 = Membership::new(F, a.root_id());
            m2.add(m.all().cloned().collect::<Vec<_>>());
            m2.add_removals(m.all_removals().cloned().collect::<Vec<_>>());
            assert!(!m2.is_trusted(&t.id()) && m2.is_trusted(&remover.id()));
        }
    }

    /// Recovering on a new device starts a new list, since the devices of the old one may be
    /// in someone else's hands. One that survived pairs again, with the identity it had. What
    /// it signed for the old list must not count in the new one.
    #[test]
    fn a_new_list_has_nothing_of_the_old_one() {
        let (new, survivor, stolen) = (DeviceKey::generate(), DeviceKey::generate(), DeviceKey::generate());
        let mut old = Membership::new(F, survivor.root_id());
        old.add([
            sign_member(&survivor, list(&survivor), &survivor.identity(), "survivor", Role::Trusted, 1),
            sign_member(&survivor, list(&survivor), &stolen.identity(), "stolen", Role::Trusted, 2),
        ]);
        assert!(old.is_trusted(&stolen.id()));
        let mut m = Membership::new(F, new.root_id());
        m.add([
            sign_member(&new, list(&new), &new.identity(), "new", Role::Trusted, 10),
            sign_member(&new, list(&new), &survivor.identity(), "survivor", Role::Trusted, 11),
        ]);
        m.add(old.all().cloned().collect::<Vec<_>>());
        assert!(m.is_trusted(&survivor.id()));
        assert!(!m.is_trusted(&stolen.id()), "the stolen device is a member again");
        // Nor does what it removed from the old one.
        let gone = |l| sign_removal(&survivor, l, new.id(), vec![], 5);
        assert!(m.add_removals([gone(list(&survivor))]).is_empty() && m.is_trusted(&new.id()));
        assert_eq!(m.add_removals([gone(list(&new))]).len(), 1);
    }

    #[test]
    fn outsiders_and_forgeries_are_rejected() {
        let (a, x, y) = (DeviceKey::generate(), DeviceKey::generate(), DeviceKey::generate());
        let mut m = Membership::new(F, a.root_id());
        m.add([sign_member(&a, list(&a), &a.identity(), "a", Role::Trusted, 1)]);
        // An outsider adding itself, or someone else.
        assert!(m.add([sign_member(&x, list(&a), &x.identity(), "x", Role::Trusted, 2)]).is_empty());
        assert!(m.add([sign_member(&x, list(&a), &y.identity(), "y", Role::Trusted, 2)]).is_empty());
        // An entry claiming the root added x, signed by x.
        let mut forged = sign_member(&x, list(&a), &x.identity(), "x", Role::Trusted, 2);
        forged.added_by = a.id();
        assert!(m.add([forged]).is_empty());
        // A real entry, altered.
        let mut altered = sign_member(&a, list(&a), &y.identity(), "y", Role::Trusted, 2);
        altered.device = x.id();
        assert!(m.add([altered]).is_empty());
        // Another folder's entry.
        assert!(
            m.add([sign_member(
                &a,
                ListId { folder: FolderId([2; 16]), ..list(&a) },
                &y.identity(),
                "y",
                Role::Trusted,
                2
            )])
            .is_empty()
        );
        // A blind member can't add anyone, or remove anyone.
        m.add([sign_member(&a, list(&a), &y.identity(), "nas", Role::Blind, 3)]);
        assert_eq!(m.role(&y.id()), Some(Role::Blind));
        assert!(m.add([sign_member(&y, list(&a), &x.identity(), "x", Role::Trusted, 4)]).is_empty());
        assert!(m.get(&x.id()).is_none());
        assert!(m.add_removals([sign_removal(&y, list(&a), a.id(), vec![], 5)]).is_empty());
        assert_eq!(m.len(), 2);
        // An outsider's removal, and an altered one.
        assert!(m.add_removals([sign_removal(&x, list(&a), y.id(), vec![], 5)]).is_empty());
        let mut r = sign_removal(&a, list(&a), y.id(), vec![], 5);
        r.device = a.id();
        assert!(m.add_removals([r]).is_empty());
        assert_eq!(m.len(), 2);
    }

    #[test]
    fn duplicate_entries_converge() {
        let (a, b, c) = (DeviceKey::generate(), DeviceKey::generate(), DeviceKey::generate());
        let ga = sign_member(&a, list(&a), &a.identity(), "a", Role::Trusted, 1);
        let ab = sign_member(&a, list(&a), &b.identity(), "b", Role::Trusted, 2);
        let ac = sign_member(&a, list(&a), &c.identity(), "c", Role::Trusted, 3);
        let bc = sign_member(&b, list(&a), &c.identity(), "c2", Role::Trusted, 4);
        let mut m1 = Membership::new(F, a.root_id());
        m1.add([ga.clone(), ab.clone(), ac.clone(), bc.clone()]);
        let mut m2 = Membership::new(F, a.root_id());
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
            sign_member(&a, list(&a), &a.identity(), "a", Role::Trusted, 1),
            sign_member(&a, list(&a), &b.identity(), "b", Role::Trusted, 2),
            sign_member(&b, list(&a), &c.identity(), "c", Role::Trusted, 3),
            sign_member(&b, list(&a), &d.identity(), "d", Role::Trusted, 4),
        ];
        let mut m = Membership::new(F, a.root_id());
        assert_eq!(m.add(entries.clone()).len(), 4);
        let rm = sign_removal(&a, list(&a), b.id(), vec![(ShortId(7), 10)], 10);
        let keep_c = sign_member(&a, list(&a), &c.identity(), "c", Role::Trusted, 10);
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
        // b can't add anyone back.
        assert_eq!(
            m.add([sign_member(&b, list(&a), &d.identity(), "d", Role::Trusted, 20)]).len(),
            1,
            "stored (b was a member)"
        );
        assert!(!m.is_trusted(&d.id()));
        // Another device, in another order, ends up the same.
        let mut m2 = Membership::new(F, a.root_id());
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
        let mut m = Membership::new(F, a.root_id());
        m.add([
            sign_member(&a, list(&a), &a.identity(), "a", Role::Trusted, 1),
            sign_member(&a, list(&a), &b.identity(), "b", Role::Trusted, 2),
            sign_member(&a, list(&a), &c.identity(), "c", Role::Trusted, 3),
        ]);
        m.add_removals([sign_removal(&b, list(&a), a.id(), vec![], 10)]);
        assert!(m.is_empty(), "b hasn't re-signed anyone yet");
        m.add([
            sign_member(&b, list(&a), &b.identity(), "b", Role::Trusted, 10),
            sign_member(&b, list(&a), &c.identity(), "c", Role::Trusted, 10),
        ]);
        assert!(m.is_trusted(&b.id()) && m.is_trusted(&c.id()));
        assert!(!m.is_trusted(&a.id()));
    }

    /// A stolen device that was removed can't come back, whatever it signs and backdates.
    #[test]
    fn a_removed_device_stays_out() {
        let (a, b, c, b2) =
            (DeviceKey::generate(), DeviceKey::generate(), DeviceKey::generate(), DeviceKey::generate());
        for root in [&a, &b] {
            let other = if root.id() == a.id() { &b } else { &a };
            let mut m = Membership::new(F, root.root_id());
            m.add([
                sign_member(root, list(root), &root.identity(), "root", Role::Trusted, 1),
                sign_member(root, list(root), &other.identity(), "other", Role::Trusted, 2),
                sign_member(root, list(root), &c.identity(), "c", Role::Trusted, 3),
            ]);
            m.add_removals([sign_removal(&a, list(root), b.id(), vec![], 100)]);
            let resign = |d: &DeviceKey| sign_member(&a, list(root), &d.identity(), "d", Role::Trusted, 100);
            m.add([resign(&a), resign(&c)]);
            assert!(m.is_trusted(&a.id()) && m.is_trusted(&c.id()) && !m.is_trusted(&b.id()));
            // It adds a device of its own, which removes others.
            m.add([
                sign_member(&b, list(root), &b2.identity(), "b2", Role::Trusted, 0),
                sign_member(&b2, list(root), &b2.identity(), "b2", Role::Trusted, 0),
            ]);
            m.add_removals([sign_removal(&b2, list(root), b.id(), vec![(ShortId(1), 99)], 0)]);
            assert!(!m.accepts_entry(&b.id(), ShortId(1), 1));
            m.add_removals([sign_removal(&b, list(root), a.id(), vec![], 0)]);
            m.add_removals([sign_removal(&b2, list(root), a.id(), vec![], 0)]);
            for d in [&a, &b, &b2] {
                assert!(!m.is_trusted(&d.id()), "both are out, and what b added");
            }
        }
    }

    /// The root is removed, and later the device that took its place.
    #[test]
    fn the_next_root_can_be_removed() {
        let (r, a, b) = (DeviceKey::generate(), DeviceKey::generate(), DeviceKey::generate());
        let mut m = Membership::new(F, r.root_id());
        m.add([&r, &a, &b].map(|d| sign_member(&r, list(&r), &d.identity(), "d", Role::Trusted, 1)));
        m.add_removals([sign_removal(&a, list(&r), r.id(), vec![], 5)]);
        m.add([&a, &b].map(|d| sign_member(&a, list(&r), &d.identity(), "d", Role::Trusted, 5)));
        assert_eq!(m.len(), 2);
        m.add_removals([sign_removal(&b, list(&r), a.id(), vec![], 6), sign_removal(&b, list(&r), r.id(), vec![], 6)]);
        m.add([sign_member(&b, list(&r), &b.identity(), "b", Role::Trusted, 6)]);
        assert!(m.is_trusted(&b.id()) && m.len() == 1);
    }

    /// Two devices remove the root before hearing from each other: everyone else stays.
    /// A device the old root adds and has "remove" it can't take over.
    #[test]
    fn several_remove_the_root() {
        let (r, a, b, c, r2) = (
            DeviceKey::generate(),
            DeviceKey::generate(),
            DeviceKey::generate(),
            DeviceKey::generate(),
            DeviceKey::generate(),
        );
        let mut m = Membership::new(F, r.root_id());
        m.add([&r, &a, &b, &c].map(|d| sign_member(&r, list(&r), &d.identity(), "d", Role::Trusted, 1)));
        for by in [&a, &b] {
            m.add_removals([sign_removal(by, list(&r), r.id(), vec![], 5)]);
            m.add([&a, &b, &c].map(|d| sign_member(by, list(&r), &d.identity(), "d", Role::Trusted, 5)));
        }
        assert_eq!(m.len(), 3);
        m.add([&r2, &a].map(|d| sign_member(&r, list(&r), &d.identity(), "d", Role::Trusted, 0)));
        m.add([&r2].map(|d| sign_member(&r2, list(&r), &d.identity(), "d", Role::Trusted, 0)));
        m.add_removals([sign_removal(&r2, list(&r), r.id(), vec![], 0)]);
        assert!(!m.is_trusted(&r2.id()));
    }

    /// A device about to be removed gives one that the others don't know yet made-up keys.
    /// Once it's out, the real ones count, in whatever order everything arrives.
    #[test]
    fn made_up_keys_go_with_the_device_that_made_them_up() {
        let [a, x, d] = [(); 3].map(|_| DeviceKey::generate());
        let ga = sign_member(&a, list(&a), &a.identity(), "a", Role::Trusted, 1);
        let ax = sign_member(&a, list(&a), &x.identity(), "x", Role::Trusted, 2);
        let fake = Identity { device: d.id(), keys: DeviceKey::generate().identity().keys };
        let xd = sign_member(&x, list(&a), &fake, "d", Role::Trusted, 3);
        let ad = sign_member(&a, list(&a), &d.identity(), "d", Role::Trusted, 4);
        let r = sign_removal(&a, list(&a), x.id(), vec![], 5);
        let real = |m: &Membership| m.get(&d.id()).is_some_and(|e| e.keys == d.identity().keys);
        let mut m = Membership::new(F, a.root_id());
        m.add([ga.clone(), ax.clone(), xd.clone()]);
        assert!(m.is_trusted(&d.id()) && m.add([ad.clone()]).is_empty(), "the first one counts");
        m.add_removals([r.clone()]);
        assert_eq!(m.add([ad.clone()]).len(), 1);
        assert!(real(&m) && m.add([xd.clone()]).is_empty() && real(&m));
        for all in [vec![ga.clone(), ax.clone(), xd.clone(), ad.clone()], vec![ga.clone(), ax.clone(), ad, xd.clone()]]
        {
            let n = Membership::load(F, a.root_id(), all, vec![r.clone()]);
            assert!(real(&n));
            assert!(n.all().eq(m.all()), "the same list everywhere");
        }
        // Added by a member that comes later in the tree than the removed device.
        let [b, c] = [(); 2].map(|_| DeviceKey::generate());
        let ab = sign_member(&a, list(&a), &b.identity(), "b", Role::Trusted, 6);
        let bc = sign_member(&b, list(&a), &c.identity(), "c", Role::Trusted, 7);
        let cd = sign_member(&c, list(&a), &d.identity(), "d", Role::Trusted, 8);
        assert!(real(&Membership::load(F, a.root_id(), vec![ga, ax, xd, ab, bc, cd], vec![r])));
    }

    /// A removed device can't fill the others' disks with entries.
    #[test]
    fn a_removed_device_signs_only_so_much() {
        let [a, x] = [(); 2].map(|_| DeviceKey::generate());
        let mut m = Membership::new(F, a.root_id());
        let by = |k: &DeviceKey, n: i64| sign_member(k, list(&a), &x.identity(), "x", Role::Trusted, n);
        m.add([sign_member(&a, list(&a), &a.identity(), "a", Role::Trusted, 1), by(&a, 2)]);
        m.add_removals([sign_removal(&a, list(&a), x.id(), vec![], 3)]);
        let many = MAX_FROM_REMOVED as i64;
        assert_eq!(m.add((0..many + 5).map(|n| by(&x, n))).len(), MAX_FROM_REMOVED);
        assert!(m.add([by(&x, many + 9)]).is_empty() && m.add([by(&a, 9)]).len() == 1);
        let gone = |n| sign_removal(&x, list(&a), a.id(), vec![], n);
        assert_eq!(m.add_removals((0..many + 5).map(gone)).len(), MAX_FROM_REMOVED);
    }

    /// Someone who broke the members' Ed25519 keys still can't add or remove anyone,
    /// or take over a member's identity.
    #[test]
    fn broken_ed25519_is_not_enough() {
        let (a, b, x) = (DeviceKey::generate(), DeviceKey::generate(), DeviceKey::generate());
        let (fa, fb) = (a.quantum_forger(), b.quantum_forger());
        assert_eq!(fa.id(), a.id());
        // Before the real root entry is known, and after.
        let mut m = Membership::new(F, a.root_id());
        assert!(m.add([sign_member(&fa, list(&a), &fa.identity(), "a", Role::Trusted, 0)]).is_empty());
        m.add([
            sign_member(&a, list(&a), &a.identity(), "a", Role::Trusted, 1),
            sign_member(&a, list(&a), &b.identity(), "b", Role::Trusted, 2),
        ]);
        assert_eq!(m.len(), 2);
        assert!(m.add([sign_member(&fa, list(&a), &x.identity(), "x", Role::Trusted, 0)]).is_empty());
        assert!(m.add([sign_member(&fb, list(&a), &fb.identity(), "b", Role::Trusted, 0)]).is_empty());
        assert!(m.add_removals([sign_removal(&fa, list(&a), b.id(), vec![], 5)]).is_empty());
        // A real member (say, one that's removed later) can't give b other keys either.
        assert!(m.add([sign_member(&a, list(&a), &fb.identity(), "b", Role::Trusted, 0)]).is_empty());
        assert_eq!(m.get(&b.id()).unwrap().keys, b.identity().keys);
        assert_eq!(m.len(), 2);
    }
}
