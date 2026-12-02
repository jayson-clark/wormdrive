//! A folder's membership list (docs/06, "Membership").
//!
//! Each entry says "`device` is a member, with this role and name", signed by the
//! trusted member that added it. The list starts at the folder's root: the device
//! that created the folder, adding itself. An entry counts only if its signer is a
//! trusted member already, so the valid entries form a tree from the root, whatever
//! order they arrive in. Entries are only ever added (removal and key rotation come
//! with `worm device remove`).

use std::collections::BTreeMap;

use wormdrive_core::wire::Role;
use wormdrive_core::{DeviceId, FolderId, MemberEntry};

use crate::DeviceKey;

const MEMBER_SIG: &[u8] = b"wormdrive/v1/member";
/// Entries kept while waiting for the entry that makes their signer a member.
const MAX_ORPHANS: usize = 1024;

fn signed_bytes(e: &MemberEntry) -> Vec<u8> {
    let unsigned = MemberEntry { signature: Vec::new(), ..e.clone() };
    let mut m = MEMBER_SIG.to_vec();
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

#[derive(Debug, Clone)]
pub struct Membership {
    folder: FolderId,
    root: DeviceId,
    members: BTreeMap<DeviceId, MemberEntry>,
    /// Correctly signed, but by a device not (yet) known to be a member.
    orphans: Vec<MemberEntry>,
}

impl Membership {
    pub fn new(folder: FolderId, root: DeviceId) -> Membership {
        Membership { folder, root, members: BTreeMap::new(), orphans: Vec::new() }
    }

    pub fn folder(&self) -> FolderId {
        self.folder
    }

    pub fn root(&self) -> DeviceId {
        self.root
    }

    /// Add entries. Returns the ones that changed the list (new members, or a
    /// preferred entry for a known one), to store and pass on.
    pub fn add(&mut self, entries: impl IntoIterator<Item = MemberEntry>) -> Vec<MemberEntry> {
        let mut changed = Vec::new();
        for e in entries {
            if e.folder != self.folder || !verify_member(&e) {
                continue;
            }
            if self.accepts(&e) {
                self.insert(e, &mut changed);
            } else if self.orphans.len() < MAX_ORPHANS && !self.orphans.contains(&e) {
                self.orphans.push(e);
            }
        }
        // Orphans whose signer just became a member.
        loop {
            let ready: Vec<MemberEntry> = self.orphans.iter().filter(|e| self.accepts(e)).cloned().collect();
            if ready.is_empty() {
                break;
            }
            self.orphans.retain(|o| !ready.contains(o));
            for e in ready {
                self.insert(e, &mut changed);
            }
        }
        changed
    }

    fn accepts(&self, e: &MemberEntry) -> bool {
        if e.device == self.root && e.added_by == self.root {
            return e.role == Role::Trusted;
        }
        self.members.get(&e.added_by).is_some_and(|m| m.role == Role::Trusted)
    }

    fn insert(&mut self, e: MemberEntry, changed: &mut Vec<MemberEntry>) {
        // One entry per device, the same on every device whatever the arrival
        // order: the earliest, then the smallest signature.
        let better = match self.members.get(&e.device) {
            None => true,
            Some(old) => (e.at_ns, &e.signature) < (old.at_ns, &old.signature),
        };
        if better {
            self.members.insert(e.device, e.clone());
            changed.push(e);
        }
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

    /// Every valid entry, in device order.
    pub fn entries(&self) -> impl Iterator<Item = &MemberEntry> {
        self.members.values()
    }

    pub fn len(&self) -> usize {
        self.members.len()
    }

    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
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
        // A blind member can't add anyone.
        m.add([sign_member(&a, F, y.id(), "nas", Role::Blind, 3)]);
        assert_eq!(m.role(&y.id()), Some(Role::Blind));
        assert!(m.add([sign_member(&y, F, x.id(), "x", Role::Trusted, 4)]).is_empty());
        assert!(m.get(&x.id()).is_none());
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
}
