//! Membership entries, removals and key grants: signed ones with changes the fuzzer
//! makes, and arbitrary bytes. Decoding and verifying never panic, a changed one never
//! counts, and no changed grant opens.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use wormdrive_core::wire::Role;
use wormdrive_core::{FolderId, KeyGrant, MemberEntry, Removal};
use wormdrive_crypto::{DeviceKey, FolderKey, Membership, grant_key, open_grant, sign_member, sign_removal};

struct Fixture {
    root: DeviceKey,
    other: DeviceKey,
    members: Membership,
    entry: MemberEntry,
    removal: Removal,
    grant: KeyGrant,
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let key = |n: u8| DeviceKey::from_secret(&[n; 32]);
        let (root, other, third) = (key(1), key(3), key(5));
        let mut members = Membership::new(FolderId([1; 16]), root.root_id());
        let list = members.list();
        members.add([
            sign_member(&root, list, &root.identity(), "root", Role::Trusted, 0),
            sign_member(&root, list, &other.identity(), "other", Role::Trusted, 1),
        ]);
        let entry = sign_member(&root, list, &third.identity(), "third", Role::Trusted, 2);
        let removal = sign_removal(&root, list, other.id(), vec![], 3);
        let grant = grant_key(&root, list, 1, &FolderKey::from([7; 32]), &other.identity(), 4).unwrap();
        Fixture { root, other, members, entry, removal, grant }
    })
}

/// Change bytes of `b`: every three bytes of `edits` are a position and a value. Real
/// entries are longer than what libFuzzer makes up.
fn edit(b: &[u8], edits: &[u8]) -> Vec<u8> {
    let mut v = b.to_vec();
    for e in edits.as_chunks::<3>().0 {
        let at = u16::from_le_bytes([e[0], e[1]]) as usize % v.len();
        v[at] ^= e[2];
    }
    v
}

fuzz_target!(|data: &[u8]| {
    let Some((which, edits)) = data.split_first() else { return };
    let f = fixture();
    match which % 4 {
        0 => {
            if let Ok(e) = MemberEntry::from_bytes(&edit(&f.entry.to_bytes(), edits)) {
                let mut m = f.members.clone();
                m.add([e.clone()]);
                assert_eq!(m.len(), if e == f.entry { 3 } else { 2 });
            }
        }
        1 => {
            if let Ok(r) = Removal::from_bytes(&edit(&f.removal.to_bytes(), edits)) {
                let mut m = f.members.clone();
                m.add_removals([r.clone()]);
                assert_eq!(m.is_trusted(&f.other.id()), r != f.removal);
                assert!(m.is_trusted(&f.root.id()));
            }
        }
        2 => {
            if let Ok(g) = KeyGrant::from_bytes(&edit(&f.grant.to_bytes(), edits)) {
                assert_eq!(open_grant(&f.other, &g, &f.root.identity().keys).is_ok(), g == f.grant);
            }
        }
        _ => {
            let _ = (MemberEntry::from_bytes(edits), Removal::from_bytes(edits), KeyGrant::from_bytes(edits));
        }
    }
});
