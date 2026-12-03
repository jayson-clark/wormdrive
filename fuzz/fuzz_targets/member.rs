//! Arbitrary bytes as membership entries, removals and key grants: decoding and
//! verifying never panic, a membership list rooted at a key the fuzzer doesn't
//! have never grows or shrinks, and no grant opens.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wormdrive_core::wire::Role;
use wormdrive_core::{FolderId, KeyGrant, MemberEntry, Removal};
use wormdrive_crypto::{DeviceKey, Membership, open_grant, sign_member};

fuzz_target!(|data: &[u8]| {
    let root = DeviceKey::from_secret(&[1; 32]);
    let other = DeviceKey::from_secret(&[3; 32]);
    let f = FolderId([1; 16]);
    let mut m = Membership::new(f, root.root_id());
    m.add([
        sign_member(&root, f, &root.identity(), "root", Role::Trusted, 0),
        sign_member(&root, f, &other.identity(), "other", Role::Trusted, 1),
    ]);
    let parts: Vec<&[u8]> = data.split(|b| *b == 0xff).collect();
    let entries: Vec<MemberEntry> = parts.iter().filter_map(|c| MemberEntry::from_bytes(c).ok()).collect();
    let removals: Vec<Removal> = parts.iter().filter_map(|c| Removal::from_bytes(c).ok()).collect();
    m.add(entries);
    m.add_removals(removals);
    assert_eq!(m.len(), 2);
    assert!(m.is_trusted(&root.id()) && m.is_trusted(&other.id()));
    for c in &parts {
        if let Ok(g) = KeyGrant::from_bytes(c) {
            assert!(open_grant(&root, &g, &other.identity().keys).is_err());
        }
    }
});
