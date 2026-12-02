//! Arbitrary bytes as membership entries: decoding and verifying never panic, and a
//! membership list rooted at a key the fuzzer doesn't have never grows.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wormdrive_core::wire::Role;
use wormdrive_core::{FolderId, MemberEntry};
use wormdrive_crypto::{DeviceKey, Membership, sign_member};

fuzz_target!(|data: &[u8]| {
    let root = DeviceKey::from_secret(&[1; 32]);
    let f = FolderId([1; 16]);
    let mut m = Membership::new(f, root.id());
    m.add([sign_member(&root, f, root.id(), "root", Role::Trusted, 0)]);
    let entries: Vec<MemberEntry> = data.split(|b| *b == 0xff).filter_map(|c| MemberEntry::from_bytes(c).ok()).collect();
    m.add(entries);
    assert_eq!(m.len(), 1);
});
