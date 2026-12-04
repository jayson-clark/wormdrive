//! Arbitrary bytes as a sealed chunk from a blind peer: must never open to content
//! that doesn't match the id asked for.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wormdrive_core::FolderId;
use wormdrive_crypto::FolderKeys;

fuzz_target!(|data: &[u8]| {
    let keys = FolderKeys::new(FolderId([1; 16]), &[(0, [9; 32].into())]).unwrap();
    let id = keys.chunk_key().id(b"the chunk we asked for");
    if let Ok(p) = keys.open_chunk(&id, data) {
        assert_eq!(keys.chunk_key().id(&p), id);
    }
});
