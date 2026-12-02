//! Arbitrary bytes as control-stream and chunk-stream messages: decoding never
//! panics.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wormdrive_core::wire::{self, ChunkReq, ChunkResp, Control};

fuzz_target!(|data: &[u8]| {
    let _ = wire::decode::<Control>(data);
    let _ = wire::decode::<ChunkReq>(data);
    let _ = wire::decode::<ChunkResp>(data);
});
