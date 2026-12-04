//! Arbitrary bytes as what the other side of a pairing sends (never panics, never gets
//! in), and as what one that has the code sends once the channel is up.
#![no_main]

use std::io::{Cursor, Read, Write};

use libfuzzer_sys::fuzz_target;
use wormdrive_crypto::pair::{self, Code, FolderGrant, PeerInfo};
use wormdrive_crypto::{DeviceKey, Membership};

struct Stream(Cursor<Vec<u8>>);

impl Read for Stream {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(b)
    }
}

impl Write for Stream {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(folders) = postcard::from_bytes::<Vec<FolderGrant>>(data) {
        for g in folders {
            let mut m = Membership::new(g.id, g.root);
            m.add(g.members.clone());
            m.add_removals(g.removals.clone());
        }
    }
    let _ = postcard::from_bytes::<Vec<PeerInfo>>(data);
    let me = DeviceKey::from_secret(&[2; 32]);
    let code = Code::parse("000102030405060708090a0b0c0d0e0f").unwrap();
    let r = pair::invite(&mut Stream(Cursor::new(data.to_vec())), &code, &me, |_| panic!("got in"));
    assert!(r.is_err());
    let r = pair::join(&mut Stream(Cursor::new(data.to_vec())), &code, &me, "x", 1, false, |_| panic!("got in"));
    assert!(r.is_err());
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = Code::parse(s);
    }
});
