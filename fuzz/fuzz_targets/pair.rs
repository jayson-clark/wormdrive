//! Arbitrary bytes as what the other side of a pairing sends: never panics, never
//! gets past the PAKE.
#![no_main]

use std::io::{Cursor, Read, Write};

use libfuzzer_sys::fuzz_target;
use wormdrive_crypto::DeviceKey;
use wormdrive_crypto::pair::{self, Code};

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
    let me = DeviceKey::from_secret(&[2; 32]);
    let code = Code::parse("7-abandon-ability-able").unwrap();
    let r = pair::invite(&mut Stream(Cursor::new(data.to_vec())), &code, &me, |_| panic!("got past the PAKE"));
    assert!(r.is_err());
    let r = pair::join(&mut Stream(Cursor::new(data.to_vec())), &code, &me, "x", 1, false, |_| panic!("got past the PAKE"));
    assert!(r.is_err());
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = Code::parse(s);
    }
});
