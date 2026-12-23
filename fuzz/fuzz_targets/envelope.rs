//! Arbitrary bytes as a received envelope (must never open unless it's the exact
//! envelope we sealed) and as the record inside one.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use wormdrive_core::{Envelope, FileKind, FolderId, Record, ShortId};
use wormdrive_crypto::{DeviceKey, FolderKeys};

struct Fixture {
    keys: FolderKeys,
    sealed: Envelope,
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let keys = FolderKeys::new(FolderId([1; 16]), &[(0, [9; 32].into())]).unwrap();
        let dev = DeviceKey::from_secret(&[4; 32]);
        let r = Record {
            path: "src/main.rs".into(),
            version: Default::default(),
            kind: FileKind::File,
            exec: false,
            mtime_ns: 1,
            size: 0,
            content_hash: None,
            chunks: Vec::new(),
            symlink_target: None,
            author: ShortId(1),
            committed_ns: 1,
            batch: None,
            batch_end: None,
            batch_logs: Vec::new(),
        };
        let sealed = keys.seal_record(&dev, ShortId(1), 1, &r);
        // Print once so a seed corpus can be made from it.
        if std::env::var_os("WD_FUZZ_SEED").is_some() {
            std::fs::write("envelope.seed", sealed.to_bytes()).unwrap();
        }
        Fixture { keys, sealed }
    })
}

fuzz_target!(|data: &[u8]| {
    if let Ok(r) = Record::from_bytes(data) {
        assert_eq!(Record::from_bytes(&r.to_bytes()).unwrap(), r);
        let _ = wormdrive_core::RelPath::new(&r.path);
    }
    let f = fixture();
    let Ok(e) = Envelope::from_bytes(data) else { return };
    if f.keys.open_record(&e).is_ok() {
        assert_eq!(
            (e.folder, e.origin, e.replica, e.seq, e.epoch, &e.payload),
            (f.sealed.folder, f.sealed.origin, f.sealed.replica, f.sealed.seq, f.sealed.epoch, &f.sealed.payload)
        );
    }
});
