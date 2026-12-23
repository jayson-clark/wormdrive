//! Cost of sealing and opening records: `cargo run --release -p wormdrive-crypto --example bench`.

use std::time::Instant;

use wormdrive_chunk::{ChunkId, ContentHash};
use wormdrive_core::{FileKind, FolderId, Record, ShortId, VersionVector};
use wormdrive_crypto::{DeviceKey, FolderKeys};

fn main() {
    let keys = FolderKeys::generate(FolderId([1; 16]));
    let dev = DeviceKey::generate();
    let n = 20_000u64;
    let recs: Vec<Record> = (0..n)
        .map(|i| Record {
            path: format!("src/module_{i}/file_{i}.rs"),
            version: [(ShortId(1), i), (ShortId(2), 7)].into_iter().collect::<VersionVector>(),
            kind: FileKind::File,
            exec: false,
            mtime_ns: 1_796_162_670_000_000_000,
            size: 4000,
            content_hash: Some(ContentHash([5; 32])),
            chunks: vec![(ChunkId([6; 32]), 4000)],
            symlink_target: None,
            author: ShortId(1),
            committed_ns: 1_796_162_670_000_000_000,
            batch: None,
            batch_end: None,
            batch_logs: Vec::new(),
        })
        .collect();
    let t = Instant::now();
    let envs: Vec<_> =
        recs.iter().enumerate().map(|(i, r)| keys.seal_record(&dev, ShortId(1), i as u64 + 1, r)).collect();
    let seal = t.elapsed();
    let t = Instant::now();
    for e in &envs {
        keys.open_record(e).unwrap();
    }
    let open = t.elapsed();
    let t = Instant::now();
    for e in &envs {
        keys.decrypt_record(e).unwrap();
    }
    let dec = t.elapsed();
    let per = |d: std::time::Duration| d.as_secs_f64() * 1e6 / n as f64;
    println!("{n} records, {} B sealed each", envs[0].to_bytes().len());
    println!("seal (encrypt + sign):    {:.1} µs/record", per(seal));
    println!("open (verify + decrypt):  {:.1} µs/record (one core)", per(open));
    println!("decrypt only:             {:.1} µs/record", per(dec));
}
