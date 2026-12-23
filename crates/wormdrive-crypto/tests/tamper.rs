//! Randomized tampering: everything that arrives from the network or a file is
//! mutated at random (bit flips, byte changes, truncation, insertion, splicing) and
//! must be rejected, never accepted as something else, and never panic.
//!
//! `WD_TAMPER_ITERS=n` runs more iterations. The `fuzz/` directory has the same
//! targets for cargo-fuzz (coverage-guided).

use std::io::{Cursor, Read, Write};

use wormdrive_chunk::ChunkId;
use wormdrive_core::wire::Role;
use wormdrive_core::{Envelope, FileKind, FolderId, ListId, MemberEntry, Record, ShortId, VersionVector};
use wormdrive_crypto::pair::{self, Code};
use wormdrive_crypto::recovery::{self, KdfParams, KitContents};
use wormdrive_crypto::{DeviceKey, FolderKeys, sign_member, verify_member};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

fn iters(default: usize) -> usize {
    std::env::var("WD_TAMPER_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// Mutate `b` in 1–4 random ways; `other` is spliced from sometimes.
fn mutate(rng: &mut Rng, b: &[u8], other: &[u8]) -> Vec<u8> {
    let mut v = b.to_vec();
    for _ in 0..1 + rng.below(4) {
        match rng.below(6) {
            0 if !v.is_empty() => {
                let i = rng.below(v.len());
                v[i] ^= 1 << rng.below(8);
            }
            1 if !v.is_empty() => {
                let i = rng.below(v.len());
                v[i] = rng.next() as u8;
            }
            2 if !v.is_empty() => {
                let n = rng.below(v.len());
                v.truncate(n);
            }
            3 => {
                let i = rng.below(v.len() + 1);
                v.insert(i, rng.next() as u8);
            }
            4 if !other.is_empty() && !v.is_empty() => {
                let i = rng.below(v.len());
                let j = rng.below(other.len());
                let n = rng.below((v.len() - i).min(other.len() - j)) + 1;
                v[i..i + n].copy_from_slice(&other[j..j + n]);
            }
            _ if !v.is_empty() => {
                let i = rng.below(v.len());
                v.remove(i);
            }
            _ => v.push(rng.next() as u8),
        }
    }
    v
}

fn record(path: &str, size: u64) -> Record {
    Record {
        path: path.into(),
        version: [(ShortId(1), 2)].into_iter().collect::<VersionVector>(),
        kind: FileKind::File,
        exec: false,
        mtime_ns: 5,
        size,
        content_hash: None,
        chunks: vec![(ChunkId([3; 32]), size as u32)],
        symlink_target: None,
        author: ShortId(1),
        committed_ns: 6,
        batch: None,
        batch_end: None,
        batch_logs: Vec::new(),
    }
}

#[test]
fn tampered_envelopes_never_open() {
    let mut rng = Rng(1);
    let keys = FolderKeys::generate(FolderId([1; 16]));
    let dev = DeviceKey::generate();
    let a = keys.seal_record(&dev, ShortId(7), 1, &record("src/main.rs", 10));
    let b = keys.seal_record(&dev, ShortId(7), 2, &record("secret/.env", 20));
    let (ab, bb) = (a.to_bytes(), b.to_bytes());
    let mut decoded = 0;
    for _ in 0..iters(20_000) {
        let m = mutate(&mut rng, &ab, &bb);
        let Ok(e) = Envelope::from_bytes(&m) else { continue };
        decoded += 1;
        // Only an envelope identical in every signed field may open, and then only
        // to the original record.
        if let Ok(r) = keys.open_record(&e) {
            {
                assert!(
                    e.folder == a.folder
                        && e.origin == a.origin
                        && e.replica == a.replica
                        && e.seq == a.seq
                        && e.epoch == a.epoch
                        && e.payload == a.payload,
                    "a tampered envelope opened"
                );
                assert_eq!(r, record("src/main.rs", 10));
            }
        }
    }
    assert!(decoded > 1000, "too few mutations decoded ({decoded}) to mean much");
}

#[test]
fn tampered_chunks_never_open() {
    let mut rng = Rng(2);
    let keys = FolderKeys::generate(FolderId([1; 16]));
    let data: Vec<u8> = (0..5000u32).map(|i| (i * 7) as u8).collect();
    let id = keys.chunk_key().id(&data);
    let other = keys.seal_chunk(&keys.chunk_key().id(b"x"), b"x");
    let sealed = keys.seal_chunk(&id, &data);
    for _ in 0..iters(20_000) {
        let m = mutate(&mut rng, &sealed, &other);
        if let Ok(p) = keys.open_chunk(&id, &m) {
            assert_eq!(p, data, "a tampered chunk opened to other content");
            assert_eq!(m, sealed);
        }
    }
    // The trusted-path check: a chunk's content must hash to its id.
    for _ in 0..iters(20_000) / 10 {
        let m = mutate(&mut rng, &data, b"");
        if m != data {
            assert_ne!(keys.chunk_key().id(&m), id);
        }
    }
}

#[test]
fn tampered_member_entries_never_verify() {
    let mut rng = Rng(3);
    let a = DeviceKey::generate();
    let list = ListId { folder: FolderId([1; 16]), root: a.root_id() };
    let e = sign_member(&a, list, &DeviceKey::generate().identity(), "laptop", Role::Trusted, 5);
    let other = sign_member(&a, list, &a.identity(), "a", Role::Trusted, 1).to_bytes();
    let eb = e.to_bytes();
    for _ in 0..iters(20_000) {
        let m = mutate(&mut rng, &eb, &other);
        let Ok(x) = MemberEntry::from_bytes(&m) else { continue };
        if verify_member(&x, &a.identity().keys) {
            assert_eq!(
                (x.list, x.identity(), &x.name, x.role, x.added_by, x.at_ns),
                (e.list, e.identity(), &e.name, e.role, e.added_by, e.at_ns),
                "a tampered member entry verified"
            );
        }
    }
}

/// A byte stream fed from fuzz input; writes go nowhere.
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

#[test]
fn pairing_survives_garbage() {
    let mut rng = Rng(4);
    let me = DeviceKey::generate();
    let code = Code::new(Vec::new());
    // A plausible first message to mutate from.
    let mut valid = Vec::new();
    {
        struct Capture<'a>(&'a mut Vec<u8>);
        impl Read for Capture<'_> {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Ok(0)
            }
        }
        impl Write for Capture<'_> {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let _ = pair::join(&mut Capture(&mut valid), &code, &me, "x", 1, false, |_| Ok(()));
    }
    for _ in 0..iters(3_000) {
        let input = mutate(&mut rng, &valid, &valid);
        let mut s = Stream(Cursor::new(input.clone()));
        let r = pair::invite(&mut s, &code, &me, |_| panic!("garbage must not get in"));
        assert!(r.is_err());
        let mut s = Stream(Cursor::new(input));
        assert!(pair::join(&mut s, &code, &me, "x", 1, false, |_| panic!("garbage must not be granted")).is_err());
        let typed: String = (0..rng.below(40)).map(|_| (32 + rng.below(95)) as u8 as char).collect();
        let _ = Code::parse(&typed);
    }
}

#[test]
fn tampered_recovery_kits_never_open() {
    let mut rng = Rng(5);
    let phrase = recovery::new_phrase();
    let contents = KitContents { created_ns: 1, device: "mac".into(), folders: Vec::new() };
    let fast = KdfParams { m_kib: 32, t: 1, p: 1 };
    let kit = recovery::seal_kit(&phrase, &contents, fast).unwrap();
    for _ in 0..iters(2_000) {
        let m = mutate(&mut rng, kit.as_bytes(), b"0123456789abcdef");
        let Ok(text) = String::from_utf8(m) else { continue };
        if let Ok(c) = recovery::open_kit(&phrase, &text) {
            assert_eq!(c.device, "mac");
        }
    }
}
