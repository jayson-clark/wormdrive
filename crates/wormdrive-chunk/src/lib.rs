//! Hash + chunk a file in one read (docs/internals/change-detection.md, "Hash + chunk in one pass").
//!
//! - FastCDC boundaries: min 16 KiB, avg 64 KiB, max 256 KiB; larger in very large
//!   files ([`sizes`]).
//! - Each chunk gets a keyed BLAKE3 hash: its [`ChunkId`].
//! - The whole file gets a plain BLAKE3 hash: its [`ContentHash`].
//!
//! Files are read a few MiB at a time, so memory stays bounded. We don't mmap: a file
//! truncated by another process while mapped raises SIGBUS and would kill the daemon.

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use fastcdc::v2020::FastCDC;
use rayon::prelude::*;

/// Chunk sizes for all but very large files.
pub const MIN_CHUNK: usize = 16 * 1024;
pub const AVG_CHUNK: usize = 64 * 1024;
pub const MAX_CHUNK: usize = 256 * 1024;

/// No chunk of any file is larger.
pub const LARGEST_CHUNK: usize = 16 * MAX_CHUNK;

/// Read at once.
const BUFFER: usize = 4 * 1024 * 1024;

/// Files at least this big are worth hashing on several threads.
pub const PARALLEL_MIN: u64 = 4 * 1024 * 1024;

/// Chunk sizes (min, avg, max) for a file of `size` bytes. A change to a file carries
/// its whole chunk list, so very large files get fewer, larger chunks: 2 GiB is a list
/// of about 1 MiB, 1 TiB one of about 35 MiB.
fn sizes(size: u64) -> (usize, usize, usize) {
    let by = match size >> 30 {
        0..2 => 1,
        2..32 => 4,
        _ => 16,
    };
    (MIN_CHUNK * by, AVG_CHUNK * by, MAX_CHUNK * by)
}

macro_rules! hash_type {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
        pub struct $name(pub [u8; 32]);

        impl $name {
            pub fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }

            pub fn from_slice(b: &[u8]) -> Option<Self> {
                b.try_into().ok().map($name)
            }

            pub fn to_hex(&self) -> String {
                self.0.iter().map(|b| format!("{b:02x}")).collect()
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({}…)", stringify!($name), &self.to_hex()[..12])
            }
        }
    };
}

hash_type!(ChunkId, "Keyed BLAKE3 of a chunk's plaintext.");
hash_type!(ContentHash, "Plain BLAKE3 of a whole file's content.");

/// Key for chunk ids. Derived from the folder key so equal chunks dedupe within a
/// folder without revealing equality to anyone outside it.
#[derive(Clone)]
pub struct ChunkKey([u8; 32]);

impl ChunkKey {
    /// For standalone indexes (`worm scan`, tests): derived from a local random key.
    /// Synced folders get theirs from `wormdrive-crypto` ([`ChunkKey::from_bytes`]).
    pub fn derive(folder_key: &[u8; 32]) -> Self {
        ChunkKey(blake3::derive_key("wormdrive 2026-12-01 chunk-id v1", folder_key))
    }

    /// An already-derived chunk-id key (docs/internals/security.md, "Keys": `chunk_id_key`).
    pub fn from_bytes(key: [u8; 32]) -> Self {
        ChunkKey(key)
    }

    pub fn id(&self, chunk: &[u8]) -> ChunkId {
        ChunkId(*blake3::keyed_hash(&self.0, chunk).as_bytes())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkRef {
    pub id: ChunkId,
    pub offset: u64,
    pub len: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDigest {
    pub size: u64,
    pub content_hash: ContentHash,
    pub chunks: Vec<ChunkRef>,
}

/// The content hash of a file that says `data`.
pub fn content_hash(data: &[u8]) -> ContentHash {
    ContentHash(*blake3::hash(data).as_bytes())
}

/// Hash and chunk an in-memory buffer.
pub fn digest_bytes(data: &[u8], key: &ChunkKey) -> FileDigest {
    digest_reader(data, data.len() as u64, key, false).expect("reading memory")
}

/// Hash and chunk a file, reading it once. `parallel`: on several threads (for one
/// file at a time: each takes a buffer).
pub fn digest_file(path: &Path, key: &ChunkKey, parallel: bool) -> io::Result<FileDigest> {
    let f = File::open(path)?;
    let len = f.metadata()?.len();
    digest_reader(f, len, key, parallel)
}

/// Hash and chunk a stream expected to hold `expected` bytes.
pub fn digest_reader(mut r: impl Read, expected: u64, key: &ChunkKey, parallel: bool) -> io::Result<FileDigest> {
    let (min, avg, max) = sizes(expected);
    let full = if parallel { BUFFER.max(4 * max) * 2 } else { BUFFER.max(4 * max) };
    let mut hasher = blake3::Hasher::new();
    let mut chunks: Vec<ChunkRef> = Vec::new();
    let mut offset = 0u64;
    let mut buf: Vec<u8> = Vec::with_capacity(full.min(expected as usize + 1));
    loop {
        let room = full - buf.len();
        let got = (&mut r).take(room as u64).read_to_end(&mut buf)?;
        let end = got < room;
        // A chunk is final once everything that can affect its length is here.
        let mut bounds: Vec<(usize, usize)> = Vec::new();
        let mut done = 0;
        if end && buf.len() <= min {
            if !buf.is_empty() || offset == 0 {
                bounds.push((0, buf.len()));
            }
            done = buf.len();
        } else {
            for c in FastCDC::new(&buf, min, avg, max) {
                if !end && buf.len() - c.offset < max {
                    break;
                }
                bounds.push((c.offset, c.length));
                done = c.offset + c.length;
            }
        }
        let make = |&(at, len): &(usize, usize)| ChunkRef {
            id: key.id(&buf[at..at + len]),
            offset: offset + at as u64,
            len: len as u32,
        };
        if parallel {
            let (c, _) = rayon::join(
                || bounds.par_iter().map(make).collect::<Vec<_>>(),
                || _ = hasher.update_rayon(&buf[..done]),
            );
            chunks.extend(c);
        } else {
            chunks.extend(bounds.iter().map(make));
            hasher.update(&buf[..done]);
        }
        offset += done as u64;
        if end {
            return Ok(FileDigest { size: offset, content_hash: ContentHash(*hasher.finalize().as_bytes()), chunks });
        }
        buf.drain(..done);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(n: usize, seed: u64) -> Vec<u8> {
        // xorshift: incompressible-ish, deterministic
        let mut x = seed | 1;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    fn key() -> ChunkKey {
        ChunkKey::derive(&[7; 32])
    }

    #[test]
    fn small_and_empty_files_are_one_chunk() {
        for n in [0, 1, MIN_CHUNK] {
            let d = digest_bytes(&data(n, 1), &key());
            assert_eq!(d.chunks.len(), 1);
            assert_eq!(d.chunks[0].len as usize, n);
            assert_eq!(d.size, n as u64);
        }
    }

    #[test]
    fn chunks_tile_the_file_within_bounds() {
        let buf = data(5 * 1024 * 1024, 2);
        let d = digest_bytes(&buf, &key());
        let mut off = 0u64;
        for (i, c) in d.chunks.iter().enumerate() {
            assert_eq!(c.offset, off);
            assert!(c.len as usize <= MAX_CHUNK);
            if i + 1 < d.chunks.len() {
                assert!(c.len as usize >= MIN_CHUNK);
            }
            off += c.len as u64;
        }
        assert_eq!(off, buf.len() as u64);
        assert_eq!(d.content_hash.0, *blake3::hash(&buf).as_bytes());
    }

    #[test]
    fn streaming_matches_in_memory() {
        for n in [0, 100, MIN_CHUNK + 1, 3 * 1024 * 1024 + 17, BUFFER, 2 * BUFFER + 5, 5 * BUFFER + MIN_CHUNK] {
            let buf = data(n, 3);
            let whole: Vec<_> = if n <= MIN_CHUNK {
                vec![n]
            } else {
                FastCDC::new(&buf, MIN_CHUNK, AVG_CHUNK, MAX_CHUNK).map(|c| c.length).collect()
            };
            let d = digest_bytes(&buf, &key());
            assert_eq!(d.chunks.iter().map(|c| c.len as usize).collect::<Vec<_>>(), whole, "n={n}");
            assert_eq!(d.content_hash.0, *blake3::hash(&buf).as_bytes());
            assert_eq!(digest_reader(&buf[..], n as u64, &key(), true).unwrap(), d, "n={n}");
        }
    }

    /// A file that's still growing: the sizes follow what was expected, whatever comes.
    #[test]
    fn very_large_files_get_larger_chunks() {
        let buf = data(40 * 1024 * 1024, 7);
        for (expected, by) in [(0, 1), (2 << 30, 4), (64 << 30, 16)] {
            let d = digest_reader(&buf[..], expected, &key(), expected > 0).unwrap();
            assert_eq!(d.size, buf.len() as u64);
            assert!(d.chunks.iter().all(|c| c.len as usize <= LARGEST_CHUNK && c.len as usize <= MAX_CHUNK * by));
            let avg = buf.len() / d.chunks.len();
            assert!(avg > AVG_CHUNK * by / 2 && avg < AVG_CHUNK * by * 2, "{avg}");
        }
    }

    #[test]
    fn local_edit_changes_few_chunks() {
        let mut buf = data(4 * 1024 * 1024, 4);
        let before = digest_bytes(&buf, &key());
        buf[2 * 1024 * 1024] ^= 0xff;
        let after = digest_bytes(&buf, &key());
        let old: std::collections::HashSet<_> = before.chunks.iter().map(|c| c.id).collect();
        let changed = after.chunks.iter().filter(|c| !old.contains(&c.id)).count();
        assert!(changed <= 2, "changed {changed} chunks");
    }

    #[test]
    fn chunk_ids_depend_on_key() {
        let buf = data(1000, 5);
        let a = digest_bytes(&buf, &ChunkKey::derive(&[1; 32]));
        let b = digest_bytes(&buf, &ChunkKey::derive(&[2; 32]));
        assert_ne!(a.chunks[0].id, b.chunks[0].id);
        assert_eq!(a.content_hash, b.content_hash);
    }

    #[test]
    fn file_paths_agree() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("f");
        let buf = data(1024 * 1024 + 5, 6);
        std::fs::write(&p, &buf).unwrap();
        assert_eq!(digest_file(&p, &key(), true).unwrap(), digest_bytes(&buf, &key()));
    }
}
