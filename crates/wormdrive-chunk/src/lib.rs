//! Hash + chunk a file in one read (docs/03-change-detection.md, "Hash + chunk in one pass").
//!
//! - FastCDC boundaries: min 16 KiB, avg 64 KiB, max 256 KiB.
//! - Each chunk gets a keyed BLAKE3 hash: its [`ChunkId`].
//! - The whole file gets a plain BLAKE3 hash: its [`ContentHash`].
//!
//! Files up to [`IN_MEMORY_MAX`] are read into memory and chunk ids are hashed in
//! parallel; bigger files are streamed so memory stays bounded. We don't mmap: a file
//! truncated by another process while mapped raises SIGBUS and would kill the daemon.

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use fastcdc::v2020::{FastCDC, StreamCDC};
use rayon::prelude::*;

pub const MIN_CHUNK: usize = 16 * 1024;
pub const AVG_CHUNK: usize = 64 * 1024;
pub const MAX_CHUNK: usize = 256 * 1024;

/// Files at most this big are read whole; larger ones are streamed.
pub const IN_MEMORY_MAX: u64 = 32 * 1024 * 1024;

/// Above this size, chunk ids and the content hash use several threads.
const PARALLEL_MIN: usize = 4 * 1024 * 1024;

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

    /// An already-derived chunk-id key (docs/06, "Keys": `chunk_id_key`).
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

/// Hash and chunk an in-memory buffer.
pub fn digest_bytes(data: &[u8], key: &ChunkKey) -> FileDigest {
    let parallel = data.len() >= PARALLEL_MIN;
    let bounds: Vec<(usize, usize)> = if data.len() <= MIN_CHUNK {
        // FastCDC yields nothing for an empty input; small files are a single chunk.
        vec![(0, data.len())]
    } else {
        FastCDC::new(data, MIN_CHUNK, AVG_CHUNK, MAX_CHUNK).map(|c| (c.offset, c.length)).collect()
    };
    let make = |&(off, len): &(usize, usize)| ChunkRef {
        id: key.id(&data[off..off + len]),
        offset: off as u64,
        len: len as u32,
    };
    let chunks = if parallel { bounds.par_iter().map(make).collect() } else { bounds.iter().map(make).collect() };
    let mut hasher = blake3::Hasher::new();
    if parallel {
        hasher.update_rayon(data);
    } else {
        hasher.update(data);
    }
    FileDigest { size: data.len() as u64, content_hash: ContentHash(*hasher.finalize().as_bytes()), chunks }
}

/// Hash and chunk a file, reading it once.
pub fn digest_file(path: &Path, key: &ChunkKey) -> io::Result<FileDigest> {
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    if len <= IN_MEMORY_MAX {
        let mut buf = Vec::with_capacity(len as usize + 1);
        f.read_to_end(&mut buf)?;
        return Ok(digest_bytes(&buf, key));
    }
    digest_reader(f, key)
}

/// Hash and chunk a stream with bounded memory.
pub fn digest_reader(r: impl Read, key: &ChunkKey) -> io::Result<FileDigest> {
    // Chunk boundaries are found serially; chunk ids for a batch are hashed in
    // parallel while the whole-file hash runs over the same batch.
    const BATCH: usize = 128; // ~8 MiB
    let mut hasher = blake3::Hasher::new();
    let mut chunks = Vec::new();
    let mut size = 0u64;
    let mut batch = Vec::with_capacity(BATCH);
    let mut flush = |batch: &mut Vec<fastcdc::v2020::ChunkData>, chunks: &mut Vec<ChunkRef>| {
        let (ids, ()) = rayon::join(
            || batch.par_iter().map(|c| key.id(&c.data)).collect::<Vec<_>>(),
            || batch.iter().for_each(|c| _ = hasher.update(&c.data)),
        );
        chunks.extend(batch.drain(..).zip(ids).map(|(c, id)| ChunkRef { id, offset: c.offset, len: c.length as u32 }));
    };
    for c in StreamCDC::new(r, MIN_CHUNK, AVG_CHUNK, MAX_CHUNK) {
        let c = c.map_err(|e| match e {
            fastcdc::v2020::Error::IoError(e) => e,
            other => io::Error::other(other.to_string()),
        })?;
        size += c.length as u64;
        batch.push(c);
        if batch.len() == BATCH {
            flush(&mut batch, &mut chunks);
        }
    }
    flush(&mut batch, &mut chunks);
    if chunks.is_empty() {
        chunks.push(ChunkRef { id: key.id(&[]), offset: 0, len: 0 });
    }
    Ok(FileDigest { size, content_hash: ContentHash(*hasher.finalize().as_bytes()), chunks })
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
        for n in [0, 100, MIN_CHUNK + 1, 3 * 1024 * 1024 + 17] {
            let buf = data(n, 3);
            assert_eq!(digest_reader(&buf[..], &key()).unwrap(), digest_bytes(&buf, &key()), "n={n}");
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
        assert_eq!(digest_file(&p, &key()).unwrap(), digest_bytes(&buf, &key()));
    }
}
