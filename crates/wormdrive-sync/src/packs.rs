//! A blind peer's sealed chunks (docs/05-networking.md, "Storage format").
//!
//! Chunks are appended to pack files of up to [`PACK_MAX`] bytes, so a big folder
//! doesn't become millions of small files. Each entry is `id || len (u32 LE) ||
//! sealed bytes`, so a pack can be read back without the index; the index (the
//! folder's SQLite database) maps chunk ids to pack, offset and length.
//!
//! Garbage collection (docs/05, "Garbage collection on blind peers") drops chunks
//! that aren't in the latest live set and were stored more than a grace period ago,
//! and rewrites a pack once more than half of it is garbage.
//!
//! Everything here is ciphertext: the store never sees a key.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use wormdrive_chunk::ChunkId;
use wormdrive_index::{Index, SealedLoc};

use crate::Error;

/// Pack files are closed at this size.
pub const PACK_MAX: u64 = 64 * 1024 * 1024;
/// Largest sealed chunk accepted (chunks are at most 256 KiB, plus overhead).
pub const SEALED_MAX: usize = 1024 * 1024;
/// Smallest: epoch, nonce and tag.
const SEALED_MIN: usize = 4 + 24 + 16;
const ENTRY_HEADER: u64 = 32 + 4;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct GcStats {
    pub chunks: u64,
    pub bytes: u64,
    pub packs_rewritten: u64,
    pub packs_removed: u64,
}

pub struct PackStore {
    dir: PathBuf,
    /// The pack being appended to, and its size.
    current: Option<(u64, File, u64)>,
    readers: HashMap<u64, File>,
}

fn io(e: std::io::Error) -> Error {
    Error::Io(e.to_string())
}

impl PackStore {
    pub fn open(dir: &Path) -> Result<PackStore, Error> {
        std::fs::create_dir_all(dir).map_err(io)?;
        Ok(PackStore { dir: dir.to_path_buf(), current: None, readers: HashMap::new() })
    }

    fn path(&self, pack: u64) -> PathBuf {
        self.dir.join(format!("pack-{pack:08}.pack"))
    }

    /// The pack to append to: the last one, if it has room, else a new one.
    fn current(&mut self, idx: &Index) -> Result<&mut (u64, File, u64), Error> {
        if self.current.as_ref().is_some_and(|(_, _, size)| *size >= PACK_MAX) {
            self.current = None;
        }
        if self.current.is_none() {
            let packs = idx.packs()?;
            let (pack, size) = match packs.last() {
                Some((p, bytes, _)) if *bytes < PACK_MAX => (*p, *bytes),
                Some((p, _, _)) => (p + 1, 0),
                None => (1, 0),
            };
            let f = OpenOptions::new().create(true).append(true).open(self.path(pack)).map_err(io)?;
            // A crash can leave bytes past what the index knows: they're garbage
            // and get rewritten away, but new entries go after them.
            let on_disk = f.metadata().map_err(io)?.len();
            self.current = Some((pack, f, size.max(on_disk)));
        }
        Ok(self.current.as_mut().expect("just set"))
    }

    /// Store sealed chunks we don't have yet. Returns how many are stored now
    /// (new or already there); malformed ones are skipped.
    pub fn put(&mut self, idx: &mut Index, chunks: Vec<(ChunkId, Vec<u8>)>, now_ns: i64) -> Result<u32, Error> {
        let mut stored = 0u32;
        let mut rows: Vec<(ChunkId, SealedLoc)> = Vec::new();
        let mut buf = Vec::new();
        let mut touched = None;
        for (id, bytes) in chunks {
            if !(SEALED_MIN..=SEALED_MAX).contains(&bytes.len()) {
                continue;
            }
            if idx.sealed_get(&id)?.is_some() || rows.iter().any(|(r, _)| *r == id) {
                stored += 1;
                continue;
            }
            let cur = self.current(idx)?;
            let (pack, size) = (cur.0, cur.2);
            buf.clear();
            buf.extend_from_slice(&id.0);
            buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            buf.extend_from_slice(&bytes);
            cur.1.write_all(&buf).map_err(io)?;
            cur.2 += buf.len() as u64;
            rows.push((
                id,
                SealedLoc { pack, offset: size + ENTRY_HEADER, len: bytes.len() as u32, stored_ns: now_ns },
            ));
            touched = Some(pack);
            stored += 1;
            if cur.2 >= PACK_MAX {
                cur.1.sync_data().map_err(io)?;
                let (p, sz) = (cur.0, cur.2);
                idx.write(|w| w.pack_put(p, sz))?;
            }
        }
        if let Some((pack, f, size)) = &self.current
            && touched.is_some()
        {
            f.sync_data().map_err(io)?;
            let (p, sz) = (*pack, *size);
            idx.write(|w| {
                w.pack_put(p, sz)?;
                for (id, loc) in &rows {
                    w.sealed_put(id, loc)?;
                }
                Ok(())
            })?;
        }
        Ok(stored)
    }

    /// A stored sealed chunk.
    pub fn get(&mut self, idx: &Index, id: &ChunkId) -> Option<Vec<u8>> {
        let loc = idx.sealed_get(id).ok()??;
        self.read(&loc)
    }

    fn read(&mut self, loc: &SealedLoc) -> Option<Vec<u8>> {
        if !self.readers.contains_key(&loc.pack) {
            let f = File::open(self.path(loc.pack)).ok()?;
            self.readers.insert(loc.pack, f);
        }
        let f = self.readers.get(&loc.pack)?;
        let mut b = vec![0u8; loc.len as usize];
        f.read_exact_at(&mut b, loc.offset).ok()?;
        Some(b)
    }

    /// Drop chunks outside the live set stored before `before_ns`, then rewrite
    /// packs that are mostly garbage.
    pub fn gc(&mut self, idx: &mut Index, before_ns: i64) -> Result<GcStats, Error> {
        let mut st = GcStats::default();
        let garbage = idx.sealed_garbage(before_ns)?;
        if !garbage.is_empty() {
            idx.write(|w| garbage.iter().try_for_each(|(id, _)| w.sealed_remove(id)))?;
            st.chunks = garbage.len() as u64;
            st.bytes = garbage.iter().map(|(_, l)| l.len as u64).sum();
        }
        // Start a new pack for what's moved, so no pack is read and written at once.
        self.current = None;
        let packs = idx.packs()?;
        let last = packs.last().map(|p| p.0);
        for (pack, bytes, live) in packs {
            if live == 0 && Some(pack) != last {
                self.drop_pack(idx, pack)?;
                st.packs_removed += 1;
            } else if live * 2 < bytes && Some(pack) != last {
                let entries = idx.sealed_in_pack(pack)?;
                let mut moved = Vec::with_capacity(entries.len());
                for (id, loc) in entries {
                    if let Some(b) = self.read(&loc) {
                        moved.push((id, b, loc.stored_ns));
                    }
                }
                // Re-add under their old stored time (put() skips ids it has, so
                // drop the rows first, in the same transaction order).
                idx.write(|w| moved.iter().try_for_each(|(id, _, _)| w.sealed_remove(id)))?;
                for (id, b, stored) in moved {
                    self.put(idx, vec![(id, b)], stored)?;
                }
                self.drop_pack(idx, pack)?;
                st.packs_rewritten += 1;
            }
        }
        Ok(st)
    }

    fn drop_pack(&mut self, idx: &mut Index, pack: u64) -> Result<(), Error> {
        self.readers.remove(&pack);
        if self.current.as_ref().is_some_and(|c| c.0 == pack) {
            self.current = None;
        }
        idx.write(|w| w.pack_remove(pack))?;
        match std::fs::remove_file(self.path(pack)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sealed(n: u8, len: usize) -> Vec<u8> {
        vec![n; len]
    }

    #[test]
    fn put_get_and_gc() {
        let dir = tempfile::tempdir().unwrap();
        let mut idx = Index::open_in_memory().unwrap();
        let mut ps = PackStore::open(dir.path()).unwrap();
        let ids: Vec<ChunkId> = (1..=6).map(|n| ChunkId([n; 32])).collect();
        let n = ps
            .put(&mut idx, ids.iter().enumerate().map(|(i, id)| (*id, sealed(i as u8, 100 + i))).collect(), 10)
            .unwrap();
        assert_eq!(n, 6);
        // Again: already there, nothing appended.
        let size = std::fs::metadata(dir.path().join("pack-00000001.pack")).unwrap().len();
        assert_eq!(ps.put(&mut idx, vec![(ids[0], sealed(0, 100))], 11).unwrap(), 1);
        assert_eq!(std::fs::metadata(dir.path().join("pack-00000001.pack")).unwrap().len(), size);
        // Malformed: skipped.
        assert_eq!(ps.put(&mut idx, vec![(ChunkId([9; 32]), vec![1, 2])], 11).unwrap(), 0);
        assert_eq!(ps.get(&idx, &ids[3]).unwrap(), sealed(3, 103));
        assert!(ps.get(&idx, &ChunkId([9; 32])).is_none());

        // Live set: only the first two. Nothing is old enough yet.
        idx.write(|w| w.liveset_replace(20, &ids[..2])).unwrap();
        assert_eq!(ps.gc(&mut idx, 5).unwrap().chunks, 0);
        // Old enough: four go. The pack is the last one, so it's kept as is.
        let st = ps.gc(&mut idx, 100).unwrap();
        assert_eq!(st.chunks, 4);
        assert_eq!(idx.sealed_stats().unwrap().0, 2);
        assert_eq!(ps.get(&idx, &ids[1]).unwrap(), sealed(1, 101));

        // Another pack makes the first one not the last: it's rewritten.
        ps.current = None;
        idx.write(|w| w.pack_put(1, PACK_MAX)).unwrap();
        ps.put(&mut idx, vec![(ChunkId([7; 32]), sealed(7, 50))], 40).unwrap();
        idx.write(|w| w.liveset_replace(50, &[ids[0], ids[1], ChunkId([7; 32])])).unwrap();
        let st = ps.gc(&mut idx, 100).unwrap();
        assert_eq!(st.packs_rewritten, 1);
        assert!(!dir.path().join("pack-00000001.pack").exists());
        assert_eq!(ps.get(&idx, &ids[0]).unwrap(), sealed(0, 100));
        assert_eq!(ps.get(&idx, &ChunkId([7; 32])).unwrap(), sealed(7, 50));
        assert_eq!(idx.sealed_get(&ids[0]).unwrap().unwrap().stored_ns, 10, "keeps its stored time");
    }
}
