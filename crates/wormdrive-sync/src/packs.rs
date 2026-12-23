//! A blind peer's sealed chunks (docs/internals/networking.md, "Storage format").
//!
//! Chunks are appended to pack files of up to [`PACK_MAX`] bytes, so a big folder
//! doesn't become millions of small files. Each entry is `id || len (u32 LE) ||
//! sealed bytes`, so a pack can be read back without the index; the index (the
//! folder's SQLite database) maps chunk ids to pack, offset and length.
//!
//! Garbage collection (docs/internals/networking.md, "Garbage collection on blind peers") drops chunks
//! that aren't in the latest live set and were stored more than a grace period ago,
//! and rewrites a pack once more than half of it is garbage.
//!
//! Everything here is ciphertext: the store never sees a key.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use wormdrive_chunk::ChunkId;
use wormdrive_index::{Index, SealedLoc, Writer};

use crate::Error;

/// Pack files are closed at this size.
pub const PACK_MAX: u64 = 64 * 1024 * 1024;
/// Largest sealed chunk accepted (chunks are at most 256 KiB, plus overhead).
pub const SEALED_MAX: usize = wormdrive_chunk::LARGEST_CHUNK + 1024;
/// Smallest: epoch, nonce and tag.
const SEALED_MIN: usize = 4 + 24 + 16;
/// Bytes copied at a time when rewriting a pack.
const COPY_BYTES: usize = 8 * 1024 * 1024;
const ENTRY_HEADER: u64 = 32 + 4;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct GcStats {
    pub chunks: u64,
    pub bytes: u64,
    pub packs_rewritten: u64,
    pub packs_removed: u64,
}

/// Chunks appended to packs, for the index.
#[derive(Default)]
struct Added {
    chunks: Vec<(ChunkId, SealedLoc)>,
    packs: Vec<(u64, u64)>,
}

impl Added {
    fn record(&self, w: &mut Writer) -> wormdrive_index::Result<()> {
        self.packs.iter().try_for_each(|(p, size)| w.pack_put(*p, *size))?;
        self.chunks.iter().try_for_each(|(id, loc)| w.sealed_put(id, loc))
    }
}

/// Packs kept open for reading.
const READERS: usize = 32;

/// How far a chunk's stored time may lag behind when it's sent again.
const TOUCH_NS: i64 = 86_400 * 1_000_000_000;

pub struct PackStore {
    dir: PathBuf,
    /// The pack being appended to, and its size.
    current: Option<(u64, File, u64)>,
    /// Packs open for reading, the last used at the end; at most [`READERS`].
    readers: VecDeque<(u64, File)>,
}

fn io(e: std::io::Error) -> Error {
    Error::Io(e.to_string())
}

impl PackStore {
    pub fn open(dir: &Path) -> Result<PackStore, Error> {
        std::fs::create_dir_all(dir).map_err(io)?;
        Ok(PackStore { dir: dir.to_path_buf(), current: None, readers: VecDeque::new() })
    }

    fn path(&self, pack: u64) -> PathBuf {
        self.dir.join(format!("pack-{pack:08}.pack"))
    }

    /// The pack to append to: the last one, if it has room, else a new one.
    fn current(&mut self, idx: &Index) -> Result<&mut (u64, File, u64), Error> {
        if self.current.as_ref().is_none_or(|(_, _, size)| *size >= PACK_MAX) {
            let pack = match idx.packs()?.last() {
                Some((p, bytes, _)) if *bytes < PACK_MAX => *p,
                Some((p, _, _)) => p + 1,
                None => 1,
            };
            return self.start(pack);
        }
        Ok(self.current.as_mut().expect("just checked"))
    }

    fn start(&mut self, pack: u64) -> Result<&mut (u64, File, u64), Error> {
        let f = OpenOptions::new().create(true).append(true).open(self.path(pack)).map_err(io)?;
        // A crash can leave bytes the index doesn't know: they're garbage and get
        // rewritten away, but new entries go after them.
        let size = f.metadata().map_err(io)?.len();
        Ok(self.current.insert((pack, f, size)))
    }

    /// Store sealed chunks we don't have yet. Returns how many are stored now
    /// (new or already there); malformed ones are skipped.
    pub fn put(&mut self, idx: &mut Index, chunks: Vec<(ChunkId, Vec<u8>)>, now_ns: i64) -> Result<u32, Error> {
        let mut stored = 0u32;
        let mut new: Vec<(ChunkId, Vec<u8>, i64)> = Vec::new();
        let mut again = Vec::new();
        for (id, bytes) in chunks {
            if !(SEALED_MIN..=SEALED_MAX).contains(&bytes.len()) {
                continue;
            }
            stored += 1;
            // If what we had is gone from its pack, this replaces it.
            let have = idx.sealed_get(&id)?.filter(|loc| !matches!(self.read(&id, loc), Ok(None)));
            match have {
                // Needed again: it must not go before a live set can say so.
                Some(loc) if now_ns - loc.stored_ns > TOUCH_NS => again.push(id),
                Some(_) => {}
                None if new.iter().any(|(n, ..)| *n == id) => {}
                None => new.push((id, bytes, now_ns)),
            }
        }
        let added = self.append(idx, &new)?;
        idx.write(|w| {
            again.iter().try_for_each(|id| w.sealed_touch(id, now_ns))?;
            added.record(w)
        })?;
        Ok(stored)
    }

    /// Append chunks to packs and sync them. The index doesn't know them yet.
    fn append(&mut self, idx: &Index, chunks: &[(ChunkId, Vec<u8>, i64)]) -> Result<Added, Error> {
        let res = self.try_append(idx, chunks);
        if res.is_err() {
            // Part of an entry may be there: ask the file where it ends.
            self.current = None;
        }
        res
    }

    fn try_append(&mut self, idx: &Index, chunks: &[(ChunkId, Vec<u8>, i64)]) -> Result<Added, Error> {
        let mut added = Added::default();
        for (id, bytes, stored_ns) in chunks {
            // `current` opens packs by what the index says, so a full one is named here.
            let next = added.packs.last().filter(|(_, size)| *size >= PACK_MAX).map(|(p, _)| p + 1);
            let cur = match next {
                Some(p) => self.start(p)?,
                None => self.current(idx)?,
            };
            let mut buf = Vec::with_capacity(bytes.len() + ENTRY_HEADER as usize);
            buf.extend_from_slice(&id.0);
            buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            buf.extend_from_slice(bytes);
            cur.1.write_all(&buf).map_err(io)?;
            let loc =
                SealedLoc { pack: cur.0, offset: cur.2 + ENTRY_HEADER, len: bytes.len() as u32, stored_ns: *stored_ns };
            cur.2 += buf.len() as u64;
            added.chunks.push((*id, loc));
            match added.packs.last_mut() {
                Some((p, size)) if *p == cur.0 => *size = cur.2,
                _ => added.packs.push((cur.0, cur.2)),
            }
            if cur.2 >= PACK_MAX {
                cur.1.sync_data().map_err(io)?;
            }
        }
        if let Some((_, f, _)) = self.current.as_ref().filter(|_| !chunks.is_empty()) {
            f.sync_data().map_err(io)?;
        }
        Ok(added)
    }

    /// A stored sealed chunk. If it's gone from its pack, it's forgotten: then it's reported
    /// missing, and sent again.
    pub fn get(&mut self, idx: &mut Index, id: &ChunkId) -> Option<Vec<u8>> {
        let loc = idx.sealed_get(id).ok()??;
        let found = self.read(id, &loc).ok()?;
        if found.is_none() {
            let _ = idx.write(|w| w.sealed_remove(id));
        }
        found
    }

    /// `None` if it's not there: its pack is gone, cut off, or has something else there.
    /// Any other trouble (too many open files, a failing disk) is an error.
    fn read(&mut self, id: &ChunkId, loc: &SealedLoc) -> std::io::Result<Option<Vec<u8>>> {
        use std::io::ErrorKind::{NotFound, UnexpectedEof};
        let reader = match self.readers.iter().position(|(p, _)| *p == loc.pack) {
            Some(i) => self.readers.remove(i).expect("just found"),
            None => match File::open(self.path(loc.pack)) {
                Ok(f) => (loc.pack, f),
                Err(e) if e.kind() == NotFound => return Ok(None),
                Err(e) => return Err(e),
            },
        };
        let mut b = vec![0u8; ENTRY_HEADER as usize + loc.len as usize];
        let res = reader.1.read_exact_at(&mut b, loc.offset - ENTRY_HEADER);
        self.readers.push_back(reader);
        if self.readers.len() > READERS {
            self.readers.pop_front();
        }
        match res {
            Ok(()) => Ok((b[..32] == id.0).then(|| b.split_off(ENTRY_HEADER as usize))),
            Err(e) if e.kind() == UnexpectedEof => Ok(None),
            Err(e) => Err(e),
        }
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
        let packs = idx.packs()?;
        let last = packs.last().map(|p| p.0);
        for (pack, bytes, live) in packs {
            if live == 0 && Some(pack) != last {
                self.drop_pack(idx, pack)?;
                st.packs_removed += 1;
            } else if live * 2 < bytes && Some(pack) != last {
                // Copy first, then point the index at the copies, then drop the pack: a
                // crash at any point loses nothing. Chunks that aren't there are
                // forgotten, so they're reported missing and sent again.
                let mut left = idx.sealed_in_pack(pack)?.into_iter().peekable();
                while left.peek().is_some() {
                    let mut moved = Vec::new();
                    let mut lost = Vec::new();
                    let mut size = 0;
                    while size < COPY_BYTES
                        && let Some((id, loc)) = left.next()
                    {
                        size += loc.len as usize;
                        match self.read(&id, &loc).map_err(io)? {
                            Some(b) => moved.push((id, b, loc.stored_ns)),
                            None => lost.push(id),
                        }
                    }
                    let added = self.append(idx, &moved)?;
                    idx.write(|w| {
                        lost.iter().try_for_each(|id| w.sealed_remove(id))?;
                        added.record(w)
                    })?;
                }
                self.drop_pack(idx, pack)?;
                st.packs_rewritten += 1;
            }
        }
        Ok(st)
    }

    fn drop_pack(&mut self, idx: &mut Index, pack: u64) -> Result<(), Error> {
        self.readers.retain(|(p, _)| *p != pack);
        if self.current.as_ref().is_some_and(|c| c.0 == pack) {
            self.current = None;
        }
        // On the disk first, with what says where its chunks are now: after a power cut the
        // index must not point into a pack that's gone.
        let tx = idx.durable_tx()?;
        tx.w().pack_remove(pack)?;
        tx.commit()?;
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

    /// A pack that's gone although the index points into it (a power cut, a failing disk).
    #[test]
    fn a_lost_pack_is_filled_again() {
        let dir = tempfile::tempdir().unwrap();
        let mut idx = Index::open_in_memory().unwrap();
        let mut ps = PackStore::open(dir.path()).unwrap();
        let ids: Vec<ChunkId> = (1..=2).map(|n| ChunkId([n; 32])).collect();
        let all = |n: u8| vec![(ids[n as usize], sealed(n, 100))];
        ps.put(&mut idx, [all(0), all(1)].concat(), 10).unwrap();
        idx.write(|w| w.liveset_replace(20, &ids)).unwrap();
        std::fs::remove_file(dir.path().join("pack-00000001.pack")).unwrap();
        let mut ps = PackStore::open(dir.path()).unwrap();
        // Asked for: it's known to be missing from then on.
        assert!(ps.get(&mut idx, &ids[0]).is_none());
        assert_eq!(idx.liveset_missing().unwrap(), vec![ids[0]]);
        // Sent again before anyone asked: stored.
        ps.put(&mut idx, [all(0), all(1)].concat(), 30).unwrap();
        for n in 0..2 {
            assert_eq!(ps.get(&mut idx, &ids[n as usize]), Some(sealed(n, 100)));
        }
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
        assert_eq!(ps.get(&mut idx, &ids[3]).unwrap(), sealed(3, 103));
        assert!(ps.get(&mut idx, &ChunkId([9; 32])).is_none());

        // Live set: only the first two. Nothing is old enough yet.
        idx.write(|w| w.liveset_replace(20, &ids[..2])).unwrap();
        assert_eq!(ps.gc(&mut idx, 5).unwrap().chunks, 0);
        // Old enough: four go. The pack is the last one, so it's kept as is.
        let st = ps.gc(&mut idx, 100).unwrap();
        assert_eq!(st.chunks, 4);
        assert_eq!(idx.sealed_stats().unwrap().0, 2);
        assert_eq!(ps.get(&mut idx, &ids[1]).unwrap(), sealed(1, 101));

        // Another pack makes the first one not the last: it's rewritten.
        ps.current = None;
        idx.write(|w| w.pack_put(1, PACK_MAX)).unwrap();
        ps.put(&mut idx, vec![(ChunkId([7; 32]), sealed(7, 50))], 40).unwrap();
        idx.write(|w| w.liveset_replace(50, &[ids[0], ids[1], ChunkId([7; 32])])).unwrap();
        let st = ps.gc(&mut idx, 100).unwrap();
        assert_eq!(st.packs_rewritten, 1);
        assert!(!dir.path().join("pack-00000001.pack").exists());
        assert_eq!(ps.get(&mut idx, &ids[0]).unwrap(), sealed(0, 100));
        assert_eq!(ps.get(&mut idx, &ChunkId([7; 32])).unwrap(), sealed(7, 50));
        assert_eq!(idx.sealed_get(&ids[0]).unwrap().unwrap().stored_ns, 10, "keeps its stored time");
    }

    /// More packs than may be open at once, and a pack that can't be opened: that's no
    /// reason to give up what's in it.
    #[test]
    fn many_packs_and_unreadable_ones() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mut idx = Index::open_in_memory().unwrap();
        let mut ps = PackStore::open(dir.path()).unwrap();
        let n = READERS as u8 * 2;
        let id = |p: u8, small: u8| ChunkId([p, small].repeat(16).try_into().unwrap());
        for p in 1..=n {
            ps.put(&mut idx, vec![(id(p, 1), sealed(p, 100)), (id(p, 0), sealed(p, 3000))], 10).unwrap();
            idx.write(|w| w.pack_put(p.into(), PACK_MAX)).unwrap();
            ps.current = None;
        }
        ps.put(&mut idx, vec![(id(n + 1, 1), sealed(1, 100))], 10).unwrap();
        for _ in 0..2 {
            assert!((1..=n).all(|p| ps.get(&mut idx, &id(p, 1)) == Some(sealed(p, 100))));
            assert_eq!(ps.readers.len(), READERS);
        }
        // The big ones are garbage, so every pack is to be rewritten. One can't be read.
        ps.readers.clear();
        let bad = ps.path(5);
        std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o0)).unwrap();
        if File::open(&bad).is_ok() {
            return; // root
        }
        let live: Vec<ChunkId> = (1..=n + 1).map(|p| id(p, 1)).collect();
        idx.write(|w| w.liveset_replace(20, &live)).unwrap();
        assert!(ps.gc(&mut idx, 100).is_err());
        assert!(bad.exists() && idx.liveset_missing().unwrap().is_empty());
        std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o644)).unwrap();
        ps.gc(&mut idx, 100).unwrap();
        assert!(!bad.exists());
        assert!((1..=n).all(|p| ps.get(&mut idx, &id(p, 1)) == Some(sealed(p, 100))));
    }

    /// Content that's needed again (a file changed back) was stored long ago.
    #[test]
    fn sent_again_counts_as_new() {
        let dir = tempfile::tempdir().unwrap();
        let mut idx = Index::open_in_memory().unwrap();
        let mut ps = PackStore::open(dir.path()).unwrap();
        let (a, b) = (ChunkId([1; 32]), ChunkId([2; 32]));
        ps.put(&mut idx, vec![(a, sealed(1, 100)), (b, sealed(2, 100))], 0).unwrap();
        ps.put(&mut idx, vec![(a, sealed(1, 100))], 10 * TOUCH_NS).unwrap();
        idx.write(|w| w.liveset_replace(0, &[])).unwrap();
        assert_eq!(ps.gc(&mut idx, 5 * TOUCH_NS).unwrap().chunks, 1);
        assert!(ps.get(&mut idx, &a).is_some() && ps.get(&mut idx, &b).is_none());
    }

    /// A chunk that can't be read must not count as stored once its pack is gone,
    /// and a failure before the index is updated leaves everything where it was.
    #[test]
    fn gc_survives_failures() {
        let dir = tempfile::tempdir().unwrap();
        let mut idx = Index::open_in_memory().unwrap();
        let mut ps = PackStore::open(dir.path()).unwrap();
        let ids: Vec<ChunkId> = (1..=3).map(|n| ChunkId([n; 32])).collect();
        ps.put(&mut idx, ids.iter().map(|id| (*id, sealed(id.0[0], 100))).collect(), 10).unwrap();
        idx.write(|w| w.pack_put(1, PACK_MAX)).unwrap();
        ps.current = None;
        ps.put(&mut idx, vec![(ChunkId([7; 32]), sealed(7, 50))], 10).unwrap();
        let all = [&ids[..], &[ChunkId([7; 32])]].concat();
        idx.write(|w| w.liveset_replace(20, &all)).unwrap();

        idx.fail_commits(1);
        assert!(ps.gc(&mut idx, 5).is_err());
        ids.iter().for_each(|id| assert!(ps.get(&mut idx, id).is_some()));

        // The last entry's bytes are cut off.
        let pack = dir.path().join("pack-00000001.pack");
        File::options().write(true).open(&pack).unwrap().set_len(3 * (100 + ENTRY_HEADER) - 1).unwrap();
        ps.gc(&mut idx, 5).unwrap();
        assert!(!pack.exists());
        assert!(ps.get(&mut idx, &ids[0]).is_some() && ps.get(&mut idx, &ids[1]).is_some());
        assert_eq!(idx.liveset_missing().unwrap(), vec![ids[2]]);
    }

    /// After an append that stopped halfway, what follows is still found.
    #[test]
    fn failed_append() {
        let dir = tempfile::tempdir().unwrap();
        let mut idx = Index::open_in_memory().unwrap();
        let mut ps = PackStore::open(dir.path()).unwrap();
        let id = |n: u8| ChunkId([n; 32]);
        ps.put(&mut idx, vec![(id(1), sealed(1, 100))], 1).unwrap();
        // The disk fills up: part of the next entry gets there, and the write fails.
        let pack = dir.path().join("pack-00000001.pack");
        OpenOptions::new().append(true).open(&pack).unwrap().write_all(b"part of an entry").unwrap();
        ps.current.as_mut().unwrap().1 = File::open(&pack).unwrap();
        assert!(ps.put(&mut idx, vec![(id(2), sealed(2, 100))], 2).is_err());
        ps.put(&mut idx, vec![(id(3), sealed(3, 100))], 3).unwrap();
        assert_eq!(ps.get(&mut idx, &id(1)), Some(sealed(1, 100)));
        assert_eq!(ps.get(&mut idx, &id(2)), None);
        assert_eq!(ps.get(&mut idx, &id(3)), Some(sealed(3, 100)));
    }
}
