//! What a blind peer stores: sealed chunks in packs, and the live set.

use super::*;

/// Where a sealed chunk is on a blind peer: pack file, offset, length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealedLoc {
    pub pack: u64,
    pub offset: u64,
    pub len: u32,
    pub stored_ns: i64,
}

impl Index {
    /// When the current live set came in (blind peers).
    pub fn liveset_at(&self) -> Result<Option<i64>> {
        self.meta_i64("liveset_at")
    }

    /// Every chunk the folder's state still references (docs/internals/networking.md, "Garbage
    /// collection on blind peers"): tracked files, trash, records waiting to be applied,
    /// and the synced version of files that aren't like it here (ignored on this device,
    /// or changed and not published yet). Sorted. And the log entries that's according
    /// to: what later ones reference isn't known.
    pub fn live_chunks(&self) -> Result<(wormdrive_core::wire::Frontier, Vec<ChunkId>)> {
        // All of it as of one moment.
        let _snapshot = self.conn.unchecked_transaction()?;
        let knows = self.frontier()?;
        let mut ids: std::collections::BTreeSet<ChunkId> = std::collections::BTreeSet::new();
        let mut stmt = self.conn.prepare_cached(
            "SELECT chunk_id FROM chunks UNION SELECT chunk_id FROM trash_chunks UNION SELECT chunk_id FROM kept",
        )?;
        for id in stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
            if let Some(id) = ChunkId::from_slice(&id?) {
                ids.insert(id);
            }
        }
        let mut stmt = self.conn.prepare_cached(
            "SELECT log.record FROM pending JOIN log ON log.origin_dev = pending.origin_dev AND log.seq = pending.seq
             UNION ALL
             SELECT log.record FROM files JOIN log ON log.origin_dev = files.origin_dev AND log.seq = files.origin_seq
             WHERE files.local_state != 0",
        )?;
        for b in stmt.query_map([], |r| r.get::<_, Option<Vec<u8>>>(0))? {
            if let Some(r) = b?.and_then(|b| Record::from_bytes(&b).ok()) {
                ids.extend(r.chunks.iter().map(|(id, _)| *id));
            }
        }
        Ok((knows, ids.into_iter().collect()))
    }

    /// Those of `ids` that aren't stored (blind peers).
    pub fn sealed_missing(&self, ids: &[ChunkId]) -> Result<Vec<ChunkId>> {
        let mut stmt = self.conn.prepare_cached("SELECT 1 FROM sealed WHERE chunk_id = ?1")?;
        let mut out = Vec::new();
        for id in ids {
            if !stmt.exists([&id.0[..]])? {
                out.push(*id);
            }
        }
        Ok(out)
    }

    pub fn sealed_get(&self, id: &ChunkId) -> Result<Option<SealedLoc>> {
        let mut stmt =
            self.conn.prepare_cached("SELECT pack, offset, len, stored_ns FROM sealed WHERE chunk_id = ?1")?;
        Ok(stmt
            .query_row([&id.0[..]], |r| {
                Ok(SealedLoc {
                    pack: r.get::<_, i64>(0)? as u64,
                    offset: r.get::<_, i64>(1)? as u64,
                    len: r.get::<_, i64>(2)? as u32,
                    stored_ns: r.get(3)?,
                })
            })
            .optional()?)
    }

    /// Sealed chunks in a pack: `(id, loc)`, by offset.
    pub fn sealed_in_pack(&self, pack: u64) -> Result<Vec<(ChunkId, SealedLoc)>> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT chunk_id, offset, len, stored_ns FROM sealed WHERE pack = ?1 ORDER BY offset")?;
        let rows = stmt.query_map([pack as i64], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                SealedLoc {
                    pack,
                    offset: r.get::<_, i64>(1)? as u64,
                    len: r.get::<_, i64>(2)? as u32,
                    stored_ns: r.get(3)?,
                },
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, loc) = row?;
            if let Some(id) = ChunkId::from_slice(&id) {
                out.push((id, loc));
            }
        }
        Ok(out)
    }

    /// Every pack: `(pack, bytes written, bytes still referenced)`.
    pub fn packs(&self) -> Result<Vec<(u64, u64, u64)>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT p.pack, p.bytes, COALESCE((SELECT sum(len) FROM sealed s WHERE s.pack = p.pack), 0)
             FROM packs p ORDER BY p.pack",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64, r.get::<_, i64>(2)? as u64))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// `(count, bytes)` of sealed chunks held.
    pub fn sealed_stats(&self) -> Result<(u64, u64)> {
        Ok(self.conn.query_row("SELECT count(*), COALESCE(sum(len), 0) FROM sealed", [], |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64))
        })?)
    }

    /// Sealed chunks not in the live set and stored before `before_ns`: garbage.
    pub fn sealed_garbage(&self, before_ns: i64) -> Result<Vec<(ChunkId, SealedLoc)>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT chunk_id, pack, offset, len, stored_ns FROM sealed
             WHERE stored_ns < ?1 AND chunk_id NOT IN (SELECT chunk_id FROM liveset)",
        )?;
        let rows = stmt.query_map([before_ns], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                SealedLoc {
                    pack: r.get::<_, i64>(1)? as u64,
                    offset: r.get::<_, i64>(2)? as u64,
                    len: r.get::<_, i64>(3)? as u32,
                    stored_ns: r.get(4)?,
                },
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, loc) = row?;
            if let Some(id) = ChunkId::from_slice(&id) {
                out.push((id, loc));
            }
        }
        Ok(out)
    }

    /// Chunks in the live set that aren't stored.
    pub fn liveset_missing(&self) -> Result<Vec<ChunkId>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT chunk_id FROM liveset WHERE chunk_id NOT IN (SELECT chunk_id FROM sealed) ORDER BY chunk_id",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for id in rows {
            if let Some(id) = ChunkId::from_slice(&id?) {
                out.push(id);
            }
        }
        Ok(out)
    }

    /// The parts received so far of the live set `(at_ns, device)`: `(part, last, ids)`.
    pub fn liveset_parts(&self, at_ns: i64, device: &DeviceId) -> Result<Vec<(u32, bool, Vec<ChunkId>)>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT part, last, ids FROM liveset_parts WHERE at_ns = ?1 AND device = ?2 ORDER BY part",
        )?;
        let rows = stmt.query_map(params![at_ns, &device.0[..]], |r| {
            Ok((r.get::<_, i64>(0)? as u32, r.get::<_, i64>(1)? != 0, r.get::<_, Vec<u8>>(2)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (part, last, ids) = row?;
            out.push((part, last, ids.as_chunks::<32>().0.iter().map(|c| ChunkId(*c)).collect()));
        }
        Ok(out)
    }
}

impl Writer<'_> {
    pub fn sealed_put(&mut self, id: &ChunkId, loc: &SealedLoc) -> Result<()> {
        self.tx
            .prepare_cached(
                "INSERT INTO sealed (chunk_id, pack, offset, len, stored_ns) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(chunk_id) DO UPDATE SET pack = excluded.pack, offset = excluded.offset,
                   len = excluded.len",
            )?
            .execute(params![&id.0[..], loc.pack as i64, loc.offset as i64, loc.len as i64, loc.stored_ns])?;
        Ok(())
    }

    /// It was sent again: count its age from now.
    pub fn sealed_touch(&mut self, id: &ChunkId, stored_ns: i64) -> Result<()> {
        self.tx
            .prepare_cached("UPDATE sealed SET stored_ns = ?2 WHERE chunk_id = ?1")?
            .execute(params![&id.0[..], stored_ns])?;
        Ok(())
    }

    pub fn sealed_remove(&mut self, id: &ChunkId) -> Result<()> {
        self.tx.prepare_cached("DELETE FROM sealed WHERE chunk_id = ?1")?.execute([&id.0[..]])?;
        Ok(())
    }

    /// Record a pack's size (bytes written to it).
    pub fn pack_put(&mut self, pack: u64, bytes: u64) -> Result<()> {
        self.tx
            .prepare_cached(
                "INSERT INTO packs (pack, bytes) VALUES (?1, ?2) ON CONFLICT(pack) DO UPDATE SET bytes = excluded.bytes",
            )?
            .execute(params![pack as i64, bytes as i64])?;
        Ok(())
    }

    pub fn pack_remove(&mut self, pack: u64) -> Result<()> {
        self.tx.prepare_cached("DELETE FROM packs WHERE pack = ?1")?.execute([pack as i64])?;
        Ok(())
    }

    pub fn liveset_part_put(
        &mut self,
        at_ns: i64,
        device: &DeviceId,
        part: u32,
        last: bool,
        ids: &[ChunkId],
    ) -> Result<()> {
        let blob: Vec<u8> = ids.iter().flat_map(|i| i.0).collect();
        self.tx
            .prepare_cached(
                "INSERT OR REPLACE INTO liveset_parts (at_ns, device, part, last, ids) VALUES (?1, ?2, ?3, ?4, ?5)",
            )?
            .execute(params![at_ns, &device.0[..], part as i64, last as i64, blob])?;
        Ok(())
    }

    /// Drop the parts of `device`'s live sets, but those of the one made at `except`.
    pub fn liveset_parts_remove(&mut self, device: &DeviceId, except: Option<i64>) -> Result<()> {
        self.tx
            .prepare_cached("DELETE FROM liveset_parts WHERE device = ?1 AND at_ns IS NOT ?2")?
            .execute(params![&device.0[..], except])?;
        Ok(())
    }

    /// Make `ids`, received at `at_ns`, the live set.
    pub fn liveset_replace(&mut self, at_ns: i64, ids: &[ChunkId]) -> Result<()> {
        self.tx.execute("DELETE FROM liveset", [])?;
        {
            let mut stmt = self.tx.prepare_cached("INSERT OR IGNORE INTO liveset (chunk_id) VALUES (?1)")?;
            for id in ids {
                stmt.execute([&id.0[..]])?;
            }
        }
        self.tx
            .prepare_cached(
                "INSERT INTO meta (key, value) VALUES ('liveset_at', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            )?
            .execute([&at_ns.to_le_bytes()[..]])?;
        Ok(())
    }
}
