//! The log, the membership lists stored with it, and what peers hold.

use super::*;
use std::collections::BTreeSet;

const SPLIT_META: &str = "split_logs";
const TWICE_META: &str = "written_twice";

impl Index {
    pub fn log_get(&self, origin: ShortId, seq: u64) -> Result<Option<Envelope>> {
        let mut stmt = self.conn.prepare_cached("SELECT envelope FROM log WHERE origin_dev = ?1 AND seq = ?2")?;
        let b: Option<Vec<u8>> = stmt.query_row(params![origin.0 as i64, seq as i64], |r| r.get(0)).optional()?;
        Ok(b.and_then(|b| Envelope::from_bytes(&b).ok()))
    }

    /// The decrypted record of a log entry.
    pub fn log_record(&self, origin: ShortId, seq: u64) -> Result<Option<Record>> {
        let mut stmt = self.conn.prepare_cached("SELECT record FROM log WHERE origin_dev = ?1 AND seq = ?2")?;
        let b: Option<Option<Vec<u8>>> =
            stmt.query_row(params![origin.0 as i64, seq as i64], |r| r.get(0)).optional()?;
        Ok(b.flatten().and_then(|b| Record::from_bytes(&b).ok()))
    }

    /// The folder's membership entries.
    pub fn members(&self) -> Result<Vec<MemberEntry>> {
        self.blobs("SELECT entry FROM member_entries", MemberEntry::from_bytes)
    }

    pub fn removals(&self) -> Result<Vec<Removal>> {
        self.blobs("SELECT entry FROM removals", Removal::from_bytes)
    }

    pub fn grants(&self) -> Result<Vec<KeyGrant>> {
        self.blobs("SELECT entry FROM key_grants", KeyGrant::from_bytes)
    }

    pub(super) fn blobs<T, E>(&self, sql: &str, parse: impl Fn(&[u8]) -> std::result::Result<T, E>) -> Result<Vec<T>> {
        let mut stmt = self.conn.prepare_cached(sql)?;
        let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for b in rows {
            if let Ok(e) = parse(&b?) {
                out.push(e);
            }
        }
        Ok(out)
    }

    pub fn log_has(&self, origin: ShortId, seq: u64) -> Result<bool> {
        let mut stmt = self.conn.prepare_cached("SELECT 1 FROM log WHERE origin_dev = ?1 AND seq = ?2")?;
        Ok(stmt.exists(params![origin.0 as i64, seq as i64])?)
    }

    /// The first entry held of `origin` from `from` on.
    pub fn log_first(&self, origin: ShortId, from: u64) -> Result<Option<u64>> {
        let mut stmt = self.conn.prepare_cached("SELECT min(seq) FROM log WHERE origin_dev = ?1 AND seq >= ?2")?;
        let seq: Option<i64> = stmt.query_row(params![origin.0 as i64, from as i64], |r| r.get(0))?;
        Ok(seq.map(|s| s as u64))
    }

    /// Entries of `origin` with seq > `after`, oldest first: up to `bytes` of them, but
    /// at least one if there is one.
    pub fn log_after(&self, origin: ShortId, after: u64, bytes: usize) -> Result<Vec<Envelope>> {
        let mut stmt =
            self.conn.prepare_cached("SELECT envelope FROM log WHERE origin_dev = ?1 AND seq > ?2 ORDER BY seq")?;
        let mut rows = stmt.query(params![origin.0 as i64, after as i64])?;
        let (mut out, mut size) = (Vec::new(), 0);
        while size < bytes.max(1)
            && let Some(r) = rows.next()?
        {
            let b = r.get_ref(0)?.as_blob().unwrap_or_default();
            size += b.len();
            if let Ok(e) = Envelope::from_bytes(b) {
                out.push(e);
            }
        }
        Ok(out)
    }

    /// The entries after `after` (in key order), with their records: up to `limit` of
    /// them, and about [`LOG_PAGE_BYTES`]. Empty only at the end.
    pub fn log_page(&self, after: (ShortId, u64), limit: usize) -> Result<Vec<(Envelope, Option<Record>)>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT envelope, record FROM log WHERE (origin_dev, seq) > (?1, ?2) ORDER BY origin_dev, seq LIMIT ?3",
        )?;
        let mut rows = stmt.query(params![after.0.0 as i64, after.1 as i64, limit as i64])?;
        let (mut out, mut size) = (Vec::new(), 0);
        while size < LOG_PAGE_BYTES
            && let Some(row) = rows.next()?
        {
            let (e, r) = (row.get::<_, Vec<u8>>(0)?, row.get::<_, Option<Vec<u8>>>(1)?);
            size += e.len() + r.as_ref().map_or(0, Vec::len);
            let e = Envelope::from_bytes(&e).map_err(|_| Error::Sqlite(rusqlite::Error::InvalidQuery))?;
            out.push((e, r.and_then(|r| Record::from_bytes(&r).ok())));
        }
        Ok(out)
    }

    /// Entries whose payload was dropped here after `after`, in the order it happened,
    /// with when.
    pub fn log_dropped(&self, after: i64, limit: usize) -> Result<Vec<(i64, Envelope)>> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT dropped, envelope FROM log WHERE dropped > ?1 ORDER BY dropped LIMIT ?2")?;
        let rows = stmt.query_map(params![after, limit as i64], |r| Ok((r.get(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        let all = rows.collect::<rusqlite::Result<Vec<(i64, Vec<u8>)>>>()?;
        Ok(all.into_iter().filter_map(|(at, e)| Some((at, Envelope::from_bytes(&e).ok()?))).collect())
    }

    /// What each member last said it holds.
    pub fn member_frontiers(&self) -> Result<std::collections::BTreeMap<DeviceId, Frontier>> {
        let mut stmt = self.conn.prepare("SELECT device_id, frontier FROM held_by")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, [u8; 32]>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        let all = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(all.into_iter().filter_map(|(d, f)| Some((DeviceId(d), postcard::from_bytes(&f).ok()?))).collect())
    }

    pub fn set_member_frontier(&mut self, device: &DeviceId, held: &Frontier) -> Result<()> {
        let f = postcard::to_stdvec(held).expect("serializing a frontier can't fail");
        self.conn
            .prepare_cached("INSERT OR REPLACE INTO held_by (device_id, frontier) VALUES (?1, ?2)")?
            .execute(params![&device.0[..], f])?;
        Ok(())
    }

    /// See [`Writer::set_split_logs`].
    pub fn split_logs(&self) -> Result<Frontier> {
        Ok(self.meta(SPLIT_META)?.and_then(|b| postcard::from_bytes(&b).ok()).unwrap_or_default())
    }

    /// See [`Writer::set_written_twice`].
    pub fn written_twice(&self) -> Result<BTreeSet<(ShortId, u64)>> {
        Ok(self.meta(TWICE_META)?.and_then(|b| postcard::from_bytes(&b).ok()).unwrap_or_default())
    }

    /// Every log we hold entries of, with the highest seq held (gaps or not).
    pub fn log_heads(&self) -> Result<Frontier> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT short_id, (SELECT max(seq) FROM log WHERE origin_dev = short_id) FROM devices")?;
        let rows = stmt.query_map([], |r| Ok((ShortId(r.get::<_, i64>(0)? as u32), r.get::<_, Option<i64>>(1)?)))?;
        let mut out = Frontier::new();
        for row in rows {
            if let (id, Some(seq)) = row? {
                out.insert(id, seq as u64);
            }
        }
        Ok(out)
    }

    pub fn log_len(&self) -> Result<u64> {
        Ok(self.conn.query_row("SELECT count(*) FROM log", [], |r| r.get::<_, i64>(0))? as u64)
    }

    pub fn frontier(&self) -> Result<Frontier> {
        let mut stmt = self.conn.prepare_cached("SELECT origin_dev, seq FROM frontier")?;
        let rows = stmt.query_map([], |r| Ok((ShortId(r.get::<_, i64>(0)? as u32), r.get::<_, i64>(1)? as u64)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn devices(&self) -> Result<Vec<(ShortId, DeviceId, Option<String>)>> {
        let mut stmt = self.conn.prepare_cached("SELECT short_id, device_id, name FROM devices")?;
        let rows = stmt.query_map([], |r| {
            let id: Vec<u8> = r.get(1)?;
            Ok((ShortId(r.get::<_, i64>(0)? as u32), id, r.get::<_, Option<String>>(2)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (short, id, name) = row?;
            if let Ok(id) = <[u8; 32]>::try_from(id) {
                out.push((short, DeviceId(id), name));
            }
        }
        Ok(out)
    }
}

impl Writer<'_> {
    /// Store a log entry and its decrypted record. Returns false if it was already
    /// there.
    pub fn log_insert(&mut self, origin: ShortId, seq: u64, env: &Envelope, record: &Record) -> Result<bool> {
        let n = self
            .tx
            .prepare_cached("INSERT OR IGNORE INTO log (origin_dev, seq, envelope, record) VALUES (?1, ?2, ?3, ?4)")?
            .execute(params![origin.0 as i64, seq as i64, env.to_bytes(), record.to_bytes()])?;
        Ok(n > 0)
    }

    /// Replace an entry with what's left of it without its payload.
    pub fn log_drop(&mut self, env: &Envelope, at_ns: i64) -> Result<()> {
        self.tx
            .prepare_cached(
                "UPDATE log SET envelope = ?3, record = NULL, dropped = ?4 WHERE origin_dev = ?1 AND seq = ?2",
            )?
            .execute(params![env.replica.0 as i64, env.seq as i64, env.to_bytes(), at_ns])?;
        Ok(())
    }

    /// This index's own log is another one from now on.
    pub fn set_replica(&mut self, id: ShortId) -> Result<()> {
        self.tx
            .prepare_cached("INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)")?
            .execute(params![REPLICA_META, id.0.to_be_bytes()])?;
        Ok(())
    }

    /// Entries of other devices' logs that came in two versions. Their devices must be told,
    /// also after a restart.
    pub fn set_written_twice(&mut self, entries: &BTreeSet<(ShortId, u64)>) -> Result<()> {
        let b = postcard::to_stdvec(entries).expect("a set of numbers serializes");
        self.tx
            .prepare_cached("INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)")?
            .execute(params![TWICE_META, b])?;
        Ok(())
    }

    /// Our own logs that have two versions, and up to where they're the same.
    pub fn set_split_logs(&mut self, logs: &Frontier) -> Result<()> {
        let f = postcard::to_stdvec(logs).expect("serializing a frontier can't fail");
        self.tx
            .prepare_cached("INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)")?
            .execute(params![SPLIT_META, f])?;
        Ok(())
    }

    /// Forget log `origin` after `after`, with what waits to be applied of it.
    pub fn log_cut(&mut self, origin: ShortId, after: u64) -> Result<()> {
        for sql in [
            "DELETE FROM pending WHERE origin_dev = ?1 AND seq > ?2",
            "DELETE FROM log WHERE origin_dev = ?1 AND seq > ?2",
        ] {
            self.tx.prepare_cached(sql)?.execute(params![origin.0 as i64, after as i64])?;
        }
        Ok(())
    }

    /// Store a membership entry.
    pub fn member_put(&mut self, e: &MemberEntry) -> Result<()> {
        self.tx
            .prepare_cached("INSERT OR IGNORE INTO member_entries (signature, entry) VALUES (?1, ?2)")?
            .execute(params![e.signature, e.to_bytes()])?;
        Ok(())
    }

    pub fn removal_put(&mut self, r: &Removal) -> Result<()> {
        self.tx
            .prepare_cached("INSERT OR IGNORE INTO removals (signature, entry) VALUES (?1, ?2)")?
            .execute(params![r.signature, r.to_bytes()])?;
        Ok(())
    }

    pub fn grant_put(&mut self, g: &KeyGrant) -> Result<()> {
        self.tx
            .prepare_cached("INSERT OR IGNORE INTO key_grants (signature, entry) VALUES (?1, ?2)")?
            .execute(params![g.signature, g.to_bytes()])?;
        Ok(())
    }

    /// Store a log entry we can't decrypt (blind peers). False if it was there.
    pub fn log_insert_sealed(&mut self, origin: ShortId, seq: u64, env: &Envelope) -> Result<bool> {
        let n = self
            .tx
            .prepare_cached("INSERT OR IGNORE INTO log (origin_dev, seq, envelope) VALUES (?1, ?2, ?3)")?
            .execute(params![origin.0 as i64, seq as i64, env.to_bytes()])?;
        Ok(n > 0)
    }

    pub fn set_frontier(&mut self, origin: ShortId, seq: u64) -> Result<()> {
        self.tx
            .prepare_cached(
                "INSERT INTO frontier (origin_dev, seq) VALUES (?1, ?2)
                 ON CONFLICT(origin_dev) DO UPDATE SET seq = excluded.seq",
            )?
            .execute(params![origin.0 as i64, seq as i64])?;
        Ok(())
    }

    pub fn upsert_device(&mut self, short: ShortId, id: &DeviceId, name: Option<&str>) -> Result<()> {
        self.tx
            .prepare_cached(
                "INSERT INTO devices (short_id, device_id, name) VALUES (?1, ?2, ?3)
                 ON CONFLICT(short_id) DO UPDATE SET device_id = excluded.device_id,
                   name = coalesce(excluded.name, devices.name)",
            )?
            .execute(params![short.0 as i64, &id.0[..], name])?;
        Ok(())
    }

    /// Name every replica of device `id`.
    pub fn name_device(&mut self, id: &DeviceId, name: &str) -> Result<()> {
        self.tx
            .prepare_cached("UPDATE devices SET name = ?2 WHERE device_id = ?1")?
            .execute(params![&id.0[..], name])?;
        Ok(())
    }
}
