//! The per-folder local index (docs/internals/change-detection.md, "The local index").
//!
//! One SQLite database per folder, WAL mode, `synchronous=NORMAL`. Scans load the
//! whole `files` table into memory, compare against disk, and write all changes back
//! in one transaction.
//!
//! Besides the scanner's view of disk (`files`, `chunks`), the index holds the sync
//! state (docs/internals/sync-model.md): each path's version vector and author, every
//! device's log, the frontier, remote records waiting to be applied, and device names.
//!
//! On a blind peer (docs/internals/networking.md, "Blind peers") the same database holds the sealed log
//! (no records: it can't decrypt them), the membership list, and the index of its
//! sealed-chunk packs and the latest live set.

use std::collections::HashMap;
use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};
use wormdrive_chunk::{ChunkId, ChunkRef, ContentHash};
use wormdrive_core::wire::Frontier;
use wormdrive_core::{DeviceId, Envelope, FileKind, KeyGrant, MemberEntry, Record, Removal, ShortId, VersionVector};

mod blind;
mod log;
mod pending;
mod trash;

pub use blind::SealedLoc;
pub use trash::{Held, TrashEntry};

pub const SCHEMA_VERSION: i64 = 10;

/// See [`Index::log_page`].
const LOG_PAGE_BYTES: usize = 4 << 20;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error(
        "made by another version of Wormdrive (index version {found}, this one uses {SCHEMA_VERSION}). \
         To start over, remove the folder with `worm folder remove --purge` and create it again: your files stay"
    )]
    SchemaVersion { found: i64 },
    #[error("could not generate random bytes: {0}")]
    Random(String),
}

pub type Result<T> = std::result::Result<T, Error>;

/// How a path's local copy relates to the folder's agreed state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum LocalState {
    InSync = 0,
    /// Changed locally; not yet announced to peers.
    LocalNewer = 1,
    /// Present on disk but excluded by ignore rules; no longer tracked.
    Ignored = 3,
}

impl LocalState {
    fn from_i64(v: i64) -> LocalState {
        match v {
            0 => Self::InSync,
            3 => Self::Ignored,
            _ => Self::LocalNewer,
        }
    }
}

/// One row of the `files` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRow {
    /// Normalized relative path.
    pub path: String,
    pub kind: FileKind,
    pub size: u64,
    pub mtime_ns: i64,
    /// Inode change time. Unlike mtime it can't be set by anyone (the applier sets
    /// mtimes to the author's), so it catches edits that keep size and mtime.
    /// 0: unknown, not compared.
    pub ctime_ns: i64,
    pub inode: u64,
    pub mode: u32,
    pub content_hash: Option<ContentHash>,
    pub symlink_target: Option<Vec<u8>>,
    pub local_state: LocalState,
    /// Modified too close to the scan to trust a stat match; re-hash next time.
    pub racy: bool,
}

/// A path's sync state: the version of what's on disk (docs/internals/sync-model.md, "Version vectors").
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncState {
    pub version: VersionVector,
    /// Author of the current content ([`wormdrive_core::Record::author`]).
    pub author: Option<ShortId>,
    /// The log entry that produced the current state, if any.
    pub origin: Option<(ShortId, u64)>,
}

fn read_sync(r: &rusqlite::Row<'_>, at: usize) -> rusqlite::Result<SyncState> {
    let version: Option<Vec<u8>> = r.get(at)?;
    let author: Option<i64> = r.get(at + 1)?;
    let dev: Option<i64> = r.get(at + 2)?;
    let seq: Option<i64> = r.get(at + 3)?;
    Ok(SyncState {
        version: version.and_then(|b| VersionVector::from_bytes(&b)).unwrap_or_default(),
        author: author.map(|a| ShortId(a as u32)),
        origin: dev.zip(seq).map(|(d, s)| (ShortId(d as u32), s as u64)),
    })
}

const SYNC_COLUMNS: &str = "version, author, origin_dev, origin_seq";

const FILE_COLUMNS: &str =
    "path, kind, size, mtime_ns, inode, mode, content_hash, symlink_target, local_state, racy, ctime_ns";

/// Where columns selected after [`FILE_COLUMNS`] start.
const FILE_COLUMN_COUNT: usize = 11;

fn read_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<FileRow> {
    Ok(FileRow {
        path: r.get(0)?,
        kind: FileKind::from_u8(r.get::<_, i64>(1)? as u8).unwrap_or(FileKind::Tombstone),
        size: r.get::<_, i64>(2)? as u64,
        mtime_ns: r.get(3)?,
        inode: r.get::<_, i64>(4)? as u64,
        mode: r.get::<_, i64>(5)? as u32,
        content_hash: r.get::<_, Option<Vec<u8>>>(6)?.and_then(|b| ContentHash::from_slice(&b)),
        symlink_target: r.get(7)?,
        local_state: LocalState::from_i64(r.get(8)?),
        racy: r.get::<_, i64>(9)? != 0,
        ctime_ns: r.get(10)?,
    })
    // (FILE_COLUMN_COUNT must match.)
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS meta (
  key   TEXT PRIMARY KEY,
  value BLOB
);
CREATE TABLE IF NOT EXISTS files (
  path           TEXT PRIMARY KEY,
  kind           INTEGER NOT NULL,
  size           INTEGER NOT NULL DEFAULT 0,
  mtime_ns       INTEGER NOT NULL DEFAULT 0,
  inode          INTEGER NOT NULL DEFAULT 0,
  mode           INTEGER NOT NULL DEFAULT 0,
  content_hash   BLOB,
  symlink_target BLOB,
  version        BLOB,
  origin_dev     INTEGER,
  origin_seq     INTEGER,
  local_state    INTEGER NOT NULL DEFAULT 1,
  racy           INTEGER NOT NULL DEFAULT 0,
  ctime_ns       INTEGER NOT NULL DEFAULT 0,
  author         INTEGER
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS chunks (
  chunk_id  BLOB NOT NULL,
  path      TEXT NOT NULL,
  offset    INTEGER NOT NULL,
  len       INTEGER NOT NULL,
  PRIMARY KEY (chunk_id, path, offset)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS chunks_by_path ON chunks(path);
CREATE TABLE IF NOT EXISTS log (
  origin_dev INTEGER NOT NULL,
  seq        INTEGER NOT NULL,
  envelope   BLOB NOT NULL,
  record     BLOB,           -- decrypted, so local reads need no key
  dropped    INTEGER,        -- when its payload was, here
  PRIMARY KEY (origin_dev, seq)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS log_dropped ON log(dropped) WHERE dropped IS NOT NULL;
CREATE INDEX IF NOT EXISTS files_local_newer ON files(path) WHERE local_state = 1;
CREATE TABLE IF NOT EXISTS frontier (
  origin_dev INTEGER PRIMARY KEY,
  seq        INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS pending (
  path       TEXT NOT NULL,
  origin_dev INTEGER NOT NULL,
  seq        INTEGER NOT NULL,
  ignored    INTEGER NOT NULL DEFAULT 0,  -- by this device's rules: kept, not applied
  PRIMARY KEY (path, origin_dev, seq)
) WITHOUT ROWID;
-- Content of a version we hold that isn't on disk as such (docs/internals/git.md, "Files that differ
-- per device").
CREATE TABLE IF NOT EXISTS kept (
  path      TEXT NOT NULL,
  chunk_id  BLOB NOT NULL,
  data      BLOB NOT NULL,
  PRIMARY KEY (path, chunk_id)
);
CREATE INDEX IF NOT EXISTS kept_chunk ON kept(chunk_id);
CREATE INDEX IF NOT EXISTS pending_active ON pending(path) WHERE ignored = 0;
CREATE TABLE IF NOT EXISTS held_by (
  device_id BLOB PRIMARY KEY,
  frontier  BLOB NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS devices (
  short_id  INTEGER PRIMARY KEY,
  device_id BLOB NOT NULL,
  name      TEXT
);
CREATE INDEX IF NOT EXISTS files_by_hash ON files(content_hash) WHERE content_hash IS NOT NULL;
CREATE INDEX IF NOT EXISTS files_conflicts ON files(path) WHERE instr(path, '.conflict-') > 0;
CREATE TABLE IF NOT EXISTS trash (
  trash_path   TEXT PRIMARY KEY,
  path         TEXT NOT NULL,
  at_ns        INTEGER NOT NULL,
  kind         INTEGER NOT NULL,
  size         INTEGER NOT NULL DEFAULT 0,
  content_hash BLOB
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS trash_by_path ON trash(path);
CREATE INDEX IF NOT EXISTS trash_by_hash ON trash(content_hash) WHERE content_hash IS NOT NULL;
CREATE TABLE IF NOT EXISTS trash_chunks (
  chunk_id   BLOB NOT NULL,
  trash_path TEXT NOT NULL,
  offset     INTEGER NOT NULL,
  len        INTEGER NOT NULL,
  PRIMARY KEY (chunk_id, trash_path, offset)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS trash_chunks_by_path ON trash_chunks(trash_path);
CREATE TABLE IF NOT EXISTS collisions (
  path     TEXT PRIMARY KEY,
  since_ns INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS held (
  path     TEXT PRIMARY KEY,
  files    INTEGER NOT NULL,
  bytes    INTEGER NOT NULL,
  since_ns INTEGER NOT NULL,
  allowed  INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
-- Every membership entry, not just one per device: removals can make another one count.
CREATE TABLE IF NOT EXISTS member_entries (
  signature BLOB PRIMARY KEY,
  entry     BLOB NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS removals (
  signature BLOB PRIMARY KEY,
  entry     BLOB NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS key_grants (
  signature BLOB PRIMARY KEY,
  entry     BLOB NOT NULL
) WITHOUT ROWID;
-- On blind peers: the sealed chunk packs and the live set.
CREATE TABLE IF NOT EXISTS sealed (
  chunk_id  BLOB PRIMARY KEY,
  pack      INTEGER NOT NULL,
  offset    INTEGER NOT NULL,
  len       INTEGER NOT NULL,
  stored_ns INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS sealed_by_pack ON sealed(pack);
CREATE TABLE IF NOT EXISTS packs (
  pack  INTEGER PRIMARY KEY,
  bytes INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS liveset (
  chunk_id BLOB PRIMARY KEY
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS liveset_parts (
  at_ns  INTEGER NOT NULL,
  device BLOB NOT NULL,
  part   INTEGER NOT NULL,
  last   INTEGER NOT NULL,
  ids    BLOB NOT NULL,
  PRIMARY KEY (at_ns, device, part)
) WITHOUT ROWID;
"#;

/// Where file content came from when applying remote changes, in bytes. Kept by
/// the daemon in the index so `worm status` can show it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TransferStats {
    /// Chunks copied from files (or trash) on this device.
    pub local: u64,
    /// Whole files cloned (copy-on-write where the filesystem can) from a local copy.
    pub cloned: u64,
    /// Sent along with the change itself (small files).
    pub inline: u64,
    /// Fetched from peers.
    pub fetched: u64,
    /// Served to peers.
    pub served: u64,
}

impl TransferStats {
    pub fn add(&mut self, o: &TransferStats) {
        self.local += o.local;
        self.cloned += o.cloned;
        self.inline += o.inline;
        self.fetched += o.fetched;
        self.served += o.served;
    }

    fn to_bytes(self) -> Vec<u8> {
        [self.local, self.cloned, self.inline, self.fetched, self.served].iter().flat_map(|v| v.to_le_bytes()).collect()
    }

    fn from_bytes(b: &[u8]) -> TransferStats {
        let v = |i: usize| b.get(i * 8..i * 8 + 8).map(|s| u64::from_le_bytes(s.try_into().unwrap())).unwrap_or(0);
        TransferStats { local: v(0), cloned: v(1), inline: v(2), fetched: v(3), served: v(4) }
    }
}

const TRANSFER_META: &str = "transfer";

pub struct Index {
    conn: Connection,
    failing: std::cell::Cell<u32>,
}

/// The replica id of this index's own log.
pub const REPLICA_META: &str = "replica_id";
/// Which file the index is ([`wormdrive_core::disk::file_id`]). A restored backup or a copy is
/// another one: this device may have written entries since that aren't in it, so its log ends
/// there and it starts a new one.
const FILE_META: &str = "index_file";

impl Index {
    pub fn open(path: &Path) -> Result<Index> {
        let idx = Self::init(Connection::open(path)?)?;
        // Where the file can't be told apart, peers still notice.
        if let Ok(id) = wormdrive_core::disk::file_id(path)
            && idx.meta(FILE_META)?.as_deref() != Some(&id[..])
        {
            idx.conn.execute_batch("BEGIN IMMEDIATE")?;
            let res = idx.set_meta(REPLICA_META, &[]).and_then(|_| idx.set_meta(FILE_META, &id));
            idx.conn.execute_batch(if res.is_ok() { "COMMIT" } else { "ROLLBACK" })?;
            res?;
        }
        Ok(idx)
    }

    /// A second, read-only connection to the same database (e.g. for serving chunks
    /// while the owner writes). WAL lets it read concurrently.
    pub fn open_readonly(path: &Path) -> Result<Index> {
        let conn = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let idx = Index { conn, failing: Default::default() };
        idx.check_version()?;
        Ok(idx)
    }

    /// An index of another version is left as it is. Returns whether it has one yet.
    fn check_version(&self) -> Result<bool> {
        if !self.conn.table_exists(None, "meta")? {
            return Ok(false);
        }
        match self.meta_i64("schema_version")? {
            Some(found) if found != SCHEMA_VERSION => Err(Error::SchemaVersion { found }),
            v => Ok(v.is_some()),
        }
    }

    pub fn open_in_memory() -> Result<Index> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Index> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        // On macOS, fsync alone leaves data in the drive's cache.
        conn.pragma_update(None, "fullfsync", "ON")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let idx = Index { conn, failing: Default::default() };
        let versioned = idx.check_version()?;
        idx.conn.execute_batch(SCHEMA)?;
        if !versioned {
            idx.set_meta("schema_version", &SCHEMA_VERSION.to_le_bytes())?;
        }
        Ok(idx)
    }

    pub fn meta(&self, key: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.conn.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0)).optional()?)
    }

    pub fn clear_meta(&self, key: &str) -> Result<()> {
        self.conn.execute("DELETE FROM meta WHERE key = ?1", [key])?;
        Ok(())
    }

    pub fn set_meta(&self, key: &str, value: &[u8]) -> Result<()> {
        self.conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    fn meta_i64(&self, key: &str) -> Result<Option<i64>> {
        Ok(self.meta(key)?.and_then(|v| v.try_into().ok()).map(i64::from_le_bytes))
    }

    /// The key chunk ids are derived from, for indexes of folders that aren't
    /// synced (`worm scan` / `worm watch` on any directory, tests): a random key
    /// created on first use and kept in this index, so chunk ids are stable across
    /// scans. Synced folders use the folder's chunk-id key (docs/internals/security.md, "Keys").
    pub fn dev_folder_key(&self) -> Result<[u8; 32]> {
        if let Some(k) = self.meta("dev_folder_key")?.and_then(|v| <[u8; 32]>::try_from(v).ok()) {
            return Ok(k);
        }
        let mut k = [0u8; 32];
        getrandom::fill(&mut k).map_err(|e| Error::Random(e.to_string()))?;
        self.set_meta("dev_folder_key", &k)?;
        Ok(k)
    }

    /// Every row of `files`, keyed by path.
    pub fn load_files(&self) -> Result<HashMap<String, FileRow>> {
        let mut stmt = self.conn.prepare(&format!("SELECT {FILE_COLUMNS} FROM files"))?;
        let rows = stmt.query_map([], read_row)?;
        let mut out = HashMap::new();
        for row in rows {
            let row = row?;
            out.insert(row.path.clone(), row);
        }
        Ok(out)
    }

    pub fn get_file(&self, path: &str) -> Result<Option<FileRow>> {
        let sql = format!("SELECT {FILE_COLUMNS} FROM files WHERE path = ?1");
        Ok(self.conn.query_row(&sql, [path], read_row).optional()?)
    }

    /// `prefix` and every row below it (all rows for the root). Uses the primary key:
    /// in binary collation, `p/…` sorts between `p/` and `p0` ('0' follows '/').
    pub fn files_under(&self, prefix: &str) -> Result<Vec<FileRow>> {
        if prefix.is_empty() {
            return Ok(self.load_files()?.into_values().collect());
        }
        let mut stmt = self.conn.prepare_cached(&format!(
            "SELECT {FILE_COLUMNS} FROM files WHERE path = ?1 OR (path >= ?1 || '/' AND path < ?1 || '0')"
        ))?;
        Ok(stmt.query_map([prefix], read_row)?.collect::<rusqlite::Result<_>>()?)
    }

    /// Chunk layout of a file, in order.
    pub fn chunks_of(&self, path: &str) -> Result<Vec<ChunkRef>> {
        let mut stmt =
            self.conn.prepare_cached("SELECT chunk_id, offset, len FROM chunks WHERE path = ?1 ORDER BY offset")?;
        let rows = stmt.query_map([path], |r| {
            let id: Vec<u8> = r.get(0)?;
            Ok((id, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, offset, len) = row?;
            if let Some(id) = wormdrive_chunk::ChunkId::from_slice(&id) {
                out.push(ChunkRef { id, offset: offset as u64, len: len as u32 });
            }
        }
        Ok(out)
    }

    /// Where a chunk can be read from locally: `(path, offset, len)`.
    pub fn chunk_locations(&self, id: &wormdrive_chunk::ChunkId) -> Result<Vec<(String, u64, u32)>> {
        let mut stmt = self.conn.prepare_cached("SELECT path, offset, len FROM chunks WHERE chunk_id = ?1")?;
        let rows = stmt.query_map([&id.0[..]], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64, r.get::<_, i64>(2)? as u32))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// A chunk kept by [`Writer::keep_chunks`].
    pub fn kept_chunk(&self, id: &ChunkId) -> Result<Option<Vec<u8>>> {
        let mut stmt = self.conn.prepare_cached("SELECT data FROM kept WHERE chunk_id = ?1 LIMIT 1")?;
        Ok(stmt.query_row([&id.0[..]], |r| r.get(0)).optional()?)
    }

    /// Local copies of a whole file's content: tracked paths first, then trash
    /// entries (`true`), at most `limit`.
    pub fn copies_of(&self, hash: &ContentHash, limit: usize) -> Result<Vec<(String, bool)>> {
        let mut out: Vec<(String, bool)> = Vec::new();
        let mut stmt = self.conn.prepare_cached(
            "SELECT path FROM files WHERE content_hash = ?1 AND kind = 0 AND local_state IN (0, 1) LIMIT ?2",
        )?;
        for p in stmt.query_map(params![&hash.0[..], limit as i64], |r| r.get::<_, String>(0))? {
            out.push((p?, false));
        }
        let mut stmt = self
            .conn
            .prepare_cached("SELECT trash_path FROM trash WHERE content_hash = ?1 ORDER BY at_ns DESC LIMIT ?2")?;
        for p in stmt.query_map(params![&hash.0[..], limit as i64], |r| r.get::<_, String>(0))? {
            out.push((p?, true));
        }
        out.truncate(limit);
        Ok(out)
    }

    pub fn transfer_stats(&self) -> Result<TransferStats> {
        Ok(self.meta(TRANSFER_META)?.map(|b| TransferStats::from_bytes(&b)).unwrap_or_default())
    }

    pub fn set_transfer_stats(&self, s: &TransferStats) -> Result<()> {
        self.set_meta(TRANSFER_META, &s.to_bytes())
    }

    /// A row and its sync state.
    pub fn get_synced(&self, path: &str) -> Result<Option<(FileRow, SyncState)>> {
        let sql = format!("SELECT {FILE_COLUMNS}, {SYNC_COLUMNS} FROM files WHERE path = ?1");
        let mut stmt = self.conn.prepare_cached(&sql)?;
        Ok(stmt.query_row([path], |r| Ok((read_row(r)?, read_sync(r, FILE_COLUMN_COUNT)?))).optional()?)
    }

    /// The record of `path` whose version we hold.
    pub fn synced_record(&self, path: &str) -> Result<Option<Record>> {
        let origin = self.get_synced(path)?.and_then(|(_, s)| s.origin);
        let Some((o, seq)) = origin else { return Ok(None) };
        Ok(self.log_record(o, seq)?.filter(|r| r.path == path))
    }

    /// Rows changed locally and not yet published, in path order, without those at or below
    /// `held`: that can be a hundred thousand, which aren't looked at.
    pub fn local_newer(&self, held: &[String]) -> Result<Vec<(FileRow, SyncState)>> {
        let sql = format!(
            "SELECT {FILE_COLUMNS}, {SYNC_COLUMNS} FROM files \
             WHERE local_state = 1 AND path >= ?1 AND path < ?2 ORDER BY path"
        );
        let mut stmt = self.conn.prepare_cached(&sql)?;
        // What's below `d` is all from `d/` to `d0` ('0' comes after '/').
        let mut below: Vec<(String, String)> = held.iter().map(|d| (format!("{d}/"), format!("{d}0"))).collect();
        below.sort();
        below.push((char::MAX.to_string(), String::new()));
        let (mut rows, mut from) = (Vec::new(), String::new());
        for (start, end) in below {
            if start < from {
                continue; // in the one before
            }
            for r in stmt.query_map([&from, &start], |r| Ok((read_row(r)?, read_sync(r, FILE_COLUMN_COUNT)?)))? {
                rows.push(r?);
            }
            from = end;
        }
        rows.retain(|(r, _): &(FileRow, SyncState)| !held.contains(&r.path));
        Ok(rows)
    }

    /// Directories in the folder where another disk is mounted, as far as scans have seen.
    pub fn mounts(&self) -> Result<Vec<String>> {
        let known = self.meta("mounts")?.unwrap_or_default();
        Ok(String::from_utf8_lossy(&known).split('\0').filter(|m| !m.is_empty()).map(str::to_string).collect())
    }

    pub fn set_mounts(&self, dirs: &[String]) -> Result<()> {
        self.set_meta("mounts", dirs.join("\0").as_bytes())
    }

    /// The mounted disk that `path` is on, if it isn't connected now.
    pub fn away(&self, root: &std::path::Path, path: &str) -> Result<Option<String>> {
        let on = |m: &String| path.strip_prefix(m.as_str()).is_some_and(|r| r.starts_with('/'));
        Ok(self.mounts()?.into_iter().find(|m| on(m) && wormdrive_core::disk::unmounted(&root.join(m))))
    }

    /// Every row strictly below `dir` with its sync state (tombstones too).
    pub fn synced_under(&self, dir: &str) -> Result<Vec<(FileRow, SyncState)>> {
        let sql = format!(
            "SELECT {FILE_COLUMNS}, {SYNC_COLUMNS} FROM files \
             WHERE path >= ?1 || '/' AND path < ?1 || '0' ORDER BY path"
        );
        let mut stmt = self.conn.prepare_cached(&sql)?;
        Ok(stmt
            .query_map([dir], |r| Ok((read_row(r)?, read_sync(r, FILE_COLUMN_COUNT)?)))?
            .collect::<rusqlite::Result<_>>()?)
    }

    /// [`Index::synced_under`], but only what's deleted.
    pub fn deleted_under(&self, dir: &str) -> Result<Vec<(FileRow, SyncState)>> {
        let sql = format!(
            "SELECT {FILE_COLUMNS}, {SYNC_COLUMNS} FROM files \
             WHERE kind = 3 AND path >= ?1 || '/' AND path < ?1 || '0' ORDER BY path"
        );
        let mut stmt = self.conn.prepare_cached(&sql)?;
        Ok(stmt
            .query_map([dir], |r| Ok((read_row(r)?, read_sync(r, FILE_COLUMN_COUNT)?)))?
            .collect::<rusqlite::Result<_>>()?)
    }

    /// [`Index::synced_under`], without what's below `skip`, a directory right in `dir`.
    pub fn synced_under_except(&self, dir: &str, skip: &str) -> Result<Vec<(FileRow, SyncState)>> {
        let sql =
            format!("SELECT {FILE_COLUMNS}, {SYNC_COLUMNS} FROM files WHERE path >= ?1 AND path < ?2 ORDER BY path");
        let mut stmt = self.conn.prepare_cached(&sql)?;
        let mut rows = Vec::new();
        // ('0' comes right after '/'.)
        for (from, to) in [(format!("{dir}/"), format!("{dir}/{skip}/")), (format!("{dir}/{skip}0"), format!("{dir}0"))]
        {
            let part = stmt.query_map([from, to], |r| Ok((read_row(r)?, read_sync(r, FILE_COLUMN_COUNT)?)))?;
            for row in part {
                rows.push(row?);
            }
        }
        Ok(rows)
    }

    /// [`Index::local_newer`], for the rows strictly below `dir`.
    pub fn local_newer_under(&self, dir: &str) -> Result<Vec<(FileRow, SyncState)>> {
        let sql = format!(
            "SELECT {FILE_COLUMNS}, {SYNC_COLUMNS} FROM files \
             WHERE local_state = 1 AND path >= ?1 || '/' AND path < ?1 || '0' ORDER BY path"
        );
        let mut stmt = self.conn.prepare_cached(&sql)?;
        Ok(stmt
            .query_map([dir], |r| Ok((read_row(r)?, read_sync(r, FILE_COLUMN_COUNT)?)))?
            .collect::<rusqlite::Result<_>>()?)
    }

    /// Paths in sync with an entry of `replica`'s log, and that entry's seq.
    pub fn synced_from(&self, replica: ShortId) -> Result<Vec<(String, u64)>> {
        let sql = "SELECT path, origin_seq FROM files WHERE origin_dev = ?1 AND local_state = 0";
        let mut stmt = self.conn.prepare_cached(sql)?;
        let rows = stmt.query_map([replica.0 as i64], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Paths whose version came from log `replica`, past entry `after`, changed here since or
    /// not.
    pub fn from_log_after(&self, replica: ShortId, after: u64) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare_cached("SELECT path FROM files WHERE origin_dev = ?1 AND origin_seq > ?2")?;
        let rows = stmt.query_map(params![replica.0 as i64, after as i64], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn has_local_newer_under(&self, dir: &str) -> Result<bool> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT 1 FROM files WHERE local_state = 1 AND path >= ?1 || '/' AND path < ?1 || '0' LIMIT 1",
        )?;
        Ok(stmt.exists([dir])?)
    }

    /// `.git` directories with something below them changed locally and not yet
    /// published (docs/internals/git.md, "Publishing changes").
    pub fn git_dirs_local_newer(&self) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT DISTINCT substr(path, 1, instr('/' || path, '/.git/') + 3) FROM files \
             WHERE local_state = 1 AND instr('/' || path, '/.git/') > 0",
        )?;
        Ok(stmt.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?)
    }

    /// Tracked `.git` directories (repository roots).
    pub fn git_dirs(&self) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT path FROM files WHERE kind = 1 AND local_state != 3 AND (path = '.git' OR path LIKE '%/.git')",
        )?;
        Ok(stmt.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?)
    }

    /// Conflict copies in the working tree.
    pub fn conflict_copies(&self) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT path FROM files WHERE kind != 3 AND local_state != 3 AND instr(path, '.conflict-') > 0 ORDER BY path",
        )?;
        let all = stmt.query_map([], |r| r.get::<_, String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(all.into_iter().filter(|p| wormdrive_core::is_conflict_copy(p)).collect())
    }

    pub fn has_local_newer(&self) -> Result<bool> {
        Ok(self.conn.prepare_cached("SELECT 1 FROM files WHERE local_state = 1 LIMIT 1")?.exists([])?)
    }

    /// Up to `n` paths that are tracked and not deleted: the first ones, which is quick.
    pub fn some_live(&self, n: usize) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare("SELECT path FROM files WHERE kind != 3 AND local_state != 3 LIMIT ?1")?;
        Ok(stmt.query_map([n as i64], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?)
    }

    /// Up to `n` paths that are tracked and not deleted, from anywhere in the folder.
    pub fn sample_live(&self, n: usize) -> Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT path FROM files WHERE kind != 3 AND local_state != 3 ORDER BY random() LIMIT ?1")?;
        Ok(stmt.query_map([n as i64], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?)
    }

    /// Is any path strictly below `dir` tracked and not deleted?
    pub fn has_live_children(&self, dir: &str) -> Result<bool> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT 1 FROM files WHERE path >= ?1 || '/' AND path < ?1 || '0' AND kind != 3 AND local_state != 3 LIMIT 1",
        )?;
        Ok(stmt.exists([dir])?)
    }

    /// Row counts by kind, plus the chunk table size.
    pub fn stats(&self) -> Result<IndexStats> {
        let mut s = IndexStats::default();
        let mut stmt =
            self.conn.prepare("SELECT kind, local_state, count(*), sum(size) FROM files GROUP BY kind, local_state")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let kind = FileKind::from_u8(r.get::<_, i64>(0)? as u8);
            let state = LocalState::from_i64(r.get(1)?);
            let n = r.get::<_, i64>(2)? as u64;
            let bytes = r.get::<_, Option<i64>>(3)?.unwrap_or(0) as u64;
            if state == LocalState::Ignored {
                s.ignored += n;
                continue;
            }
            match kind {
                Some(FileKind::File) => {
                    s.files += n;
                    s.bytes += bytes;
                }
                Some(FileKind::Dir) => s.dirs += n,
                Some(FileKind::Symlink) => s.symlinks += n,
                _ => s.tombstones += n,
            }
        }
        s.chunk_rows = self.conn.query_row("SELECT count(*) FROM chunks", [], |r| r.get::<_, i64>(0))? as u64;
        Ok(s)
    }

    /// Apply a batch of changes in one transaction.
    pub fn write<T>(&mut self, f: impl FnOnce(&mut Writer<'_>) -> Result<T>) -> Result<T> {
        let tx = self.conn.transaction()?;
        let mut w = Writer { tx: &tx };
        let out = f(&mut w)?;
        fail(&self.failing)?;
        tx.commit()?;
        Ok(out)
    }

    /// Make the next `n` transactions fail to commit, as on a full disk (for tests).
    #[doc(hidden)]
    pub fn fail_commits(&self, n: u32) {
        self.failing.set(n);
    }

    /// Start a transaction that can read (through `Deref`) as well as write
    /// (through [`Tx::w`]). Rolled back unless committed.
    pub fn tx(&mut self) -> Result<Tx<'_>> {
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        Ok(Tx { idx: self, done: false, durable: false })
    }

    /// [`Index::tx`], on the disk once it's committed, along with everything before it. An
    /// ordinary one can be undone by a power cut (`synchronous=NORMAL`). For what others
    /// rely on from then on, such as the numbers of our log entries.
    pub fn durable_tx(&mut self) -> Result<Tx<'_>> {
        self.conn.pragma_update(None, "synchronous", "FULL")?;
        let tx = Tx { idx: self, done: false, durable: true };
        tx.idx.conn.execute_batch("BEGIN IMMEDIATE")?;
        Ok(tx)
    }

    /// A copy in memory (for tests).
    #[doc(hidden)]
    pub fn copy(&self) -> Result<Index> {
        let mut conn = Connection::open_in_memory()?;
        rusqlite::backup::Backup::new(&self.conn, &mut conn)?.step(-1)?;
        Self::init(conn)
    }
}

fn fail(failing: &std::cell::Cell<u32>) -> Result<()> {
    match failing.get() {
        0 => Ok(()),
        n => {
            failing.set(n - 1);
            let full = rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_FULL);
            Err(rusqlite::Error::SqliteFailure(full, None).into())
        }
    }
}

/// A transaction from [`Index::tx`].
pub struct Tx<'a> {
    idx: &'a Index,
    done: bool,
    durable: bool,
}

impl Tx<'_> {
    /// Is it from [`Index::durable_tx`]?
    pub fn is_durable(&self) -> bool {
        self.durable
    }

    pub fn w(&self) -> Writer<'_> {
        Writer { tx: &self.idx.conn }
    }

    pub fn commit(mut self) -> Result<()> {
        fail(&self.idx.failing)?;
        self.idx.conn.execute_batch("COMMIT")?;
        self.done = true;
        Ok(())
    }
}

impl std::ops::Deref for Tx<'_> {
    type Target = Index;
    fn deref(&self) -> &Index {
        self.idx
    }
}

impl Drop for Tx<'_> {
    fn drop(&mut self) {
        if !self.done {
            let _ = self.idx.conn.execute_batch("ROLLBACK");
        }
        if self.durable {
            let _ = self.idx.conn.pragma_update(None, "synchronous", "NORMAL");
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct IndexStats {
    pub files: u64,
    pub dirs: u64,
    pub symlinks: u64,
    pub tombstones: u64,
    pub ignored: u64,
    pub bytes: u64,
    pub chunk_rows: u64,
}

/// Writes inside one transaction.
pub struct Writer<'a> {
    tx: &'a Connection,
}

impl Writer<'_> {
    pub fn upsert_file(&mut self, f: &FileRow) -> Result<()> {
        let mut stmt = self.tx.prepare_cached(
            "INSERT INTO files (path, kind, size, mtime_ns, inode, mode, content_hash, symlink_target, local_state, racy, ctime_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(path) DO UPDATE SET
               kind = excluded.kind, size = excluded.size,
               mtime_ns = excluded.mtime_ns, inode = excluded.inode, mode = excluded.mode,
               content_hash = excluded.content_hash, symlink_target = excluded.symlink_target,
               local_state = excluded.local_state, racy = excluded.racy, ctime_ns = excluded.ctime_ns",
        )?;
        stmt.execute(params![
            f.path,
            f.kind as u8 as i64,
            f.size as i64,
            f.mtime_ns,
            f.inode as i64,
            f.mode as i64,
            f.content_hash.as_ref().map(|h| &h.0[..]),
            f.symlink_target,
            f.local_state as u8 as i64,
            f.racy as i64,
            f.ctime_ns,
        ])?;
        Ok(())
    }

    /// Replace a file's chunk layout.
    pub fn set_chunks(&mut self, path: &str, chunks: &[ChunkRef]) -> Result<()> {
        self.delete_chunks(path)?;
        let mut stmt = self
            .tx
            .prepare_cached("INSERT OR IGNORE INTO chunks (chunk_id, path, offset, len) VALUES (?1, ?2, ?3, ?4)")?;
        for c in chunks {
            stmt.execute(params![&c.id.0[..], path, c.offset as i64, c.len as i64])?;
        }
        Ok(())
    }

    /// Keep the content of the version of `path` we hold (instead of what was kept for it),
    /// as the file itself may differ.
    pub fn keep_chunks(&mut self, path: &str, data: &[u8], chunks: &[ChunkRef]) -> Result<()> {
        let mut had = self.tx.prepare_cached("SELECT chunk_id FROM kept WHERE path = ?1")?;
        let had: Vec<Vec<u8>> = had.query_map([path], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        for id in had.iter().filter(|id| !chunks.iter().any(|c| c.id.0[..] == id[..])) {
            self.tx.prepare_cached("DELETE FROM kept WHERE path = ?1 AND chunk_id = ?2")?.execute(params![path, id])?;
        }
        let mut add =
            self.tx.prepare_cached("INSERT OR IGNORE INTO kept (path, chunk_id, data) VALUES (?1, ?2, ?3)")?;
        for c in chunks {
            let Some(d) = data.get(c.offset as usize..c.offset as usize + c.len as usize) else { continue };
            add.execute(params![path, &c.id.0[..], d])?;
        }
        Ok(())
    }

    /// Forget what was kept for files that are gone.
    pub fn kept_prune(&mut self) -> Result<()> {
        self.tx.execute("DELETE FROM kept WHERE path NOT IN (SELECT path FROM files WHERE kind = 0)", [])?;
        Ok(())
    }

    pub fn delete_chunks(&mut self, path: &str) -> Result<()> {
        self.tx.prepare_cached("DELETE FROM chunks WHERE path = ?1")?.execute([path])?;
        Ok(())
    }

    pub fn delete_file(&mut self, path: &str) -> Result<()> {
        self.tx.prepare_cached("DELETE FROM files WHERE path = ?1")?.execute([path])?;
        Ok(())
    }

    pub fn set_sync_state(&mut self, path: &str, s: &SyncState) -> Result<()> {
        self.tx
            .prepare_cached(
                "UPDATE files SET version = ?2, author = ?3, origin_dev = ?4, origin_seq = ?5 WHERE path = ?1",
            )?
            .execute(params![
                path,
                s.version.to_bytes(),
                s.author.map(|a| a.0 as i64),
                s.origin.map(|o| o.0.0 as i64),
                s.origin.map(|o| o.1 as i64),
            ])?;
        Ok(())
    }

    pub fn set_local_state(&mut self, path: &str, state: LocalState) -> Result<()> {
        self.tx
            .prepare_cached("UPDATE files SET local_state = ?2 WHERE path = ?1")?
            .execute(params![path, state as u8 as i64])?;
        Ok(())
    }

    /// Forget a deleted path.
    pub fn tombstone_remove(&mut self, path: &str) -> Result<()> {
        self.tx.prepare_cached("DELETE FROM files WHERE path = ?1 AND kind = 3")?.execute([path])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wormdrive_chunk::ChunkId;

    fn row(path: &str) -> FileRow {
        FileRow {
            path: path.into(),
            kind: FileKind::File,
            size: 3,
            mtime_ns: 1_700_000_000_000_000_000,
            ctime_ns: 0,
            inode: 42,
            mode: 0o100644,
            content_hash: Some(ContentHash([9; 32])),
            symlink_target: None,
            local_state: LocalState::LocalNewer,
            racy: true,
        }
    }

    #[test]
    fn unpublished_rows_without_the_held_ones() {
        let mut idx = Index::open_in_memory().unwrap();
        let all = ["a", "a-b", "a/x", "a/x/y", "a/z", "a0", "b/c", "b/c/d", "b/ca", "z"];
        idx.write(|w| all.iter().try_for_each(|p| w.upsert_file(&row(p)))).unwrap();
        let left = |held: &[&str]| -> Vec<String> {
            let held: Vec<String> = held.iter().map(|h| h.to_string()).collect();
            idx.local_newer(&held).unwrap().into_iter().map(|(r, _)| r.path).collect()
        };
        assert_eq!(left(&[]), all);
        assert_eq!(left(&["b/c", "a", "a/x"]), ["a-b", "a0", "b/ca", "z"]);
        assert_eq!(left(&["z", "a/x"]), ["a", "a-b", "a/z", "a0", "b/c", "b/c/d", "b/ca"]);
    }

    #[test]
    fn rows_below_except_one_directory() {
        let mut idx = Index::open_in_memory().unwrap();
        let paths =
            ["r/.git", "r/.git/HEAD", "r/.git/index", "r/.git/objects", "r/.git/objects-x", "r/.git/objects/ab/c"];
        let more = ["r/.git/objects/pack", "r/.git/objects0", "r/.git/refs/heads/main", "r/.git0", "r/.gitignore"];
        idx.write(|w| paths.iter().chain(&more).try_for_each(|p| w.upsert_file(&row(p)))).unwrap();
        let mut got: Vec<String> =
            idx.synced_under_except("r/.git", "objects").unwrap().into_iter().map(|(r, _)| r.path).collect();
        got.sort();
        let mut all: Vec<String> = idx.synced_under("r/.git").unwrap().into_iter().map(|(r, _)| r.path).collect();
        // (`objects` itself is either.)
        all.retain(|p| !p.starts_with("r/.git/objects/"));
        assert_eq!(got, all);
        assert!(got.contains(&"r/.git/objects0".to_string()) && got.contains(&"r/.git/refs/heads/main".to_string()));
    }

    #[test]
    fn roundtrip_files_and_chunks() {
        let mut idx = Index::open_in_memory().unwrap();
        let chunks = vec![
            ChunkRef { id: ChunkId([1; 32]), offset: 0, len: 2 },
            ChunkRef { id: ChunkId([2; 32]), offset: 2, len: 1 },
        ];
        idx.write(|w| {
            w.upsert_file(&row("a/b.txt"))?;
            w.set_chunks("a/b.txt", &chunks)
        })
        .unwrap();
        let files = idx.load_files().unwrap();
        assert_eq!(files["a/b.txt"], row("a/b.txt"));
        assert_eq!(idx.chunks_of("a/b.txt").unwrap(), chunks);
        assert_eq!(idx.chunk_locations(&ChunkId([2; 32])).unwrap(), vec![("a/b.txt".into(), 2, 1)]);

        let mut changed = row("a/b.txt");
        changed.kind = FileKind::Tombstone;
        changed.racy = false;
        idx.write(|w| {
            w.upsert_file(&changed)?;
            w.delete_chunks("a/b.txt")
        })
        .unwrap();
        assert_eq!(idx.get_file("a/b.txt").unwrap().unwrap(), changed);
        assert!(idx.chunks_of("a/b.txt").unwrap().is_empty());
        let s = idx.stats().unwrap();
        assert_eq!((s.files, s.tombstones, s.chunk_rows), (0, 1, 0));
    }

    #[test]
    fn files_under_is_component_aware() {
        let mut idx = Index::open_in_memory().unwrap();
        idx.write(|w| {
            for p in ["a", "a/b", "a/b/c", "a.txt", "a-b", "ab", "b"] {
                w.upsert_file(&row(p))?;
            }
            Ok(())
        })
        .unwrap();
        let mut got: Vec<String> = idx.files_under("a").unwrap().into_iter().map(|r| r.path).collect();
        got.sort();
        assert_eq!(got, vec!["a", "a/b", "a/b/c"]);
        assert_eq!(idx.files_under("").unwrap().len(), 7);
        assert!(idx.files_under("zzz").unwrap().is_empty());
    }

    #[test]
    fn live_chunks_and_liveset() {
        let mut idx = Index::open_in_memory().unwrap();
        idx.write(|w| {
            w.upsert_file(&row("a"))?;
            w.set_chunks("a", &[ChunkRef { id: ChunkId([3; 32]), offset: 0, len: 3 }])
        })
        .unwrap();
        assert_eq!(idx.live_chunks().unwrap().1, vec![ChunkId([3; 32])]);
        let dev = DeviceId([1; 32]);
        idx.write(|w| {
            w.liveset_part_put(5, &dev, 1, true, &[ChunkId([2; 32])])?;
            w.liveset_part_put(5, &dev, 0, false, &[ChunkId([1; 32])])
        })
        .unwrap();
        let parts = idx.liveset_parts(5, &dev).unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[1], (1, true, vec![ChunkId([2; 32])]));
        let loc = SealedLoc { pack: 1, offset: 0, len: 10, stored_ns: 0 };
        idx.write(|w| {
            w.sealed_put(&ChunkId([1; 32]), &loc)?;
            w.sealed_put(&ChunkId([9; 32]), &SealedLoc { offset: 10, ..loc })?;
            w.pack_put(1, 20)?;
            w.liveset_replace(5, &[ChunkId([1; 32]), ChunkId([2; 32])])?;
            w.liveset_parts_remove(&dev, Some(5))
        })
        .unwrap();
        assert_eq!(idx.liveset_parts(5, &dev).unwrap().len(), 2);
        idx.write(|w| w.liveset_parts_remove(&dev, None)).unwrap();
        assert!(idx.liveset_parts(5, &dev).unwrap().is_empty());
        assert_eq!(idx.liveset_at().unwrap(), Some(5));
        assert_eq!(idx.liveset_missing().unwrap(), vec![ChunkId([2; 32])]);
        assert_eq!(idx.sealed_missing(&[ChunkId([9; 32]), ChunkId([4; 32])]).unwrap(), vec![ChunkId([4; 32])]);
        let garbage = idx.sealed_garbage(1).unwrap();
        assert_eq!(garbage.len(), 1);
        assert_eq!(garbage[0].0, ChunkId([9; 32]));
        assert_eq!(idx.packs().unwrap(), vec![(1, 20, 20)]);
        assert_eq!(idx.sealed_stats().unwrap(), (2, 20));
    }

    #[test]
    fn other_versions_are_refused_and_left_alone() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("index.db");
        let old = Connection::open(&p).unwrap();
        old.execute_batch("CREATE TABLE meta (key TEXT PRIMARY KEY, value BLOB)").unwrap();
        old.execute("INSERT INTO meta VALUES ('schema_version', ?1)", [&6i64.to_le_bytes()[..]]).unwrap();
        for r in [Index::open(&p), Index::open_readonly(&p)] {
            assert!(matches!(r, Err(Error::SchemaVersion { found: 6 })));
        }
        assert!(!old.table_exists(None, "files").unwrap());
    }

    /// A restored backup (or any copy) is another file: this index may be older than what
    /// went out under its replica id.
    #[test]
    fn a_copied_index_has_no_replica_id() {
        let t = tempfile::tempdir().unwrap();
        let (p, copy) = (t.path().join("index.db"), t.path().join("copy.db"));
        let id = |p: &Path| Index::open(p).unwrap().meta(REPLICA_META).unwrap().unwrap_or_default();
        Index::open(&p).unwrap().set_meta(REPLICA_META, &[1, 2, 3, 4]).unwrap();
        assert_eq!(id(&p), [1, 2, 3, 4]);
        std::fs::copy(&p, &copy).unwrap();
        assert!(id(&copy).is_empty());
        // Put back in place of the first one, too.
        std::fs::remove_file(&p).unwrap();
        std::fs::rename(&copy, &p).unwrap();
        Index::open(&p).unwrap().set_meta(REPLICA_META, &[5; 4]).unwrap();
        assert_eq!(id(&p), [5; 4]);
    }

    /// The numbers of our entries have to be on the disk before the entries go out.
    #[test]
    fn durable_transactions_sync() {
        let t = tempfile::tempdir().unwrap();
        let mut idx = Index::open(&t.path().join("index.db")).unwrap();
        let level = |i: &Index| i.conn.pragma_query_value(None, "synchronous", |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!(level(&idx), 1, "NORMAL");
        let tx = idx.durable_tx().unwrap();
        assert_eq!(level(&tx), 2, "FULL");
        tx.commit().unwrap();
        assert_eq!(level(&idx), 1);
        drop(idx.durable_tx().unwrap());
        assert_eq!(level(&idx), 1, "rolled back");
        assert_eq!(idx.conn.pragma_query_value(None, "fullfsync", |r| r.get::<_, i64>(0)).unwrap(), 1);
    }

    #[test]
    fn folder_key_is_stable() {
        let t = std::env::temp_dir().join(format!("wd-index-test-{}", std::process::id()));
        let _ = std::fs::remove_file(&t);
        let k1 = Index::open(&t).unwrap().dev_folder_key().unwrap();
        let k2 = Index::open(&t).unwrap().dev_folder_key().unwrap();
        assert_eq!(k1, k2);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", t.display()));
        }
    }
}

#[cfg(test)]
mod column_tests {
    #[test]
    fn file_column_count_matches() {
        assert_eq!(super::FILE_COLUMNS.split(',').count(), super::FILE_COLUMN_COUNT);
    }
}
