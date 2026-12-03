//! The per-folder local index (docs/03-change-detection.md, "The local index").
//!
//! One SQLite database per folder, WAL mode, `synchronous=NORMAL`. Scans load the
//! whole `files` table into memory, compare against disk, and write all changes back
//! in one transaction.
//!
//! Besides the scanner's view of disk (`files`, `chunks`), the index holds the sync
//! state (docs/04-sync-model.md): each path's version vector and author, every
//! device's log, the frontier, remote records waiting to be applied, and device names.
//!
//! On a blind peer (docs/05, "Blind peers") the same database holds the sealed log
//! (no records: it can't decrypt them), the membership list, and the index of its
//! sealed-chunk packs and the latest live set.

use std::collections::HashMap;
use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};
use wormdrive_chunk::{ChunkId, ChunkRef, ContentHash};
use wormdrive_core::wire::Frontier;
use wormdrive_core::{DeviceId, Envelope, FileKind, KeyGrant, MemberEntry, Record, Removal, ShortId, VersionVector};

pub const SCHEMA_VERSION: i64 = 5;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error("index schema version {found} is not supported (expected {SCHEMA_VERSION})")]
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
    /// A remote record is waiting to be applied.
    PendingApply = 2,
    /// Present on disk but excluded by ignore rules; no longer tracked.
    Ignored = 3,
    Conflict = 4,
}

impl LocalState {
    fn from_i64(v: i64) -> LocalState {
        match v {
            0 => Self::InSync,
            2 => Self::PendingApply,
            3 => Self::Ignored,
            4 => Self::Conflict,
            _ => Self::LocalNewer,
        }
    }
}

/// One row of the `files` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRow {
    /// Normalized relative path.
    pub path: String,
    /// Exact on-disk name bytes, when they differ from `path` (normalization).
    pub disk_name: Option<Vec<u8>>,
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

/// A path's sync state: the version of what's on disk (docs/04, "Version vectors").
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
    "path, disk_name, kind, size, mtime_ns, inode, mode, content_hash, symlink_target, local_state, racy, ctime_ns";

/// Where columns selected after [`FILE_COLUMNS`] start.
const FILE_COLUMN_COUNT: usize = 12;

fn read_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<FileRow> {
    Ok(FileRow {
        path: r.get(0)?,
        disk_name: r.get(1)?,
        kind: FileKind::from_u8(r.get::<_, i64>(2)? as u8).unwrap_or(FileKind::Tombstone),
        size: r.get::<_, i64>(3)? as u64,
        mtime_ns: r.get(4)?,
        inode: r.get::<_, i64>(5)? as u64,
        mode: r.get::<_, i64>(6)? as u32,
        content_hash: r.get::<_, Option<Vec<u8>>>(7)?.and_then(|b| ContentHash::from_slice(&b)),
        symlink_target: r.get(8)?,
        local_state: LocalState::from_i64(r.get(9)?),
        racy: r.get::<_, i64>(10)? != 0,
        ctime_ns: r.get(11)?,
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
  disk_name      BLOB,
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
  ctime_ns       INTEGER NOT NULL DEFAULT 0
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
  PRIMARY KEY (origin_dev, seq)
) WITHOUT ROWID;
"#;

/// Added in schema 2 (M2: sync state).
const SCHEMA_V2: &str = r#"
CREATE INDEX IF NOT EXISTS files_local_newer ON files(path) WHERE local_state = 1;
CREATE TABLE IF NOT EXISTS frontier (
  origin_dev INTEGER PRIMARY KEY,
  seq        INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS pending (
  path       TEXT NOT NULL,
  origin_dev INTEGER NOT NULL,
  seq        INTEGER NOT NULL,
  PRIMARY KEY (path, origin_dev, seq)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS devices (
  short_id  INTEGER PRIMARY KEY,
  device_id BLOB NOT NULL,
  name      TEXT
);
"#;

/// Added in schema 3 (M3: trash, local dedup by content, collisions, the
/// big-directory guard).
const SCHEMA_V3: &str = r#"
CREATE INDEX IF NOT EXISTS files_by_hash ON files(content_hash) WHERE content_hash IS NOT NULL;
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
"#;

/// Added in schema 4 (M4): the decrypted record beside each (sealed) log entry, so
/// local reads need no key; the folder's membership list.
const SCHEMA_V4: &str = r#"
CREATE TABLE IF NOT EXISTS members (
  device_id BLOB PRIMARY KEY,
  entry     BLOB NOT NULL
) WITHOUT ROWID;
"#;

/// Added in schema 5 (M5): every membership entry (not just one per device: removals
/// can make another one count), removals, key grants; on blind peers, the sealed
/// chunk packs and the live set.
const SCHEMA_V5: &str = r#"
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

/// Where a sealed chunk is on a blind peer: pack file, offset, length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealedLoc {
    pub pack: u64,
    pub offset: u64,
    pub len: u32,
    pub stored_ns: i64,
}

/// A version of a file kept in the folder's trash (docs/04, "Trash and version
/// history").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrashEntry {
    /// Relative to the trash directory: `<stamp>/<path>`, maybe with a `~n` suffix.
    pub trash_path: String,
    /// The folder-relative path it was at.
    pub path: String,
    /// When it was moved to trash.
    pub at_ns: i64,
    pub kind: FileKind,
    pub size: u64,
    pub content_hash: Option<ContentHash>,
}

/// A directory the big-directory guard holds back (docs/02, "Big-directory guard").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    pub path: String,
    pub files: u64,
    pub bytes: u64,
    pub since_ns: i64,
    /// The user said to sync it anyway; the guard leaves it (and what's below) alone.
    pub allowed: bool,
}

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

fn read_trash(r: &rusqlite::Row<'_>) -> rusqlite::Result<TrashEntry> {
    Ok(TrashEntry {
        trash_path: r.get(0)?,
        path: r.get(1)?,
        at_ns: r.get(2)?,
        kind: FileKind::from_u8(r.get::<_, i64>(3)? as u8).unwrap_or(FileKind::File),
        size: r.get::<_, i64>(4)? as u64,
        content_hash: r.get::<_, Option<Vec<u8>>>(5)?.and_then(|b| ContentHash::from_slice(&b)),
    })
}

const TRASH_COLUMNS: &str = "trash_path, path, at_ns, kind, size, content_hash";

pub struct Index {
    conn: Connection,
}

impl Index {
    pub fn open(path: &Path) -> Result<Index> {
        Self::init(Connection::open(path)?)
    }

    /// A second, read-only connection to the same database (e.g. for serving chunks
    /// while the owner writes). WAL lets it read concurrently.
    pub fn open_readonly(path: &Path) -> Result<Index> {
        let conn = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        Ok(Index { conn })
    }

    pub fn open_in_memory() -> Result<Index> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Index> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(SCHEMA)?;
        let idx = Index { conn };
        match idx.meta_i64("schema_version")? {
            None | Some(1) | Some(2) | Some(3) | Some(4) => {
                // Schema 1 (M0/M1) only lacks the sync tables; `author` is new too.
                // Schema 2 (M2) lacks the M3 tables, 3 the M4 ones, 4 the M5 ones.
                // All of it is additive. (Folders from before M4 are set up again
                // anyway: their logs hold unsigned entries no peer would accept.)
                idx.conn.execute_batch(SCHEMA_V2)?;
                idx.ensure_column("author", "INTEGER")?;
                idx.conn.execute_batch(SCHEMA_V3)?;
                idx.set_meta("schema_version", &SCHEMA_VERSION.to_le_bytes())?;
            }
            Some(SCHEMA_VERSION) => {}
            Some(found) => return Err(Error::SchemaVersion { found }),
        }
        idx.ensure_column("ctime_ns", "INTEGER NOT NULL DEFAULT 0")?;
        idx.conn.execute_batch(SCHEMA_V4)?;
        idx.conn.execute_batch(SCHEMA_V5)?;
        let has_record: bool =
            idx.conn.prepare("SELECT 1 FROM pragma_table_info('log') WHERE name = 'record'")?.exists([])?;
        if !has_record {
            idx.conn.execute_batch("ALTER TABLE log ADD COLUMN record BLOB")?;
        }
        Ok(idx)
    }

    /// Add a column to `files` that indexes from before it existed lack.
    fn ensure_column(&self, name: &str, decl: &str) -> Result<()> {
        let has: bool =
            self.conn.prepare("SELECT 1 FROM pragma_table_info('files') WHERE name = ?1")?.exists([name])?;
        if !has {
            self.conn.execute_batch(&format!("ALTER TABLE files ADD COLUMN {name} {decl}"))?;
        }
        Ok(())
    }

    pub fn meta(&self, key: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.conn.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0)).optional()?)
    }

    pub fn set_meta(&self, key: &str, value: &[u8]) -> Result<()> {
        self.conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// When the current live set was made (blind peers).
    pub fn liveset_at(&self) -> Result<Option<i64>> {
        self.meta_i64("liveset_at")
    }

    fn meta_i64(&self, key: &str) -> Result<Option<i64>> {
        Ok(self.meta(key)?.and_then(|v| v.try_into().ok()).map(i64::from_le_bytes))
    }

    /// The key chunk ids are derived from, for indexes of folders that aren't
    /// synced (`worm scan` / `worm watch` on any directory, tests): a random key
    /// created on first use and kept in this index, so chunk ids are stable across
    /// scans. Synced folders use the folder's chunk-id key (docs/06, "Keys").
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

    /// Where a chunk can be read from in the folder's trash: `(trash path, offset, len)`.
    pub fn trash_chunk_locations(&self, id: &wormdrive_chunk::ChunkId) -> Result<Vec<(String, u64, u32)>> {
        let mut stmt =
            self.conn.prepare_cached("SELECT trash_path, offset, len FROM trash_chunks WHERE chunk_id = ?1")?;
        let rows = stmt.query_map([&id.0[..]], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64, r.get::<_, i64>(2)? as u32))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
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

    /// Trash entries for `path` and everything below it (all of them for ""),
    /// oldest first.
    pub fn trash_under(&self, path: &str) -> Result<Vec<TrashEntry>> {
        let sql = if path.is_empty() {
            format!("SELECT {TRASH_COLUMNS} FROM trash WHERE ?1 = ?1 ORDER BY at_ns, path")
        } else {
            format!(
                "SELECT {TRASH_COLUMNS} FROM trash WHERE path = ?1 OR (path >= ?1 || '/' AND path < ?1 || '0') ORDER BY at_ns, path"
            )
        };
        let mut stmt = self.conn.prepare(&sql)?;
        Ok(stmt.query_map([path], read_trash)?.collect::<rusqlite::Result<_>>()?)
    }

    /// Trash entries moved there before `before_ns`.
    pub fn trash_before(&self, before_ns: i64) -> Result<Vec<TrashEntry>> {
        let sql = format!("SELECT {TRASH_COLUMNS} FROM trash WHERE at_ns < ?1");
        let mut stmt = self.conn.prepare(&sql)?;
        Ok(stmt.query_map([before_ns], read_trash)?.collect::<rusqlite::Result<_>>()?)
    }

    pub fn trash_bytes(&self) -> Result<(u64, u64)> {
        Ok(self.conn.query_row("SELECT count(*), coalesce(sum(size), 0) FROM trash", [], |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64))
        })?)
    }

    /// Paths whose remote records wait because a name differing only in case is in
    /// the way on this filesystem (docs/04, "Case collisions").
    pub fn collisions(&self) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare_cached("SELECT path FROM collisions ORDER BY path")?;
        Ok(stmt.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?)
    }

    pub fn is_collision(&self, path: &str) -> Result<bool> {
        Ok(self.conn.prepare_cached("SELECT 1 FROM collisions WHERE path = ?1")?.exists([path])?)
    }

    pub fn held(&self) -> Result<Vec<Held>> {
        let mut stmt =
            self.conn.prepare_cached("SELECT path, files, bytes, since_ns, allowed FROM held ORDER BY path")?;
        Ok(stmt
            .query_map([], |r| {
                Ok(Held {
                    path: r.get(0)?,
                    files: r.get::<_, i64>(1)? as u64,
                    bytes: r.get::<_, i64>(2)? as u64,
                    since_ns: r.get(3)?,
                    allowed: r.get::<_, i64>(4)? != 0,
                })
            })?
            .collect::<rusqlite::Result<_>>()?)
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

    /// Rows changed locally and not yet published, in path order.
    pub fn local_newer(&self) -> Result<Vec<(FileRow, SyncState)>> {
        let sql = format!("SELECT {FILE_COLUMNS}, {SYNC_COLUMNS} FROM files WHERE local_state = 1 ORDER BY path");
        let mut stmt = self.conn.prepare_cached(&sql)?;
        Ok(stmt
            .query_map([], |r| Ok((read_row(r)?, read_sync(r, FILE_COLUMN_COUNT)?)))?
            .collect::<rusqlite::Result<_>>()?)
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

    pub fn has_local_newer_under(&self, dir: &str) -> Result<bool> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT 1 FROM files WHERE local_state = 1 AND path >= ?1 || '/' AND path < ?1 || '0' LIMIT 1",
        )?;
        Ok(stmt.exists([dir])?)
    }

    /// `.git` directories with something below them changed locally and not yet
    /// published (docs/07, "Publishing changes").
    pub fn git_dirs_local_newer(&self) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT DISTINCT substr(path, 1, instr('/' || path, '/.git/') + 3) FROM files \
             WHERE local_state = 1 AND instr('/' || path, '/.git/') > 0",
        )?;
        Ok(stmt.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?)
    }

    /// `.git` directories with remote records waiting below them.
    pub fn git_dirs_pending(&self) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT DISTINCT substr(path, 1, instr('/' || path, '/.git/') + 3) FROM pending \
             WHERE instr('/' || path, '/.git/') > 0",
        )?;
        Ok(stmt.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?)
    }

    /// Paths strictly below `dir` with remote records waiting, in path order.
    pub fn pending_under(&self, dir: &str) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT DISTINCT path FROM pending WHERE path >= ?1 || '/' AND path < ?1 || '0' ORDER BY path",
        )?;
        Ok(stmt.query_map([dir], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?)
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
            "SELECT path FROM files WHERE kind != 3 AND local_state != 3 AND path LIKE '%.conflict-%' ORDER BY path",
        )?;
        let all = stmt.query_map([], |r| r.get::<_, String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(all.into_iter().filter(|p| wormdrive_core::is_conflict_copy(p)).collect())
    }

    pub fn has_local_newer(&self) -> Result<bool> {
        Ok(self.conn.prepare_cached("SELECT 1 FROM files WHERE local_state = 1 LIMIT 1")?.exists([])?)
    }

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

    /// The folder's membership entries (schema 5's, and the one-per-device ones of
    /// schema 4).
    pub fn members(&self) -> Result<Vec<MemberEntry>> {
        let mut out: Vec<MemberEntry> = self.blobs("SELECT entry FROM member_entries", MemberEntry::from_bytes)?;
        for e in self.blobs("SELECT entry FROM members ORDER BY device_id", MemberEntry::from_bytes)? {
            if !out.iter().any(|o| o.signature == e.signature) {
                out.push(e);
            }
        }
        Ok(out)
    }

    pub fn removals(&self) -> Result<Vec<Removal>> {
        self.blobs("SELECT entry FROM removals", Removal::from_bytes)
    }

    pub fn grants(&self) -> Result<Vec<KeyGrant>> {
        self.blobs("SELECT entry FROM key_grants", KeyGrant::from_bytes)
    }

    fn blobs<T, E>(&self, sql: &str, parse: impl Fn(&[u8]) -> std::result::Result<T, E>) -> Result<Vec<T>> {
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

    /// Every chunk the folder's state still references (docs/05, "Garbage
    /// collection on blind peers"): tracked files, trash, and records waiting to be
    /// applied. Sorted.
    pub fn live_chunks(&self) -> Result<Vec<ChunkId>> {
        let mut ids: std::collections::BTreeSet<ChunkId> = std::collections::BTreeSet::new();
        let mut stmt = self
            .conn
            .prepare_cached("SELECT DISTINCT chunk_id FROM chunks UNION SELECT DISTINCT chunk_id FROM trash_chunks")?;
        for id in stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
            if let Some(id) = ChunkId::from_slice(&id?) {
                ids.insert(id);
            }
        }
        let mut stmt = self.conn.prepare_cached(
            "SELECT log.record FROM pending JOIN log ON log.origin_dev = pending.origin_dev AND log.seq = pending.seq",
        )?;
        for b in stmt.query_map([], |r| r.get::<_, Option<Vec<u8>>>(0))? {
            if let Some(r) = b?.and_then(|b| Record::from_bytes(&b).ok()) {
                ids.extend(r.chunks.iter().map(|(id, _)| *id));
            }
        }
        Ok(ids.into_iter().collect())
    }

    // ---- blind peers ----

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

    pub fn log_has(&self, origin: ShortId, seq: u64) -> Result<bool> {
        let mut stmt = self.conn.prepare_cached("SELECT 1 FROM log WHERE origin_dev = ?1 AND seq = ?2")?;
        Ok(stmt.exists(params![origin.0 as i64, seq as i64])?)
    }

    /// Up to `limit` entries of `origin` with seq > `after`, oldest first.
    pub fn log_after(&self, origin: ShortId, after: u64, limit: usize) -> Result<Vec<Envelope>> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT envelope FROM log WHERE origin_dev = ?1 AND seq > ?2 ORDER BY seq LIMIT ?3")?;
        let rows = stmt.query_map(params![origin.0 as i64, after as i64, limit as i64], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for b in rows {
            if let Ok(e) = Envelope::from_bytes(&b?) {
                out.push(e);
            }
        }
        Ok(out)
    }

    /// Every origin we hold entries of, with the highest seq held (gaps or not).
    pub fn log_heads(&self) -> Result<Frontier> {
        let mut stmt = self.conn.prepare_cached("SELECT origin_dev, max(seq) FROM log GROUP BY origin_dev")?;
        let rows = stmt.query_map([], |r| Ok((ShortId(r.get::<_, i64>(0)? as u32), r.get::<_, i64>(1)? as u64)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn log_len(&self) -> Result<u64> {
        Ok(self.conn.query_row("SELECT count(*) FROM log", [], |r| r.get::<_, i64>(0))? as u64)
    }

    pub fn frontier(&self) -> Result<Frontier> {
        let mut stmt = self.conn.prepare_cached("SELECT origin_dev, seq FROM frontier")?;
        let rows = stmt.query_map([], |r| Ok((ShortId(r.get::<_, i64>(0)? as u32), r.get::<_, i64>(1)? as u64)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Paths with remote records waiting, in path order, starting after `after`.
    pub fn pending_paths(&self, after: Option<&str>, limit: usize) -> Result<Vec<String>> {
        let mut stmt =
            self.conn.prepare_cached("SELECT DISTINCT path FROM pending WHERE path > ?1 ORDER BY path LIMIT ?2")?;
        let rows = stmt.query_map(params![after.unwrap_or(""), limit as i64], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn pending_for(&self, path: &str) -> Result<Vec<(ShortId, u64)>> {
        let mut stmt = self.conn.prepare_cached("SELECT origin_dev, seq FROM pending WHERE path = ?1")?;
        let rows = stmt.query_map([path], |r| Ok((ShortId(r.get::<_, i64>(0)? as u32), r.get::<_, i64>(1)? as u64)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn pending_count(&self) -> Result<u64> {
        Ok(self.conn.query_row("SELECT count(DISTINCT path) FROM pending", [], |r| r.get::<_, i64>(0))? as u64)
    }

    /// Is any path strictly below `dir` tracked and not deleted?
    pub fn has_live_children(&self, dir: &str) -> Result<bool> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT 1 FROM files WHERE path >= ?1 || '/' AND path < ?1 || '0' AND kind != 3 AND local_state != 3 LIMIT 1",
        )?;
        Ok(stmt.exists([dir])?)
    }

    /// Does any path strictly below `dir` have remote records waiting?
    pub fn has_pending_children(&self, dir: &str) -> Result<bool> {
        let mut stmt =
            self.conn.prepare_cached("SELECT 1 FROM pending WHERE path >= ?1 || '/' AND path < ?1 || '0' LIMIT 1")?;
        Ok(stmt.exists([dir])?)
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
        tx.commit()?;
        Ok(out)
    }

    /// Start a transaction that can read (through `Deref`) as well as write
    /// (through [`Tx::w`]). Rolled back unless committed.
    pub fn tx(&mut self) -> Result<Tx<'_>> {
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        Ok(Tx { idx: self, done: false })
    }
}

/// A transaction from [`Index::tx`].
pub struct Tx<'a> {
    idx: &'a Index,
    done: bool,
}

impl Tx<'_> {
    pub fn w(&self) -> Writer<'_> {
        Writer { tx: &self.idx.conn }
    }

    pub fn commit(mut self) -> Result<()> {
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
            "INSERT INTO files (path, disk_name, kind, size, mtime_ns, inode, mode, content_hash, symlink_target, local_state, racy, ctime_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(path) DO UPDATE SET
               disk_name = excluded.disk_name, kind = excluded.kind, size = excluded.size,
               mtime_ns = excluded.mtime_ns, inode = excluded.inode, mode = excluded.mode,
               content_hash = excluded.content_hash, symlink_target = excluded.symlink_target,
               local_state = excluded.local_state, racy = excluded.racy, ctime_ns = excluded.ctime_ns",
        )?;
        stmt.execute(params![
            f.path,
            f.disk_name,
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

    /// Store a log entry and its decrypted record. Returns false if it was already
    /// there.
    pub fn log_insert(&mut self, origin: ShortId, seq: u64, env: &Envelope, record: &Record) -> Result<bool> {
        let n = self
            .tx
            .prepare_cached("INSERT OR IGNORE INTO log (origin_dev, seq, envelope, record) VALUES (?1, ?2, ?3, ?4)")?
            .execute(params![origin.0 as i64, seq as i64, env.to_bytes(), record.to_bytes()])?;
        Ok(n > 0)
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

    /// Make `ids` the live set, and drop staged parts of live sets up to `at_ns`.
    pub fn liveset_replace(&mut self, at_ns: i64, ids: &[ChunkId]) -> Result<()> {
        self.tx.execute("DELETE FROM liveset", [])?;
        {
            let mut stmt = self.tx.prepare_cached("INSERT OR IGNORE INTO liveset (chunk_id) VALUES (?1)")?;
            for id in ids {
                stmt.execute([&id.0[..]])?;
            }
        }
        self.tx.prepare_cached("DELETE FROM liveset_parts WHERE at_ns <= ?1")?.execute([at_ns])?;
        self.tx
            .prepare_cached(
                "INSERT INTO meta (key, value) VALUES ('liveset_at', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            )?
            .execute([&at_ns.to_le_bytes()[..]])?;
        Ok(())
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

    pub fn pending_add(&mut self, path: &str, origin: ShortId, seq: u64) -> Result<()> {
        self.tx
            .prepare_cached("INSERT OR IGNORE INTO pending (path, origin_dev, seq) VALUES (?1, ?2, ?3)")?
            .execute(params![path, origin.0 as i64, seq as i64])?;
        Ok(())
    }

    pub fn pending_remove(&mut self, path: &str, origin: ShortId, seq: u64) -> Result<()> {
        self.tx
            .prepare_cached("DELETE FROM pending WHERE path = ?1 AND origin_dev = ?2 AND seq = ?3")?
            .execute(params![path, origin.0 as i64, seq as i64])?;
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

    /// Remember that `trash_path` holds what was at `path`, and where its chunks
    /// are (copied from the path's current chunk rows, so call this before
    /// replacing them).
    pub fn trash_add(&mut self, e: &TrashEntry, copy_chunks: bool) -> Result<()> {
        self.tx
            .prepare_cached(
                "INSERT OR REPLACE INTO trash (trash_path, path, at_ns, kind, size, content_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?
            .execute(params![
                e.trash_path,
                e.path,
                e.at_ns,
                e.kind as u8 as i64,
                e.size as i64,
                e.content_hash.as_ref().map(|h| &h.0[..])
            ])?;
        if copy_chunks {
            self.tx
                .prepare_cached(
                    "INSERT OR IGNORE INTO trash_chunks (chunk_id, trash_path, offset, len)
                     SELECT chunk_id, ?2, offset, len FROM chunks WHERE path = ?1",
                )?
                .execute(params![e.path, e.trash_path])?;
        }
        Ok(())
    }

    pub fn trash_remove(&mut self, trash_path: &str) -> Result<()> {
        self.tx.prepare_cached("DELETE FROM trash WHERE trash_path = ?1")?.execute([trash_path])?;
        self.tx.prepare_cached("DELETE FROM trash_chunks WHERE trash_path = ?1")?.execute([trash_path])?;
        Ok(())
    }

    pub fn collision_add(&mut self, path: &str, since_ns: i64) -> Result<()> {
        self.tx
            .prepare_cached("INSERT OR IGNORE INTO collisions (path, since_ns) VALUES (?1, ?2)")?
            .execute(params![path, since_ns])?;
        Ok(())
    }

    pub fn collision_remove(&mut self, path: &str) -> Result<()> {
        self.tx.prepare_cached("DELETE FROM collisions WHERE path = ?1")?.execute([path])?;
        Ok(())
    }

    pub fn held_upsert(&mut self, h: &Held) -> Result<()> {
        self.tx
            .prepare_cached(
                "INSERT INTO held (path, files, bytes, since_ns, allowed) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(path) DO UPDATE SET files = excluded.files, bytes = excluded.bytes,
                   allowed = excluded.allowed",
            )?
            .execute(params![h.path, h.files as i64, h.bytes as i64, h.since_ns, h.allowed as i64])?;
        Ok(())
    }

    pub fn held_remove(&mut self, path: &str) -> Result<()> {
        self.tx.prepare_cached("DELETE FROM held WHERE path = ?1")?.execute([path])?;
        Ok(())
    }

    /// Clear just the racy flag.
    pub fn set_racy(&mut self, path: &str, racy: bool) -> Result<()> {
        self.tx.prepare_cached("UPDATE files SET racy = ?2 WHERE path = ?1")?.execute(params![path, racy as i64])?;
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
            disk_name: None,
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
        assert_eq!(idx.live_chunks().unwrap(), vec![ChunkId([3; 32])]);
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
            w.liveset_replace(5, &[ChunkId([1; 32]), ChunkId([2; 32])])
        })
        .unwrap();
        assert!(idx.liveset_parts(5, &dev).unwrap().is_empty());
        assert_eq!(idx.liveset_at().unwrap(), Some(5));
        assert_eq!(idx.liveset_missing().unwrap(), vec![ChunkId([2; 32])]);
        let garbage = idx.sealed_garbage(1).unwrap();
        assert_eq!(garbage.len(), 1);
        assert_eq!(garbage[0].0, ChunkId([9; 32]));
        assert_eq!(idx.packs().unwrap(), vec![(1, 20, 20)]);
        assert_eq!(idx.sealed_stats().unwrap(), (2, 20));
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
