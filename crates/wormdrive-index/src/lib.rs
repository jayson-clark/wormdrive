//! The per-folder local index (docs/03-change-detection.md, "The local index").
//!
//! One SQLite database per folder, WAL mode, `synchronous=NORMAL`. Scans load the
//! whole `files` table into memory, compare against disk, and write all changes back
//! in one transaction.

use std::collections::HashMap;
use std::path::Path;

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use wormdrive_chunk::{ChunkRef, ContentHash};
use wormdrive_core::FileKind;

pub const SCHEMA_VERSION: i64 = 1;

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
    pub inode: u64,
    pub mode: u32,
    pub content_hash: Option<ContentHash>,
    pub symlink_target: Option<Vec<u8>>,
    pub local_state: LocalState,
    /// Modified too close to the scan to trust a stat match; re-hash next time.
    pub racy: bool,
}

const FILE_COLUMNS: &str =
    "path, disk_name, kind, size, mtime_ns, inode, mode, content_hash, symlink_target, local_state, racy";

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
    })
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
  racy           INTEGER NOT NULL DEFAULT 0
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

pub struct Index {
    conn: Connection,
}

impl Index {
    pub fn open(path: &Path) -> Result<Index> {
        Self::init(Connection::open(path)?)
    }

    pub fn open_in_memory() -> Result<Index> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Index> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.execute_batch(SCHEMA)?;
        let idx = Index { conn };
        match idx.meta_i64("schema_version")? {
            None => idx.set_meta("schema_version", &SCHEMA_VERSION.to_le_bytes())?,
            Some(SCHEMA_VERSION) => {}
            Some(found) => return Err(Error::SchemaVersion { found }),
        }
        Ok(idx)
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

    fn meta_i64(&self, key: &str) -> Result<Option<i64>> {
        Ok(self.meta(key)?.and_then(|v| v.try_into().ok()).map(i64::from_le_bytes))
    }

    /// The folder key that chunk ids are derived from.
    ///
    /// Placeholder until the key hierarchy exists (M4): a random key created on
    /// first use and kept in this index, so chunk ids are stable across scans.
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
    tx: &'a Transaction<'a>,
}

impl Writer<'_> {
    pub fn upsert_file(&mut self, f: &FileRow) -> Result<()> {
        let mut stmt = self.tx.prepare_cached(
            "INSERT INTO files (path, disk_name, kind, size, mtime_ns, inode, mode, content_hash, symlink_target, local_state, racy)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(path) DO UPDATE SET
               disk_name = excluded.disk_name, kind = excluded.kind, size = excluded.size,
               mtime_ns = excluded.mtime_ns, inode = excluded.inode, mode = excluded.mode,
               content_hash = excluded.content_hash, symlink_target = excluded.symlink_target,
               local_state = excluded.local_state, racy = excluded.racy",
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
