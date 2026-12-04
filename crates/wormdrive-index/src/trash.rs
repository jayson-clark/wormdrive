//! The trash, and directories and paths held back.

use super::*;

/// A version of a file kept in the folder's trash (docs/internals/sync-model.md, "Trash and version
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

pub(super) fn read_trash(r: &rusqlite::Row<'_>) -> rusqlite::Result<TrashEntry> {
    Ok(TrashEntry {
        trash_path: r.get(0)?,
        path: r.get(1)?,
        at_ns: r.get(2)?,
        kind: FileKind::from_u8(r.get::<_, i64>(3)? as u8).unwrap_or(FileKind::File),
        size: r.get::<_, i64>(4)? as u64,
        content_hash: r.get::<_, Option<Vec<u8>>>(5)?.and_then(|b| ContentHash::from_slice(&b)),
    })
}

pub(super) const TRASH_COLUMNS: &str = "trash_path, path, at_ns, kind, size, content_hash";

/// A directory the big-directory guard holds back (docs/guide/ignoring-files.md, "Big-directory guard").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    pub path: String,
    pub files: u64,
    pub bytes: u64,
    pub since_ns: i64,
    /// The user said to sync it anyway; the guard leaves it (and what's below) alone.
    pub allowed: bool,
}

impl Index {
    /// Where a chunk can be read from in the folder's trash: `(trash path, offset, len)`.
    pub fn trash_chunk_locations(&self, id: &wormdrive_chunk::ChunkId) -> Result<Vec<(String, u64, u32)>> {
        let mut stmt =
            self.conn.prepare_cached("SELECT trash_path, offset, len FROM trash_chunks WHERE chunk_id = ?1")?;
        let rows = stmt.query_map([&id.0[..]], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64, r.get::<_, i64>(2)? as u32))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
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
    /// Trash from before `before_ns`, and what's from inside a `.git` from before `git_ns`.
    pub fn trash_before(&self, before_ns: i64, git_ns: i64) -> Result<Vec<TrashEntry>> {
        let sql = format!(
            "SELECT {TRASH_COLUMNS} FROM trash WHERE at_ns < ?1
               OR (at_ns < ?2 AND (path LIKE '.git/%' OR path LIKE '%/.git/%'))"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        Ok(stmt.query_map([before_ns, git_ns], read_trash)?.collect::<rusqlite::Result<_>>()?)
    }

    pub fn trash_bytes(&self) -> Result<(u64, u64)> {
        Ok(self.conn.query_row("SELECT count(*), coalesce(sum(size), 0) FROM trash", [], |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64))
        })?)
    }

    /// Paths whose remote records wait because a name differing only in case is in
    /// the way on this filesystem (docs/internals/sync-model.md, "Case collisions").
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
}

impl Writer<'_> {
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
}
