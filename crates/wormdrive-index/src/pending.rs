//! Records waiting to be applied.

use super::*;

impl Index {
    /// Do entries of a log past `after` wait to be applied?
    pub fn pending_after(&self, origin: ShortId, after: u64) -> Result<bool> {
        let mut stmt = self.conn.prepare_cached("SELECT 1 FROM pending WHERE origin_dev = ?1 AND seq > ?2 LIMIT 1")?;
        Ok(stmt.exists(params![origin.0 as i64, after as i64])?)
    }

    /// `.git` directories with remote records waiting below them.
    pub fn git_dirs_pending(&self) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT DISTINCT substr(path, 1, instr('/' || path, '/.git/') + 3) FROM pending \
             WHERE ignored = 0 AND instr('/' || path, '/.git/') > 0",
        )?;
        Ok(stmt.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?)
    }

    /// Paths strictly below `dir` with remote records waiting, in path order.
    pub fn pending_under(&self, dir: &str) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT DISTINCT path FROM pending WHERE ignored = 0 AND path >= ?1 || '/' AND path < ?1 || '0' ORDER BY path",
        )?;
        Ok(stmt.query_map([dir], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?)
    }

    /// For each log with records waiting below `dir`: the first of them. Not those that wait
    /// for the user (ignored, or a name collision).
    pub fn first_pending_under(&self, dir: &str) -> Result<Vec<(ShortId, u64)>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT origin_dev, min(seq) FROM pending WHERE ignored = 0 AND path >= ?1 || '/' AND path < ?1 || '0' \
             AND path NOT IN (SELECT path FROM collisions) GROUP BY origin_dev",
        )?;
        let rows = stmt.query_map([dir], |r| Ok((ShortId(r.get::<_, i64>(0)? as u32), r.get::<_, i64>(1)? as u64)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Paths with remote records waiting (except ignored ones), in path order, starting
    /// after `after`.
    pub fn pending_paths(&self, after: Option<&str>, limit: usize) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT DISTINCT path FROM pending WHERE ignored = 0 AND path > ?1 ORDER BY path LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![after.unwrap_or(""), limit as i64], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn pending_for(&self, path: &str) -> Result<Vec<(ShortId, u64)>> {
        let mut stmt = self.conn.prepare_cached("SELECT origin_dev, seq FROM pending WHERE path = ?1")?;
        let rows = stmt.query_map([path], |r| Ok((ShortId(r.get::<_, i64>(0)? as u32), r.get::<_, i64>(1)? as u64)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn pending_count(&self) -> Result<u64> {
        Ok(self
            .conn
            .query_row("SELECT count(DISTINCT path) FROM pending WHERE ignored = 0", [], |r| r.get::<_, i64>(0))?
            as u64)
    }

    /// Does any path strictly below `dir` have remote records waiting?
    pub fn has_pending_children(&self, dir: &str) -> Result<bool> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT 1 FROM pending WHERE ignored = 0 AND path >= ?1 || '/' AND path < ?1 || '0' LIMIT 1",
        )?;
        Ok(stmt.exists([dir])?)
    }
}

impl Writer<'_> {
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

    /// `path` is ignored here: keep its records without applying them.
    pub fn pending_ignore(&mut self, path: &str) -> Result<()> {
        self.tx.prepare_cached("UPDATE pending SET ignored = 1 WHERE path = ?1")?.execute([path])?;
        Ok(())
    }

    /// Ignore rules at or below `dir` (`""`: everywhere) changed: look at its records
    /// again. Returns how many.
    pub fn pending_reconsider(&mut self, dir: &str) -> Result<usize> {
        if dir.is_empty() {
            return Ok(self.tx.prepare_cached("UPDATE pending SET ignored = 0 WHERE ignored = 1")?.execute([])?);
        }
        let sql = "UPDATE pending SET ignored = 0 \
                   WHERE ignored = 1 AND (path = ?1 OR (path >= ?1 || '/' AND path < ?1 || '0'))";
        Ok(self.tx.prepare_cached(sql)?.execute([dir])?)
    }
}
