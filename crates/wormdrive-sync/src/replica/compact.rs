//! Dropping what newer versions superseded (docs/internals/sync-model.md, "Log compaction").

use super::*;

impl Replica {
    /// Drop the payloads of superseded entries (docs/internals/sync-model.md, "Log compaction"), looking at
    /// the next `limit` after `at`. A version that's newer than `recent_ns` replaces
    /// others only once every trusted member has it. Returns where to go on, or None at
    /// the end of the log.
    pub fn compact(&self, idx: &mut Index, at: LogKey, limit: usize, recent_ns: i64) -> Result<Option<LogKey>, Error> {
        let page = idx.log_page(at, limit)?;
        let next = page.last().map(|(e, _)| (e.replica, e.seq));
        let mut dropped = Vec::new();
        for (env, record) in page {
            let drop = match (&env.dropped, record) {
                // Signed by a device that was removed: new devices won't take its word.
                (Some(d), _) => !self.members().is_trusted(&d.by),
                (None, Some(r)) => self.superseded(idx, (env.replica, env.seq), &r, recent_ns)?,
                (None, None) => false,
            };
            if drop {
                dropped.push(FolderKeys::drop_payload(&self.signer, &env));
            }
        }
        if !dropped.is_empty() {
            let now = now_ns();
            idx.write(|w| dropped.iter().try_for_each(|e| w.log_drop(e, now)))?;
        }
        Ok(next)
    }

    /// `.git` records stay: their batches are walked.
    pub(super) fn superseded(&self, idx: &Index, key: LogKey, r: &Record, recent_ns: i64) -> Result<bool, Error> {
        if wormdrive_git::is_git_path(&r.path) {
            return Ok(false);
        }
        let Some((_, SyncState { origin: Some(by), .. })) = idx.get_synced(&r.path)? else { return Ok(false) };
        let Some(newer) = idx.log_record(by.0, by.1)?.filter(|n| n.path == r.path) else { return Ok(false) };
        // Others may never get the newer one, if its device was removed.
        Ok(by != key
            && self.log.accepts(by)
            && r.version.compare(&newer.version) == Causal::Before
            && (newer.committed_ns < recent_ns || self.everyone(|f| f.get(&by.0).is_some_and(|s| *s >= by.1)))
            && !idx.pending_for(&r.path)?.contains(&key))
    }

    /// Forget the git objects deleted from a repository once every trusted member has
    /// the deletion (and we have all they had): no record still to come can have been
    /// written without knowing of it.
    pub fn forget_deleted_objects(&self, idx: &mut Index, git_dir: &str) -> Result<usize, Error> {
        let ours = self.frontier();
        let kept = self
            .members()
            .all_removals()
            .all(|r| r.keep.iter().all(|(log, seq)| ours.get(log).is_some_and(|s| s >= seq)));
        let caught_up = |f: &Frontier| f.iter().all(|(log, seq)| ours.get(log).is_some_and(|s| s >= seq));
        if !kept || !self.everyone(caught_up) || !idx.pending_under(git_dir)?.is_empty() {
            return Ok(0);
        }
        let object = |p: &str| {
            wormdrive_git::split(p).is_some_and(|(_, i)| wormdrive_git::role(i) == wormdrive_git::Role::Object)
        };
        let mut gone = Vec::new();
        for (row, sync) in idx.synced_under(git_dir)? {
            if row.kind == FileKind::Tombstone
                && row.local_state == LocalState::InSync
                && object(&row.path)
                && self.everyone(|f| sync.version.iter().all(|(r, c)| f.get(&r).is_some_and(|s| *s >= c)))
            {
                gone.push(row.path);
            }
        }
        idx.write(|w| gone.iter().try_for_each(|p| w.tombstone_remove(p)))?;
        Ok(gone.len())
    }
}
