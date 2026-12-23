//! What the folder is doing, for the log, `worm status` and the app.

use super::*;

#[derive(Default)]
pub(super) struct Progress {
    pub(super) files: u64,
    pub(super) bytes: u64,
    pub(super) fetched: u64,
    pub(super) since: Option<Instant>,
}

/// When the folder first synced files that git ignores, and which: a line each.
pub(super) const RESCUED_META: &str = "rescued_notice";

/// How long that's shown.
pub(super) const RESCUED_SHOWN: Duration = Duration::from_secs(86_400);

pub(super) fn rescued(idx: &Index) -> Vec<String> {
    let Ok(Some(text)) = idx.meta(RESCUED_META) else { return Vec::new() };
    let text = String::from_utf8_lossy(&text);
    let mut lines = text.lines();
    let at: i64 = lines.next().and_then(|l| l.parse().ok()).unwrap_or(0);
    if now_ns() - at > RESCUED_SHOWN.as_nanos() as i64 {
        return Vec::new();
    }
    lines.map(String::from).collect()
}

pub(super) fn change_label(k: ChangeKind) -> &'static str {
    match k {
        ChangeKind::Added => "added",
        ChangeKind::Modified => "modified",
        ChangeKind::MetaOnly => "metadata",
        ChangeKind::Deleted => "deleted",
        ChangeKind::NewlyIgnored => "ignored",
    }
}

pub(super) fn apply_label(job: &Job) -> &'static str {
    match job.target.kind {
        FileKind::Tombstone => "deleted",
        FileKind::Dir => "dir",
        FileKind::Symlink => "symlink",
        FileKind::File if job.base.is_absent() => "added",
        FileKind::File => "modified",
    }
}

impl FolderActor {
    /// Say once that files git ignores are synced (docs/guide/ignoring-files.md, "Rescue list").
    pub(super) fn note_rescued(&mut self, found: &[RelPath]) {
        let idx = self.scanner.index_mut();
        if found.is_empty() || !matches!(idx.meta(RESCUED_META), Ok(None)) {
            return;
        }
        let mut names: Vec<&str> = found.iter().map(|p| p.as_str()).collect();
        names.sort_unstable();
        let text = format!("{}\n{}", now_ns(), names.join("\n"));
        match idx.set_meta(RESCUED_META, text.as_bytes()) {
            Ok(()) => self.log.line(&format!("{}: syncing files that git ignores: {}", self.label, names.join(", "))),
            Err(e) => self.log.line(&format!("{}: {e}", self.label)),
        }
    }

    pub(super) fn log_scan(&self, batch: &Batch, r: &ScanReport, done: Instant) {
        let c = &r.counts;
        if batch.subtrees.iter().any(|s| s.is_root()) {
            self.log.line(&format!(
                "{}: scanned in {}: {} files, {} dirs ({}); {} changes since last run",
                self.label,
                ms(r.timings.total),
                c.files,
                c.dirs,
                bytes(c.bytes),
                r.changes.len()
            ));
            return;
        }
        if r.changes.is_empty() {
            return;
        }
        let lat = ms(done.saturating_duration_since(batch.first_event));
        if r.changes.len() <= 3 || self.verbose {
            for ch in &r.changes {
                self.log.line(&format!(
                    "{}: → {:<9} {}  (event → commit {lat})",
                    self.label,
                    change_label(ch.kind),
                    ch.path
                ));
            }
        } else {
            self.log.line(&format!(
                "{}: → {} local changes{} (event → commit {lat})",
                self.label,
                r.changes.len(),
                if batch.burst { ", one batch" } else { "" }
            ));
        }
    }

    pub(super) fn flush_progress(&mut self, force: bool) {
        let Some(since) = self.progress.since else { return };
        let idle = self.inflight.is_empty();
        if !(force || idle || since.elapsed() >= Duration::from_secs(1)) {
            return;
        }
        if self.progress.files > 3 || !idle {
            let pending = self.scanner.index().pending_count().unwrap_or(0);
            self.log.line(&format!(
                "{}: ← applied {} changes ({}, {} fetched) in {}{}",
                self.label,
                self.progress.files,
                bytes(self.progress.bytes),
                bytes(self.progress.fetched),
                ms(since.elapsed()),
                if pending > 0 { format!(", {pending} pending") } else { String::new() }
            ));
        }
        self.progress = Progress::default();
    }

    pub(super) fn describe_apply(&self, job: &Job, now: i64) -> String {
        let origin: Option<ShortId> = job.from.map(|(o, _)| o);
        let from = origin.map(|o| self.folder.replica.name_of(o)).unwrap_or_else(|| "conflict".into());
        let what = apply_label(job);
        let mut s = format!("← {what:<9} {}", job.path);
        if job.publish {
            s.push_str("  (conflict resolved");
            for c in &job.copies {
                s.push_str(&format!("; kept {}", c.record.path));
            }
            s.push(')');
        } else {
            s.push_str(&format!("  from {from}"));
        }
        // Save → apply latency, when we know the origin's clock offset and the save is
        // recent (initial syncs of old files would show nonsense).
        if let Some(o) = origin
            && let Some(peer) = self.folder.replica.device_of(o)
            && let Some(off) = self.net.peer_stats(&peer).and_then(|s| s.clock_offset_ns)
        {
            let saved =
                if job.target.kind == FileKind::Tombstone { job.target.committed_ns } else { job.target.mtime_ns };
            let lat = now - (saved + off);
            if (0..60_000_000_000).contains(&lat) {
                s.push_str(&format!("  save → apply {:.1} ms", lat as f64 / 1e6));
            }
        }
        s
    }

    /// Tell the hub how the folder is doing.
    pub(super) fn update_status(&mut self) {
        self.next_status = Instant::now() + STATUS_EVERY;
        let idx = self.scanner.index();
        let pending = idx.pending_count().unwrap_or(0);
        let busy = pending > 0 || !self.inflight.is_empty();
        let s = &mut self.status;
        s.state = if busy { FolderState::Syncing } else { FolderState::UpToDate };
        s.pending = pending;
        s.held = self
            .held
            .iter()
            .filter(|h| !h.allowed)
            .map(|h| HeldDir { path: h.path.clone(), files: h.files, bytes: h.bytes })
            .collect();
        s.conflicts = idx.conflict_copies().unwrap_or_default();
        s.collisions = idx.collisions().unwrap_or_default();
        s.problems = self.problems.list();
        let still = |(p, _): &(String, String)| idx.pending_for(p).is_ok_and(|w| !w.is_empty());
        s.problems.extend(self.unwatched.clone());
        s.problems.extend(
            self.applier
                .waiting()
                .into_iter()
                .filter(still)
                .take(100)
                .map(|(p, why)| format!("{p}: can't write it: {why}")),
        );
        s.rescued = rescued(idx);
        if std::mem::take(&mut self.git.refs_changed) {
            s.diverged = wormdrive_sync::gitapply::kept_refs(idx, &self.ctx.root)
                .into_iter()
                .map(|(repo, refs)| Diverged { repo: if repo.is_empty() { ".".into() } else { repo }, refs })
                .collect();
        }
        self.hub.set_folder(s.clone());
        // While busy, look again without waiting for an event.
        self.status_due = busy;
    }

    pub(super) fn note_recent(&mut self, path: &str, what: &str, from: Option<String>) {
        if wormdrive_git::is_git_path(path) {
            return;
        }
        let r = &mut self.status.recent;
        r.retain(|x| x.path != path);
        r.insert(0, Recent { path: path.into(), what: what.into(), from, at_ms: now_ns() / 1_000_000 });
        r.truncate(RECENT);
    }

    /// Persist transfer counters for `worm status`.
    pub(super) fn save_stats(&mut self) {
        let served = self.ctx.served.load(Ordering::Relaxed);
        self.transfer.served += served - self.served_seen;
        self.served_seen = served;
        self.transfer.fetched = self.fetched_base + self.ctx.fetcher.received();
        if self.transfer != self.transfer_saved && self.scanner.index().set_transfer_stats(&self.transfer).is_ok() {
            self.transfer_saved = self.transfer;
        }
    }
}
