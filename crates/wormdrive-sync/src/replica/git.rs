//! Applying `.git` a repository at a time (docs/internals/git.md).

use super::*;

/// What [`Replica::plan_git`] found for a repository.
#[derive(Debug)]
pub enum GitPlan {
    Nothing,
    /// Not yet, and why.
    Wait(&'static str),
    /// Apply these together.
    Ready(Vec<Job>),
}

impl Replica {
    /// Plan one repository's pending `.git` changes, all together (docs/internals/git.md,
    /// "Applying changes"). `git_dir` is the folder path of its `.git` directory.
    ///
    /// Nothing is planned until every pending record there can be applied: its
    /// whole batch is here, and so is everything its author held when publishing
    /// it (objects a ref points at may have come from any device). Nor while the
    /// repository has local changes not yet published: they go out first, and
    /// conflict. Directories still waiting for their children are left for the
    /// next round.
    pub fn plan_git(&mut self, idx: &mut Index, git_dir: &str, head: Option<&str>) -> Result<GitPlan, Error> {
        let paths = idx.pending_under(git_dir)?;
        if paths.is_empty() {
            return Ok(GitPlan::Nothing);
        }
        if idx.has_local_newer_under(git_dir)? {
            return Ok(GitPlan::Wait("unpublished local changes"));
        }
        let mut ready: HashMap<(ShortId, u64), bool> = HashMap::new();
        for path in &paths {
            for (origin, seq) in idx.pending_for(path)? {
                if !self.git_ready(idx, origin, seq, &mut ready)? {
                    return Ok(GitPlan::Wait("waiting for the rest of a batch"));
                }
            }
        }
        let mut jobs = Vec::new();
        let mut drop: Vec<(String, LogKey)> = Vec::new();
        let mut merges: Vec<(String, SyncState)> = Vec::new();
        let mut ignored: Vec<String> = Vec::new();
        for path in paths {
            match self.plan_path(idx, &path, &mut drop)? {
                Plan::Nothing | Plan::Wait => {}
                Plan::Ignored => ignored.push(path),
                Plan::Merge(s) => merges.push((path, s)),
                Plan::Job(j) => jobs.push(*j),
            }
        }
        self.take_over_due |= merges.iter().any(|(_, s)| s.origin.is_some_and(|k| !self.log.accepts(k)));
        settle(idx, drop, merges, ignored)?;
        if jobs.is_empty() {
            return Ok(GitPlan::Nothing);
        }
        // What the authors of the records being applied held when they wrote them.
        // Each batch is walked once: keys in order, skipping those inside the last
        // batch walked for that origin.
        let mut keys: Vec<LogKey> = ready.keys().copied().filter(|k| k.0 != self.my_short).collect();
        keys.sort();
        let mut deps: Vec<(ShortId, Option<Frontier>)> = Vec::new();
        let mut walked_to: HashMap<ShortId, u64> = HashMap::new();
        for (origin, seq) in keys {
            if walked_to.get(&origin).is_some_and(|&end| seq <= end) {
                continue;
            }
            let (end, d) = self.batch_deps(idx, origin, seq)?;
            walked_to.insert(origin, end);
            if !deps.contains(&(origin, d.clone())) {
                deps.push((origin, d));
            }
        }
        self.keep_needed_objects(idx, git_dir, &mut jobs, &deps)?;
        if let Some(head) = head {
            self.keep_checked_out_branch(idx, git_dir, head, &mut jobs)?;
        }
        Ok(GitPlan::Ready(jobs))
    }

    /// Objects are immutable, so a deletion of one (a pack or loose object that a
    /// `gc` or `repack` dropped) is never concurrent with an edit here, and would
    /// always win. But the device that dropped it judged it unreachable from its own
    /// refs: if this repository has changes it didn't hold (a commit, a branch, a
    /// reflog entry made meanwhile), they can still need it. Then the deletion
    /// loses, as an edit beats a delete: the file stays, and is published again.
    ///
    /// The other way around too: when a record being applied comes from a device
    /// that didn't hold an object deletion made here (by our `gc`, or one we
    /// applied), its refs can name what was deleted. Those objects are brought back
    /// in the same unit (any file record of an object path has its content, since
    /// the name is its hash), so the repository waits until they're here.
    pub(super) fn keep_needed_objects(
        &self,
        idx: &Index,
        git_dir: &str,
        jobs: &mut Vec<Job>,
        deps: &[(ShortId, Option<Frontier>)],
    ) -> Result<(), Error> {
        let is_object = |p: &str| {
            wormdrive_git::split(p).is_some_and(|(_, inner)| wormdrive_git::role(inner) == wormdrive_git::Role::Object)
        };
        let covered = |v: &VersionVector, d: &Frontier| v.iter().all(|(r, c)| d.get(&r).copied().unwrap_or(0) >= c);
        let drops = |j: &Job| {
            j.target.kind == FileKind::Tombstone
                && j.base.row.as_ref().is_some_and(|r| r.kind == FileKind::File)
                && is_object(&j.path)
        };
        let local = idx.synced_under(git_dir)?;
        // Deleted objects an author didn't know were deleted.
        let planned: HashSet<String> = jobs.iter().map(|j| j.path.clone()).collect();
        // Each with the frontiers of the authors that may need it: they didn't hold
        // our deletion, and didn't delete it themselves.
        let mut wanted: Vec<(&FileRow, &SyncState, Option<Record>, Vec<&Frontier>)> = Vec::new();
        for (row, sync) in &local {
            if row.kind != FileKind::Tombstone || planned.contains(&row.path) || !is_object(&row.path) {
                continue;
            }
            let mut need: Vec<&Frontier> = Vec::new();
            for (author, d) in deps {
                if let Some(d) = d
                    && !covered(&sync.version, d)
                    && !Self::deleted_by(idx, &row.path, &sync.version, *author)?
                {
                    need.push(d);
                }
            }
            if need.is_empty() {
                continue;
            }
            // The record that wrote it is usually named by the version...
            let mut found = None;
            for (r, c) in sync.version.iter() {
                if let Some(rec) = idx.log_record(r, c)?
                    && rec.path == row.path
                    && rec.kind == FileKind::File
                {
                    found = Some(rec);
                    break;
                }
            }
            wanted.push((row, sync, found, need));
        }
        // ...but not when we wrote it and deleted it too (our deletion's dot
        // replaced our own earlier one): then it's in our log. One pass, newest
        // first, for all of them.
        if wanted.iter().any(|(_, _, f, _)| f.is_none()) {
            let mut missing: HashMap<&str, usize> = HashMap::new();
            for (i, (row, _, f, _)) in wanted.iter().enumerate() {
                if f.is_none() {
                    missing.insert(row.path.as_str(), i);
                }
            }
            let mut seq = idx.log_heads()?.get(&self.my_short).copied().unwrap_or(0);
            while seq > 0 && !missing.is_empty() {
                if let Some(rec) = idx.log_record(self.my_short, seq)?
                    && rec.kind == FileKind::File
                    && let Some(i) = missing.remove(rec.path.as_str())
                {
                    wanted[i].2 = Some(rec);
                }
                seq -= 1;
            }
        }
        for (row, sync, found, need) in wanted {
            let Some(mut target) = found else { continue };
            // Only an author that held the file can have relied on it; one that
            // never saw it got its objects some other way (in a pack).
            if !need.iter().any(|d| covered(&target.version, d)) {
                continue;
            }
            target.version.merge(&sync.version);
            jobs.push(Job {
                path: row.path.clone(),
                base: Base { row: Some(row.clone()), version: sync.version.clone() },
                write: true,
                publish: true,
                copies: Vec::new(),
                from: None,
                target,
                losers: Vec::new(),
                optional: true,
            });
        }
        if !jobs.iter().any(&drops) {
            return Ok(());
        }
        // Is there something here the deleting device didn't hold (or can't we tell)? Per
        // batch, as `(origin, its seqs, answer)`: a `gc` deletes thousands of files.
        let mut here: Frontier = Frontier::new();
        for (r, c) in local.iter().flat_map(|(_, s)| s.version.iter()) {
            let e = here.entry(r).or_default();
            *e = c.max(*e);
        }
        let mut from: Vec<LogKey> = jobs.iter().filter(|j| drops(j)).filter_map(|j| j.from).collect();
        from.sort();
        let mut batches: Vec<(ShortId, std::ops::RangeInclusive<u64>, bool)> = Vec::new();
        for (origin, seq) in from {
            if batches.last().is_some_and(|(o, r, _)| *o == origin && r.contains(&seq)) {
                continue;
            }
            let (end, deps) = self.batch_deps(idx, origin, seq)?;
            let unseen = deps.is_none_or(|d| here.iter().any(|(r, c)| d.get(r).copied().unwrap_or(0) < *c));
            batches.push((origin, seq..=end.max(seq), unseen));
        }
        let seen = |(origin, seq): LogKey| {
            let i = batches.partition_point(|(o, r, _)| (*o, *r.end()) < (origin, seq));
            !batches[i].2
        };
        for j in jobs.iter_mut().filter(|j| drops(j)) {
            if !j.from.is_some_and(seen) {
                self.keep_local(idx, j)?;
            }
        }
        Ok(())
    }

    /// Did `author` delete `path` itself (a `gc` there too)? Then whatever its refs
    /// need is in files it still has, which sync as usual. Its deletion is either
    /// merged into `version` already or still pending here.
    pub(super) fn deleted_by(idx: &Index, path: &str, version: &VersionVector, author: ShortId) -> Result<bool, Error> {
        let c = version.get(author);
        if c > 0
            && let Some(r) = idx.log_record(author, c)?
            && r.path == path
            && r.kind == FileKind::Tombstone
        {
            return Ok(true);
        }
        for (o, seq) in idx.pending_for(path)? {
            if o == author
                && let Some(r) = idx.log_record(o, seq)?
                && r.kind == FileKind::Tombstone
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Turn a job that would replace what's here into one that keeps it: a
    /// resolution where our version wins, published with our dot.
    pub(super) fn keep_local(&self, idx: &Index, j: &mut Job) -> Result<(), Error> {
        let (Some(row), Some((_, sync))) = (j.base.row.as_ref(), idx.get_synced(&j.path)?) else { return Ok(()) };
        let chunks = idx.chunks_of(&j.path)?;
        let mut keep = record_of(row, &sync, chunks, self.my_short);
        keep.version.merge(&j.target.version);
        j.target = keep;
        j.write = false;
        j.publish = true;
        j.from = None;
        Ok(())
    }

    /// A deletion of the branch checked out here (another device ran `git branch
    /// -D` on it) loses, as git itself refuses to delete a branch a worktree has
    /// checked out: otherwise `HEAD` names nothing, and the next commit here would
    /// start a new root commit. Unless the same changes move `HEAD` too. `head` is
    /// what `HEAD` says here.
    pub(super) fn keep_checked_out_branch(
        &self,
        idx: &Index,
        git_dir: &str,
        head: &str,
        jobs: &mut [Job],
    ) -> Result<(), Error> {
        let head_path = format!("{git_dir}/HEAD");
        if jobs.iter().any(|j| j.path == head_path) {
            return Ok(());
        }
        let Some(branch) = head.trim().strip_prefix("ref: ") else { return Ok(()) };
        let doomed = [format!("{git_dir}/{branch}"), format!("{git_dir}/logs/{branch}")];
        for j in jobs.iter_mut() {
            if doomed.contains(&j.path)
                && j.target.kind == FileKind::Tombstone
                && j.base.row.as_ref().is_some_and(|r| r.kind == FileKind::File)
            {
                self.keep_local(idx, j)?;
            }
        }
        Ok(())
    }

    /// The frontier the batch holding `(origin, seq)` carries at its end (what its
    /// author held when publishing it; None if it has no end marker), and the seq
    /// the walk stopped at.
    pub(super) fn batch_deps(&self, idx: &Index, origin: ShortId, seq: u64) -> Result<(u64, Option<Frontier>), Error> {
        let Some(first) = idx.log_record(origin, seq)? else { return Ok((seq, None)) };
        let Some(batch) = first.batch else { return Ok((seq, first.batch_end)) };
        let mut s = seq;
        loop {
            let Some(r) = (if s == seq { Some(first.clone()) } else { idx.log_record(origin, s)? }) else {
                return Ok((s, None));
            };
            if r.batch != Some(batch) {
                return Ok((s - 1, None));
            }
            if r.batch_end.is_some() {
                return Ok((s, r.batch_end));
            }
            s += 1;
        }
    }

    /// Can pending record `(origin, seq)` inside `.git` be applied? Its batch must
    /// be complete here (we hold its log up to the batch's last record), and we
    /// must hold everything that last record says the author held. Answers are
    /// cached per batch in `cache` (keyed by origin and the batch's first seq seen).
    pub(super) fn git_ready(
        &self,
        idx: &Index,
        origin: ShortId,
        seq: u64,
        cache: &mut HashMap<(ShortId, u64), bool>,
    ) -> Result<bool, Error> {
        if origin == self.my_short {
            return Ok(true);
        }
        let held = self.frontier().get(&origin).copied().unwrap_or(0);
        if seq > held {
            return Ok(false);
        }
        let Some(first) = idx.log_record(origin, seq)? else { return Ok(false) };
        let Some(batch) = first.batch else {
            // Not part of a batch: on its own.
            return Ok(first.batch_end.as_ref().is_none_or(|d| self.holds(d, &first.batch_logs)));
        };
        let mut s = seq;
        let mut walked = Vec::new();
        let answer = loop {
            if let Some(a) = cache.get(&(origin, s)) {
                break *a;
            }
            walked.push(s);
            let r = if s == seq { Some(first.clone()) } else { idx.log_record(origin, s)? };
            let Some(r) = r else { break false };
            if r.batch != Some(batch) {
                break true; // ended without a marker
            }
            if let Some(deps) = &r.batch_end {
                break self.holds(deps, &r.batch_logs);
            }
            s += 1;
            if s > held {
                // The rest never comes if its device was removed in the middle of it. A
                // batch is in the order it's applied in, so a part is fine.
                break !self.log.accepts((origin, s));
            }
        };
        for w in walked {
            cache.insert((origin, w), answer);
        }
        Ok(answer)
    }

    /// Do we hold everything in `deps` (a frontier; `logs`: whose logs those are)? Logs of
    /// devices that were removed don't count: we may never get the rest of them.
    pub(super) fn holds(&self, deps: &Frontier, logs: &[(ShortId, DeviceId)]) -> bool {
        let owner = |r: ShortId| self.device_of(r).or_else(|| logs.iter().find(|(l, _)| *l == r).map(|(_, d)| *d));
        deps.iter().all(|(o, &c)| {
            *o == self.my_short
                || self.frontier().get(o).copied().unwrap_or(0) >= c
                || owner(*o).is_some_and(|d| self.members().removed(&d).is_some())
        })
    }
}
