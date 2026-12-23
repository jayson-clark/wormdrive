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

/// What planning needs to know of the repository on disk.
pub struct GitHere<'a> {
    /// What `HEAD` says.
    pub head: Option<String>,
    /// Is this path inside `.git` part of a worktree that's there on this device?
    pub in_live_worktree: &'a dyn Fn(&str) -> bool,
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
    pub fn plan_git(&mut self, idx: &mut Index, git_dir: &str, here: Option<&GitHere>) -> Result<GitPlan, Error> {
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
        let changes = checkout_changes(idx, &paths)?;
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
        if !self.goes_in_circles(git_dir) {
            self.settle_repeats(idx, &changes, &mut jobs)?;
            self.keep_deleted_repository(idx, git_dir, &changes, &mut jobs)?;
            self.one_checkout(idx, git_dir, changes, &mut jobs)?;
        }
        if jobs.is_empty() {
            return Ok(GitPlan::Nothing);
        }
        if let Some(here) = here {
            if let Some(head) = &here.head {
                self.keep_checked_out_branch(idx, git_dir, head, &mut jobs)?;
            }
            self.keep_worktrees(idx, here, &mut jobs)?;
        }
        self.one_value_per_path(idx, &mut jobs)?;
        Ok(GitPlan::Ready(jobs))
    }

    /// A losing value can't be kept under a name that another device's comes in under just
    /// now: it gets the one it would have if that were here already.
    fn one_value_per_path(&self, idx: &Index, jobs: &mut [Job]) -> Result<(), Error> {
        let incoming: HashMap<String, Record> = jobs
            .iter()
            .filter(|j| j.write && j.target.kind != FileKind::Tombstone)
            .map(|j| (j.path.clone(), j.target.clone()))
            .collect();
        for j in jobs {
            for c in std::mem::take(&mut j.copies) {
                match incoming.get(&c.record.path) {
                    None => j.copies.push(c),
                    Some(r) if r.same_content(&c.record) => {}
                    Some(_) => {
                        let path = format!("{}-{}", c.record.path, wormdrive_core::fingerprint(&c.record));
                        j.copies.extend(self.copy_at(idx, &path, &c.record)?);
                    }
                }
            }
        }
        Ok(())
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
        let covered = |v: &VersionVector, d: &Frontier| self.covers(d, v);
        let drops = |j: &Job| {
            j.target.kind == FileKind::Tombstone
                && j.base.row.as_ref().is_some_and(|r| r.kind == FileKind::File)
                && is_object(&j.path)
        };
        let deleted = idx.deleted_under(git_dir)?;
        // Deleted objects an author didn't know were deleted.
        let planned: HashSet<String> = jobs.iter().map(|j| j.path.clone()).collect();
        // Each with the frontiers of the authors that may need it: they didn't hold
        // our deletion, and didn't delete it themselves.
        let mut wanted: Vec<(&FileRow, &SyncState, Option<Record>, Vec<&Frontier>)> = Vec::new();
        for (row, sync) in &deleted {
            if planned.contains(&row.path) || !is_object(&row.path) {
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
        for (r, c) in idx.synced_under(git_dir)?.iter().flat_map(|(_, s)| s.version.iter()) {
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
    pub fn keep_local(&self, idx: &Index, j: &mut Job) -> Result<(), Error> {
        let mut keep = match (j.base.row.as_ref(), idx.get_synced(&j.path)?) {
            (Some(row), Some((_, sync))) => self.record_of(idx, row, &sync, idx.chunks_of(&j.path)?)?,
            // What's kept is that there's nothing.
            _ => Record { author: self.my_short, ..absent(&j.path, &SyncState::default()) },
        };
        keep.version.merge(&j.target.version);
        j.target = keep;
        j.write = false;
        j.publish = true;
        j.from = None;
        j.copies.clear();
        j.losers.clear();
        Ok(())
    }

    /// A repository deleted on another device stays, all of it, if anything changed in it
    /// that the device hadn't seen. Path by path, only what changed would stay: a `.git`
    /// without a `HEAD` or its branches, which isn't a repository.
    fn keep_deleted_repository(
        &self,
        idx: &Index,
        git_dir: &str,
        changes: &BTreeMap<String, Vec<(LogKey, Record)>>,
        jobs: &mut [Job],
    ) -> Result<(), Error> {
        let is_file = |r: &FileRow| matches!(r.kind, FileKind::File | FileKind::Symlink);
        let gone = |j: &Job| {
            j.target.kind == FileKind::Tombstone && j.base.row.as_ref().is_some_and(|r| r.kind != FileKind::Tombstone)
        };
        // git never takes `HEAD` away, so that's a deleted repository. Not from its job: if
        // `HEAD` changed here, that has already kept it.
        let mut deleted: Vec<(String, LogKey)> = Vec::new();
        for (path, records) in changes {
            let Some((module, "HEAD")) = state_of(path) else { continue };
            if idx.get_synced(path)?.is_some_and(|(row, _)| is_file(&row)) {
                let dir = format!("{git_dir}/{module}");
                let by = records.iter().filter(|(_, r)| r.kind == FileKind::Tombstone);
                deleted.extend(by.map(|(key, _)| (dir.clone(), *key)));
            }
        }
        for (dir, (origin, seq)) in deleted {
            let (_, Some(seen)) = self.batch_deps(idx, origin, seq)? else { continue };
            // Files changed there: not that a conflict was resolved, or a directory kept.
            let mut unseen = idx.synced_under(dir.trim_end_matches('/'))?.iter().any(|(r, s)| {
                let by = s.author.and_then(|a| made_by(&s.version, a)).filter(|_| is_file(r));
                by.is_some_and(|(o, c)| seen.get(&o).copied().unwrap_or(0) < c && self.log.accepts((o, c)))
            });
            // What's being applied from others, too.
            unseen |= (jobs.iter().filter(|j| j.path.starts_with(&dir)).filter_map(|j| j.from))
                .any(|(o, s)| o != origin && seen.get(&o).copied().unwrap_or(0) < s);
            // And if one file of it stays for another reason, the rest does.
            unseen |= jobs.iter().any(|j| {
                let stays = matches!(j.target.kind, FileKind::File | FileKind::Symlink) && j.publish;
                stays && j.path.starts_with(&dir) && j.base.row.as_ref().is_some_and(is_file)
            });
            if unseen {
                for j in jobs.iter_mut().filter(|j| j.path.starts_with(&dir) && gone(j)) {
                    self.keep_local(idx, j)?;
                }
            }
        }
        Ok(())
    }

    /// [`Replica::settle_repeats`] and the two rules after it look at what others knew, and may undo what another device
    /// decided. Should two devices ever keep undoing each other's decisions, one of them has
    /// settled the same file again and again, with no change of its own in between. It then
    /// goes by the versions alone, as for other files, which always comes to an end.
    pub fn goes_in_circles(&self, git_dir: &str) -> bool {
        const TIMES: u32 = 8;
        const FOR: i64 = 24 * 3600 * 1_000_000_000;
        let inside = |p: &str| p.strip_prefix(git_dir).is_some_and(|r| r.starts_with('/'));
        let now = now_ns();
        self.settled.iter().any(|(p, (n, at))| *n >= TIMES && now - at < FOR && inside(p))
    }

    pub(super) fn count_settled(&mut self, paths: Vec<String>) {
        for p in paths.into_iter().filter(|p| state_of(p).is_some()) {
            let (n, at) = self.settled.entry(p).or_default();
            (*n, *at) = (*n + 1, now_ns());
        }
    }

    /// Something was checked out, committed or staged here: count from the start.
    pub(super) fn changed_here(&mut self, git_dir: &str, rows: &[(FileRow, SyncState)]) {
        if rows.iter().any(|(r, _)| state_of(&r.path).is_some_and(|(_, f)| f != "packed-refs")) {
            self.settled.retain(|p, _| !p.strip_prefix(git_dir).is_some_and(|r| r.starts_with('/')));
        }
    }

    /// A device that resolves a conflict publishes the winner again, which doesn't make it a
    /// newer change: if another version of a file that's part of a checkout was made by a
    /// device that had seen that change, it wins, even if it's a deletion. (Otherwise a device
    /// where the change is in dispute ([`Replica::one_checkout`]) and one where it isn't could
    /// overrule each other forever.)
    fn settle_repeats(
        &self,
        idx: &Index,
        changes: &BTreeMap<String, Vec<(LogKey, Record)>>,
        jobs: &mut Vec<Job>,
    ) -> Result<(), Error> {
        let mut walked = Walked::default();
        let mut wait: Vec<String> = Vec::new();
        for j in jobs.iter_mut() {
            let Some(records) = changes.get(&j.path) else { continue };
            let mut set: Vec<Change> = Vec::new();
            for (key, rec) in records {
                set.push(self.change(idx, *key, rec.clone(), &mut walked)?);
            }
            let sync = idx.get_synced(&j.path)?.map(|(_, s)| s).unwrap_or_default();
            if let Some(row) = &j.base.row
                && records.iter().any(|(_, r)| sync.version.compare(&r.version) == Causal::Concurrent)
            {
                let Some(by) = sync.author.and_then(|a| made_by(&sync.version, a)) else { continue };
                let rec = self.record_of(idx, row, &sync, idx.chunks_of(&j.path)?)?;
                set.push(Change { file: String::new(), rec, log: None, by, seen: self.seen_by(idx, by, &mut walked)? });
            }
            if set.len() < 2 {
                continue; // nothing to choose from
            }
            // (A winner that was published again can look like the change it won over. Which one
            // came last can't be told then.)
            let last = |a: &&Change| {
                (set.iter()).all(|b| match b.by == a.by {
                    true => b.rec.same_content(&a.rec),
                    false => self.has(a, b.by) && !self.has(b, a.by),
                })
            };
            let Some(last) = set.iter().find(last).filter(|l| !j.target.same_content(&l.rec)) else { continue };
            // A directory goes after what's in it, and if that stays, so does the directory.
            let is_dir = j.base.row.as_ref().is_some_and(|r| r.kind == FileKind::Dir);
            if is_dir && last.rec.kind != FileKind::Dir && idx.has_live_children(&j.path)? {
                if idx.has_pending_children(&j.path)? {
                    wait.push(j.path.clone());
                }
                continue;
            }
            let records: Vec<Record> = set.iter().map(|c| c.rec.clone()).collect();
            let kept = self.losing_sides(idx, &j.path, &records, &last.rec)?;
            if last.log.is_some() {
                self.take(idx, j, last, &records)?;
            } else {
                self.keep_local(idx, j)?;
                self.sign_as_ours(&last.rec, j);
            }
            (j.copies, j.losers) = kept;
        }
        jobs.retain(|j| !wait.contains(&j.path));
        Ok(())
    }

    /// The change that this record of log entry `key` carries.
    fn change(&self, idx: &Index, key: LogKey, rec: Record, walked: &mut Walked) -> Result<Change, Error> {
        let by = made_by(&rec.version, rec.author).unwrap_or(key);
        let mut seen = self.seen_by(idx, by, walked)?;
        if seen.is_none() && by != key {
            seen = self.seen_by(idx, key, walked)?; // what the one who took it over had
        }
        let file = state_of(&rec.path).map(|(_, f)| f.to_string()).unwrap_or_default();
        Ok(Change { file, rec, log: Some(key), by, seen })
    }

    /// Was a change made on a device that had this other one? What removed devices did past
    /// what's accepted of their logs doesn't count: no one can ever have that.
    fn has(&self, c: &Change, by: LogKey) -> bool {
        let to = if c.by.0 == by.0 { c.by.1 } else { c.seen.as_ref().and_then(|d| d.get(&by.0)).copied().unwrap_or(0) };
        to >= by.1 || !self.log.accepts(by)
    }

    /// Make `j` write `best`, one of the concurrent versions `set`, and publish that. Its
    /// author stays, so that others see whose change it is, and that this isn't another one.
    fn take(&self, idx: &Index, j: &mut Job, best: &Change, set: &[Record]) -> Result<(), Error> {
        let sync = idx.get_synced(&j.path)?.map(|(_, s)| s).unwrap_or_default();
        let cur = match &j.base.row {
            Some(row) => self.record_of(idx, row, &sync, idx.chunks_of(&j.path)?)?,
            None => absent(&j.path, &sync),
        };
        let mut version = VersionVector::new();
        set.iter().for_each(|r| version.merge(&r.version));
        // (If that was one of those that lost, it would look like that change. Then it's the
        // one who took it over before.)
        let said_by = best.log.map_or(best.rec.author, |(log, _)| log);
        let same = made_by(&version, best.rec.author) == made_by(&best.rec.version, best.rec.author);
        let author = if same { best.rec.author } else { said_by };
        j.target = Record { version, author, ..best.rec.clone() };
        j.write = !cur.same_content(&j.target) || cur.kind != j.target.kind;
        (j.publish, j.from) = (true, None);
        Ok(())
    }

    /// After [`Replica::keep_local`]: if this undoes a later change by the author of what's
    /// here, it's not that change.
    fn sign_as_ours(&self, cur: &Record, j: &mut Job) {
        if made_by(&j.target.version, j.target.author) != made_by(&cur.version, j.target.author) {
            j.target.author = self.my_short;
        }
    }

    /// When devices changed what's checked out while apart (docs/internals/git.md, "One
    /// checkout"), all of it is taken from one of them: `HEAD`, the branch it names, the
    /// index, and a merge or rebase going on. File by file, the next commit could undo the
    /// other side's, and a rebase could neither go on nor be given up.
    ///
    /// The side with the newest change wins (of an index only if there's nothing else:
    /// staging a file isn't worth another device's commit). Every device finds the same
    /// one, from the same records. What only a losing side changed goes back to what the
    /// winner has, but only a device that has that can say so, and does, for all.
    fn one_checkout(
        &self,
        idx: &Index,
        git_dir: &str,
        changes: BTreeMap<String, Vec<(LogKey, Record)>>,
        jobs: &mut Vec<Job>,
    ) -> Result<(), Error> {
        let mut walked = Walked::default();
        let mut groups: BTreeMap<String, Vec<Change>> = BTreeMap::new();
        for (path, records) in changes {
            let Some((checkout, _)) = state_of(&path) else { continue };
            for (key, rec) in records {
                let c = self.change(idx, key, rec, &mut walked)?;
                groups.entry(checkout.to_string()).or_default().push(c);
            }
        }
        if groups.is_empty() {
            return Ok(());
        }
        let has = |c: &Change, by: LogKey| self.has(c, by);
        // (Without the objects: there can be very many, and they aren't part of this.)
        let local = idx.synced_under_except(git_dir, "objects")?;
        let mut emptied: Vec<Job> = Vec::new();
        for (checkout, incoming) in groups {
            // A batch cut short doesn't say what its author had seen: path by path, then.
            if incoming.iter().any(|c| c.seen.is_none()) {
                continue;
            }
            // Ours that one of them hadn't seen.
            let mut ours: Vec<Change> = Vec::new();
            for (row, sync) in &local {
                let Some((c, file)) = state_of(&row.path) else { continue };
                let Some(by) = sync.author.and_then(|a| made_by(&sync.version, a)) else { continue };
                if c != checkout
                    || incoming.iter().all(|i| has(i, by))
                    || incoming.iter().any(|i| i.rec.path == row.path && sync.version.le(&i.rec.version))
                {
                    continue;
                }
                // As it was published: every device has to compare the same.
                let published = match sync.origin {
                    Some((o, s)) => idx.log_record(o, s)?.filter(|r| r.path == row.path),
                    None => None,
                };
                let rec = match published {
                    Some(r) => r,
                    None => self.record_of(idx, row, sync, Vec::new())?,
                };
                let seen = self.seen_by(idx, by, &mut walked)?;
                ours.push(Change { file: file.to_string(), rec, log: None, by, seen });
            }
            let all: Vec<&Change> = incoming.iter().chain(&ours).collect();
            let apart = |a: &Change, b: &Change| a.concerns(b) && !has(a, b.by) && !has(b, a.by);
            if !incoming.iter().any(|a| all.iter().any(|b| apart(a, b))) {
                continue;
            }
            // Among what's disputed: a change that both sides have doesn't tell them apart, and
            // could be the newest by the clock of the device that made it. With two
            // `packed-refs`, also what else only one of the sides changed: deleting some
            // branch, or `git gc`, must not undo another device's checkout or commit.
            let disputed = |c: &Change| all.iter().any(|b| apart(c, b));
            let packed: Vec<&&Change> = all.iter().filter(|c| c.file == "packed-refs" && disputed(c)).collect();
            let files = (all.iter())
                .filter(|c| matches!(c.rec.kind, FileKind::File | FileKind::Symlink))
                .filter(|c| disputed(c) || packed.iter().any(|p| !has(c, p.by) && !has(p, c.by)));
            let newest = files.max_by(|a, b| {
                let more = |c: &Change| match c.file.as_str() {
                    "packed-refs" => 0, // `git gc` runs on its own
                    "index" => 1,
                    _ => 2,
                };
                more(a).cmp(&more(b)).then_with(|| a.rec.conflict_order(&b.rec)).then_with(|| a.file.cmp(&b.file))
            });
            let Some(&newest) = newest else { continue };
            let wins = |c: &Change| c.by.0 == newest.by.0 || has(c, newest.by) || has(newest, c.by);
            // Is what's here what that side has?
            let theirs = |sync: &SyncState| {
                let by = sync.author.and_then(|a| made_by(&sync.version, a));
                newest.log.is_none() || by.is_none_or(|by| has(newest, by))
            };
            let head =
                incoming.iter().find(|c| c.file == "HEAD" && wins(c)).and_then(|c| c.rec.content_hash).or_else(|| {
                    let path = format!("{git_dir}/{checkout}HEAD");
                    local.iter().find(|(r, _)| r.path == path).and_then(|(r, _)| r.content_hash)
                });
            // Directories that side deleted, with what only we have in them: it has nothing
            // there. (They may have no job yet: they wait for what's in them.)
            for c in incoming.iter().filter(|c| c.rec.kind != FileKind::Dir && wins(c)) {
                let here = local.iter().find(|(r, _)| r.path == c.rec.path && r.kind == FileKind::Dir);
                if let Some((row, sync)) = here.filter(|_| newest.log.is_some()) {
                    let mut target = c.rec.clone();
                    target.version.merge(&sync.version);
                    let publish = target.version != c.rec.version;
                    emptied.push(Job {
                        path: row.path.clone(),
                        base: Base { row: Some(row.clone()), version: sync.version.clone() },
                        target,
                        write: true,
                        publish,
                        copies: Vec::new(),
                        from: c.log.filter(|_| !publish),
                        losers: Vec::new(),
                        optional: false,
                    });
                }
            }
            for j in jobs.iter_mut() {
                let at: Vec<&Change> = incoming.iter().filter(|c| c.rec.path == j.path).collect();
                let Some(first) = at.first() else { continue };
                let sync = idx.get_synced(&j.path)?.map(|(_, s)| s).unwrap_or_default();
                let cur = match &j.base.row {
                    Some(row) => self.record_of(idx, row, &sync, idx.chunks_of(&j.path)?)?,
                    None => absent(&j.path, &sync),
                };
                let concurrent = |c: &&Change| cur.version.compare(&c.rec.version) == Causal::Concurrent;
                let both = j.base.row.is_some() && at.iter().any(concurrent);
                let mut set: Vec<Record> = at.iter().map(|c| c.rec.clone()).collect();
                if both {
                    set.push(cur.clone());
                }
                let best = at.iter().filter(|c| wins(c)).max_by(|a, b| a.rec.conflict_order(&b.rec));
                if let Some(best) = best {
                    if set.len() > 1 && !(both && theirs(&sync)) {
                        (j.copies, j.losers) = self.losing_sides(idx, &j.path, &set, &best.rec)?;
                        self.take(idx, j, best, &set)?;
                    }
                } else if theirs(&sync) {
                    if first.is_branch() && !both && head != Some(names_branch(&first.file)) {
                        continue; // another branch, which only that side changed
                    }
                    // Without a `HEAD` it's what's left of a deleted repository: nothing to go
                    // back to. (Where it wasn't deleted, it's being kept.)
                    if first.file == "HEAD" && cur.kind == FileKind::Tombstone {
                        continue;
                    }
                    set.push(cur.clone());
                    let kept = self.losing_sides(idx, &j.path, &set, &cur)?;
                    self.keep_local(idx, j)?;
                    (j.copies, j.losers) = kept;
                    self.sign_as_ours(&cur, j);
                }
            }
        }
        for job in emptied {
            let inside = |p: &str| p.strip_prefix(&job.path).is_some_and(|r| r.starts_with('/'));
            jobs.retain(|j| j.path != job.path);
            if jobs.iter().any(|j| inside(&j.path) && j.target.kind != FileKind::Tombstone) {
                continue; // not yet
            }
            let planned: HashSet<String> = jobs.iter().map(|j| j.path.clone()).collect();
            for (row, sync) in &local {
                if inside(&row.path) && row.kind != FileKind::Tombstone && !planned.contains(&row.path) {
                    jobs.push(Job {
                        path: row.path.clone(),
                        base: Base { row: Some(row.clone()), version: sync.version.clone() },
                        target: Record { author: self.my_short, mtime_ns: now_ns(), ..absent(&row.path, sync) },
                        write: true,
                        publish: true,
                        copies: Vec::new(),
                        from: None,
                        losers: Vec::new(),
                        optional: false,
                    });
                }
            }
            jobs.push(job);
        }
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
        // With a new `packed-refs`, the branch may only have moved there, with a newer value
        // even. If it's in neither afterwards, it's written back (`install_git`).
        let packed = format!("{git_dir}/packed-refs");
        if jobs.iter().any(|j| (j.path == head_path || j.path == packed) && j.write) {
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

    /// Pruning worktrees on a device that doesn't have them (`git gc` does, after a while)
    /// must not break one that's here.
    fn keep_worktrees(&self, idx: &Index, here: &GitHere, jobs: &mut [Job]) -> Result<(), Error> {
        for j in jobs.iter_mut().filter(|j| j.target.kind == FileKind::Tombstone && !j.base.is_absent()) {
            if wormdrive_git::split(&j.path).is_some_and(|(_, inner)| (here.in_live_worktree)(inner)) {
                self.keep_local(idx, j)?;
            }
        }
        Ok(())
    }

    /// What the author of log entry `key` had when publishing it: see [`Self::batch_deps`].
    fn seen_by(&self, idx: &Index, key: LogKey, walked: &mut Walked) -> Result<Option<Frontier>, Error> {
        if let Some((_, _, d)) = walked.0.iter().find(|(o, r, _)| *o == key.0 && r.contains(&key.1)) {
            return Ok(d.clone());
        }
        let (end, d) = self.batch_deps(idx, key.0, key.1)?;
        walked.0.push((key.0, key.1..=end.max(key.1), d.clone()));
        Ok(d)
    }

    /// Does `seen` have all of `v`? Except what removed devices did past what's accepted of
    /// their logs: no one can ever have that.
    fn covers(&self, seen: &Frontier, v: &VersionVector) -> bool {
        v.iter().all(|(r, c)| seen.get(&r).copied().unwrap_or(0) >= c || !self.log.accepts((r, c)))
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

/// Batches looked up: whose, from where to where, and what [`Replica::batch_deps`] said.
#[derive(Default)]
struct Walked(Vec<(ShortId, std::ops::RangeInclusive<u64>, Option<Frontier>)>);

/// A change to a checkout's files.
struct Change {
    /// The path after the checkout's prefix.
    file: String,
    rec: Record,
    /// The log entry it came in. None: it's here.
    log: Option<LogKey>,
    /// The log entry that made it. Another one if a device took it over in a conflict.
    by: LogKey,
    /// What was on the device that made it.
    seen: Option<Frontier>,
}

/// The log entry of `author`'s change, for a file at `version`.
fn made_by(version: &VersionVector, author: ShortId) -> Option<LogKey> {
    let seq = version.get(author);
    (seq > 0).then_some((author, seq))
}

impl Change {
    fn is_branch(&self) -> bool {
        self.file.starts_with("refs/") || self.file == "packed-refs"
    }

    /// Do changes to the two get in each other's way? Different branches don't.
    fn concerns(&self, other: &Change) -> bool {
        if self.is_branch() || other.is_branch() { self.file == other.file } else { true }
    }
}

fn state_of(path: &str) -> Option<(&str, &str)> {
    wormdrive_git::checkout_state(wormdrive_git::split(path)?.1)
}

/// The content hash of a `HEAD` that names this branch.
fn names_branch(branch: &str) -> wormdrive_chunk::ContentHash {
    wormdrive_chunk::content_hash(format!("ref: {branch}\n").as_bytes())
}

/// The pending records of files that are part of a checkout, without those that another
/// one of the same path, or what's here, replaces.
fn checkout_changes(idx: &Index, paths: &[String]) -> Result<BTreeMap<String, Vec<(LogKey, Record)>>, Error> {
    let mut out = BTreeMap::new();
    for path in paths.iter().filter(|p| state_of(p).is_some()) {
        let here = idx.get_synced(path)?.map(|(_, s)| s.version).unwrap_or_default();
        let mut live: Vec<(LogKey, Record)> = Vec::new();
        for key in idx.pending_for(path)? {
            if let Some(r) = idx.log_record(key.0, key.1)?.filter(|r| !r.version.le(&here)) {
                live.push((key, r));
            }
        }
        let versions: Vec<VersionVector> = live.iter().map(|(_, r)| r.version.clone()).collect();
        live.retain(|(_, r)| !versions.iter().any(|v| r.version.compare(v) == Causal::Before));
        if !live.is_empty() {
            out.insert(path.clone(), live);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use wormdrive_core::FolderId;
    use wormdrive_crypto::{DeviceKey, FolderKeys};

    use super::*;
    use crate::replica::Crypto;

    /// After settling the same file of a checkout again and again, with no change made here
    /// in between, a device stops insisting. Other repositories go on as before.
    #[test]
    fn settling_the_same_file_again_and_again_ends() {
        let folder = FolderId([1; 16]);
        let me = DeviceKey::from_secret(&[1; 32]);
        let crypto = Crypto {
            keys: Arc::new(FolderKeys::new(folder, &[(0, [5; 32].into())]).unwrap()),
            root: me.root_id(),
            signer: me,
        };
        let mut idx = Index::open_in_memory().unwrap();
        let mut r = Replica::open_seeded(&mut idx, crypto, "x", ShortId(1)).unwrap();
        let settle = |r: &mut Replica, path: &str, times: usize| {
            (0..times).for_each(|_| r.count_settled(vec![path.to_string()]));
        };
        settle(&mut r, "a/.git/HEAD", 7);
        // (Not part of what's checked out.)
        settle(&mut r, "a/.git/config", 20);
        assert!(!r.goes_in_circles("a/.git"));
        settle(&mut r, "a/.git/HEAD", 1);
        assert!(r.goes_in_circles("a/.git"));
        assert!(!r.goes_in_circles("a/.gi") && !r.goes_in_circles("b/.git"));

        let row = |path: &str| {
            let row = FileRow {
                path: path.into(),
                kind: FileKind::File,
                size: 0,
                mtime_ns: 0,
                ctime_ns: 0,
                inode: 0,
                mode: 0o644,
                content_hash: None,
                symlink_target: None,
                local_state: wormdrive_index::LocalState::InSync,
                racy: false,
            };
            (row, SyncState::default())
        };
        // `git gc` runs on its own, and another repository is another matter.
        r.changed_here("a/.git", &[row("a/.git/packed-refs")]);
        r.changed_here("b/.git", &[row("b/.git/HEAD")]);
        assert!(r.goes_in_circles("a/.git"));
        r.changed_here("a/.git", &[row("a/.git/HEAD")]);
        assert!(!r.goes_in_circles("a/.git"));

        // It's for a day.
        settle(&mut r, "a/.git/HEAD", 8);
        r.settled.values_mut().for_each(|(_, at)| *at -= 25 * 3600 * 1_000_000_000);
        assert!(!r.goes_in_circles("a/.git"));
    }
}
