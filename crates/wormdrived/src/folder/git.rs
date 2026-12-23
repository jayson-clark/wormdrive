//! Repositories inside a synced folder (docs/internals/git.md).
//!
//! **Publishing.** Changes under a `.git` directory are scanned as they happen but
//! not published with everything else. Each event under a repository's `.git`
//! restarts its quiet window ([`QUIET`]). Once it's over, and no lock file says git
//! is running, the whole `.git` is rescanned, then `objects/` once more: if that
//! finds nothing new, every ref in the index points at an object in the index (git
//! writes objects before the refs that name them, and the second look at the
//! objects comes after the first look at the refs). The pending changes then go out
//! as one batch, in apply order ([`Replica::author_git`]). Otherwise the window
//! starts again.
//!
//! A refreshed `index` (what `git status` writes on any machine, with that
//! machine's stat data) whose entries didn't change isn't published: otherwise two
//! machines with an editor open would send it back and forth forever.
//!
//! **Applying.** A repository's pending records are planned together
//! ([`Replica::plan_git`]) once all of them can be, staged together, and installed
//! in order under `.git/index.lock` ([`Applier::install_git`]).
//!
//! [`Replica::author_git`]: wormdrive_sync::Replica::author_git
//! [`Replica::plan_git`]: wormdrive_sync::Replica::plan_git
//! [`Applier::install_git`]: wormdrive_sync::apply::Applier::install_git

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::{Duration, Instant};

use wormdrive_chunk::{FileDigest, digest_bytes};
use wormdrive_core::{FileKind, Record, RelPath};
use wormdrive_git::{find_lock, git_dir, index_digest, is_our_lock, oid_len, split};
use wormdrive_index::{LocalState, TransferStats};
use wormdrive_scan::ScanReport;
use wormdrive_sync::apply::Staged;
use wormdrive_sync::gitapply::{loser_key, optional_key};
use wormdrive_sync::{GitHere, GitPlan, Job, Outcome};

use super::staging::{Kept, stage_keyed};
use super::{Ev, FolderActor, StageResult};
use crate::guard::under;
use crate::log::{bytes, ms};

/// A repository publishes once its `.git` has been quiet this long.
pub const QUIET: Duration = Duration::from_millis(150);
/// While git holds a lock (or we can't apply yet), look again after this long.
const BUSY_RETRY: Duration = Duration::from_millis(200);
/// Content no connected peer had: try again after this long.
const RETRY: Duration = Duration::from_secs(2);
/// Say so when a lock file stays this long (a crashed git leaves one behind).
const STALE_LOCK: Duration = Duration::from_secs(600);
/// Say so when a lock file holds back changes from another device this long.
const APPLY_LOCK: Duration = Duration::from_secs(10);
/// Say so when changes from another device can't be written for this long.
const APPLY_STUCK: Duration = Duration::from_secs(30);
/// How long a repository waits for objects an incoming batch needs and no connected
/// device has (often a `gc` on the other side is about to send them in a new pack)
/// before applying without them.
const OPTIONAL_PATIENCE: Duration = Duration::from_secs(30);
/// Plan repositories at most this often while records keep arriving, and at least
/// this often anyway.
const PLAN_MIN: Duration = Duration::from_millis(50);
const PLAN_MAX: Duration = Duration::from_secs(1);

#[derive(Default)]
pub struct GitState {
    /// `.git` directories (folder paths) with local activity: when it was last seen.
    dirty: HashMap<String, Instant>,
    /// Lock files seen: since when, and whether we said so.
    locked: HashMap<String, (Instant, bool)>,
    /// Repositories being staged: job id → (`.git` directory, jobs).
    inflight: HashMap<u64, (String, Vec<Job>)>,
    /// Don't plan these before then (git was running here).
    wait_until: HashMap<String, Instant>,
    /// New records arrived (or a repository published): plan again soon.
    pub plan_due: bool,
    last_plan: Option<Instant>,
    /// Something in a `.git` changed since the status last looked at its refs.
    pub refs_changed: bool,
    /// Lock files holding back an apply: since when, and whether we said so.
    apply_locked: HashMap<String, (Instant, bool)>,
    /// Repositories whose changes can't be written: since when, and whether we said so.
    stuck: HashMap<String, (Instant, bool)>,
    warned: HashSet<(String, String)>,
    /// Repositories that can't be published, and why.
    failed: HashMap<String, String>,
    /// Repositories waiting for objects they're bringing back: since when.
    optional_since: HashMap<String, Instant>,
}

impl GitState {
    pub fn is_inflight(&self, id: u64) -> bool {
        self.inflight.contains_key(&id)
    }
}

/// The `.git` directory a path is in, or is.
fn git_dir_of(path: &str) -> Option<String> {
    if let Some((repo, _)) = split(path) {
        return Some(git_dir(repo));
    }
    (path == ".git" || path.ends_with("/.git")).then(|| path.to_string())
}

/// What a repository's jobs need staged, by key: targets, conflict refs, and losing
/// versions to merge.
fn staged_files(jobs: &[Job]) -> Vec<(String, Record)> {
    let mut files: Vec<(String, Record)> = Vec::new();
    for j in jobs {
        if j.write && j.target.kind == FileKind::File {
            let key = if j.optional { optional_key(&j.path) } else { j.path.clone() };
            files.push((key, j.target.clone()));
        }
        let copies = j.copies.iter().map(|c| (c.record.path.clone(), &c.record));
        let losers = j.losers.iter().enumerate().map(|(i, l)| (loser_key(&j.path, i), l));
        files.extend(copies.chain(losers).filter(|(_, r)| r.kind == FileKind::File).map(|(k, r)| (k, r.clone())));
    }
    files
}

/// `index`: its path in the folder.
fn digest_key(index: &str) -> String {
    format!("git_index_digest:{index}")
}

fn is_index(path: &str) -> bool {
    split(path).is_some_and(|(_, inner)| wormdrive_git::is_index(inner))
}

impl FolderActor {
    fn abs(&self, rel: &str) -> std::path::PathBuf {
        RelPath::new(rel).map(|r| r.to_path(&self.ctx.root)).unwrap_or_else(|_| self.ctx.root.join(rel))
    }

    /// Activity under these paths: restart their repositories' quiet windows.
    pub(super) fn git_note<'a>(&mut self, paths: impl Iterator<Item = &'a str>, at: Instant) {
        for p in paths {
            if let Some(gd) = git_dir_of(p) {
                self.git.refs_changed = true;
                let t = self.git.dirty.entry(gd).or_insert(at);
                *t = (*t).max(at);
            }
        }
    }

    /// When the next repository is due (to publish, or to try applying again).
    pub(super) fn git_deadline(&self) -> Option<Instant> {
        if !self.scanned {
            return None;
        }
        let publish = self.git.dirty.values().map(|t| *t + QUIET).min();
        let apply = self.git.wait_until.values().min().copied();
        let plan = (self.git.plan_due).then(|| self.git.last_plan.map(|t| t + PLAN_MIN).unwrap_or_else(Instant::now));
        [publish, apply, plan].into_iter().flatten().min()
    }

    /// Remove `index.lock` files we left behind (a crash while applying).
    pub(super) fn git_startup(&mut self) {
        self.git.refs_changed = true;
        let dirs = self.scanner.index().git_dirs().unwrap_or_default();
        for gd in dirs {
            let lock = self.abs(&gd).join("index.lock");
            if is_our_lock(&lock) && std::fs::remove_file(&lock).is_ok() {
                self.log.line(&format!("{}: removed {} left by an interrupted apply", self.label, lock.display()));
            }
        }
        let _ = self.scanner.index_mut().write(|w| w.kept_prune());
        // Changes scanned but not published before we stopped.
        let pending = self.scanner.index().git_dirs_local_newer().unwrap_or_default();
        self.git_note(pending.iter().map(String::as_str), Instant::now());
    }

    /// Every couple of seconds: repositories with unpublished changes whose quiet
    /// window was dropped (held by the guard, a failed scan), and planning.
    pub(super) fn git_housekeeping(&mut self) {
        let pending = self.scanner.index().git_dirs_local_newer().unwrap_or_default();
        for gd in pending {
            self.git.dirty.entry(gd).or_insert_with(Instant::now);
        }
        self.git.plan_due = true;
    }

    /// Publish repositories whose quiet window is over.
    pub(super) fn git_tick(&mut self) {
        let now = Instant::now();
        let due: Vec<String> =
            self.git.dirty.iter().filter(|(_, t)| now >= **t + QUIET).map(|(gd, _)| gd.clone()).collect();
        for gd in due {
            self.git_publish(&gd);
        }
    }

    fn git_publish(&mut self, gd: &str) {
        let label = self.label.clone();
        if self.held.iter().any(|h| !h.allowed && under(gd, &h.path)) {
            self.git.dirty.remove(gd); // housekeeping notices once it's released
            return;
        }
        let abs = self.abs(gd);
        if self.git_locked(gd, &abs) {
            return;
        }
        // Often it's only `git status`, which rewrites the index: no need to look at the rest.
        let changed = self.scanner.index().local_newer_under(gd).unwrap_or_default();
        if !changed.is_empty() && changed.iter().all(|(r, _)| is_index(&r.path)) {
            for (r, _) in &changed {
                self.git_skip_refresh(gd, &r.path);
            }
            if self.scanner.index().local_newer_under(gd).is_ok_and(|c| c.is_empty()) {
                self.git.dirty.remove(gd);
                return;
            }
        }
        match self.git_stable(gd) {
            Ok(true) => {}
            Ok(false) => {
                self.git.dirty.insert(gd.to_string(), Instant::now());
                return;
            }
            Err(e) => {
                // Housekeeping tries again.
                if self.git.failed.insert(gd.to_string(), e.clone()).as_ref() != Some(&e) {
                    self.log.line(&format!("{label}: {} isn't syncing: {e}", repo_name(gd)));
                }
                self.git.dirty.remove(gd);
                return;
            }
        }
        self.git.failed.remove(gd);
        if self.git_locked(gd, &abs) {
            return;
        }
        self.git.dirty.remove(gd);
        let changed = self.scanner.index().local_newer_under(gd).unwrap_or_default();
        let mut indexes: Vec<String> = changed.into_iter().map(|(r, _)| r.path).filter(|p| is_index(p)).collect();
        // What's kept of a skipped one stays the version that was published.
        indexes.retain(|path| !self.git_skip_refresh(gd, path));
        let published = match self.folder.replica.author_git(self.scanner.index_mut(), gd) {
            Ok(e) => e,
            Err(e) => return self.log.line(&format!("{label}: publishing {gd} failed: {e}")),
        };
        if published.envs.is_empty() {
            return;
        }
        for path in &indexes {
            self.git_remember_index(gd, path);
        }
        for what in wormdrive_git::unportable(&abs) {
            if self.git.warned.insert((gd.to_string(), what.clone())) {
                self.log.line(&format!("{label}: {} {what}", repo_name(gd)));
            }
        }
        let n = published.envs.len();
        self.send_published(published);
        self.git.plan_due = true;
        self.log.line(&format!("{label}: → git {}: {n} change{}, one batch", repo_name(gd), plural(n)));
    }

    /// Is git running in this repository (a lock file)? Restarts the quiet window
    /// if so, and says so if the lock stays.
    fn git_locked(&mut self, gd: &str, abs: &std::path::Path) -> bool {
        let Some(lock) = find_lock(abs) else {
            self.git.locked.remove(gd);
            return false;
        };
        if is_our_lock(&lock) {
            // Can't be in use: we apply on this thread.
            let _ = std::fs::remove_file(&lock);
            return self.git_locked(gd, abs);
        }
        let now = Instant::now();
        self.git.dirty.insert(gd.to_string(), now);
        let e = self.git.locked.entry(gd.to_string()).or_insert((now, false));
        if !e.1 && now.duration_since(e.0) >= STALE_LOCK {
            e.1 = true;
            self.log.line(&format!(
                "{}: {} has been there for {} minutes; {} isn't syncing until it's gone. If no git command is \
                 running there, remove it",
                self.label,
                lock.display(),
                STALE_LOCK.as_secs() / 60,
                repo_name(gd)
            ));
        }
        true
    }

    /// Rescan the whole `.git`, then `objects/` again. True if neither found
    /// anything the index didn't already have.
    fn git_stable(&mut self, gd: &str) -> Result<bool, String> {
        let rel = RelPath::new(gd).map_err(|e| e.to_string())?;
        // Without an object that can't be read, refs may point at nothing.
        let unread = |r: &ScanReport| {
            let (p, why) = r.errors.iter().chain(&r.walk.failed).next()?;
            Some(format!("can't read {p}: {why}"))
        };
        let first = self.scanner.scan(&[], std::slice::from_ref(&rel)).map_err(|e| e.to_string())?;
        if let Some(why) = unread(&first) {
            return Err(why);
        }
        let mut found = first.changes;
        let mut quiet = found.is_empty() && first.deferred.is_empty();
        let objects = rel.join("objects").map_err(|e| e.to_string())?;
        if quiet && objects.to_path(&self.ctx.root).is_dir() {
            let second = self.scanner.scan(&[], &[objects]).map_err(|e| e.to_string())?;
            if let Some(why) = unread(&second) {
                return Err(why);
            }
            quiet = second.changes.is_empty() && second.deferred.is_empty();
            found = second.changes;
        }
        if self.verbose && !found.is_empty() {
            let list: Vec<String> = found.iter().take(5).map(|c| format!("{:?} {}", c.kind, c.path)).collect();
            self.log.line(&format!("{}: {gd} not settled yet: {}", self.label, list.join(", ")));
        }
        Ok(quiet)
    }

    /// An `index` rewritten with new stat data but the same entries: take the new
    /// stat as ours without publishing it. True if that's what it was.
    fn git_skip_refresh(&mut self, gd: &str, path: &str) -> bool {
        let idx = self.scanner.index();
        let Ok(Some(row)) = idx.get_file(path) else { return false };
        if row.local_state != LocalState::LocalNewer || row.kind != FileKind::File {
            return false;
        }
        let Ok(Some(known)) = idx.meta(&digest_key(path)) else { return false };
        let Ok(data) = std::fs::read(self.abs(path)) else { return false };
        let same = index_digest(&data, oid_len(&self.abs(gd))).is_some_and(|d| d[..] == known[..]);
        if same {
            let _ = self.scanner.index_mut().write(|w| w.set_local_state(path, LocalState::InSync));
            if self.verbose {
                self.log.line(&format!("{}: {path}: refreshed by git, entries unchanged; not publishing", self.label));
            }
        }
        same
    }

    /// Objects never change. If a change to one arrives, it's damaged there (a power cut, a
    /// failing disk), or a compressed form of the same. The one here stays if only it is
    /// sound. That's published, so it's repaired there.
    fn git_refuse_damaged(&mut self, gd: &str, jobs: &mut [Job], staged: &HashMap<String, Staged>) {
        let at = self.abs(gd);
        for j in jobs.iter_mut() {
            let was_file = j.base.row.as_ref().is_some_and(|r| r.kind == FileKind::File);
            let Some((_, inner)) = split(&j.path) else { continue };
            let Some(theirs) = staged.get(&j.path).filter(|_| was_file && j.write) else { continue };
            if wormdrive_git::role(inner) != wormdrive_git::Role::Object
                || !wormdrive_git::is_damaged(&at, inner, &theirs.tmp)
                || wormdrive_git::is_damaged(&at, inner, &self.abs(&j.path))
            {
                continue;
            }
            let who = j.from.map_or("another device".into(), |(o, _)| self.folder.replica.name_of(o));
            self.log.line(&format!("{}: {} is damaged on {who}; sending ours", self.label, j.path));
            if let Err(e) = self.folder.replica.keep_local(self.scanner.index(), j) {
                self.log.line(&format!("{}: keeping {} failed: {e}", self.label, j.path));
            }
        }
    }

    /// Give staged `config` files this device's filesystem settings. Returns what they
    /// are now, by path.
    fn git_localize(&mut self, jobs: &[Job], staged: &HashMap<String, Staged>) -> HashMap<String, FileDigest> {
        let mut out = HashMap::new();
        for j in jobs.iter().filter(|j| j.write) {
            let is_config = split(&j.path).is_some_and(|(_, i)| wormdrive_git::split_modules(i).1 == "config");
            let Some(st) = staged.get(&j.path).filter(|_| is_config) else { continue };
            let Ok(theirs) = std::fs::read(&st.tmp) else { continue };
            let ours = std::fs::read(self.abs(&j.path)).ok();
            let insensitive = self.applier.case_insensitive();
            let Some(new) = wormdrive_git::localize_config(&theirs, ours.as_deref(), insensitive) else { continue };
            // Their version stays available to other devices.
            let chunks = digest_bytes(&theirs, &self.ctx.key).chunks;
            let kept = self.scanner.index_mut().write(|w| w.keep_chunks(&j.path, &theirs, &chunks));
            if kept.is_ok() && std::fs::write(&st.tmp, &new).is_ok() {
                out.insert(j.path.clone(), digest_bytes(&new, &self.ctx.key));
            }
        }
        out
    }

    /// Remember what an `index` on disk says (after publishing or applying it), and keep
    /// its content: git rewrites the file here, and other devices may still need this one.
    fn git_remember_index(&mut self, gd: &str, path: &str) {
        let Ok(data) = std::fs::read(self.abs(path)) else { return };
        let row = self.scanner.index().get_file(path).ok().flatten();
        let d = digest_bytes(&data, &self.ctx.key);
        if row.is_none_or(|r| r.content_hash != Some(d.content_hash)) {
            // Rewritten since, and what others need of it is gone: publish the next one,
            // even if it's only refreshed.
            let _ = self.scanner.index().clear_meta(&digest_key(path));
            return;
        }
        if let Err(e) = self.scanner.index_mut().write(|w| w.keep_chunks(path, &data, &d.chunks)) {
            self.log.line(&format!("{}: keeping {path} failed: {e}", self.label));
        }
        if let Some(d) = index_digest(&data, oid_len(&self.abs(gd))) {
            let _ = self.scanner.index().set_meta(&digest_key(path), &d);
        }
    }

    /// Plan repositories with pending changes and start the ones that are ready.
    pub(super) fn git_pump(&mut self) {
        let now = Instant::now();
        let waiting = self.git.wait_until.len();
        self.git.wait_until.retain(|_, t| *t > now);
        self.git.plan_due |= self.git.wait_until.len() < waiting;
        let since = self.git.last_plan.map(|t| now.duration_since(t)).unwrap_or(Duration::MAX);
        if since < PLAN_MIN || (!self.git.plan_due && since < PLAN_MAX) {
            return;
        }
        self.git.plan_due = false;
        self.git.last_plan = Some(now);
        let Ok(dirs) = self.scanner.index().git_dirs_pending() else { return };
        let busy: HashSet<String> = self.git.inflight.values().map(|(gd, _)| gd.clone()).collect();
        for gd in dirs {
            if busy.contains(&gd)
                || self.git.dirty.contains_key(&gd)
                || self.git.wait_until.contains_key(&gd)
                || self.held.iter().any(|h| !h.allowed && under(&gd, &h.path))
            {
                continue;
            }
            if let Some(lock) = find_lock(&self.abs(&gd)) {
                self.note_apply_lock(&gd, &lock);
                self.git.wait_until.insert(gd, now + BUSY_RETRY);
                continue;
            }
            self.git.apply_locked.remove(&gd);
            let at = self.abs(&gd);
            let here = GitHere {
                head: std::fs::read_to_string(at.join("HEAD")).ok(),
                in_live_worktree: &|inner| wormdrive_git::in_live_worktree(&at, inner),
            };
            match self.folder.replica.plan_git(self.scanner.index_mut(), &gd, Some(&here)) {
                Ok(GitPlan::Ready(jobs)) => {
                    let jobs = self.drop_present_objects(&gd, jobs);
                    self.git_start(gd, jobs)
                }
                Ok(GitPlan::Wait(why)) => {
                    if self.verbose {
                        self.log.line(&format!("{}: {gd}: not applying yet: {why}", self.label));
                    }
                }
                Ok(GitPlan::Nothing) => {}
                Err(e) => self.log.line(&format!("{}: planning {gd} failed: {e}", self.label)),
            }
        }
    }

    fn note_apply_lock(&mut self, gd: &str, lock: &Path) {
        let e = self.git.apply_locked.entry(gd.to_string()).or_insert((Instant::now(), false));
        if !e.1 && e.0.elapsed() >= APPLY_LOCK {
            e.1 = true;
            self.log.line(&format!(
                "{}: changes to {} are waiting for {} to go away",
                self.label,
                repo_name(gd),
                lock.display()
            ));
        }
    }

    /// Say so, once, when a repository's changes couldn't be written for a while.
    fn note_stuck(&mut self, gd: &str, blocked: Option<String>) {
        let Some(why) = blocked else {
            self.git.stuck.remove(gd);
            return;
        };
        let e = self.git.stuck.entry(gd.to_string()).or_insert((Instant::now(), false));
        if !e.1 && e.0.elapsed() >= APPLY_STUCK {
            e.1 = true;
            self.log.line(&format!(
                "{}: changes to {} from other devices haven't been applied for {} s: {why}. Still trying",
                self.label,
                repo_name(gd),
                APPLY_STUCK.as_secs()
            ));
        }
    }

    /// Loose objects the plan would bring back (deleted here, and another device may
    /// still need them) that git can read here anyway: usually our own `gc` moved
    /// them into a pack. Those needn't be fetched or waited for.
    fn drop_present_objects(&self, gd: &str, mut jobs: Vec<Job>) -> Vec<Job> {
        let mut by_dir: HashMap<&str, Vec<String>> = HashMap::new();
        for j in jobs.iter().filter(|j| j.optional) {
            if let Some((_, inner)) = wormdrive_git::split(&j.path)
                && let Some((prefix, oid)) = wormdrive_git::loose_object(inner)
            {
                by_dir.entry(prefix).or_default().push(oid);
            }
        }
        if by_dir.is_empty() {
            return jobs;
        }
        let mut present: HashSet<String> = HashSet::new();
        for (prefix, oids) in by_dir {
            let Some(missing) = wormdrive_git::missing_objects(&self.abs(gd).join(prefix), &oids) else {
                continue;
            };
            present.extend(oids.into_iter().filter(|o| !missing.contains(o)).map(|o| format!("{prefix}{o}")));
        }
        jobs.retain(|j| {
            !(j.optional
                && wormdrive_git::split(&j.path)
                    .and_then(|(_, inner)| wormdrive_git::loose_object(inner))
                    .is_some_and(|(prefix, oid)| present.contains(&format!("{prefix}{oid}"))))
        });
        jobs
    }

    /// Stage everything a repository's jobs need: targets, conflict refs, and
    /// losing versions to merge.
    fn git_start(&mut self, gd: String, jobs: Vec<Job>) {
        let files = staged_files(&jobs);
        self.next_job += 1;
        let id = self.next_job;
        let origin = jobs.iter().find_map(|j| j.from).and_then(|(o, _)| self.folder.replica.device_of(o));
        self.git.inflight.insert(id, (gd, jobs));
        if files.is_empty() {
            return self.git_staged(id, Ok((HashMap::new(), Vec::new(), TransferStats::default())));
        }
        let ctx = self.ctx.clone();
        let tx = self.tx.clone();
        self.rt.spawn(async move {
            let result = stage_keyed(&ctx, files, origin).await;
            let _ = tx.send(Ev::Staged { id, result });
        });
    }

    /// Does the repository have, with what's staged, every object these jobs' refs,
    /// reflogs and index name?
    fn git_connected(&self, gd: &str, jobs: &[Job], staged: &HashMap<String, Staged>) -> bool {
        let mut by_module: HashMap<&str, Vec<(&str, &Path)>> = HashMap::new();
        let mut add = |path, key: &str| {
            if let (Some((_, inner)), Some(s)) = (wormdrive_git::split(path), staged.get(key)) {
                let (module, inner) = wormdrive_git::split_modules(inner);
                by_module.entry(module).or_default().push((inner, s.tmp.as_path()));
            }
        };
        for j in jobs {
            add(&j.path, &if j.optional { optional_key(&j.path) } else { j.path.clone() });
            for c in &j.copies {
                add(&c.record.path, &c.record.path);
            }
        }
        by_module.iter().all(|(module, files)| wormdrive_git::connected(&self.abs(gd).join(module), files))
    }

    /// A repository's content is staged: install it.
    pub(super) fn git_staged(&mut self, id: u64, result: StageResult) {
        let Some((gd, mut jobs)) = self.git.inflight.remove(&id) else { return };
        let started = Instant::now();
        let (staged, created, stats) = match result {
            Ok(r) => r,
            Err(why) => {
                if self.verbose {
                    self.log.line(&format!("{}: can't get {gd}'s changes yet: {why}", self.label));
                }
                drop(jobs);
                self.git.wait_until.insert(gd, Instant::now() + RETRY);
                return;
            }
        };
        // Objects being brought back that couldn't be had. If what's applied needs any
        // of them, wait a while (and plan again, picking up whatever else arrived)
        // before going without.
        let missing =
            jobs.iter().filter(|j| j.optional && j.write && !staged.contains_key(&optional_key(&j.path))).count();
        if missing > 0 && !self.git_connected(&gd, &jobs, &staged) {
            let since = *self.git.optional_since.entry(gd.clone()).or_insert_with(Instant::now);
            if since.elapsed() < OPTIONAL_PATIENCE {
                if self.verbose {
                    let some: Vec<String> = jobs
                        .iter()
                        .filter(|j| j.optional && j.write && !staged.contains_key(&optional_key(&j.path)))
                        .take(3)
                        .map(|j| format!("{} {:?}", j.path, j.target.version))
                        .collect();
                    self.log.line(&format!(
                        "{}: {gd}: {missing} object(s) it may need aren't here yet ({}); waiting",
                        self.label,
                        some.join(", ")
                    ));
                }
                let mut staged = staged;
                let mut kept = self.ctx.kept.lock().expect("kept stages");
                for (key, r) in staged_files(&jobs) {
                    if let Some(s) = staged.remove(&key) {
                        kept.put(&r, true, Kept::Whole((s, Vec::new(), TransferStats::default())));
                    }
                }
                drop(kept);
                self.git.wait_until.insert(gd, Instant::now() + (since.elapsed() / 4).clamp(BUSY_RETRY, RETRY));
                return;
            }
            self.log.line(&format!(
                "{}: {gd}: applying without {missing} object(s) no device has as a file any more",
                self.label
            ));
        }
        self.git.optional_since.remove(&gd);
        self.git.refs_changed = true;
        self.git_refuse_damaged(&gd, &mut jobs, &staged);
        let local = self.git_localize(&jobs, &staged);
        let names = |s| self.folder.replica.name_of(s);
        let mut res = self.applier.install_git(self.scanner.index(), &gd, jobs, staged, created, &names);
        for w in res.outcomes.iter_mut().flat_map(|o| match o {
            Outcome::Done { written, .. } => written.as_mut_slice(),
            _ => &mut [],
        }) {
            if let Some(d) = local.get(&w.row.path) {
                w.row.content_hash = Some(d.content_hash);
                w.chunks = d.chunks.clone();
            }
        }
        self.record_trash();
        if let Some(why) = &res.busy {
            self.git.wait_until.insert(gd.clone(), Instant::now() + BUSY_RETRY);
            if self.verbose {
                self.log.line(&format!("{}: {gd}: git is busy ({why}); applying in a moment", self.label));
            }
        }
        let mut stale = Vec::new();
        let mut done = 0usize;
        let mut indexes = Vec::new();
        let mut from: Option<String> = None;
        let mut kept: Vec<(String, String)> = res.kept.clone();
        let mut latest_ns = 0i64;
        for o in &res.outcomes {
            match o {
                Outcome::Stale { job } => {
                    stale.push(job.path.clone());
                    stale.extend(job.copies.iter().map(|c| c.record.path.clone()));
                }
                Outcome::Done { job, .. } => {
                    if job.write || !job.copies.is_empty() {
                        done += 1;
                    }
                    indexes.extend(is_index(&job.path).then(|| job.path.clone()));
                    if from.is_none() {
                        from = job.from.map(|(o, _)| self.folder.replica.name_of(o));
                    }
                    latest_ns = latest_ns.max(job.target.committed_ns);
                    for c in &job.copies {
                        kept.push((job.path.clone(), c.record.path.clone()));
                    }
                }
                _ => {}
            }
        }
        let conflict = res.outcomes.iter().any(|o| matches!(o, Outcome::Done { job, .. } if job.publish));
        if done > 0 {
            self.transfer.add(&TransferStats { fetched: 0, ..stats });
            let mut line = format!(
                "{}: ← git {}: {done} change{} {} ({} fetched, installed in {})",
                self.label,
                repo_name(&gd),
                plural(done),
                if conflict {
                    "(diverged: merged)".to_string()
                } else {
                    format!("from {}", from.as_deref().unwrap_or("?"))
                },
                bytes(stats.fetched),
                ms(started.elapsed()),
            );
            if !conflict && let Some(lat) = self.git_latency(&res.outcomes, latest_ns) {
                line.push_str(&format!("  commit → apply {lat:.0} ms"));
            }
            self.log.line(&line);
        }
        for (lost, at) in &kept {
            self.log_kept(&gd, lost, at);
        }
        // Jobs that couldn't be installed are planned again (`wait_until`), not on the
        // folder-wide retry timer.
        let unavailable = res.outcomes.iter().any(|o| matches!(o, Outcome::Unavailable { job } if !job.optional));
        if unavailable && res.busy.is_none() {
            self.git.wait_until.insert(gd.clone(), Instant::now() + BUSY_RETRY);
        }
        let blocked = match (&res.busy, stale.first()) {
            (Some(why), _) => Some(why.clone()),
            (None, Some(p)) => Some(format!("{p} isn't what was last seen there")),
            (None, None) => res.outcomes.iter().find_map(|o| match o {
                Outcome::Unavailable { job } if !job.optional => Some(format!("{} can't be written", job.path)),
                _ => None,
            }),
        };
        self.note_stuck(&gd, blocked);
        let outcomes = res.outcomes.into_iter().filter(|o| !matches!(o, Outcome::Unavailable { .. })).collect();
        self.commit(outcomes);
        for path in &indexes {
            self.git_remember_index(&gd, path);
        }
        if !stale.is_empty() {
            self.rescan(&stale);
        }
        if !res.derived.is_empty() {
            self.rescan(&res.derived);
        }
        self.git.plan_due = true;
    }

    /// Time from the author publishing the batch to it being applied here, when the
    /// author's clock offset is known.
    fn git_latency(&self, outcomes: &[Outcome], committed_ns: i64) -> Option<f64> {
        let job = outcomes.iter().find_map(|o| match o {
            Outcome::Done { job, .. } => job.from.map(|_| job),
            _ => None,
        })?;
        let (o, _) = job.from?;
        let peer = self.folder.replica.device_of(o)?;
        let off = self.net.peer_stats(&peer).and_then(|s| s.clock_offset_ns)?;
        let lat = wormdrive_core::now_ns() - (committed_ns + off);
        (0..60_000_000_000).contains(&lat).then(|| lat as f64 / 1e6)
    }

    /// The notice for a ref whose losing value was kept (docs/internals/git.md, "Conflicts").
    fn log_kept(&self, gd: &str, lost: &str, at: &str) {
        let short = |p: &str| p.split_once("/refs/").map(|(_, r)| r.to_string()).unwrap_or_else(|| p.to_string());
        let (lost, at) = (short(lost), short(at));
        let merge = at.strip_prefix(&format!("{}/", wormdrive_git::CONFLICT_REFS)).map(|_| at.clone());
        self.log.line(&format!(
            "{}: {} had diverging git history. The other side of {lost} is kept as refs/{at}. Merge or rebase it \
             when ready: git merge {}",
            self.label,
            repo_name(gd),
            merge.as_deref().unwrap_or(&at)
        ));
    }
}

/// How a repository is named in the log: its root in the folder.
fn repo_name(gd: &str) -> &str {
    match gd.strip_suffix("/.git") {
        Some(r) => r,
        None => ".",
    }
}

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}
