//! Applying one repository's `.git` changes as a unit (docs/internals/git.md, "Applying
//! changes"), on top of the [`Applier`].
//!
//! 1. Every job is checked first; if any path changed locally since it was
//!    planned, nothing is written.
//! 2. git must not be running here (no lock files), and we take `.git/index.lock`
//!    ourselves: git's own mutual exclusion, so a git command started meanwhile
//!    fails fast instead of racing us.
//! 3. Jobs are installed in [`wormdrive_git::apply_rank`] order: objects before the
//!    refs that point at them, `index` last, deletions after everything. If one
//!    can't be installed, the rest wait: what's written is always a prefix, and a
//!    prefix in this order is a valid repository.
//! 4. Conflicts whose losers need their content (docs/internals/git.md, "Conflicts"): refs only a
//!    losing `packed-refs` had, or that a losing deletion had moved into
//!    `packed-refs`, are kept as `refs/wormdrive/conflicts/<device>/…` unless the
//!    winner already contains them; losing reflogs are merged into the winner's.
//!    Those files are written as local changes, published like any other.
//! 5. A `multi-pack-index` or commit-graph chain naming files that are gone is
//!    removed ([`wormdrive_git::stale_caches`]), also as a local change.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::{self, Write};
use std::path::Path;

use wormdrive_core::{FileKind, Record, ShortId};
use wormdrive_git::{Role, conflict_ref, lost_refs, packed_refs, role, split, split_modules};
use wormdrive_index::Index;

use crate::apply::{Applier, Check, Staged};
use crate::replica::{Job, Outcome, Written};

/// The staging key of an optional job's content (see [`Job::optional`]): like a
/// loser's, it has a NUL, so failing to fetch it doesn't fail the rest.
pub fn optional_key(path: &str) -> String {
    format!("{path}\0optional")
}

/// The key a losing version's staged content is kept under: the path is taken by
/// the job's own target.
pub fn loser_key(path: &str, i: usize) -> String {
    format!("{path}\0loser{i}")
}

/// A conflict's losing records, with their content if it could be fetched.
type Losers = Vec<(Record, Option<Staged>)>;

/// What [`Applier::install_git`] did.
#[derive(Debug, Default)]
pub struct GitApplied {
    pub outcomes: Vec<Outcome>,
    /// Folder paths written after the jobs (conflict refs, merged reflogs): local
    /// changes, to scan and publish.
    pub derived: Vec<String>,
    /// Conflict refs written: (folder path of the ref that lost, of where it's kept).
    pub kept: Vec<(String, String)>,
    /// Nothing was written: git is busy here (the lock it holds).
    pub busy: Option<String>,
}

impl Applier {
    /// A losing branch that the winner contains needs no conflict ref: two devices that both
    /// pulled, one a bit later. (Should another device not see that, for want of the objects,
    /// it makes one, and it arrives here like any file.)
    fn drop_contained(&self, job: &mut Job, staged: &HashMap<String, Staged>) {
        let Some((repo, inner)) = split(&job.path) else { return };
        let (module, rest) = split_modules(inner);
        if job.copies.is_empty() || job.target.kind != FileKind::File || !rest.starts_with("refs/heads/") {
            return;
        }
        let Ok(gd) = self.abs(&format!("{}/{module}", wormdrive_git::git_dir(repo))) else { return };
        let read = |at: &Path| fs::read_to_string(at).map(|s| s.trim().to_string()).ok();
        let new = match staged.get(&job.path) {
            Some(s) => read(&s.tmp),
            None => self.abs(&job.path).ok().and_then(|p| read(&p)),
        };
        let Some(new) = new else { return };
        job.copies.retain(|c| {
            let old = staged.get(&c.record.path).and_then(|s| read(&s.tmp));
            !old.is_some_and(|old| wormdrive_git::is_ancestor(&gd, &old, &new))
        });
    }

    /// Install the jobs of one repository (its `.git` directory is the folder path
    /// `git_dir`), with their files and losing versions staged (`staged`, keyed by
    /// path and by [`loser_key`]). `created`: directories made while staging.
    /// `names` gives a device's name, for conflict refs.
    pub fn install_git(
        &self,
        idx: &Index,
        git_dir: &str,
        mut jobs: Vec<Job>,
        mut staged: HashMap<String, Staged>,
        mut created: Vec<Written>,
        names: &dyn Fn(ShortId) -> String,
    ) -> GitApplied {
        let mut res = GitApplied::default();
        let rank = |j: &Job| {
            let inner = split(&j.path).map(|(_, i)| i).unwrap_or(&j.path);
            wormdrive_git::apply_rank(inner, j.target.kind)
        };
        jobs.sort_by(|a, b| rank(a).cmp(&rank(b)).then(a.path.cmp(&b.path)));

        // A commit-graph can list commits that aren't there only after one of these.
        let check_graphs = jobs.iter().any(|j| {
            split(&j.path).is_some_and(|(_, inner)| {
                role(inner) == Role::Object
                    && (j.target.kind == FileKind::Tombstone || inner.starts_with("objects/info/"))
            })
        });

        // 1. All or nothing: any stale path means the repository changed here.
        //    Optional jobs whose content couldn't be had are left out.
        let mut ok = Vec::new();
        let mut blocked = false;
        for job in jobs {
            if job.optional && job.write {
                match staged.remove(&optional_key(&job.path)) {
                    Some(s) => _ = staged.insert(job.path.clone(), s),
                    None => {
                        res.outcomes.push(Outcome::Unavailable { job });
                        continue;
                    }
                }
            }
            match self.check(idx, &job) {
                Check::Ok => ok.push(job),
                Check::Ignored => res.outcomes.push(Outcome::Ignored { job }),
                Check::Stale(_) => {
                    blocked = true;
                    res.outcomes.push(Outcome::Stale { job });
                }
                // Two branches whose names this disk can't tell apart (`Fix`, `fix`): it's
                // shown as a name collision, and the rest goes on.
                Check::Collision(p) if p == job.path && is_ref_file(&p) => {
                    res.outcomes.push(Outcome::Collision { job });
                }
                Check::Collision(_) | Check::Away => {
                    blocked = true;
                    res.outcomes.push(Outcome::Unavailable { job });
                }
            }
        }
        if blocked || ok.is_empty() {
            res.outcomes.extend(ok.into_iter().map(|job| Outcome::Unavailable { job }));
            return res;
        }

        // 2. git isn't running, and can't start writing while we do.
        let dir = self.abs(git_dir).and_then(|abs| {
            if !abs.is_dir() {
                self.ensure_dir(&format!("{git_dir}/index"), &mut created)?;
            }
            Ok(abs)
        });
        let abs_git = match dir {
            Ok(abs) => abs,
            Err(e) => {
                res.busy = Some(format!("can't create {git_dir}: {e}"));
                res.outcomes.extend(ok.into_iter().map(|job| Outcome::Unavailable { job }));
                return res;
            }
        };
        let lock = match wormdrive_git::find_lock(&abs_git) {
            Some(l) => Err(l.display().to_string()),
            None => match wormdrive_git::IndexLock::take(&abs_git) {
                Ok(Some(l)) => Ok(l),
                Ok(None) => Err(abs_git.join("index.lock").display().to_string()),
                Err(e) => Err(format!("{}: {e}", abs_git.join("index.lock").display())),
            },
        };
        let lock = match lock {
            Ok(l) => l,
            Err(why) => {
                res.busy = Some(why);
                res.outcomes.extend(ok.into_iter().map(|job| Outcome::Unavailable { job }));
                return res;
            }
        };

        let modules: BTreeSet<String> =
            ok.iter().filter_map(|j| split(&j.path)).map(|(_, inner)| split_modules(inner).0.to_string()).collect();
        let checked_out: Vec<_> =
            modules.iter().filter_map(|m| Some((m, wormdrive_git::checked_out(&abs_git.join(m))?))).collect();

        // 3. In order; stop at the first job that can't be installed.
        let mut merges: Vec<(String, Losers)> = Vec::new();
        let mut failed = false;
        let mut objects = false;
        for mut job in ok {
            if failed {
                res.outcomes.push(Outcome::Unavailable { job });
                continue;
            }
            self.drop_contained(&mut job, &staged);
            let mut mine = HashMap::new();
            for p in std::iter::once(job.path.as_str()).chain(job.copies.iter().map(|c| c.record.path.as_str())) {
                if let Some(s) = staged.remove(p) {
                    mine.insert(p.to_string(), s);
                }
            }
            let losers: Losers = job
                .losers
                .iter()
                .enumerate()
                .map(|(i, r)| (r.clone(), staged.remove(&loser_key(&job.path, i))))
                .collect();
            let path = job.path.clone();
            // Objects before the refs that name them, also on disk.
            let object = split(&path).is_some_and(|(_, inner)| role(inner) == Role::Object);
            if objects && !object {
                self.sync_dirs();
            }
            objects = object;
            let o = self.install(idx, job, mine, std::mem::take(&mut created));
            match &o {
                Outcome::Done { .. } if !losers.is_empty() => merges.push((path, losers)),
                Outcome::Done { .. } => {}
                _ => failed = true,
            }
            res.outcomes.push(o);
        }

        // 4. Conflicts that need content.
        for (path, losers) in merges {
            if let Err(e) = self.merge_losers(&path, losers, names, &mut res) {
                wormdrive_core::report(&format!("wormdrive: keeping the losing side of {path}: {e}"));
            }
        }
        // The branch checked out here, if it went away with a `packed-refs` that hasn't
        // got it: the next commit would start a new history.
        for (module, (branch, oid)) in checked_out {
            let gd = abs_git.join(module);
            let names_it = fs::read_to_string(gd.join("HEAD")).is_ok_and(|h| h.trim() == format!("ref: {branch}"));
            if failed || !names_it || wormdrive_git::effective_ref(&gd, &branch).is_some() {
                continue;
            }
            let rel = format!("{git_dir}/{module}{branch}");
            match self.abs(&rel).and_then(|abs| write_atomic(&abs, format!("{oid}\n").as_bytes(), &gd)) {
                Ok(()) => res.derived.push(rel),
                Err(e) => wormdrive_core::report(&format!("wormdrive: keeping {rel}: {e}")),
            }
        }
        // 5. Caches naming packs or graphs that are gone (changes from two devices
        //    can add up to that): removed, so git reads the repository without them.
        let stamp = wormdrive_core::record::utc_minute(wormdrive_core::now_ns()).replace('-', "T");
        let mut stale = wormdrive_git::stale_caches(&abs_git);
        if check_graphs {
            stale.extend(wormdrive_git::stale_commit_graphs(&abs_git));
            stale.sort();
            stale.dedup();
        }
        for abs in stale {
            let Ok(inner) = abs.strip_prefix(&abs_git) else { continue };
            let rel = format!("{git_dir}/{}", inner.to_string_lossy());
            match self.to_trash(&rel, &abs, &self.trash_dir().join(&stamp), true) {
                Ok(_) => res.derived.push(rel),
                Err(e) => wormdrive_core::report(&format!("wormdrive: removing stale {rel}: {e}")),
            }
        }
        self.sync_repo(&abs_git);
        drop(lock);
        res
    }

    fn merge_losers(
        &self,
        path: &str,
        losers: Losers,
        names: &dyn Fn(ShortId) -> String,
        res: &mut GitApplied,
    ) -> io::Result<()> {
        let Some((repo, inner)) = split(path) else { return Ok(()) };
        let (prefix, rest) = split_modules(inner);
        let folder_git = wormdrive_git::git_dir(repo);
        // The (sub)module's git directory, on disk and as a folder path.
        let gd_rel = format!("{folder_git}/{}", prefix.trim_end_matches('/')).trim_end_matches('/').to_string();
        let gd = self.abs(&gd_rel)?;
        // `oid` is lost if what the ref says now doesn't contain it.
        let keep = |name: &str, oid: &str, author: ShortId, res: &mut GitApplied| -> io::Result<()> {
            let Some(cref) = conflict_ref(name, &names(author)) else { return Ok(()) };
            // One kept earlier that nobody has merged yet stays, unless this contains it.
            let taken = |p: &str, last: bool| {
                let Ok(abs) = self.abs(&format!("{gd_rel}/{p}")) else { return false };
                let Ok(md) = fs::symlink_metadata(&abs) else { return false };
                let value = || fs::read_to_string(&abs).unwrap_or_default();
                let replaces = |kept: &str| kept == oid || wormdrive_git::is_ancestor(&gd, kept, oid);
                if last { md.is_dir() || !replaces(value().trim()) } else { !md.is_dir() }
            };
            let rel = format!("{gd_rel}/{}", wormdrive_git::free_conflict_ref(&cref, &oid[..6], taken));
            let abs = self.abs(&rel)?;
            if fs::read_to_string(&abs).is_ok_and(|s| s.trim() == oid) {
                return Ok(());
            }
            write_atomic(&abs, format!("{oid}\n").as_bytes(), &gd)?;
            res.derived.push(rel.clone());
            res.kept.push((format!("{gd_rel}/{name}"), rel));
            Ok(())
        };
        match role(inner) {
            Role::PackedRefs => {
                for (r, st) in losers {
                    let Some(st) = st else { continue };
                    for (name, oid) in lost_refs(&gd, packed_refs(&fs::read(&st.tmp)?)) {
                        if wormdrive_git::effective_ref(&gd, &name).is_some() {
                            keep(&name, &oid, r.author, res)?;
                        } else if !wormdrive_git::on_a_ref(&gd, &oid) {
                            // Made on that side, or deleted on this one, and nothing else
                            // has its commits: it stays, under its own name.
                            let rel = format!("{gd_rel}/{name}");
                            write_atomic(&self.abs(&rel)?, format!("{oid}\n").as_bytes(), &gd)?;
                            res.derived.push(rel);
                        }
                    }
                }
            }
            Role::Ref => {
                // A deletion lost to an edit. If it was `git pack-refs` moving the
                // ref into packed-refs, with a value the edit doesn't contain, keep
                // that value.
                for (r, _) in losers.iter().filter(|(r, _)| r.kind == FileKind::Tombstone) {
                    let packed = fs::read(gd.join("packed-refs")).map(|b| packed_refs(&b)).unwrap_or_default();
                    let one = packed.get(rest).map(|oid| (rest.to_string(), oid.clone())).into_iter().collect();
                    for (_, oid) in lost_refs(&gd, one) {
                        keep(rest, &oid, r.author, res)?;
                    }
                }
            }
            Role::Shallow => {
                let abs = self.abs(path)?;
                let before = fs::read(&abs).unwrap_or_default();
                let mut merged = before.clone();
                for st in losers.into_iter().filter_map(|(_, st)| st) {
                    merged = wormdrive_git::merge_shallow(&merged, &fs::read(&st.tmp)?);
                }
                if merged != before {
                    write_atomic(&abs, &merged, &gd)?;
                    res.derived.push(path.to_string());
                }
            }
            Role::Reflog => {
                let abs = self.abs(path)?;
                let mut merged = fs::read(&abs).unwrap_or_default();
                let before = merged.clone();
                for (_, st) in losers {
                    let Some(st) = st else { continue };
                    merged = wormdrive_git::merge_reflogs(&merged, &fs::read(&st.tmp)?);
                }
                // Entries from the other side naming objects that aren't here
                // (dropped by a `gc` there or here) would make `git fsck` fail.
                merged = wormdrive_git::drop_missing_reflog_entries(&gd, &merged, &before);
                if path.ends_with("/logs/refs/stash") {
                    merged = wormdrive_git::relink_stash_log(&merged);
                }
                if merged != before {
                    write_atomic(&abs, &merged, &gd)?;
                    res.derived.push(path.to_string());
                }
            }
            _ => {}
        }
        Ok(())
    }
}

/// A ref or its reflog?
fn is_ref_file(path: &str) -> bool {
    split(path).is_some_and(|(_, inner)| {
        let p = split_modules(inner).1;
        p.starts_with("refs/") || p.starts_with("logs/refs/")
    })
}

/// Write `abs` through a temp file in `tmp_dir` (the git directory itself: a temp
/// file under `refs/` would be read by git as a ref with a bad name).
fn write_atomic(abs: &Path, data: &[u8], tmp_dir: &Path) -> io::Result<()> {
    let dir = abs.parent().ok_or_else(|| io::Error::other("no parent"))?;
    fs::create_dir_all(dir)?;
    let mut rnd = [0u8; 8];
    wormdrive_core::ids::getrandom_fill(&mut rnd);
    let tmp = tmp_dir.join(format!(".~wd-{}.tmp", wormdrive_core::ids::hex(&rnd)));
    let res = (|| {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        fs::rename(&tmp, abs)
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

/// Repositories with refs kept from the other side of a conflict (docs/internals/git.md,
/// "Conflicts"): the repository (`""` for the folder root) and the refs.
pub fn kept_refs(idx: &wormdrive_index::Index, root: &std::path::Path) -> Vec<(String, Vec<String>)> {
    let conflict = format!("refs/{}", wormdrive_git::CONFLICT_REFS);
    let mut out = Vec::new();
    for gd in idx.git_dirs().unwrap_or_default() {
        let mut kept: Vec<String> = idx
            .files_under(&format!("{gd}/{conflict}"))
            .unwrap_or_default()
            .into_iter()
            .filter(|r| r.kind == FileKind::File)
            .map(|r| r.path[gd.len() + 1..].to_string())
            .collect();
        if let Ok(b) = std::fs::read(root.join(&gd).join("packed-refs")) {
            let prefix = format!("{conflict}/");
            kept.extend(wormdrive_git::packed_refs(&b).into_keys().filter(|n| n.starts_with(&prefix)));
        }
        kept.sort();
        kept.dedup();
        if !kept.is_empty() {
            out.push((gd.strip_suffix(".git").unwrap_or(&gd).trim_end_matches('/').to_string(), kept));
        }
    }
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replica::Base;
    use wormdrive_core::{FileKind, Record};
    use wormdrive_ignore::{IgnoreConfig, IgnoreEngine, IgnoreTree};

    /// A branch `fix` comes in where there's a `Fix`, on a disk that can't have both: it
    /// waits, and the rest of the repository goes on.
    #[test]
    fn branches_that_differ_in_case_dont_hold_the_rest() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("root");
        fs::create_dir_all(root.join(".git/refs/heads")).unwrap();
        fs::write(root.join(".git/refs/heads/Fix"), "here").unwrap();
        if !root.join(".git/refs/heads/fix").exists() {
            return; // this disk can
        }
        let engine = IgnoreEngine::new(&root, IgnoreConfig::hermetic());
        let a = Applier::new(std::sync::Arc::new(IgnoreTree::new(std::sync::Arc::new(engine))), t.path().join("trash"));
        let mut idx = Index::open_in_memory().unwrap();
        let there = fs::symlink_metadata(root.join(".git/refs/heads/Fix")).unwrap();
        let row =
            crate::apply::stat_row(".git/refs/heads/Fix", &there, None, None, wormdrive_index::LocalState::InSync);
        idx.write(|w| w.upsert_file(&row)).unwrap();
        let mut staged = HashMap::new();
        let mut jobs = Vec::new();
        for path in [".git/refs/heads/fix", ".git/refs/heads/other"] {
            let target = Record {
                path: path.into(),
                version: Default::default(),
                kind: FileKind::File,
                exec: false,
                mtime_ns: 1_700_000_000_000_000_000,
                size: 6,
                content_hash: Some(wormdrive_chunk::content_hash(b"remote")),
                chunks: Vec::new(),
                symlink_target: None,
                author: ShortId(1),
                committed_ns: 0,
                batch: None,
                batch_end: None,
                batch_logs: Vec::new(),
            };
            let mut st = a.stage_at_root().unwrap();
            st.write_at(0, b"remote").unwrap();
            staged.insert(path.to_string(), st.finish(&target).unwrap());
            jobs.push(Job {
                path: path.into(),
                base: Base { row: None, version: Default::default() },
                target,
                write: true,
                publish: false,
                copies: Vec::new(),
                from: None,
                losers: Vec::new(),
                optional: false,
            });
        }
        let res = a.install_git(&idx, ".git", jobs, staged, Vec::new(), &|s| s.to_string());
        assert_eq!(res.outcomes.len(), 2);
        assert!(res.outcomes.iter().any(|o| matches!(o, Outcome::Collision { job } if job.path.ends_with("/fix"))));
        assert!(res.outcomes.iter().any(|o| matches!(o, Outcome::Done { job, .. } if job.path.ends_with("/other"))));
        assert_eq!(fs::read_to_string(root.join(".git/refs/heads/Fix")).unwrap(), "here");
        assert_eq!(fs::read_to_string(root.join(".git/refs/heads/other")).unwrap(), "remote");
    }
}
