//! One device's view of one folder: its log, the frontier, and how remote records
//! fold into the local state (docs/04-sync-model.md).
//!
//! The replica never touches the filesystem. It turns local changes (rows the scanner
//! marked [`LocalState::LocalNewer`]) into records, stores and folds received
//! records, and plans [`Job`]s: what to write where. A driver (the real applier, or
//! the simulation's model filesystem) carries the jobs out and reports back with
//! [`Replica::commit`], which records the new state and publishes resolutions.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use rayon::prelude::*;

use wormdrive_chunk::ChunkRef;
use wormdrive_core::wire::Frontier;
use wormdrive_core::{
    Causal, DeviceId, Envelope, FileKind, FolderId, KeyGrant, MemberEntry, Record, Removal, ShortId, VersionVector,
    conflict_copy_path, now_ns,
};
use wormdrive_crypto::{CryptoError, DeviceKey, FolderKeys, Membership};
use wormdrive_index::{FileRow, Index, LocalState, SyncState};

use crate::Error;

/// Where a record in the pending set came from.
pub type LogKey = (ShortId, u64);

/// What the index says is on disk at a path when a job was planned. The driver
/// checks the disk still matches before writing; if not, the path has an unscanned
/// local edit and the job is [`Outcome::Stale`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Base {
    pub row: Option<FileRow>,
    pub version: VersionVector,
}

impl Base {
    /// Nothing tracked there (never existed, or deleted).
    pub fn is_absent(&self) -> bool {
        self.row.as_ref().is_none_or(|r| r.kind == FileKind::Tombstone || r.local_state == LocalState::Ignored)
    }
}

/// A conflict copy to write alongside a resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Copy {
    /// The loser's content, at the copy path.
    pub record: Record,
    pub base: Base,
}

/// One path to bring up to date.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    pub path: String,
    pub base: Base,
    /// What the path should hold. Its `version` is the path's new version.
    pub target: Record,
    /// The disk doesn't hold `target`'s content yet (otherwise only the version moves).
    pub write: bool,
    /// Resolution: publish `target` (and the copies) as new records of ours.
    pub publish: bool,
    pub copies: Vec<Copy>,
    /// The log entry `target` came from, when applied as-is.
    pub from: Option<LogKey>,
}

/// A path the driver wrote, with its stat afterwards (echo suppression: the scanner
/// will find the stat matches and do nothing).
#[derive(Debug, Clone)]
pub struct Written {
    pub row: FileRow,
    pub chunks: Vec<ChunkRef>,
}

#[derive(Debug)]
pub enum Outcome {
    /// `written` holds the target path (if `job.write`) and each copy written.
    Done { job: Job, written: Vec<Written> },
    /// The disk didn't match `job.base`: scan the path, then plan again.
    Stale { job: Job },
    /// The content couldn't be had right now (no peer has it): plan again later.
    Unavailable { job: Job },
    /// The path is ignored on this device: drop the remote records.
    Ignored { job: Job },
    /// A name differing only in case (or normalization) is in the way on this
    /// filesystem. The records stay pending, and the path is skipped until the
    /// driver sees the other name gone (docs/04, "Case collisions").
    Collision { job: Job },
}

/// Counters for one [`Replica::receive`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Received {
    pub new: usize,
    pub duplicate: usize,
    /// Failed a check: bad signature, didn't decrypt, malformed.
    pub invalid: usize,
    /// From a device that isn't (yet) a trusted member here. Asked for again once
    /// the membership list grows.
    pub unknown: usize,
    /// Log keys of the entries counted as invalid or unknown: the sender's view of
    /// what we hold mustn't advance over them.
    pub rejected: Vec<LogKey>,
    /// Membership entries that were new.
    pub members: usize,
    /// Removals that were new.
    pub removals: usize,
    /// Folder keys granted to this device that were new: `(epoch, key)`. The
    /// replica uses them already; the driver stores them.
    pub new_keys: Vec<(u32, [u8; 32])>,
}

/// What a replica needs to write and read its folder's log.
#[derive(Clone)]
pub struct Crypto {
    pub keys: Arc<FolderKeys>,
    /// This device's identity key: signs our log entries.
    pub signer: DeviceKey,
    /// The folder's membership root (docs/06, "Membership").
    pub root: DeviceId,
}

/// Folder keys a grant gave us: (epoch, key).
pub type NewKeys = Vec<(u32, [u8; 32])>;

pub struct Replica {
    folder: FolderId,
    me: DeviceId,
    keys: Arc<FolderKeys>,
    signer: DeviceKey,
    members: Membership,
    /// Key grants we know (to anyone): stored and passed on.
    grants: Vec<KeyGrant>,
    /// Our replica id: the key of our log and of our counter in version vectors.
    my_short: ShortId,
    frontier: Frontier,
    /// Replica → the device it belongs to.
    devices: HashMap<ShortId, DeviceId>,
    /// Device names (from `Hello`).
    dev_names: HashMap<DeviceId, String>,
    next_batch: u64,
}

const REPLICA_META: &str = "replica_id";

impl Replica {
    /// Open the folder's replica. A new index gets a new random replica id.
    pub fn open(idx: &mut Index, crypto: Crypto, name: &str) -> Result<Replica, Error> {
        let mut b = [0u8; 4];
        wormdrive_core::ids::getrandom_fill(&mut b);
        Replica::open_seeded(idx, crypto, name, ShortId(u32::from_be_bytes(b)))
    }

    /// [`Replica::open`], with the id to use if the index has none yet
    /// (deterministic simulations).
    pub fn open_seeded(idx: &mut Index, crypto: Crypto, name: &str, fresh: ShortId) -> Result<Replica, Error> {
        let folder = crypto.keys.folder();
        let me = crypto.signer.id();
        let rows = idx.devices()?;
        let my_short = match idx.meta(REPLICA_META)?.and_then(|v| <[u8; 4]>::try_from(v).ok()) {
            Some(b) => ShortId(u32::from_be_bytes(b)),
            None => {
                let mut id = fresh;
                while id.0 == 0 || rows.iter().any(|(s, _, _)| *s == id) {
                    id = ShortId(id.0.wrapping_mul(0x9E37_79B9).wrapping_add(1));
                }
                idx.set_meta(REPLICA_META, &id.0.to_be_bytes())?;
                id
            }
        };
        idx.write(|w| {
            w.upsert_device(my_short, &me, Some(name))?;
            w.name_device(&me, name)
        })?;
        let mut devices = HashMap::new();
        let mut dev_names = HashMap::new();
        for (s, d, n) in idx.devices()? {
            devices.insert(s, d);
            if let Some(n) = n {
                dev_names.insert(d, n);
            }
        }
        dev_names.insert(me, name.to_string());
        let mut members = Membership::new(folder, crypto.root);
        members.add(idx.members()?);
        members.add_removals(idx.removals()?);
        // Names from the membership list are the same on every device, so conflict
        // copies get the same names everywhere.
        for m in members.entries() {
            dev_names.insert(m.device, m.name.clone());
        }
        let frontier = idx.frontier()?;
        let grants = idx.grants()?;
        Ok(Replica {
            folder,
            me,
            keys: crypto.keys,
            signer: crypto.signer,
            members,
            grants,
            my_short,
            frontier,
            devices,
            dev_names,
            next_batch: now_ns() as u64,
        })
    }

    pub fn members(&self) -> &Membership {
        &self.members
    }

    pub fn keys(&self) -> &Arc<FolderKeys> {
        &self.keys
    }

    /// Use these keys from now on (a rotation made by `worm device remove`).
    pub fn set_keys(&mut self, keys: Arc<FolderKeys>) {
        self.keys = keys;
    }

    pub fn grants(&self) -> &[KeyGrant] {
        &self.grants
    }

    /// Add removals (received, or written by `worm device remove`). Returns the new
    /// ones; they're stored.
    pub fn add_removals(&mut self, idx: &mut Index, removals: Vec<Removal>) -> Result<Vec<Removal>, Error> {
        let changed = self.members.add_removals(removals);
        if !changed.is_empty() {
            idx.write(|w| changed.iter().try_for_each(|r| w.removal_put(r)))?;
        }
        Ok(changed)
    }

    /// Add key grants. Those from trusted members are kept (and passed on); those
    /// made out to us are opened, and their keys used from now on. Returns the new
    /// grants and the new keys.
    pub fn add_grants(&mut self, idx: &mut Index, grants: Vec<KeyGrant>) -> Result<(Vec<KeyGrant>, NewKeys), Error> {
        let fresh = fresh_grants(&self.members, &self.grants, self.folder, grants);
        let mut keys = Vec::new();
        for g in &fresh {
            if g.to == self.me
                && let Ok(k) = wormdrive_crypto::open_grant(&self.signer, g)
                && !self.keys.has_key(g.epoch, &k)
            {
                self.keys = Arc::new(self.keys.with_key(g.epoch, k));
                keys.push((g.epoch, k));
            }
        }
        if !fresh.is_empty() {
            idx.write(|w| fresh.iter().try_for_each(|g| w.grant_put(g)))?;
            self.grants.extend(fresh.iter().cloned());
        }
        Ok((fresh, keys))
    }

    /// Add membership entries (received, or written by `worm pair`). Returns the
    /// ones that changed the list; they're stored.
    pub fn add_members(&mut self, idx: &mut Index, entries: Vec<MemberEntry>) -> Result<Vec<MemberEntry>, Error> {
        let changed = self.members.add(entries);
        if changed.is_empty() {
            return Ok(changed);
        }
        idx.write(|w| {
            for e in &changed {
                w.member_put(e)?;
                w.name_device(&e.device, &e.name)?;
            }
            Ok(())
        })?;
        for e in &changed {
            self.dev_names.insert(e.device, e.name.clone());
        }
        Ok(changed)
    }

    pub fn folder(&self) -> FolderId {
        self.folder
    }

    pub fn me(&self) -> DeviceId {
        self.me
    }

    pub fn short(&self) -> ShortId {
        self.my_short
    }

    pub fn frontier(&self) -> &Frontier {
        &self.frontier
    }

    /// Learn a device's name (from `Hello`); conflict copies are named after it.
    pub fn set_name(&mut self, idx: &mut Index, id: &DeviceId, name: &str) -> Result<(), Error> {
        if self.dev_names.get(id).map(String::as_str) == Some(name) {
            return Ok(());
        }
        idx.write(|w| w.name_device(id, name))?;
        self.dev_names.insert(*id, name.to_string());
        Ok(())
    }

    /// The name of the device a replica belongs to.
    pub fn name_of(&self, short: ShortId) -> String {
        self.devices.get(&short).and_then(|d| self.dev_names.get(d)).cloned().unwrap_or_else(|| format!("{short}"))
    }

    /// The device a replica belongs to, if known.
    pub fn device_of(&self, short: ShortId) -> Option<DeviceId> {
        self.devices.get(&short).copied()
    }

    /// Publish every locally changed path as a record of ours. `burst` groups them
    /// under one batch id (docs/04, "Batches").
    pub fn author_local(&mut self, idx: &mut Index, burst: bool) -> Result<Vec<Envelope>, Error> {
        self.author_local_except(idx, burst, &|_| false)
    }

    /// [`Replica::author_local`], leaving paths for which `hold` is true unpublished
    /// (the big-directory guard). They stay marked as local changes.
    pub fn author_local_except(
        &mut self,
        idx: &mut Index,
        burst: bool,
        hold: &dyn Fn(&str) -> bool,
    ) -> Result<Vec<Envelope>, Error> {
        let mut rows = idx.local_newer()?;
        rows.retain(|(r, _)| !hold(&r.path));
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        let batch = burst.then(|| {
            self.next_batch += 1;
            self.next_batch
        });
        let now = now_ns();
        let mut records = Vec::with_capacity(rows.len());
        for (row, sync) in rows {
            let chunks = if row.kind == FileKind::File { idx.chunks_of(&row.path)? } else { Vec::new() };
            let mut r = record_of(&row, &sync, chunks, self.my_short);
            r.version = sync.version.clone();
            r.author = self.my_short;
            r.committed_ns = now;
            r.batch = batch;
            if r.kind == FileKind::Tombstone {
                r.mtime_ns = now; // when it was deleted
            }
            records.push(r);
        }
        let tx = idx.tx()?;
        let mut out = Vec::with_capacity(records.len());
        for mut r in records {
            let env = self.append(&tx, &mut r)?;
            let sync = SyncState {
                version: r.version.clone(),
                author: Some(r.author),
                origin: Some((self.my_short, env.seq)),
            };
            tx.w().set_sync_state(&r.path, &sync)?;
            tx.w().set_local_state(&r.path, LocalState::InSync)?;
            out.push(env);
        }
        tx.commit()?;
        Ok(out)
    }

    /// Append one of our own records to our log, stamping its version with our
    /// dot: our counter becomes (at least) the entry's seq.
    fn append(&mut self, tx: &wormdrive_index::Tx<'_>, r: &mut Record) -> Result<Envelope, Error> {
        let seq = self.frontier.get(&self.my_short).copied().unwrap_or(0) + 1;
        r.version.advance(self.my_short, seq);
        let env = self.keys.seal_record(&self.signer, self.my_short, seq, r);
        tx.w().log_insert(self.my_short, seq, &env, r)?;
        tx.w().set_frontier(self.my_short, seq)?;
        self.frontier.insert(self.my_short, seq);
        Ok(env)
    }

    /// Store received log entries and fold their records into the pending set.
    /// Each entry must come from a trusted member, carry its signature, and decrypt
    /// under the folder key (docs/06). Returns the entries that were new to us (to
    /// forward to other peers).
    pub fn receive(&mut self, idx: &mut Index, envs: Vec<Envelope>) -> Result<(Vec<Envelope>, Received), Error> {
        let mut stats = Received::default();
        let mut candidates = Vec::new();
        for env in envs {
            let origin = env.replica;
            // A replica belongs to one device.
            if env.folder != self.folder || env.seq == 0 || self.devices.get(&origin).is_some_and(|d| *d != env.origin)
            {
                stats.invalid += 1;
                stats.rejected.push((origin, env.seq));
                continue;
            }
            if origin == self.my_short || idx.log_has(origin, env.seq)? {
                stats.duplicate += 1;
                continue;
            }
            if !self.members.accepts_entry(&env.origin, origin, env.seq) {
                stats.unknown += 1;
                stats.rejected.push((origin, env.seq));
                continue;
            }
            candidates.push(env);
        }
        // Signature checks and decryption, in parallel for bulk syncs.
        let keys = &self.keys;
        let opened: Vec<Result<Record, CryptoError>> = if candidates.len() > 8 {
            candidates.par_iter().map(|e| keys.open_record(e)).collect()
        } else {
            candidates.iter().map(|e| keys.open_record(e)).collect()
        };
        let mut new = Vec::new();
        let tx = idx.tx()?;
        let mut seen_devices: HashSet<ShortId> = HashSet::new();
        for (env, record) in candidates.into_iter().zip(opened) {
            let origin = env.replica;
            let valid_path =
                |r: &Record| wormdrive_core::RelPath::new(&r.path).is_ok_and(|p| p.as_str() == r.path && !p.is_root());
            let record = match record {
                Ok(r) if valid_path(&r) => r,
                // Sealed with a key we haven't been granted yet: asked for again
                // once it arrives.
                Err(CryptoError::UnknownEpoch(_)) if wormdrive_crypto::FolderKeys::verify_envelope(&env).is_ok() => {
                    stats.unknown += 1;
                    stats.rejected.push((origin, env.seq));
                    continue;
                }
                _ => {
                    stats.invalid += 1;
                    stats.rejected.push((origin, env.seq));
                    continue;
                }
            };
            // The same replica claimed by two devices within one batch.
            if self.devices.get(&origin).is_some_and(|d| *d != env.origin) {
                stats.invalid += 1;
                stats.rejected.push((origin, env.seq));
                continue;
            }
            if !tx.w().log_insert(origin, env.seq, &env, &record)? {
                stats.duplicate += 1;
                continue;
            }
            if seen_devices.insert(origin) && !self.devices.contains_key(&origin) {
                tx.w().upsert_device(origin, &env.origin, self.dev_names.get(&env.origin).map(String::as_str))?;
                self.devices.insert(origin, env.origin);
            }
            // Advance the frontier over any contiguous run this fills.
            let mut f = self.frontier.get(&origin).copied().unwrap_or(0);
            if env.seq == f + 1 {
                f += 1;
                while tx.log_has(origin, f + 1)? {
                    f += 1;
                }
                self.frontier.insert(origin, f);
                tx.w().set_frontier(origin, f)?;
            }
            fold(&tx, &record, (origin, env.seq))?;
            stats.new += 1;
            new.push(env);
        }
        tx.commit()?;
        Ok((new, stats))
    }

    /// Entries a peer holding `theirs` is missing, oldest first per origin.
    pub fn entries_after(&self, idx: &Index, theirs: &Frontier, limit: usize) -> Result<Vec<Envelope>, Error> {
        let mut out = Vec::new();
        for (origin, head) in idx.log_heads()? {
            let have = theirs.get(&origin).copied().unwrap_or(0);
            if head > have && out.len() < limit {
                out.extend(idx.log_after(origin, have, limit - out.len())?);
            }
        }
        Ok(out)
    }

    /// Plan up to `limit` jobs, skipping paths in `busy` (jobs in flight).
    /// Records that turn out to be obsolete are dropped from the pending set, and
    /// concurrent versions with equal content are merged, without any job.
    pub fn plan(&mut self, idx: &mut Index, busy: &HashSet<String>, limit: usize) -> Result<Vec<Job>, Error> {
        let mut jobs = Vec::new();
        let mut drop: Vec<(String, LogKey)> = Vec::new();
        let mut merges: Vec<(String, SyncState)> = Vec::new();
        let mut after: Option<String> = None;
        'pages: loop {
            let paths = idx.pending_paths(after.as_deref(), 512)?;
            let Some(last) = paths.last() else { break };
            after = Some(last.clone());
            for path in paths {
                if busy.contains(&path) {
                    continue;
                }
                match self.plan_path(idx, &path, &mut drop)? {
                    Plan::Nothing | Plan::Wait => {}
                    Plan::Merge(s) => merges.push((path, s)),
                    Plan::Job(j) => {
                        jobs.push(*j);
                        if jobs.len() >= limit {
                            break 'pages;
                        }
                    }
                }
            }
        }
        if !drop.is_empty() || !merges.is_empty() {
            let tx = idx.tx()?;
            for (path, (o, s)) in &drop {
                tx.w().pending_remove(path, *o, *s)?;
            }
            for (path, s) in &merges {
                // Agreed deletions of a path we never had still need a row to
                // hold the version.
                if tx.get_file(path)?.is_none() {
                    tombstone_row(&tx, path, None)?;
                }
                tx.w().set_sync_state(path, s)?;
                remove_dominated(&tx, path, &s.version)?;
            }
            tx.commit()?;
        }
        Ok(jobs)
    }

    fn plan_path(&self, idx: &Index, path: &str, drop: &mut Vec<(String, LogKey)>) -> Result<Plan, Error> {
        let (row, sync) = match idx.get_synced(path)? {
            Some((row, sync)) => (Some(row), sync),
            None => (None, SyncState::default()),
        };
        if idx.is_collision(path)? {
            return Ok(Plan::Wait);
        }
        if let Some(r) = &row {
            match r.local_state {
                // Publish the local change first; it may conflict.
                LocalState::LocalNewer => return Ok(Plan::Wait),
                LocalState::Ignored | LocalState::Conflict => {
                    for k in idx.pending_for(path)? {
                        drop.push((path.to_string(), k));
                    }
                    return Ok(Plan::Nothing);
                }
                LocalState::InSync | LocalState::PendingApply => {}
            }
        }
        let cur_version = sync.version.clone();

        // Pending records not already covered by what we have.
        let mut live: Vec<(LogKey, Record)> = Vec::new();
        for key in idx.pending_for(path)? {
            let rec = idx.log_record(key.0, key.1)?;
            match rec {
                Some(r) if !r.version.le(&cur_version) => live.push((key, r)),
                _ => drop.push((path.to_string(), key)),
            }
        }
        // Keep the maximal ones.
        let mut maximal: Vec<(LogKey, Record)> = Vec::new();
        for (i, (k, r)) in live.iter().enumerate() {
            let dominated = live.iter().enumerate().any(|(j, (_, o))| {
                j != i
                    && match r.version.compare(&o.version) {
                        Causal::Before => true,
                        Causal::Equal => j < i, // same version twice: keep the first
                        _ => false,
                    }
            });
            if dominated {
                drop.push((path.to_string(), *k));
            } else {
                maximal.push((*k, r.clone()));
            }
        }
        if maximal.is_empty() {
            return Ok(Plan::Nothing);
        }

        let base = Base { row: row.clone(), version: cur_version.clone() };
        let cur = match &row {
            Some(r) => {
                let chunks = if r.kind == FileKind::File { idx.chunks_of(path)? } else { Vec::new() };
                record_of(r, &sync, chunks, self.my_short)
            }
            None => absent(path, &sync),
        };
        let cur_in_set = maximal.iter().all(|(_, r)| cur_version.compare(&r.version) == Causal::Concurrent);

        // A deletion (or a file) arriving for a directory that still has children.
        let replaces_dir = cur.kind == FileKind::Dir && !base.is_absent();
        let target_not_dir = |r: &Record| r.kind != FileKind::Dir;

        if maximal.len() == 1 && !cur_in_set {
            // The common case: the remote record supersedes what we have.
            let (key, target) = maximal.pop().expect("one element");
            if replaces_dir && target_not_dir(&target) && idx.has_live_children(path)? {
                if idx.has_pending_children(path)? {
                    return Ok(Plan::Wait); // children first
                }
                // Children were added here concurrently: they win, so the directory stays.
                return Ok(Plan::Job(Box::new(self.keep_dir(path, base, &cur, &target, idx)?)));
            }
            let write = !cur.same_content(&target) || base.is_absent() != (target.kind == FileKind::Tombstone);
            return Ok(Plan::Job(Box::new(Job {
                path: path.to_string(),
                base,
                write,
                publish: false,
                copies: Vec::new(),
                from: Some(key),
                target,
            })));
        }

        // Several concurrent versions (possibly including ours).
        let mut set: Vec<Record> = maximal.iter().map(|(_, r)| r.clone()).collect();
        if cur_in_set {
            set.push(cur.clone());
        }
        let mut merged = VersionVector::new();
        for r in &set {
            merged.merge(&r.version);
        }
        let winner = set.iter().max_by(|a, b| a.conflict_order(b)).expect("non-empty").clone();

        // Whether or not the versions agree (e.g. two concurrent deletions), a
        // directory that still has children here can't simply be replaced.
        if replaces_dir && target_not_dir(&winner) && idx.has_live_children(path)? {
            if idx.has_pending_children(path)? {
                return Ok(Plan::Wait);
            }
            return Ok(Plan::Job(Box::new(self.keep_dir(path, base, &cur, &winner, idx)?)));
        }

        if set.iter().all(|r| r.same_content(&winner)) {
            // Not a conflict: everyone agrees on the content.
            if cur.same_content(&winner) && !(base.is_absent() && winner.kind != FileKind::Tombstone) {
                let s = SyncState { version: merged, author: Some(winner.author), origin: sync.origin };
                return Ok(Plan::Merge(s));
            }
            let mut target = winner;
            target.version = merged;
            return Ok(Plan::Job(Box::new(Job {
                path: path.to_string(),
                base,
                write: true,
                publish: false,
                copies: Vec::new(),
                from: None,
                target,
            })));
        }

        // A real conflict: the winner keeps the path, each distinct losing content
        // goes to a conflict copy. Deletions lose and leave nothing to copy.
        let mut copies: Vec<Copy> = Vec::new();
        let mut seen: Vec<&Record> = Vec::new();
        for r in &set {
            if r.same_content(&winner) || r.kind == FileKind::Tombstone || r.kind == FileKind::Dir {
                continue;
            }
            if seen.iter().any(|s| s.same_content(r)) {
                continue;
            }
            seen.push(r);
            if let Some(c) = self.copy_for(idx, path, r)? {
                copies.push(c);
            }
        }
        let write = !cur.same_content(&winner) || base.is_absent();
        let mut target = winner;
        target.version = merged;
        Ok(Plan::Job(Box::new(Job { path: path.to_string(), base, target, write, publish: true, copies, from: None })))
    }

    /// The conflict copy for `loser`, unless an identical one is already there.
    fn copy_for(&self, idx: &Index, path: &str, loser: &Record) -> Result<Option<Copy>, Error> {
        let copy_path = conflict_copy_path(path, &self.name_of(loser.author), loser);
        let (row, sync) = match idx.get_synced(&copy_path)? {
            Some((row, sync)) => (Some(row), sync),
            None => (None, SyncState::default()),
        };
        if let Some(r) = &row {
            let chunks = if r.kind == FileKind::File { idx.chunks_of(&copy_path)? } else { Vec::new() };
            let existing = record_of(r, &sync, chunks, self.my_short);
            if r.local_state != LocalState::Ignored
                && existing.same_content(loser)
                && existing.kind != FileKind::Tombstone
            {
                return Ok(None);
            }
        }
        let mut record = loser.clone();
        record.path = copy_path;
        record.version = sync.version.clone();
        Ok(Some(Copy { record, base: Base { row, version: sync.version } }))
    }

    /// Keep a directory whose children were edited here while it was deleted or
    /// replaced elsewhere. A replacing file or symlink becomes a conflict copy.
    fn keep_dir(&self, path: &str, base: Base, cur: &Record, other: &Record, idx: &Index) -> Result<Job, Error> {
        let mut target = cur.clone();
        target.version = base.version.merged(&other.version);
        let mut copies = Vec::new();
        if other.kind != FileKind::Tombstone
            && let Some(c) = self.copy_for(idx, path, other)?
        {
            copies.push(c);
        }
        Ok(Job { path: path.to_string(), base, target, write: false, publish: true, copies, from: None })
    }

    /// Record what the driver did. Returns the records this published (resolutions
    /// and conflict copies), to push to peers.
    pub fn commit(&mut self, idx: &mut Index, outcomes: Vec<Outcome>) -> Result<Vec<Envelope>, Error> {
        let mut out = Vec::new();
        let tx = idx.tx()?;
        for o in outcomes {
            match o {
                Outcome::Done { job, written } => {
                    let by_path: BTreeMap<&str, &Written> = written.iter().map(|w| (w.row.path.as_str(), w)).collect();
                    // The path itself.
                    if let Some(w) = by_path.get(job.path.as_str()) {
                        write_row(&tx, w)?;
                    } else if job.write && job.target.kind == FileKind::Tombstone {
                        tombstone_row(&tx, &job.path, job.base.row.as_ref())?;
                    }
                    if job.publish {
                        let mut r = job.target.clone();
                        r.committed_ns = now_ns();
                        r.batch = None;
                        let env = self.append(&tx, &mut r)?;
                        ensure_row(&tx, &job.path, &r)?;
                        let s = SyncState {
                            version: r.version.clone(),
                            author: Some(r.author),
                            origin: Some((self.my_short, env.seq)),
                        };
                        tx.w().set_sync_state(&job.path, &s)?;
                        remove_dominated(&tx, &job.path, &r.version)?;
                        out.push(env);
                    } else {
                        ensure_row(&tx, &job.path, &job.target)?;
                        let s = SyncState {
                            version: job.target.version.clone(),
                            author: Some(job.target.author),
                            origin: job.from,
                        };
                        tx.w().set_sync_state(&job.path, &s)?;
                        remove_dominated(&tx, &job.path, &job.target.version)?;
                    }
                    for c in &job.copies {
                        let Some(w) = by_path.get(c.record.path.as_str()) else { continue };
                        write_row(&tx, w)?;
                        let mut r = c.record.clone();
                        r.version = c.base.version.clone();
                        r.committed_ns = now_ns();
                        r.batch = None;
                        let env = self.append(&tx, &mut r)?;
                        let s = SyncState {
                            version: r.version.clone(),
                            author: Some(r.author),
                            origin: Some((self.my_short, env.seq)),
                        };
                        tx.w().set_sync_state(&r.path, &s)?;
                        out.push(env);
                    }
                    // Parent directories the driver had to create, and anything else
                    // it wrote, are published as local changes.
                    for w in &written {
                        let p = w.row.path.as_str();
                        if p != job.path && !job.copies.iter().any(|c| c.record.path == p) {
                            write_row(&tx, w)?;
                        }
                    }
                }
                Outcome::Ignored { job } => {
                    for k in tx.pending_for(&job.path)? {
                        tx.w().pending_remove(&job.path, k.0, k.1)?;
                    }
                }
                Outcome::Collision { job } => {
                    tx.w().collision_add(&job.path, now_ns())?;
                }
                Outcome::Stale { .. } | Outcome::Unavailable { .. } => {}
            }
        }
        tx.commit()?;
        Ok(out)
    }

    /// A fresh batch id for a set of jobs applied together.
    pub fn now_batch(&mut self) -> u64 {
        self.next_batch += 1;
        self.next_batch
    }
}

enum Plan {
    Nothing,
    /// Not yet: something else must happen first.
    Wait,
    /// Concurrent versions with equal content: just adopt the merged version.
    Merge(SyncState),
    Job(Box<Job>),
}

/// Add a received record to the pending set, unless something we have or already
/// expect supersedes it; drop pending records it supersedes.
fn fold(tx: &wormdrive_index::Tx<'_>, r: &Record, key: LogKey) -> Result<(), Error> {
    let cur = tx.get_synced(&r.path)?.map(|(_, s)| s.version).unwrap_or_default();
    if r.version.le(&cur) {
        return Ok(());
    }
    for k in tx.pending_for(&r.path)? {
        let Some(p) = tx.log_record(k.0, k.1)? else {
            tx.w().pending_remove(&r.path, k.0, k.1)?;
            continue;
        };
        match r.version.compare(&p.version) {
            Causal::Before | Causal::Equal => return Ok(()),
            Causal::After => tx.w().pending_remove(&r.path, k.0, k.1)?,
            Causal::Concurrent => {}
        }
    }
    tx.w().pending_add(&r.path, key.0, key.1)?;
    Ok(())
}

/// Drop pending records for `path` that `version` covers.
fn remove_dominated(tx: &wormdrive_index::Tx<'_>, path: &str, version: &VersionVector) -> Result<(), Error> {
    for k in tx.pending_for(path)? {
        let covered = tx.log_record(k.0, k.1)?.is_none_or(|p| p.version.le(version));
        if covered {
            tx.w().pending_remove(path, k.0, k.1)?;
        }
    }
    Ok(())
}

fn write_row(tx: &wormdrive_index::Tx<'_>, w: &Written) -> Result<(), Error> {
    tx.w().upsert_file(&w.row)?;
    if w.row.kind == FileKind::File {
        tx.w().set_chunks(&w.row.path, &w.chunks)?;
    } else {
        tx.w().delete_chunks(&w.row.path)?;
    }
    Ok(())
}

fn tombstone_row(tx: &wormdrive_index::Tx<'_>, path: &str, prev: Option<&FileRow>) -> Result<(), Error> {
    let row = FileRow {
        path: path.to_string(),
        disk_name: None,
        kind: FileKind::Tombstone,
        size: 0,
        mtime_ns: prev.map(|p| p.mtime_ns).unwrap_or(0),
        ctime_ns: 0,
        inode: 0,
        mode: 0,
        content_hash: None,
        symlink_target: None,
        local_state: LocalState::InSync,
        racy: false,
    };
    tx.w().upsert_file(&row)?;
    tx.w().delete_chunks(path)?;
    Ok(())
}

/// Make sure a row exists for a path whose version we're about to set (a version-only
/// update can reach a path we never had, e.g. an agreed deletion).
fn ensure_row(tx: &wormdrive_index::Tx<'_>, path: &str, r: &Record) -> Result<(), Error> {
    match tx.get_file(path)? {
        Some(row) if row.local_state == LocalState::InSync => Ok(()),
        Some(mut row) => {
            row.local_state = LocalState::InSync;
            tx.w().upsert_file(&row)?;
            Ok(())
        }
        None if r.kind == FileKind::Tombstone => tombstone_row(tx, path, None),
        None => Ok(()),
    }
}

pub(crate) fn exec_bit(mode: u32) -> bool {
    mode & 0o111 != 0
}

/// The record describing an index row's current content.
pub fn record_of(row: &FileRow, sync: &SyncState, chunks: Vec<ChunkRef>, me: ShortId) -> Record {
    let ignored = row.local_state == LocalState::Ignored;
    let kind = if ignored { FileKind::Tombstone } else { row.kind };
    let file = kind == FileKind::File;
    Record {
        path: row.path.clone(),
        version: sync.version.clone(),
        kind,
        exec: kind != FileKind::Tombstone && exec_bit(row.mode),
        mtime_ns: row.mtime_ns,
        size: if file { row.size } else { 0 },
        content_hash: if file { row.content_hash } else { None },
        chunks: if file { chunks.iter().map(|c| (c.id, c.len)).collect() } else { Vec::new() },
        symlink_target: if kind == FileKind::Symlink { row.symlink_target.clone() } else { None },
        author: sync.author.unwrap_or(me),
        committed_ns: 0,
        batch: None,
    }
}

fn absent(path: &str, sync: &SyncState) -> Record {
    Record {
        path: path.to_string(),
        version: sync.version.clone(),
        kind: FileKind::Tombstone,
        exec: false,
        mtime_ns: 0,
        size: 0,
        content_hash: None,
        chunks: Vec::new(),
        symlink_target: None,
        author: ShortId(0),
        committed_ns: 0,
        batch: None,
    }
}

/// Grants not yet in `known`, for this folder, correctly signed by a trusted member.
pub(crate) fn fresh_grants(
    members: &Membership,
    known: &[KeyGrant],
    folder: FolderId,
    grants: Vec<KeyGrant>,
) -> Vec<KeyGrant> {
    let mut fresh: Vec<KeyGrant> = Vec::new();
    for g in grants {
        if g.folder != folder
            || known.iter().chain(fresh.iter()).any(|k| k.signature == g.signature)
            || !members.is_trusted(&g.by)
            || !members.role(&g.to).is_some_and(|r| r == wormdrive_core::wire::Role::Trusted)
            || !wormdrive_crypto::verify_grant(&g)
        {
            continue;
        }
        fresh.push(g);
    }
    fresh
}
