//! One device's view of one folder: its log, the frontier, and how remote records
//! fold into the local state (docs/internals/sync-model.md).
//!
//! The replica never touches the filesystem. It turns local changes (rows the scanner
//! marked [`LocalState::LocalNewer`]) into records, stores and folds received
//! records, and plans [`Job`]s: what to write where. A driver (the real applier, or
//! the simulation's model filesystem) carries the jobs out and reports back with
//! [`Replica::commit`], which records the new state and publishes resolutions.

use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::{Deref, DerefMut};
use std::sync::Arc;

use wormdrive_chunk::ChunkRef;
use wormdrive_core::wire::Frontier;
use wormdrive_core::{
    Causal, DeviceId, Envelope, FileKind, KeyGrant, Record, RelPath, RootId, ShortId, VersionVector,
    conflict_copy_path, now_ns,
};
use wormdrive_crypto::{CryptoError, DeviceKey, FolderKeys, Made};
use wormdrive_index::{FileRow, Index, LocalState, REPLICA_META, SyncState, Tx};

use crate::Error;
use crate::log::{LogKey, Received, Refused, SyncLog};
use crate::session::Log;

mod compact;
mod git;

pub use git::{GitHere, GitPlan};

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
    /// Inside `.git`: losing versions whose content is merged rather than copied
    /// (a `packed-refs` or reflog), or a deletion of a ref that lost to an edit
    /// (its value may live on in `packed-refs`). See docs/internals/git.md, "Conflicts".
    pub losers: Vec<Record>,
    /// Inside `.git`: an object brought back for a batch that may need it. Best
    /// effort: if its content can't be had, the rest applies without it.
    pub optional: bool,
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
    /// The path is ignored on this device: its records wait until the rules change
    /// (`Writer::pending_reconsider`).
    Ignored { job: Job },
    /// A name differing only in case (or normalization) is in the way on this
    /// filesystem. The records stay pending, and the path is skipped until the
    /// driver sees the other name gone (docs/internals/sync-model.md, "Case collisions").
    Collision { job: Job },
}

/// What a replica needs to write and read its folder's log.
#[derive(Clone)]
pub struct Crypto {
    pub keys: Arc<FolderKeys>,
    /// This device's identity key: signs our log entries.
    pub signer: DeviceKey,
    /// The folder's membership root (docs/internals/security.md, "Membership").
    pub root: RootId,
}

/// Records we just published, and their (sealed) log entries.
#[derive(Debug, Default)]
pub struct Published {
    pub envs: Vec<Envelope>,
    pub records: Vec<Record>,
}

/// Folder keys a grant gave us: (epoch, key).
pub type NewKeys = Vec<u32>;

pub struct Replica {
    log: SyncLog,
    keys: Arc<FolderKeys>,
    signer: DeviceKey,
    /// Our replica id: the key of our log and of our counter in version vectors.
    my_short: ShortId,
    next_batch: u64,
    /// Is the key we write with out of reach of every removed device?
    shut_out: bool,
    /// We may hold changes of a removed device that the others refuse
    /// ([`Replica::take_over`]).
    take_over_due: bool,
    /// How often this device settled what's checked out in a repository, by path, and when
    /// it last did ([`Replica::goes_in_circles`]).
    settled: HashMap<String, (u32, i64)>,
    /// Logs of ours of which a peer has other entries than we do. Up to here they're the same.
    doubt: Frontier,
    /// Logs of ours that split there: some devices have one version of what follows, some the
    /// other ([`Replica::start_over`]).
    split: Frontier,
    /// A log of ours is to be compared again.
    later: bool,
    /// Directories that belong to someone else: other folders in this one.
    others: Vec<RelPath>,
    /// Whether a file can be run isn't kept by the folder's filesystem (exFAT).
    no_exec: bool,
    /// Where the next replica id comes from, in simulations.
    seed: Option<ShortId>,
}

impl Deref for Replica {
    type Target = SyncLog;
    fn deref(&self) -> &SyncLog {
        &self.log
    }
}

impl DerefMut for Replica {
    fn deref_mut(&mut self) -> &mut SyncLog {
        &mut self.log
    }
}

impl Log for Replica {
    /// Each entry must come from a trusted member, carry its signature, and decrypt
    /// under the folder key (docs/internals/security.md); then its record joins the pending set.
    fn receive(&mut self, idx: &mut Index, envs: Vec<Envelope>) -> Result<(Vec<Envelope>, Received), Error> {
        let total = envs.len();
        let before = self.my_short;
        let again = self.check_own(idx, &envs)?;
        let envs: Vec<Envelope> = envs.into_iter().filter(|e| e.replica != self.my_short).collect();
        let ours = total - envs.len();
        let keys = &self.keys;
        let open = |env: &Envelope| match keys.open_record(env) {
            // Superseded: what replaced it is in the log too.
            _ if env.dropped.is_some() => FolderKeys::verify_envelope(env).map(|_| None).map_err(|_| Refused::Invalid),
            Ok(r) if RelPath::new(&r.path).is_ok_and(|p| p.as_str() == r.path && !p.is_root()) => Ok(Some(r)),
            // Sealed with a key we haven't been granted yet.
            Err(CryptoError::UnknownEpoch(_)) => Err(Refused::Unknown),
            // Its epoch may have another one. (The signature was fine.)
            Err(CryptoError::Decrypt) if env.epoch > 0 => Err(Refused::Unknown),
            _ => Err(Refused::Invalid),
        };
        let (new, mut stats) = self.log.receive_with(idx, envs, open, |tx, env, r| {
            let Some(r) = r else { return Ok(tx.w().log_insert_sealed(env.replica, env.seq, env)?) };
            let new = tx.w().log_insert(env.replica, env.seq, env, &r)?;
            if new {
                fold(tx, &r, (env.replica, env.seq))?;
            }
            Ok(new)
        })?;
        stats.duplicate += ours;
        (stats.again, stats.new_log) = (again, self.my_short != before);
        stats.later = std::mem::take(&mut self.later);
        Ok((new, stats))
    }

    /// Those made out to us are opened, and their keys used from now on.
    fn add_grants(&mut self, idx: &mut Index, grants: Vec<KeyGrant>) -> Result<(Vec<KeyGrant>, NewKeys), Error> {
        let fresh = self.log.fresh_grants(grants);
        self.log.keep_grants(idx, &fresh)?;
        let keys = self.open_grants();
        Ok((fresh, keys))
    }

    fn members_changed(&mut self) {
        self.choose_key();
        self.take_over_due = true;
    }

    fn own_log(&self) -> Option<ShortId> {
        Some(self.my_short)
    }

    fn doubt(&mut self, log: ShortId, agreed: u64) {
        self.doubt.insert(log, agreed);
    }
}

/// `id`, or another one if that's taken.
fn free_id(idx: &Index, mut id: ShortId) -> Result<ShortId, Error> {
    let rows = idx.devices()?;
    while id.0 == 0 || rows.iter().any(|(s, _, _)| *s == id) {
        id = ShortId(id.0.wrapping_mul(0x9E37_79B9).wrapping_add(1));
    }
    Ok(id)
}

fn random_id() -> ShortId {
    let mut b = [0u8; 4];
    wormdrive_core::ids::getrandom_fill(&mut b);
    ShortId(u32::from_be_bytes(b))
}

impl Replica {
    /// Open the folder's replica. A new index gets a new random replica id.
    pub fn open(idx: &mut Index, crypto: Crypto, name: &str) -> Result<Replica, Error> {
        let mut r = Replica::open_seeded(idx, crypto, name, random_id())?;
        r.seed = None;
        Ok(r)
    }

    /// [`Replica::open`], with the id to use if the index has none yet
    /// (deterministic simulations).
    pub fn open_seeded(idx: &mut Index, crypto: Crypto, name: &str, fresh: ShortId) -> Result<Replica, Error> {
        let me = crypto.signer.id();
        let my_short = match idx.meta(REPLICA_META)?.and_then(|v| <[u8; 4]>::try_from(v).ok()) {
            Some(b) => ShortId(u32::from_be_bytes(b)),
            None => {
                let id = free_id(idx, fresh)?;
                idx.set_meta(REPLICA_META, &id.0.to_be_bytes())?;
                id
            }
        };
        idx.write(|w| {
            w.upsert_device(my_short, &me, Some(name))?;
            w.name_device(&me, name)
        })?;
        let log = SyncLog::open(idx, crypto.keys.folder(), crypto.root, me)?;
        let mut r = Replica {
            log,
            keys: crypto.keys,
            signer: crypto.signer,
            my_short,
            next_batch: now_ns() as u64,
            shut_out: false,
            take_over_due: true,
            settled: HashMap::new(),
            doubt: Frontier::new(),
            split: idx.split_logs()?,
            later: false,
            others: Vec::new(),
            no_exec: false,
            seed: Some(fresh),
        };
        // A key granted to us may not have reached the keystore (a crash, a full disk).
        r.open_grants();
        Ok(r)
    }

    /// Entries of our own logs came from a peer that has others than we do ([`Log::doubt`]).
    /// One that we don't have, or have differently, proves that this index was rolled back.
    /// Returns whether one did.
    fn check_own(&mut self, idx: &mut Index, envs: &[Envelope]) -> Result<bool, Error> {
        let mut proven = false;
        let me = self.log.me();
        // Only within this message: what another peer has says nothing about this one.
        let mut agreed = self.doubt.clone();
        let m = self.log.members();
        let known = |d: &DeviceId| m.is_trusted(d) || m.removed(d).is_some();
        let theirs = envs.iter().filter(|e| e.origin != me && self.log.device_of(e.replica) == Some(me));
        let claimed: BTreeSet<ShortId> =
            theirs.filter(|e| known(&e.origin) && FolderKeys::verify_envelope(e).is_ok()).map(|e| e.replica).collect();
        for log in claimed {
            proven |= self.leave_log(idx, log)?;
        }
        for e in envs.iter().filter(|e| e.origin == me) {
            let Some(same) = agreed.get_mut(&e.replica).filter(|s| e.seq > **s) else { continue };
            if idx.log_get(e.replica, e.seq)?.is_some_and(|o| o.signature == e.signature) {
                if e.seq == *same + 1 {
                    *same = e.seq;
                }
            } else if FolderKeys::verify_envelope(e).is_ok() {
                let same = *same;
                agreed.remove(&e.replica);
                // What we got of it from another peer comes first: cutting the log drops that.
                if e.replica != self.my_short && idx.pending_after(e.replica, same)? {
                    self.later = true;
                    continue;
                }
                self.start_over(idx, e.replica, same)?;
                proven = true;
            }
        }
        Ok(proven)
    }

    /// Another device has entries in a log of ours (one that was removed, to keep ours from
    /// arriving, or by chance), and where those came first, ours are refused. What we wrote
    /// there is published again in another log. Returns whether there was anything.
    fn leave_log(&mut self, idx: &mut Index, log: ShortId) -> Result<bool, Error> {
        self.doubt.remove(&log);
        let mut again = Vec::new();
        for path in idx.from_log_after(log, 0)? {
            if let Some((_, mut s)) = idx.get_synced(&path)? {
                s.origin = None;
                again.push((path, s));
            }
        }
        let new = if log == self.my_short { Some(self.new_id(idx)?) } else { None };
        if again.is_empty() && new.is_none() {
            return Ok(false);
        }
        let (me, name) = (self.log.me(), self.log.name_of(log));
        let tx = idx.durable_tx()?;
        for (path, s) in &again {
            tx.w().set_sync_state(path, s)?;
            tx.w().set_local_state(path, LocalState::LocalNewer)?;
        }
        if let Some(new) = new {
            tx.w().upsert_device(new, &me, Some(&name))?;
            tx.w().set_replica(new)?;
        }
        tx.commit()?;
        self.use_log(new);
        Ok(true)
    }

    /// An id for a new log.
    fn new_id(&self, idx: &Index) -> Result<ShortId, Error> {
        free_id(idx, self.seed.map_or_else(random_id, |s| ShortId(s.0.wrapping_mul(0x9E37_79B9).wrapping_add(1))))
    }

    /// Write to this one from now on.
    fn use_log(&mut self, new: Option<ShortId>) {
        if let Some(new) = new {
            self.log.add_device(new, self.log.me());
            self.my_short = new;
            self.seed = self.seed.map(|_| new);
        }
    }

    /// These directories aren't ours, and stay: what they're in isn't deleted.
    pub fn keep_others(&mut self, dirs: Vec<RelPath>) {
        self.others = dirs;
    }

    /// The folder's filesystem says the same of every file: whether it can be run is as it
    /// was in the version before.
    pub fn no_exec(&mut self) {
        self.no_exec = true;
    }

    /// The record describing an index row's current content.
    fn record_of(&self, idx: &Index, row: &FileRow, sync: &SyncState, chunks: Vec<ChunkRef>) -> Result<Record, Error> {
        let mut r = record_of(row, sync, chunks, self.my_short);
        let synced = row.local_state == LocalState::InSync;
        if r.kind != FileKind::Tombstone && (synced || self.no_exec) {
            let before = match sync.origin {
                Some((o, seq)) => idx.log_record(o, seq)?.filter(|b| b.path == r.path),
                None => None,
            };
            if self.no_exec && r.kind == FileKind::File {
                r.exec = before.as_ref().is_some_and(|b| b.exec);
            }
            // As it was published: every device has to compare the same. (A `touch` isn't.)
            if let Some(b) = before.filter(|_| synced) {
                r.mtime_ns = b.mtime_ns;
            }
        }
        Ok(r)
    }

    /// Is there anything in directory `path` that a deletion of it mustn't take?
    fn has_children(&self, idx: &Index, path: &str) -> Result<bool, Error> {
        let holds = |o: &RelPath| o.as_str().strip_prefix(path).is_some_and(|r| r.starts_with('/'));
        Ok(self.others.iter().any(holds) || idx.has_live_children(path)?)
    }

    /// Is this an entry that some devices can't get any more?
    fn is_orphan(&self, k: LogKey) -> bool {
        !self.log.accepts(k) || self.split.get(&k.0).is_some_and(|after| k.1 > *after)
    }

    /// A log of ours has entries after `agreed` that this index doesn't know of, and we may
    /// have used their numbers again. It ends there; if it's the one we're writing, we go on
    /// with a new one. What we wrote past that is published again, because the peer has other
    /// entries in its place. And so is what we get of those, because others have ours
    /// ([`Replica::take_over`]).
    fn start_over(&mut self, idx: &mut Index, log: ShortId, agreed: u64) -> Result<(), Error> {
        let new = if log == self.my_short { Some(self.new_id(idx)?) } else { None };
        let mut again = Vec::new();
        for path in idx.from_log_after(log, agreed)? {
            if let Some((_, mut s)) = idx.get_synced(&path)? {
                // It isn't known to include the entries we lost.
                s.version.limit(log, agreed);
                s.origin = None;
                again.push((path, s));
            }
        }
        let mut frontier = self.frontier().clone();
        frontier.insert(log, agreed);
        let mut split = self.split.clone();
        split.entry(log).and_modify(|s| *s = agreed.min(*s)).or_insert(agreed);
        let (me, name) = (self.log.me(), self.log.name_of(log));
        let tx = idx.durable_tx()?;
        for (path, s) in &again {
            tx.w().set_sync_state(path, s)?;
            tx.w().set_local_state(path, LocalState::LocalNewer)?;
        }
        tx.w().log_cut(log, agreed)?;
        tx.w().set_frontier(log, agreed)?;
        tx.w().set_split_logs(&split)?;
        if let Some(new) = new {
            tx.w().upsert_device(new, &me, Some(&name))?;
            tx.w().set_replica(new)?;
        }
        tx.commit()?;
        self.log.set_frontier(frontier);
        self.doubt.remove(&log);
        self.split = split;
        self.use_log(new);
        Ok(())
    }

    /// Use every key granted to us that we don't have yet. Returns their epochs.
    fn open_grants(&mut self) -> NewKeys {
        let mut new = Vec::new();
        for g in self.log.grants().iter().filter(|g| g.to == self.log.me() && g.epoch > 0) {
            if !self.keys.has(g.epoch, &g.key)
                && let Some(by) = self.log.members().get(&g.by)
                && let Ok(k) = wormdrive_crypto::open_grant(&self.signer, g, &by.keys)
            {
                self.keys = Arc::new(self.keys.with_key(g.epoch, k));
                new.push(g.epoch);
            }
        }
        self.choose_key();
        new
    }

    /// Write with the newest key that no removed device has. If there's none, with the newest
    /// one that we can hand on, so that the others can read it.
    fn choose_key(&mut self) {
        let mut keys = FolderKeys::clone(&self.keys);
        let m = self.log.members();
        self.shut_out = keys.write_with(|k| {
            let made = self.log.key_made(k);
            self.can_hand_on(&made) && m.shuts_out(&made)
        });
        if !self.shut_out {
            keys.write_with(|k| self.can_hand_on(&self.log.key_made(k)));
        }
        if keys.writer() != self.keys.writer() {
            self.keys = Arc::new(keys);
        }
    }

    /// Do we know everyone a key was made to shut out as removed? If not (our index was lost,
    /// or the key came first), one may still look like a member to us.
    fn can_hand_on(&self, made: &Made) -> bool {
        made.without.iter().all(|d| self.log.members().removed(d).is_some())
    }

    /// Does a removed device have every key we do? Two devices that each removed another
    /// at the same time gave their new keys to the one the other removed. Then someone
    /// has to make a new one ([`Replica::new_key`]).
    pub fn needs_new_key(&self) -> bool {
        !self.shut_out && self.log.members().is_trusted(&self.log.me())
    }

    /// A new key, for the members there are now: grants to add.
    pub fn new_key(&self) -> Result<Vec<KeyGrant>, CryptoError> {
        let epoch = self.keys.next_epoch();
        Ok(wormdrive_crypto::new_key(&self.signer, self.log.members(), epoch, now_ns())?.1)
    }

    /// Keys made in a rotation that a trusted member doesn't have, as far as we know:
    /// `(epoch, fingerprint)` and the member.
    pub fn missing_grants(&self) -> Vec<((u32, [u8; 32]), DeviceId)> {
        let (me, m) = (self.log.me(), self.log.members());
        let mut out = Vec::new();
        for (epoch, k) in self.keys.export().into_iter().filter(|(e, _)| *e > 0) {
            let key = k.fingerprint();
            if !self.can_hand_on(&self.log.key_made(&k)) {
                continue;
            }
            let have: HashSet<DeviceId> =
                self.log.valid_grants().filter(|g| g.key == key).flat_map(|g| [g.to, g.by]).collect();
            let trusted = m.entries().filter(|m| m.role == wormdrive_core::wire::Role::Trusted).map(|m| m.device);
            out.extend(trusted.filter(|d| *d != me && !have.contains(d)).map(|d| ((epoch, key), d)));
        }
        out
    }

    /// Our grant of a key to a member.
    pub fn grant(&self, ((epoch, key), to): &((u32, [u8; 32]), DeviceId)) -> Result<KeyGrant, CryptoError> {
        let to = self.log.members().get(to).ok_or(CryptoError::Malformed)?.identity();
        let all = self.keys.export();
        let k = all.into_iter().find(|(e, k)| e == epoch && k.fingerprint() == *key).ok_or(CryptoError::NoKey)?;
        let mut k = k.1;
        k.made = self.log.key_made(&k);
        wormdrive_crypto::grant_key(&self.signer, self.log.members().list(), *epoch, &k, &to, now_ns())
    }

    pub fn keys(&self) -> &Arc<FolderKeys> {
        &self.keys
    }

    /// Use these keys from now on.
    #[cfg(test)]
    pub fn set_keys(&mut self, keys: Arc<FolderKeys>) {
        self.keys = keys;
        self.choose_key();
    }

    pub fn short(&self) -> ShortId {
        self.my_short
    }

    /// Publish every locally changed path as a record of ours. `burst` groups them
    /// under one batch id (docs/internals/sync-model.md, "Batches").
    pub fn author_local(&mut self, idx: &mut Index, burst: bool) -> Result<Vec<Envelope>, Error> {
        Ok(self.author_local_except(idx, burst, &[])?.envs)
    }

    /// [`Replica::author_local`], leaving paths for which `hold` is true unpublished
    /// (the big-directory guard). They stay marked as local changes.
    pub fn author_local_except(&mut self, idx: &mut Index, burst: bool, held: &[String]) -> Result<Published, Error> {
        self.take_over(idx)?;
        let mut rows = idx.local_newer(held)?;
        // `.git` changes are published by [`Replica::author_git`], once the
        // repository is quiet.
        rows.retain(|(r, _)| !wormdrive_git::is_git_path(&r.path));
        let batch = burst.then(|| self.now_batch());
        self.author_rows(idx, rows, batch, None)
    }

    /// Of a removed device's log, only what its remover held is accepted from now on. If we
    /// had more, no one else can get it any more: those changes become ours, to publish
    /// again. Otherwise the devices would stay different.
    /// The same goes for what we lost of our own logs ([`Replica::start_over`]).
    fn take_over(&mut self, idx: &mut Index) -> Result<(), Error> {
        if !self.take_over_due {
            return Ok(());
        }
        let mut paths = Vec::new();
        for (replica, device, _) in idx.devices()? {
            let removed = replica != self.my_short && !self.log.members().is_trusted(&device);
            if removed || self.split.contains_key(&replica) {
                let from = idx.synced_from(replica)?;
                paths.extend(from.into_iter().filter(|(_, seq)| self.is_orphan((replica, *seq))).map(|(p, _)| p));
            }
        }
        if !paths.is_empty() {
            idx.write(|w| paths.iter().try_for_each(|p| w.set_local_state(p, LocalState::LocalNewer)))?;
        }
        self.take_over_due = false;
        Ok(())
    }

    /// Publish the local changes inside one repository's `.git` directory (a folder
    /// path, e.g. `src/app/.git`) as one batch, in the order a receiver applies them
    /// (docs/internals/git.md, "Publishing changes"): objects before the refs that point at them,
    /// `index` last, deletions after everything. The last record carries our
    /// frontier: the receiver applies the batch only once it holds all of that too.
    pub fn author_git(&mut self, idx: &mut Index, git_dir: &str) -> Result<Published, Error> {
        let mut rows = idx.local_newer_under(git_dir)?;
        rows.sort_by(|(a, _), (b, _)| {
            let rank = |r: &FileRow| {
                let inner = wormdrive_git::split(&r.path).map(|(_, i)| i).unwrap_or(&r.path);
                wormdrive_git::apply_rank(inner, r.kind)
            };
            rank(a).cmp(&rank(b)).then(a.path.cmp(&b.path))
        });
        let batch = Some(self.now_batch());
        let deps = self.applied(idx, git_dir, |_| false)?;
        self.changed_here(git_dir, &rows);
        self.author_rows(idx, rows, batch, Some(deps))
    }

    /// Our frontier, without what's still to be applied to this repository: what's here now
    /// was made without it. `done`: paths being applied now.
    fn applied(&self, idx: &Index, git_dir: &str, done: impl Fn(&str) -> bool) -> Result<Frontier, Error> {
        let mut f = self.frontier().clone();
        let mut waiting = idx.first_pending_under(git_dir)?;
        if waiting.is_empty() {
            return Ok(f);
        }
        waiting.clear();
        for path in idx.pending_under(git_dir)? {
            if !done(&path) && !idx.is_collision(&path)? {
                waiting.extend(idx.pending_for(&path)?);
            }
        }
        for (origin, seq) in waiting.into_iter().filter(|(o, _)| *o != self.my_short) {
            let e = f.entry(origin).or_default();
            *e = (*e).min(seq.saturating_sub(1));
        }
        Ok(f)
    }

    fn author_rows(
        &mut self,
        idx: &mut Index,
        rows: Vec<(FileRow, SyncState)>,
        batch: Option<u64>,
        deps: Option<Frontier>,
    ) -> Result<Published, Error> {
        if rows.is_empty() {
            return Ok(Published::default());
        }
        let now = now_ns();
        let mut records = Vec::with_capacity(rows.len());
        for (row, sync) in rows {
            let chunks = if row.kind == FileKind::File { idx.chunks_of(&row.path)? } else { Vec::new() };
            let mut r = self.record_of(idx, &row, &sync, chunks)?;
            r.version = sync.version.clone();
            r.author = self.my_short;
            r.committed_ns = now;
            r.batch = batch;
            if r.kind == FileKind::Tombstone {
                r.mtime_ns = now; // when it was deleted
            }
            records.push(r);
        }
        if batch.is_some()
            && let Some(last) = records.last_mut()
        {
            let deps = deps.unwrap_or_default();
            last.batch_logs = self.logs_of(&deps);
            last.batch_end = Some(deps);
        }
        let mut frontier = self.frontier().clone();
        for r in &mut records {
            self.number(&mut frontier, r);
        }
        let first = frontier[&self.my_short] + 1 - records.len() as u64;
        // Outside the transaction, and on every core: a first publish can have 100,000.
        let seal = |(i, r): (usize, &Record)| self.keys.seal_record(&self.signer, self.my_short, first + i as u64, r);
        let envs: Vec<Envelope> = records.par_iter().enumerate().map(seal).collect();
        let tx = idx.durable_tx()?;
        for (r, env) in records.iter().zip(&envs) {
            self.insert_own(&tx, env, r)?;
            let sync = SyncState {
                version: r.version.clone(),
                author: Some(r.author),
                origin: Some((self.my_short, env.seq)),
            };
            tx.w().set_sync_state(&r.path, &sync)?;
            tx.w().set_local_state(&r.path, LocalState::InSync)?;
        }
        tx.commit()?;
        self.log.set_frontier(frontier);
        Ok(Published { envs, records })
    }

    /// Append one of our own records to our log, stamping its version with our
    /// dot: our counter becomes (at least) the entry's seq. `frontier` becomes ours
    /// once the transaction commits. That has to be durable: peers get the entry right
    /// after, and its number mustn't be used again after a power cut.
    fn append(&self, tx: &Tx<'_>, frontier: &mut Frontier, r: &mut Record) -> Result<Envelope, Error> {
        let seq = self.number(frontier, r);
        let env = self.keys.seal_record(&self.signer, self.my_short, seq, r);
        self.insert_own(tx, &env, r)?;
        Ok(env)
    }

    /// Give one of our records the next number.
    fn number(&self, frontier: &mut Frontier, r: &mut Record) -> u64 {
        let seq = frontier.entry(self.my_short).or_default();
        *seq += 1;
        r.version.advance(self.my_short, *seq);
        *seq
    }

    fn insert_own(&self, tx: &Tx<'_>, env: &Envelope, r: &Record) -> Result<(), Error> {
        debug_assert!(tx.is_durable());
        tx.w().log_insert(self.my_short, env.seq, env, r)?;
        Ok(tx.w().set_frontier(self.my_short, env.seq)?)
    }

    /// Plan up to `limit` jobs, skipping paths in `busy` (jobs in flight).
    /// Records that turn out to be obsolete are dropped from the pending set, and
    /// concurrent versions with equal content are merged, without any job.
    pub fn plan(&mut self, idx: &mut Index, busy: &HashSet<String>, limit: usize) -> Result<Vec<Job>, Error> {
        let mut jobs = Vec::new();
        let mut drop: Vec<(String, LogKey)> = Vec::new();
        let mut merges: Vec<(String, SyncState)> = Vec::new();
        let mut ignored: Vec<String> = Vec::new();
        let mut after: Option<String> = None;
        'pages: loop {
            let paths = idx.pending_paths(after.as_deref(), 512)?;
            let Some(last) = paths.last() else { break };
            after = Some(last.clone());
            for path in paths {
                // `.git` paths are planned a repository at a time (`plan_git`).
                if busy.contains(&path) || wormdrive_git::is_git_path(&path) {
                    continue;
                }
                match self.plan_path(idx, &path, &mut drop)? {
                    Plan::Nothing | Plan::Wait => {}
                    Plan::Ignored => ignored.push(path),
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
        self.take_over_due |= merges.iter().any(|(_, s)| s.origin.is_some_and(|k| !self.log.accepts(k)));
        settle(idx, drop, merges, ignored)?;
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
                LocalState::Ignored => return Ok(Plan::Ignored),
                LocalState::InSync => {}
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
                self.record_of(idx, r, &sync, chunks)?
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
            if replaces_dir && target_not_dir(&target) && self.has_children(idx, path)? {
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
                losers: Vec::new(),
                optional: false,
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
        if replaces_dir && target_not_dir(&winner) && self.has_children(idx, path)? {
            if idx.has_pending_children(path)? {
                return Ok(Plan::Wait);
            }
            return Ok(Plan::Job(Box::new(self.keep_dir(path, base, &cur, &winner, idx)?)));
        }

        if set.iter().all(|r| r.same_content(&winner)) {
            // Not a conflict: everyone agrees on the content. It's from any one of them, but
            // of a log that the others can still get, if there is one ([`Replica::take_over`]).
            let mut from: Vec<LogKey> = maximal.iter().map(|(k, _)| *k).collect();
            if cur_in_set {
                from.splice(0..0, sync.origin);
            }
            let from = from.iter().find(|k| self.log.accepts(**k)).or(from.first()).copied();
            if cur.same_content(&winner) && !(base.is_absent() && winner.kind != FileKind::Tombstone) {
                let s = SyncState { version: merged, author: Some(winner.author), origin: from };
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
                from,
                target,
                losers: Vec::new(),
                optional: false,
            })));
        }

        // A real conflict: the winner keeps the path, each distinct losing content
        // goes to a conflict copy. Deletions lose and leave nothing to copy.
        let (copies, losers) = self.losing_sides(idx, path, &set, &winner)?;
        let write = !cur.same_content(&winner) || base.is_absent();
        let mut target = winner;
        target.version = merged;
        Ok(Plan::Job(Box::new(Job {
            path: path.to_string(),
            base,
            target,
            write,
            publish: true,
            copies,
            from: None,
            losers,
            optional: false,
        })))
    }

    /// What's kept of the versions in `set` that lost to `winner`: conflict copies to write,
    /// and those whose content is merged (see [`Job::losers`]).
    fn losing_sides(
        &self,
        idx: &Index,
        path: &str,
        set: &[Record],
        winner: &Record,
    ) -> Result<(Vec<Copy>, Vec<Record>), Error> {
        let mut copies: Vec<Copy> = Vec::new();
        let mut losers: Vec<Record> = Vec::new();
        let mut seen: Vec<&Record> = Vec::new();
        let git = wormdrive_git::split(path).map(|(repo, inner)| (repo, inner, wormdrive_git::role(inner)));
        for r in set {
            if r.same_content(winner) || r.kind == FileKind::Dir {
                continue;
            }
            if seen.iter().any(|s| s.same_content(r)) {
                continue;
            }
            seen.push(r);
            match git {
                None if r.kind == FileKind::Tombstone => {}
                None => {
                    if let Some(c) = self.copy_for(idx, path, r)? {
                        copies.push(c);
                    }
                }
                // Inside .git (docs/internals/git.md, "Conflicts"): a losing ref is kept as a
                // conflict ref; packed-refs and reflogs are merged once their
                // content is here; anything else just loses (the device that
                // wrote it keeps it in its trash).
                Some((repo, inner, wormdrive_git::Role::Ref)) => {
                    if r.kind == FileKind::Tombstone {
                        losers.push(r.clone());
                    } else if let Some(cref) = wormdrive_git::conflict_ref(inner, &self.name_of(r.author)) {
                        let mut cpath = format!("{}/{cref}", wormdrive_git::git_dir(repo));
                        // Several values by one device: named by content, so that everyone
                        // who resolves this names them alike.
                        let shares = |o: &&Record| {
                            o.kind != FileKind::Tombstone
                                && !o.same_content(r)
                                && !o.same_content(winner)
                                && wormdrive_git::conflict_ref(inner, &self.name_of(o.author)).as_ref() == Some(&cref)
                        };
                        if set.iter().any(|o| shares(&o)) {
                            cpath += &format!("-{}", wormdrive_core::fingerprint(r));
                        }
                        copies.extend(self.ref_copy(idx, &cpath, r)?);
                    }
                }
                Some((
                    _,
                    _,
                    wormdrive_git::Role::PackedRefs | wormdrive_git::Role::Reflog | wormdrive_git::Role::Shallow,
                )) => {
                    if r.kind == FileKind::File {
                        losers.push(r.clone());
                    }
                }
                Some(_) => {}
            }
        }
        Ok((copies, losers))
    }

    /// The conflict copy for `loser`, unless an identical one is already there.
    fn copy_for(&self, idx: &Index, path: &str, loser: &Record) -> Result<Option<Copy>, Error> {
        let copy_path = conflict_copy_path(path, &self.name_of(loser.author), loser);
        self.copy_at(idx, &copy_path, loser)
    }

    /// The conflict ref `cpath` for a losing ref, or a name next to it if a value kept
    /// earlier is in the way.
    fn ref_copy(&self, idx: &Index, cpath: &str, loser: &Record) -> Result<Option<Copy>, Error> {
        let taken = |p: &str, last: bool| {
            let row = idx.get_file(p).ok().flatten();
            row.is_some_and(|r| match r.kind {
                _ if r.local_state == LocalState::Ignored => false,
                FileKind::Tombstone => false,
                FileKind::Dir => last,
                _ => !last || r.kind != loser.kind || r.content_hash != loser.content_hash,
            })
        };
        let path = wormdrive_git::free_conflict_ref(cpath, &wormdrive_core::fingerprint(loser), taken);
        self.copy_at(idx, &path, loser)
    }

    /// `loser`'s content at `copy_path`, unless it's already there.
    fn copy_at(&self, idx: &Index, copy_path: &str, loser: &Record) -> Result<Option<Copy>, Error> {
        let copy_path = copy_path.to_string();
        let (row, sync) = match idx.get_synced(&copy_path)? {
            Some((row, sync)) => (Some(row), sync),
            None => (None, SyncState::default()),
        };
        if let Some(r) = &row {
            let chunks = if r.kind == FileKind::File { idx.chunks_of(&copy_path)? } else { Vec::new() };
            let existing = self.record_of(idx, r, &sync, chunks)?;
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
    /// replaced elsewhere. A replacing file or symlink becomes a conflict copy, or a
    /// conflict ref if it's a branch (`feature` against `feature/x`).
    fn keep_dir(&self, path: &str, base: Base, cur: &Record, other: &Record, idx: &Index) -> Result<Job, Error> {
        let mut target = cur.clone();
        target.version = base.version.merged(&other.version);
        let mut copies = Vec::new();
        match wormdrive_git::split(path) {
            _ if other.kind == FileKind::Tombstone => {}
            None if wormdrive_git::is_git_path(path) => {}
            None => copies.extend(self.copy_for(idx, path, other)?),
            Some((repo, inner)) => {
                if let Some(cref) = wormdrive_git::conflict_ref(inner, &self.name_of(other.author)) {
                    let cpath = format!("{}/{cref}", wormdrive_git::git_dir(repo));
                    copies.extend(self.ref_copy(idx, &cpath, other)?);
                }
            }
        }
        Ok(Job {
            path: path.to_string(),
            base,
            target,
            write: false,
            publish: true,
            copies,
            from: None,
            losers: Vec::new(),
            optional: false,
        })
    }

    /// Record what the driver did. Returns the records this published (resolutions
    /// and conflict copies), to push to peers.
    pub fn commit(&mut self, idx: &mut Index, outcomes: Vec<Outcome>) -> Result<Vec<Envelope>, Error> {
        let mut out = Vec::new();
        let mut frontier = self.frontier().clone();
        let mut batch = self.resolution_batch(idx, &outcomes)?;
        let mut settled = Vec::new();
        let publishes = |o: &Outcome| matches!(o, Outcome::Done { job, .. } if job.publish || !job.copies.is_empty());
        let tx = if outcomes.iter().any(publishes) { idx.durable_tx()? } else { idx.tx()? };
        for o in outcomes {
            match o {
                Outcome::Done { job, written } => {
                    self.take_over_due |= job.from.is_some_and(|k| self.is_orphan(k));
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
                        batch.stamp(&frontier, self.my_short, &mut r);
                        let env = self.append(&tx, &mut frontier, &mut r)?;
                        ensure_row(&tx, &job.path, &r)?;
                        let s = SyncState {
                            version: r.version.clone(),
                            author: Some(r.author),
                            origin: Some((self.my_short, env.seq)),
                        };
                        tx.w().set_sync_state(&job.path, &s)?;
                        remove_dominated(&tx, &job.path, &r.version)?;
                        settled.push(job.path.clone());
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
                        batch.stamp(&frontier, self.my_short, &mut r);
                        let env = self.append(&tx, &mut frontier, &mut r)?;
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
                    tx.w().pending_ignore(&job.path)?;
                }
                Outcome::Collision { job } => {
                    tx.w().collision_add(&job.path, now_ns())?;
                }
                Outcome::Stale { .. } | Outcome::Unavailable { .. } => {}
            }
        }
        tx.commit()?;
        self.log.set_frontier(frontier);
        self.count_settled(settled);
        Ok(out)
    }

    /// A fresh batch id for a set of jobs applied together.
    pub fn now_batch(&mut self) -> u64 {
        self.next_batch += 1;
        self.next_batch
    }

    fn logs_of(&self, f: &Frontier) -> Vec<(ShortId, DeviceId)> {
        f.keys().filter_map(|r| Some((*r, self.device_of(*r)?))).collect()
    }

    /// The records that committing `outcomes` publishes (conflict resolutions, and copies)
    /// have no batch, unless they're inside `.git`. There they're one batch, which depends
    /// on everything applied (they may point at objects we got from anyone).
    fn resolution_batch(&mut self, idx: &Index, outcomes: &[Outcome]) -> Result<Resolutions, Error> {
        let mut left = 0;
        let mut dir = None;
        let mut done = HashSet::new();
        for o in outcomes {
            let Outcome::Done { job, written } = o else { continue };
            let Some((repo, _)) = wormdrive_git::split(&job.path) else { continue };
            dir = Some(wormdrive_git::git_dir(repo));
            done.insert(job.path.as_str());
            let copied = |c: &&Copy| written.iter().any(|w| w.row.path == c.record.path);
            left += job.publish as usize + job.copies.iter().filter(copied).count();
        }
        let Some(dir) = dir.filter(|_| left > 0) else { return Ok(Resolutions::default()) };
        let deps = self.applied(idx, &dir, |p| done.contains(p))?;
        Ok(Resolutions { batch: Some(self.now_batch()), logs: self.logs_of(&deps), deps, left })
    }
}

enum Plan {
    Nothing,
    /// Ignored on this device: keep the records, in case the rules change.
    Ignored,
    /// Not yet: something else must happen first.
    Wait,
    /// Concurrent versions with equal content: just adopt the merged version.
    Merge(SyncState),
    Job(Box<Job>),
}

/// Write down what planning settled without any job: obsolete records, agreed versions,
/// ignored paths.
fn settle(
    idx: &mut Index,
    drop: Vec<(String, LogKey)>,
    merges: Vec<(String, SyncState)>,
    ignored: Vec<String>,
) -> Result<(), Error> {
    if drop.is_empty() && merges.is_empty() && ignored.is_empty() {
        return Ok(());
    }
    let tx = idx.tx()?;
    for (path, (o, s)) in &drop {
        tx.w().pending_remove(path, *o, *s)?;
    }
    for (path, s) in &merges {
        // Agreed deletions of a path we never had still need a row to hold the version.
        if tx.get_file(path)?.is_none() {
            tombstone_row(&tx, path, None)?;
        }
        tx.w().set_sync_state(path, s)?;
        remove_dominated(&tx, path, &s.version)?;
    }
    for path in &ignored {
        tx.w().pending_ignore(path)?;
    }
    Ok(tx.commit()?)
}

/// Add a received record to the pending set, unless something we have or already
/// expect supersedes it; drop pending records it supersedes.
fn fold(tx: &Tx<'_>, r: &Record, key: LogKey) -> Result<(), Error> {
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
fn remove_dominated(tx: &Tx<'_>, path: &str, version: &VersionVector) -> Result<(), Error> {
    for k in tx.pending_for(path)? {
        let covered = tx.log_record(k.0, k.1)?.is_none_or(|p| p.version.le(version));
        if covered {
            tx.w().pending_remove(path, k.0, k.1)?;
        }
    }
    Ok(())
}

fn write_row(tx: &Tx<'_>, w: &Written) -> Result<(), Error> {
    tx.w().upsert_file(&w.row)?;
    if w.row.kind == FileKind::File {
        tx.w().set_chunks(&w.row.path, &w.chunks)?;
    } else {
        tx.w().delete_chunks(&w.row.path)?;
    }
    Ok(())
}

fn tombstone_row(tx: &Tx<'_>, path: &str, prev: Option<&FileRow>) -> Result<(), Error> {
    let row = FileRow {
        path: path.to_string(),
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

/// The batch of what one [`Replica::commit`] publishes inside `.git`.
#[derive(Default)]
struct Resolutions {
    batch: Option<u64>,
    deps: Frontier,
    logs: Vec<(ShortId, DeviceId)>,
    /// How many are still to come.
    left: usize,
}

impl Resolutions {
    fn stamp(&mut self, frontier: &Frontier, me: ShortId, r: &mut Record) {
        // A copy of another device's record still has that one's.
        (r.batch, r.batch_logs, r.batch_end) = (self.batch, Vec::new(), None);
        if self.batch.is_none() {
            return;
        }
        self.left = self.left.saturating_sub(1);
        if self.left == 0 {
            // Our own log goes on up to here.
            self.deps.extend(frontier.get(&me).map(|s| (me, *s)));
            r.batch_logs = std::mem::take(&mut self.logs);
            r.batch_end = Some(std::mem::take(&mut self.deps));
        }
    }
}

/// Make sure a row exists for a path whose version we're about to set (a version-only
/// update can reach a path we never had, e.g. an agreed deletion).
fn ensure_row(tx: &Tx<'_>, path: &str, r: &Record) -> Result<(), Error> {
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

/// The record describing an index row's current content, going by its mode.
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
        batch_end: None,
        batch_logs: Vec::new(),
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
        batch_end: None,
        batch_logs: Vec::new(),
    }
}
