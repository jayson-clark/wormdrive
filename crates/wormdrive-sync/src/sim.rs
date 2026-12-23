//! Simulation harness (docs/development/milestones.md, M2): N devices, each with a model
//! filesystem and a real (in-memory SQLite) index and [`Folder`], connected by an
//! in-memory network. Random edits, scans, partitions, message deliveries and job
//! completions interleave; at the end every link heals and the devices must converge
//! to identical trees.
//!
//! The model filesystem stands in for the disk, the scanner and the applier; the
//! sync logic (records, logs, frontier exchange, folding, conflicts) is the real code.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::sync::Arc;

use wormdrive_chunk::{ChunkKey, ChunkRef, digest_bytes};
use wormdrive_core::wire::{FolderMsg, Role};
use wormdrive_core::{DeviceId, FileKind, FolderId, KeyGrant, ListId, MemberEntry, Record, ShortId};
use wormdrive_crypto::{DeviceKey, FolderKeys, sign_member, sign_removal};
use wormdrive_index::{FileRow, Index, LocalState};

use crate::replica::{Crypto, GitPlan, Job, Outcome, Replica, Written};
use crate::session::{Folder, Outbox};

/// SplitMix64: small, fast, good enough for test schedules.
#[derive(Clone)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed ^ 0x9e37_79b9_7f4a_7c15)
    }

    #[allow(clippy::should_implement_trait)] // an endless stream, not an iterator
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    pub fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> Option<&'a T> {
        if items.is_empty() { None } else { Some(&items[self.below(items.len())]) }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum NodeKind {
    File(Vec<u8>),
    Dir,
    Symlink(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Node {
    kind: NodeKind,
    exec: bool,
    mtime: i64,
    /// Changes on every write, chmod and install; can't be set (see `FileRow::ctime_ns`).
    ctime: i64,
    ino: u64,
}

/// The model's ctime clock: every value unique, so only equality matters.
fn ctime() -> i64 {
    static NEXT: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

impl Node {
    fn file_kind(&self) -> FileKind {
        match self.kind {
            NodeKind::File(_) => FileKind::File,
            NodeKind::Dir => FileKind::Dir,
            NodeKind::Symlink(_) => FileKind::Symlink,
        }
    }

    fn mode(&self) -> u32 {
        match self.kind {
            NodeKind::File(_) if self.exec => 0o100755,
            NodeKind::File(_) => 0o100644,
            NodeKind::Dir => 0o40755,
            NodeKind::Symlink(_) => 0o120777,
        }
    }
}

struct Dev {
    name: String,
    id: DeviceId,
    signer: DeviceKey,
    idx: Index,
    folder: Folder,
    disk: BTreeMap<String, Node>,
    next_ino: u64,
    clock: i64,
    inflight: Vec<Job>,
    busy: HashSet<String>,
    /// What was checked out in a repository each time this device published a change to
    /// it: `.git` directory, and the state ([`checkout`]).
    checkouts: BTreeSet<(String, String)>,
    /// Its index and files at some earlier time.
    backup: Option<(Index, BTreeMap<String, Node>)>,
}

/// Is `path` part of what's checked out in this `.git` directory, or of a merge or rebase?
fn in_checkout(path: &str, git_dir: &str) -> bool {
    let inner = path.strip_prefix(git_dir).and_then(|p| p.strip_prefix('/'));
    let state = inner.and_then(wormdrive_git::checkout_state);
    state.is_some_and(|(c, f)| c.is_empty() && !f.starts_with("refs/") && f != "packed-refs")
}

/// `HEAD`, the index, and a merge or rebase going on in a `.git` directory, as text.
fn checkout(disk: &BTreeMap<String, Node>, git_dir: &str) -> String {
    let files = disk.iter().filter(|(p, n)| n.kind != NodeKind::Dir && in_checkout(p, git_dir));
    files.map(|(p, n)| format!("{p} {:?} {}\n", n.kind, n.exec)).collect()
}

#[derive(Default)]
struct Link {
    up: bool,
    /// [a → b, b → a] for the link (a, b), a < b.
    q: [VecDeque<FolderMsg>; 2],
}

#[derive(Debug, Clone)]
pub struct SimConfig {
    pub devices: usize,
    pub steps: usize,
    /// Allow multi-chunk files (slower).
    pub big_files: bool,
    /// Devices occasionally lose their index (and maybe their files) and rejoin
    /// with the same device id, as after a reinstall or a corrupt index.
    pub resets: bool,
    /// Devices occasionally go back to an earlier state of their index, and maybe of their
    /// files: a restored backup, or a snapshot of the whole disk.
    pub rollbacks: bool,
    /// Directories may be named `.git` (and `refs`): what's below one is published
    /// a batch at a time and applied a repository at a time (docs/internals/git.md).
    pub git: bool,
    /// What's checked out in a repository only changes as git changes it. Then it must end
    /// up as some device had it, not as a mix.
    pub like_git: bool,
    /// Writing to the index sometimes fails (a full disk).
    pub failures: bool,
    /// Devices are removed from the folder, also at the same time, and the key changes
    /// each time. A removed one goes on until those it meets have heard.
    pub removals: bool,
}

impl Default for SimConfig {
    fn default() -> Self {
        SimConfig {
            devices: 3,
            steps: 600,
            big_files: false,
            resets: false,
            rollbacks: false,
            git: false,
            like_git: false,
            failures: false,
            removals: false,
        }
    }
}

/// What a run did, for reporting.
#[derive(Debug, Default, Clone)]
pub struct SimStats {
    pub edits: u64,
    pub messages: u64,
    pub jobs: u64,
    pub stale: u64,
    pub unavailable: u64,
    pub conflict_copies: u64,
    pub settle_rounds: u64,
    pub final_paths: usize,
    /// Repositories with something checked out at the end, and those where no device ever
    /// had just that.
    pub checkouts: u64,
    /// Repositories at the end where a device went by versions alone
    /// ([`Replica::goes_in_circles`]).
    pub circles: u64,
    pub mixed: Vec<String>,
    /// Log entries whose payload was dropped, and git tombstones forgotten.
    pub dropped: u64,
    pub forgotten: u64,
    /// Paths left waiting for content a reset destroyed.
    pub lost_paths: u64,
    /// Restored indexes, and new logs started because a peer had more of the old one.
    pub rollbacks: u64,
    pub new_logs: u64,
    /// Devices removed, and keys made because a removed device had all there were.
    pub removed: u64,
    pub new_keys: u64,
}

pub struct Sim {
    rng: Rng,
    key: ChunkKey,
    keys: Arc<FolderKeys>,
    members: Vec<MemberEntry>,
    devs: Vec<Dev>,
    links: BTreeMap<(usize, usize), Link>,
    trace: VecDeque<String>,
    pub stats: SimStats,
    cfg: SimConfig,
    /// Removed devices.
    gone: BTreeSet<usize>,
    /// Writes may fail now.
    failing: bool,
    /// Trace every event touching this path (`WD_SIM_PATH`).
    watch: Option<String>,
}

const DIRS: &[&str] = &["a", "b", "c"];
const GIT_DIRS: &[&str] = &["a", ".git", "refs", "objects", "heads", "rebase-merge"];
const GIT_FILES: &[&str] = &["HEAD", "index", "MERGE_MSG", "x"];
const FILES: &[&str] = &["x", "y", "z", "w"];
const VOCAB: &[&[u8]] = &[b"alpha", b"beta", b"gamma", b""];

impl Sim {
    pub fn new(seed: u64, cfg: SimConfig) -> Sim {
        let mut rng = Rng::new(seed);
        let folder = FolderId([7; 16]);
        // Real keys, signatures and encryption: every record a device receives is
        // checked and decrypted as in the daemon.
        let keys = Arc::new(FolderKeys::new(folder, &[(0, [42; 32].into())]).expect("key"));
        let key = keys.chunk_key();
        let signers: Vec<DeviceKey> = (0..cfg.devices)
            .map(|_| {
                let mut s = [0u8; 32];
                for b in s.iter_mut() {
                    *b = rng.next() as u8;
                }
                DeviceKey::from_secret(&s)
            })
            .collect();
        // Device 0 created the folder and paired the others.
        let list = ListId { folder, root: signers[0].root_id() };
        let members: Vec<MemberEntry> = signers
            .iter()
            .enumerate()
            .map(|(i, s)| sign_member(&signers[0], list, &s.identity(), &format!("d{i}"), Role::Trusted, i as i64))
            .collect();
        let mut devs = Vec::new();
        for (i, signer) in signers.into_iter().enumerate() {
            let id = signer.id();
            let name = format!("d{i}");
            let mut idx = Index::open_in_memory().expect("in-memory index");
            let crypto = Crypto { keys: keys.clone(), signer: signer.clone(), root: members[0].identity().root_id() };
            let mut replica =
                Replica::open_seeded(&mut idx, crypto, &name, ShortId(rng.next() as u32)).expect("replica");
            replica.add_members(&mut idx, members.clone()).expect("members");
            devs.push(Dev {
                name,
                id,
                signer,
                idx,
                folder: Folder::new(replica),
                disk: BTreeMap::new(),
                next_ino: 1,
                clock: 1_000_000_000_000 + rng.below(5) as i64,
                inflight: Vec::new(),
                busy: HashSet::new(),
                checkouts: BTreeSet::new(),
                backup: None,
            });
        }
        let mut links = BTreeMap::new();
        for a in 0..cfg.devices {
            for b in a + 1..cfg.devices {
                links.insert((a, b), Link::default());
            }
        }
        let watch = std::env::var("WD_SIM_PATH").ok();
        let mut sim = Sim {
            rng,
            key,
            keys,
            members,
            devs,
            links,
            trace: VecDeque::new(),
            stats: SimStats::default(),
            gone: BTreeSet::new(),
            failing: cfg.failures,
            cfg,
            watch,
        };
        // Start with some links up.
        let keys: Vec<_> = sim.links.keys().copied().collect();
        for (a, b) in keys {
            if sim.rng.chance(60) {
                sim.link_up(a, b);
            }
        }
        sim
    }

    fn note(&mut self, s: String) {
        if self.trace.len() > 20_000 {
            self.trace.pop_front();
        }
        self.trace.push_back(s);
    }

    /// The last events, for failure reports.
    pub fn trace(&self) -> String {
        let mut s = String::new();
        for t in &self.trace {
            let _ = writeln!(s, "  {t}");
        }
        s
    }

    /// Run the random phase, then heal and settle. Err describes a divergence.
    pub fn run(&mut self) -> Result<(), String> {
        for _ in 0..self.cfg.steps {
            self.step()?;
        }
        self.settle()?;
        // Everyone is caught up now, so some compact all they can. Nothing may come back
        // or get lost, in what follows either.
        for d in 0..self.devs.len() {
            if self.rng.chance(70) {
                self.compact(d)?;
            }
        }
        self.failing = self.cfg.failures;
        for _ in 0..self.cfg.steps / 3 {
            self.step()?;
        }
        self.settle()
    }

    fn step(&mut self) -> Result<(), String> {
        let n = self.devs.len();
        let d = self.rng.below(n);
        if self.cfg.removals {
            if self.gone.len() + 2 < n && self.rng.chance(1) {
                self.remove(d)?;
            }
            if self.rng.chance(2) {
                self.tend_keys(d)?;
            }
        }
        if self.cfg.rollbacks && self.rng.chance(3) {
            if self.devs[d].backup.is_none() || self.rng.chance(50) {
                let dev = &mut self.devs[d];
                dev.backup = Some((dev.idx.copy().map_err(|e| e.to_string())?, dev.disk.clone()));
            } else {
                self.roll_back(d);
            }
        }
        match self.rng.below(100) {
            0..=24 => self.edit(d),
            25..=37 => self.scan(d)?,
            38..=69 => _ = self.deliver_one()?,
            70..=79 => self.start_jobs(d)?,
            80..=91 => self.finish_one(d)?,
            92 if self.cfg.resets => self.reset(d),
            93 => self.compact(d)?,
            _ => {
                let keys: Vec<_> = self.links.keys().copied().collect();
                let &(a, b) = self.rng.pick(&keys).expect("links");
                if self.links[&(a, b)].up { self.link_down(a, b) } else { self.link_up(a, b) }
            }
        }
        Ok(())
    }

    fn compact(&mut self, d: usize) -> Result<(), String> {
        self.note(format!("d{d} compacts"));
        let dev = &mut self.devs[d];
        let count = |idx: &Index| idx.log_dropped(0, usize::MAX >> 1).map_or(0, |d| d.len() as u64);
        let before = count(&dev.idx);
        let mut at = Some((ShortId(0), 0));
        while let Some(from) = at {
            at = match dev.folder.replica.compact(&mut dev.idx, from, 50, 0) {
                Ok(next) => next,
                Err(_) if self.failing => return Ok(()),
                Err(e) => return Err(format!("compacting d{d}: {e}")),
            };
        }
        self.stats.dropped += count(&dev.idx).saturating_sub(before);
        for gd in dev.idx.git_dirs().unwrap_or_default() {
            match dev.folder.replica.forget_deleted_objects(&mut dev.idx, &gd) {
                Ok(n) => self.stats.forgotten += n as u64,
                Err(_) if self.failing => {}
                Err(e) => return Err(format!("forgetting objects of {gd} on d{d}: {e}")),
            }
        }
        Ok(())
    }

    // ---- removals ----

    /// `d` removes another device, like `worm device remove`. (Not device 0, which added
    /// all the others.)
    fn remove(&mut self, d: usize) -> Result<(), String> {
        let t = 1 + self.rng.below(self.devs.len() - 1);
        if t == d || self.gone.contains(&d) || self.gone.contains(&t) {
            return Ok(());
        }
        let target = self.devs[t].id;
        let dev = &mut self.devs[d];
        let held = dev.idx.frontier().map_err(|e| e.to_string())?;
        let logs = dev.idx.devices().map_err(|e| e.to_string())?.into_iter().filter(|(_, id, _)| *id == target);
        let keep: Vec<(ShortId, u64)> = logs.filter_map(|(s, _, _)| held.get(&s).map(|q| (s, *q))).collect();
        let note = format!("d{d} removes d{t}, keeping {keep:?}");
        let r = sign_removal(&dev.signer, dev.folder.replica.members().list(), target, keep, 1);
        let out = match dev.folder.add_removals(&mut dev.idx, vec![r], None) {
            Ok((out, _)) => out,
            Err(_) if self.failing => return Ok(()),
            Err(e) => return Err(format!("removing d{t}: {e}")),
        };
        self.note(note);
        self.gone.insert(t);
        self.stats.removed += 1;
        self.enqueue(d, out);
        let grants = self.devs[d].folder.replica.new_key().map_err(|e| e.to_string())?;
        self.grant(d, grants)?;
        self.drop_strangers(d);
        Ok(())
    }

    fn grant(&mut self, d: usize, grants: Vec<KeyGrant>) -> Result<(), String> {
        let dev = &mut self.devs[d];
        match dev.folder.add_grants(&mut dev.idx, grants, None) {
            Ok((out, _)) => self.enqueue(d, out),
            Err(_) if self.failing => {}
            Err(e) => return Err(format!("granting keys on d{d}: {e}")),
        }
        Ok(())
    }

    /// Like the daemon's `grant_missing`. Returns whether there was something to do.
    fn tend_keys(&mut self, d: usize) -> Result<bool, String> {
        let r = &self.devs[d].folder.replica;
        let grants = if r.needs_new_key() {
            self.stats.new_keys += 1;
            r.new_key()
        } else {
            r.missing_grants().iter().map(|g| r.grant(g)).collect()
        };
        let grants = grants.map_err(|e| e.to_string())?;
        let any = !grants.is_empty();
        if any {
            self.note(format!("d{d} makes {} grants", grants.len()));
            self.grant(d, grants)?;
        }
        Ok(any)
    }

    /// Do `a` and `b` both know each other as members (and themselves)?
    fn both_members(&self, a: usize, b: usize) -> bool {
        let (ia, ib) = (self.devs[a].id, self.devs[b].id);
        [a, b].iter().all(|d| {
            let m = self.devs[*d].folder.replica.members();
            m.is_trusted(&ia) && m.is_trusted(&ib)
        })
    }

    /// Hang up on devices that `d` now knows were removed.
    fn drop_strangers(&mut self, d: usize) {
        for other in 0..self.devs.len() {
            let k = (d.min(other), d.max(other));
            if self.links.get(&k).is_some_and(|l| l.up) && !self.both_members(d, other) {
                self.link_down(k.0, k.1);
            }
        }
    }

    // ---- network ----

    fn link_up(&mut self, a: usize, b: usize) {
        if self.links[&(a, b)].up || self.cfg.removals && !self.both_members(a, b) {
            return;
        }
        self.note(format!("link {a}-{b} up"));
        self.links.get_mut(&(a, b)).expect("link").up = true;
        let (ia, ib) = (self.devs[a].id, self.devs[b].id);
        let dev = &mut self.devs[a];
        let out_a = dev.folder.connected(&dev.idx, ib);
        let dev = &mut self.devs[b];
        let out_b = dev.folder.connected(&dev.idx, ia);
        self.enqueue(a, out_a);
        self.enqueue(b, out_b);
    }

    /// Device `d` loses its index (and half the time its files), restarts with the
    /// same device id, and reconnects to the peers it was connected to.
    fn reset(&mut self, d: usize) {
        let wipe = self.rng.chance(50);
        self.note(format!("d{d} reset{}", if wipe { ", files wiped" } else { "" }));
        let was_up: Vec<(usize, usize)> =
            self.links.iter().filter(|((a, b), l)| l.up && (*a == d || *b == d)).map(|(k, _)| *k).collect();
        for &(a, b) in &was_up {
            self.link_down(a, b);
        }
        let fresh = ShortId(self.rng.next() as u32);
        let dev = &mut self.devs[d];
        let mut idx = Index::open_in_memory().expect("in-memory index");
        // The keys aren't in the index.
        let keys = dev.folder.replica.keys().clone();
        let crypto = Crypto { keys, signer: dev.signer.clone(), root: self.members[0].identity().root_id() };
        let mut replica = Replica::open_seeded(&mut idx, crypto, &dev.name, fresh).expect("replica");
        // The membership list was in the index, so the device had to pair again: that gives
        // it the members and removals along with the keys.
        let removals: Vec<_> = dev.folder.replica.members().all_removals().cloned().collect();
        replica.add_members(&mut idx, self.members.clone()).expect("members");
        replica.add_removals(&mut idx, removals).expect("removals");
        dev.idx = idx;
        dev.folder = Folder::new(replica);
        dev.inflight.clear();
        dev.busy.clear();
        if wipe {
            dev.disk.clear();
        }
        for (a, b) in was_up {
            self.link_up(a, b);
        }
    }

    /// Device `d` goes back to its backup and restarts. What it sent since stays sent.
    fn roll_back(&mut self, d: usize) {
        let Some((idx, disk)) = self.devs[d].backup.take() else { return };
        self.stats.rollbacks += 1;
        // A restored index file is seen to be another one. One in a snapshot isn't: peers notice.
        // (Several of those one after the other, on several devices, are too much.)
        let first = self.stats.rollbacks == 1;
        let (noticed, files) = (!first || self.rng.chance(20), self.rng.chance(50));
        let what = if files { " and files" } else { "" };
        self.note(format!("d{d}'s index{what} rolled back{}", if noticed { ", noticed" } else { "" }));
        let was_up: Vec<(usize, usize)> =
            self.links.iter().filter(|((a, b), l)| l.up && (*a == d || *b == d)).map(|(k, _)| *k).collect();
        for &(a, b) in &was_up {
            self.link_down(a, b);
        }
        let fresh = ShortId(self.rng.next() as u32);
        let dev = &mut self.devs[d];
        dev.idx = idx;
        if noticed {
            dev.idx.set_meta(wormdrive_index::REPLICA_META, &[]).expect("in-memory index");
        }
        if files {
            dev.disk = disk;
        }
        let keys = dev.folder.replica.keys().clone();
        let crypto = Crypto { keys, signer: dev.signer.clone(), root: self.members[0].identity().root_id() };
        dev.folder = Folder::new(Replica::open_seeded(&mut dev.idx, crypto, &dev.name, fresh).expect("replica"));
        dev.inflight.clear();
        dev.busy.clear();
        for (a, b) in was_up {
            self.link_up(a, b);
        }
    }

    fn link_down(&mut self, a: usize, b: usize) {
        self.note(format!("link {a}-{b} down"));
        let l = self.links.get_mut(&(a, b)).expect("link");
        l.up = false;
        l.q[0].clear();
        l.q[1].clear();
        let (ia, ib) = (self.devs[a].id, self.devs[b].id);
        self.devs[a].folder.disconnected(&ib);
        self.devs[b].folder.disconnected(&ia);
    }

    fn enqueue(&mut self, from: usize, out: Vec<(DeviceId, FolderMsg)>) {
        for (to_id, msg) in out {
            let Some(to) = self.devs.iter().position(|d| d.id == to_id) else { continue };
            let key = (from.min(to), from.max(to));
            let dir = usize::from(from > to);
            let l = self.links.get_mut(&key).expect("link");
            if l.up {
                l.q[dir].push_back(msg);
            }
        }
    }

    fn deliver_one(&mut self) -> Result<bool, String> {
        let ready: Vec<((usize, usize), usize)> = self
            .links
            .iter()
            .filter(|(_, l)| l.up)
            .flat_map(|(k, l)| (0..2).filter(|i| !l.q[*i].is_empty()).map(move |i| (*k, i)))
            .collect();
        let Some(&((a, b), dir)) = self.rng.pick(&ready) else { return Ok(false) };
        let msg = self.links.get_mut(&(a, b)).expect("link").q[dir].pop_front().expect("non-empty");
        let (from, to) = if dir == 0 { (a, b) } else { (b, a) };
        self.deliver(from, to, msg)?;
        if self.cfg.removals {
            self.drop_strangers(to);
        }
        Ok(true)
    }

    fn deliver(&mut self, from: usize, to: usize, msg: FolderMsg) -> Result<(), String> {
        self.stats.messages += 1;
        let desc = match &msg {
            FolderMsg::Frontier { held, seen, .. } => format!("frontier {held:?} seen {seen}"),
            FolderMsg::More => "more".into(),
            FolderMsg::Known(_) => "known".into(),
            FolderMsg::Entries { envs: e, .. } => format!(
                "{} entries [{}]",
                e.len(),
                e.iter()
                    .take(6)
                    .map(|e| self
                        .keys
                        .decrypt_record(e)
                        .map(|r| format!("{}@{:?}", r.path, r.version))
                        .unwrap_or_default())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            FolderMsg::Inline(c) => format!("{} inline chunks", c.len()),
            FolderMsg::Members(m) => format!("{} members", m.len()),
            FolderMsg::Removals(r) => format!("{} removals", r.len()),
            FolderMsg::Keys(k) => format!("{} key grants", k.len()),
            FolderMsg::LiveSet(l) => format!("live set part {} ({} ids)", l.part, l.ids.len()),
            FolderMsg::Missing(m) => format!("{} missing chunks", m.len()),
        };
        self.note(format!("deliver {from}->{to}: {desc}"));
        if let (Some(w), FolderMsg::Entries { envs: es, .. }) = (&self.watch, &msg) {
            let hits: Vec<String> = es
                .iter()
                .filter_map(|e| {
                    self.keys
                        .decrypt_record(e)
                        .ok()
                        .filter(|r| &r.path == w)
                        .map(|r| format!("{:?}{:?}/{}", r.kind, r.version, e.seq))
                })
                .collect();
            if !hits.is_empty() {
                let before = self.devs[to].idx.pending_for(w).unwrap_or_default();
                self.note(format!("    WATCH d{to} receives {} (pending before {before:?})", hits.join(" ")));
            }
        }
        let from_id = self.devs[from].id;
        self.trip(to);
        let dev = &mut self.devs[to];
        let res = dev.folder.on_msg(&mut dev.idx, from_id, msg);
        if let Some((out, _new, stats)) = self.tolerate(to, res)? {
            if stats.new_log {
                self.stats.new_logs += 1;
                self.note(format!("d{to} starts a new log: {}", self.devs[to].folder.replica.short()));
            }
            self.enqueue(to, out);
        }
        Ok(())
    }

    /// Maybe make the next write of `d` fail.
    fn trip(&mut self, d: usize) {
        if self.failing && self.rng.chance(8) {
            self.note(format!("d{d}'s next write fails"));
            self.devs[d].idx.fail_commits(1);
        }
    }

    /// The daemon logs an error and carries on; so do we, if we caused it.
    fn tolerate<T>(&mut self, d: usize, res: Result<T, crate::Error>) -> Result<Option<T>, String> {
        self.devs[d].idx.fail_commits(0);
        match res {
            Ok(v) => Ok(Some(v)),
            Err(_) if self.failing => {
                self.note(format!("d{d}: failed"));
                Ok(None)
            }
            Err(e) => Err(e.to_string()),
        }
    }

    // ---- edits ----

    /// Advance a device's clock. Strictly increasing per device (the real scanner's
    /// racy-file check covers same-tick rewrites; the model scanner doesn't), but
    /// devices tie with each other often, to exercise the tiebreakers.
    fn tick(&mut self, d: usize) -> i64 {
        let step = 1 + self.rng.below(2) as i64;
        let dev = &mut self.devs[d];
        dev.clock += step;
        dev.clock
    }

    fn ino(&mut self, d: usize) -> u64 {
        let dev = &mut self.devs[d];
        dev.next_ino += 1;
        dev.next_ino
    }

    fn content(&mut self) -> Vec<u8> {
        if self.cfg.big_files && self.rng.chance(5) {
            let len = 20_000 + self.rng.below(60_000);
            let seed = self.rng.next();
            let mut r = Rng::new(seed);
            return (0..len).map(|_| r.next() as u8).collect();
        }
        if self.rng.chance(60) {
            return self.rng.pick(VOCAB).expect("vocab").to_vec();
        }
        format!("v{}", self.rng.below(1000)).into_bytes()
    }

    fn dirs_of(&self, d: usize) -> Vec<String> {
        let mut v: Vec<String> = vec![String::new()];
        v.extend(self.devs[d].disk.iter().filter(|(_, n)| n.kind == NodeKind::Dir).map(|(p, _)| p.clone()));
        v
    }

    fn join(dir: &str, name: &str) -> String {
        if dir.is_empty() { name.to_string() } else { format!("{dir}/{name}") }
    }

    fn file_in(&mut self, dir: &str) -> String {
        let names = if dir.ends_with(".git") { GIT_FILES } else { FILES };
        Self::join(dir, self.rng.pick(names).expect("names"))
    }

    /// Would git do this to `path`? (`write`: an ordinary file written there.)
    fn git_would(&self, d: usize, path: &str, write: bool) -> bool {
        let Some((repo, inner)) = wormdrive_git::split(path).filter(|_| self.cfg.like_git) else { return true };
        let git_dir = wormdrive_git::git_dir(repo);
        // Neither goes away on its own, and nothing is written in what was a repository.
        let keeps = ["HEAD", "index"].contains(&inner);
        let exists = self.devs[d].disk.contains_key(&format!("{git_dir}/HEAD"));
        !in_checkout(path, &git_dir) || if write { exists } else { exists && !keeps }
    }

    fn edit(&mut self, d: usize) {
        self.stats.edits += 1;
        let dirs = self.dirs_of(d);
        let nondirs: Vec<String> =
            self.devs[d].disk.iter().filter(|(_, n)| n.kind != NodeKind::Dir).map(|(p, _)| p.clone()).collect();
        let action = self.rng.below(100);
        let mtime = self.tick(d);
        match action {
            // Write a file (new or existing).
            0..=44 => {
                let parent = self.rng.pick(&dirs).expect("root").clone();
                let path = if self.rng.chance(50) && !nondirs.is_empty() {
                    self.rng.pick(&nondirs).expect("some").clone()
                } else {
                    self.file_in(&parent)
                };
                if self.devs[d].disk.get(&path).is_some_and(|n| n.kind == NodeKind::Dir)
                    || !self.git_would(d, &path, true)
                {
                    return;
                }
                let data = if path.ends_with(".git/HEAD") {
                    format!("ref: refs/heads/{}\n", self.rng.pick(FILES).expect("names")).into_bytes()
                } else {
                    self.content()
                };
                let atomic = self.rng.chance(50);
                let ino = match self.devs[d].disk.get(&path) {
                    Some(n) if !atomic => n.ino,
                    _ => self.ino(d),
                };
                let exec = self.devs[d].disk.get(&path).is_some_and(|n| n.exec);
                self.note(format!("d{d} write {path} {:?}", String::from_utf8_lossy(&data[..data.len().min(8)])));
                self.devs[d].disk.insert(path, Node { kind: NodeKind::File(data), exec, mtime, ctime: ctime(), ino });
            }
            // Delete a file or symlink.
            45..=59 => {
                if let Some(p) = self.rng.pick(&nondirs).cloned().filter(|p| self.git_would(d, p, false)) {
                    self.note(format!("d{d} rm {p}"));
                    self.devs[d].disk.remove(&p);
                }
            }
            // Make a directory.
            60..=71 => {
                let parent = self.rng.pick(&dirs).expect("root").clone();
                if parent.matches('/').count() >= 2 {
                    return;
                }
                let names = if self.cfg.git { GIT_DIRS } else { DIRS };
                let path = Self::join(&parent, self.rng.pick(names).expect("names"));
                if self.devs[d].disk.contains_key(&path) {
                    return;
                }
                self.note(format!("d{d} mkdir {path}"));
                let ino = self.ino(d);
                let repo = path.ends_with(".git") && !wormdrive_git::is_git_path(&path);
                let head = format!("{path}/HEAD");
                self.devs[d].disk.insert(path, Node { kind: NodeKind::Dir, exec: true, mtime, ctime: ctime(), ino });
                if repo {
                    // As `git init` does.
                    let (kind, ino) = (NodeKind::File(b"ref: refs/heads/x\n".to_vec()), self.ino(d));
                    self.devs[d].disk.insert(head, Node { kind, exec: false, mtime, ctime: ctime(), ino });
                }
            }
            // Remove a directory tree.
            72..=79 => {
                let real: Vec<&String> = dirs.iter().filter(|p| !p.is_empty()).collect();
                if let Some(p) = self.rng.pick(&real).map(|p| (*p).clone()) {
                    self.note(format!("d{d} rm -r {p}"));
                    let prefix = format!("{p}/");
                    self.devs[d].disk.retain(|k, _| k != &p && !k.starts_with(&prefix));
                }
            }
            // Rename a file into some directory.
            80..=89 => {
                let src = self.rng.pick(&nondirs).cloned();
                let Some(src) = src else { return };
                let parent = self.rng.pick(&dirs).expect("root").clone();
                let dst = self.file_in(&parent);
                if dst == src || self.devs[d].disk.get(&dst).is_some_and(|n| n.kind == NodeKind::Dir) {
                    return;
                }
                if !self.git_would(d, &src, false) || !self.git_would(d, &dst, false) {
                    return;
                }
                self.note(format!("d{d} mv {src} {dst}"));
                let node = self.devs[d].disk.remove(&src).expect("exists");
                self.devs[d].disk.insert(dst, node);
            }
            // Flip the exec bit.
            90..=94 => {
                if let Some(p) = self.rng.pick(&nondirs).cloned().filter(|p| self.git_would(d, p, false))
                    && let Some(n) = self.devs[d].disk.get_mut(&p)
                    && matches!(n.kind, NodeKind::File(_))
                {
                    n.exec = !n.exec;
                    n.ctime = ctime();
                    self.trace.push_back(format!("d{d} chmod {p}"));
                }
            }
            // Make a symlink.
            _ => {
                let parent = self.rng.pick(&dirs).expect("root").clone();
                let path = self.file_in(&parent);
                if self.devs[d].disk.get(&path).is_some_and(|n| n.kind == NodeKind::Dir) {
                    return;
                }
                if !self.git_would(d, &path, false) {
                    return;
                }
                let target = format!("../t{}", self.rng.below(3)).into_bytes();
                self.note(format!("d{d} ln -s {path}"));
                let ino = self.ino(d);
                self.devs[d]
                    .disk
                    .insert(path, Node { kind: NodeKind::Symlink(target), exec: true, mtime, ctime: ctime(), ino });
            }
        }
    }

    // ---- scanner ----

    fn row_for(path: &str, n: &Node, key: &ChunkKey, state: LocalState) -> (FileRow, Vec<ChunkRef>) {
        let (size, hash, chunks, target) = match &n.kind {
            NodeKind::File(data) => {
                let dg = digest_bytes(data, key);
                (data.len() as u64, Some(dg.content_hash), dg.chunks, None)
            }
            NodeKind::Dir => (0, None, Vec::new(), None),
            NodeKind::Symlink(t) => (t.len() as u64, None, Vec::new(), Some(t.clone())),
        };
        let row = FileRow {
            path: path.to_string(),
            kind: n.file_kind(),
            size,
            mtime_ns: n.mtime,
            ctime_ns: n.ctime,
            inode: n.ino,
            mode: n.mode(),
            content_hash: hash,
            symlink_target: target,
            local_state: state,
            racy: false,
        };
        (row, chunks)
    }

    /// Compare the model disk against the index and commit changes, like
    /// `wormdrive-scan`'s reconcile; then publish them.
    fn scan(&mut self, d: usize) -> Result<(), String> {
        let key = self.key.clone();
        self.trip(d);
        let dev = &mut self.devs[d];
        let rows = dev.idx.load_files().map_err(|e| e.to_string())?;
        let mut writes: Vec<(FileRow, Option<Vec<ChunkRef>>)> = Vec::new();
        for (path, n) in &dev.disk {
            let row = rows.get(path).filter(|r| r.kind != FileKind::Tombstone && r.local_state != LocalState::Ignored);
            let same_stat = row.is_some_and(|r| {
                r.kind == n.file_kind()
                    && r.mode == n.mode()
                    && match &n.kind {
                        NodeKind::File(data) => {
                            r.size == data.len() as u64
                                && r.mtime_ns == n.mtime
                                && r.ctime_ns == n.ctime
                                && r.inode == n.ino
                        }
                        NodeKind::Dir => true,
                        NodeKind::Symlink(t) => r.symlink_target.as_deref() == Some(&t[..]),
                    }
            });
            if same_stat {
                continue;
            }
            let (new, chunks) = Self::row_for(path, n, &key, LocalState::LocalNewer);
            let content_same = row.is_some_and(|r| {
                r.kind == new.kind
                    && r.content_hash == new.content_hash
                    && (r.mode & 0o111 != 0) == (new.mode & 0o111 != 0)
                    && r.symlink_target == new.symlink_target
            });
            if content_same {
                let state = row.expect("some").local_state;
                writes.push((FileRow { local_state: state, ..new }, None));
            } else {
                writes.push((new, Some(chunks)));
            }
        }
        for (path, r) in &rows {
            if r.kind != FileKind::Tombstone && r.local_state != LocalState::Ignored && !dev.disk.contains_key(path) {
                let t = FileRow {
                    kind: FileKind::Tombstone,
                    size: 0,
                    content_hash: None,
                    symlink_target: None,
                    local_state: LocalState::LocalNewer,
                    ..r.clone()
                };
                writes.push((t, Some(Vec::new())));
            }
        }
        if !writes.is_empty() {
            let res = dev.idx.write(|w| {
                for (r, chunks) in &writes {
                    w.upsert_file(r)?;
                    if let Some(c) = chunks {
                        w.set_chunks(&r.path, c)?;
                    }
                }
                Ok(())
            });
            if self.tolerate(d, res.map_err(Into::into))?.is_none() {
                return Ok(());
            }
            self.trip(d);
        }
        let res = Self::author_all(&mut self.devs[d]);
        if let Some(out) = self.tolerate(d, res)?
            && !out.is_empty()
        {
            self.note(format!("d{d} scan: published"));
            self.enqueue(d, out);
        }
        Ok(())
    }

    /// Publish local changes: everything outside `.git`, then each repository's as
    /// one batch (the daemon waits for the repository to be quiet; here every scan
    /// is a quiet moment).
    fn author_all(dev: &mut Dev) -> Result<Outbox, crate::Error> {
        let mut envs = dev.folder.replica.author_local(&mut dev.idx, false)?;
        let mut out = dev.folder.push(&dev.idx, &envs, None)?;
        for gd in dev.idx.git_dirs_local_newer()? {
            let published = dev.folder.replica.author_git(&mut dev.idx, &gd)?;
            let changes_it = |r: &Record| r.kind != FileKind::Dir && in_checkout(&r.path, &gd);
            if published.records.iter().any(changes_it) {
                dev.checkouts.insert((gd.clone(), checkout(&dev.disk, &gd)));
            }
            envs = published.envs;
            out.extend(dev.folder.push(&dev.idx, &envs, None)?);
        }
        Ok(out)
    }

    // ---- applier ----

    /// Apply repositories whose pending changes are ready, each as a unit, in
    /// apply order. Returns whether anything moved.
    fn apply_repos(&mut self, d: usize) -> Result<bool, String> {
        let mut progress = false;
        let dirs = self.devs[d].idx.git_dirs_pending().map_err(|e| e.to_string())?;
        for gd in dirs {
            let prefix = format!("{gd}/");
            if self.devs[d].busy.iter().any(|p| p.starts_with(&prefix)) {
                continue;
            }
            let plan = {
                let dev = &mut self.devs[d];
                dev.folder.replica.plan_git(&mut dev.idx, &gd, None).map_err(|e| e.to_string())?
            };
            let GitPlan::Ready(mut jobs) = plan else { continue };
            // All or nothing, as the applier does it.
            let dev = &self.devs[d];
            if jobs.iter().any(|j| !Self::disk_matches(&dev.disk, &j.path, j.base.row.as_ref())) {
                self.note(format!("d{d} has to look at {gd} again"));
                self.scan(d)?;
                progress = true;
                continue;
            }
            let has = |r: &Record| r.kind != FileKind::File || self.fetch(d, r).is_some();
            let ready = |j: &Job| (!j.write || has(&j.target)) && j.copies.iter().all(|c| has(&c.record));
            jobs.retain(|j| !j.optional || ready(j));
            if let Some(j) = jobs.iter().find(|j| !ready(j)) {
                self.note(format!("d{d} waits with {gd} for what's in {}", j.path));
                continue;
            }
            self.note(format!("d{d} applies {gd}: {} job(s)", jobs.len()));
            let rank = |j: &Job| {
                let inner = wormdrive_git::split(&j.path).map(|(_, i)| i).unwrap_or(&j.path);
                wormdrive_git::apply_rank(inner, j.target.kind)
            };
            jobs.sort_by(|a, b| rank(a).cmp(&rank(b)).then(a.path.cmp(&b.path)));
            progress |= self.finish(d, jobs)?;
        }
        Ok(progress)
    }

    fn start_jobs(&mut self, d: usize) -> Result<(), String> {
        if self.cfg.git {
            self.apply_repos(d)?;
        }
        let dev = &mut self.devs[d];
        let jobs = dev.folder.replica.plan(&mut dev.idx, &dev.busy, 16).map_err(|e| e.to_string())?;
        for j in jobs {
            if self.watch.as_ref() == Some(&j.path) {
                let pend = dev.idx.pending_for(&j.path).unwrap_or_default();
                self.trace.push_back(format!(
                    "    WATCH d{d} plans {:?}{:?} write={} base {:?} pending {pend:?}",
                    j.target.kind, j.target.version, j.write, j.base.version
                ));
            }
            dev.busy.insert(j.path.clone());
            dev.inflight.push(j);
        }
        Ok(())
    }

    fn finish_one(&mut self, d: usize) -> Result<(), String> {
        if self.devs[d].inflight.is_empty() {
            return Ok(());
        }
        let i = self.rng.below(self.devs[d].inflight.len());
        let job = self.devs[d].inflight.remove(i);
        self.devs[d].busy.remove(&job.path);
        self.finish(d, vec![job]).map(|_| ())
    }

    /// Execute jobs and commit them together. False if none could make progress
    /// (unavailable).
    fn finish(&mut self, d: usize, jobs: Vec<Job>) -> Result<bool, String> {
        let (mut stale, mut moved) = (false, false);
        let mut outcomes = Vec::new();
        for job in jobs {
            self.stats.jobs += 1;
            let outcome = self.execute(d, job);
            let what = match &outcome {
                Outcome::Done { job, .. } => {
                    self.stats.conflict_copies += job.copies.len() as u64;
                    format!(
                        "done {} -> {:?}@{:?}{}{}",
                        job.path,
                        job.target.kind,
                        job.target.version,
                        if job.publish { " (resolved)" } else { "" },
                        job.copies.iter().map(|c| format!(" +copy {}", c.record.path)).collect::<String>()
                    )
                }
                Outcome::Stale { job } => {
                    self.stats.stale += 1;
                    format!("stale {}", job.path)
                }
                Outcome::Unavailable { job } => {
                    self.stats.unavailable += 1;
                    format!("unavailable {}", job.path)
                }
                Outcome::Ignored { job } => format!("ignored {}", job.path),
                Outcome::Collision { job } => format!("collision {}", job.path),
            };
            self.note(format!("d{d} {what}"));
            stale |= matches!(outcome, Outcome::Stale { .. });
            moved |= !matches!(outcome, Outcome::Unavailable { .. });
            outcomes.push(outcome);
        }
        self.trip(d);
        let dev = &mut self.devs[d];
        let res = dev.folder.replica.commit(&mut dev.idx, outcomes).and_then(|envs| {
            let mut out = dev.folder.push(&dev.idx, &envs, None)?;
            // Parent directories created on the way are local changes.
            out.extend(Self::author_all(dev)?);
            Ok(out)
        });
        if let Some(out) = self.tolerate(d, res)? {
            self.enqueue(d, out);
        }
        if stale {
            self.scan(d)?;
        }
        Ok(moved)
    }

    /// Does the model disk at `path` match what the index row says?
    fn disk_matches(disk: &BTreeMap<String, Node>, path: &str, row: Option<&FileRow>) -> bool {
        let n = disk.get(path);
        match row.filter(|r| r.kind != FileKind::Tombstone && r.local_state != LocalState::Ignored) {
            None => n.is_none(),
            Some(r) => n.is_some_and(|n| {
                n.file_kind() == r.kind
                    && n.mode() == r.mode
                    && match &n.kind {
                        NodeKind::File(data) => {
                            data.len() as u64 == r.size
                                && n.mtime == r.mtime_ns
                                && n.ctime == r.ctime_ns
                                && n.ino == r.inode
                        }
                        NodeKind::Dir => true,
                        NodeKind::Symlink(t) => r.symlink_target.as_deref() == Some(&t[..]),
                    }
            }),
        }
    }

    /// Assemble a record's content from chunks found on this device or any device
    /// it's connected to (verifying each chunk id, as the chunk server does).
    fn fetch(&self, d: usize, r: &Record) -> Option<Vec<u8>> {
        let mut sources = vec![d];
        for ((a, b), l) in &self.links {
            if l.up && (*a == d || *b == d) {
                sources.push(if *a == d { *b } else { *a });
            }
        }
        let mut out = Vec::with_capacity(r.size as usize);
        'chunks: for (id, len) in &r.chunks {
            for &s in &sources {
                let dev = &self.devs[s];
                for (path, off, l) in dev.idx.chunk_locations(id).ok()? {
                    if l != *len {
                        continue;
                    }
                    if let Some(Node { kind: NodeKind::File(data), .. }) = dev.disk.get(&path) {
                        let (o, e) = (off as usize, off as usize + l as usize);
                        if e <= data.len() && self.key.id(&data[o..e]) == *id {
                            out.extend_from_slice(&data[o..e]);
                            continue 'chunks;
                        }
                    }
                }
            }
            return None;
        }
        let hash = digest_bytes(&out, &self.key).content_hash;
        (Some(hash) == r.content_hash).then_some(out)
    }

    fn execute(&mut self, d: usize, job: Job) -> Outcome {
        // The index must still say what it said when the job was planned, and the
        // disk must match the index (no unscanned local edits).
        let dev = &self.devs[d];
        let check = |path: &str, base: &crate::replica::Base| {
            let now = dev.idx.get_synced(path).ok().flatten();
            let same_index = match (&now, &base.row) {
                (Some((r, s)), Some(b)) => r == b && s.version == base.version,
                (None, None) => true,
                _ => false,
            };
            same_index && Self::disk_matches(&dev.disk, path, base.row.as_ref())
        };
        if !check(&job.path, &job.base) || job.copies.iter().any(|c| !check(&c.record.path, &c.base)) {
            return Outcome::Stale { job };
        }

        // Gather content first so nothing is half-written.
        let mut contents: HashMap<String, Vec<u8>> = HashMap::new();
        let needs = |r: &Record| r.kind == FileKind::File;
        if job.write && needs(&job.target) {
            match self.fetch(d, &job.target) {
                Some(c) => _ = contents.insert(job.path.clone(), c),
                None => return Outcome::Unavailable { job },
            }
        }
        for c in &job.copies {
            if needs(&c.record) {
                match self.fetch(d, &c.record) {
                    Some(data) => _ = contents.insert(c.record.path.clone(), data),
                    None => return Outcome::Unavailable { job },
                }
            }
        }

        let mut written = Vec::new();
        let mut targets: Vec<(&Record, bool)> = Vec::new();
        if job.write {
            targets.push((&job.target, true));
        }
        for c in &job.copies {
            targets.push((&c.record, false));
        }
        // Check everything can be done before changing anything.
        for (r, _) in &targets {
            if !self.can_place(d, r) {
                return Outcome::Stale { job };
            }
        }
        let targets: Vec<Record> = targets.into_iter().map(|(r, _)| r.clone()).collect();
        for r in &targets {
            self.place(d, r, contents.remove(&r.path), &mut written);
        }
        Outcome::Done { job, written }
    }

    /// Would writing `r` work? Directories must be emptied by their children's
    /// records first, and parents must not be files.
    fn can_place(&self, d: usize, r: &Record) -> bool {
        let disk = &self.devs[d].disk;
        let prefix = format!("{}/", r.path);
        let has_children = disk.range(prefix.clone()..).next().is_some_and(|(k, _)| k.starts_with(&prefix));
        if r.kind != FileKind::Dir && disk.get(&r.path).is_some_and(|n| n.kind == NodeKind::Dir) && has_children {
            return false;
        }
        if r.kind == FileKind::Tombstone {
            return true;
        }
        let mut cur = r.path.as_str();
        while let Some((parent, _)) = cur.rsplit_once('/') {
            if disk.get(parent).is_some_and(|n| n.kind != NodeKind::Dir) {
                return false;
            }
            cur = parent;
        }
        true
    }

    fn place(&mut self, d: usize, r: &Record, content: Option<Vec<u8>>, written: &mut Vec<Written>) {
        let key = self.key.clone();
        if r.kind == FileKind::Tombstone {
            self.devs[d].disk.remove(&r.path);
            return;
        }
        // Parents.
        let parts: Vec<&str> = r.path.split('/').collect();
        for i in 1..parts.len() {
            let parent = parts[..i].join("/");
            if !self.devs[d].disk.contains_key(&parent) {
                let ino = self.ino(d);
                let mtime = self.devs[d].clock;
                let n = Node { kind: NodeKind::Dir, exec: true, mtime, ctime: ctime(), ino };
                let (row, chunks) = Self::row_for(&parent, &n, &key, LocalState::LocalNewer);
                self.devs[d].disk.insert(parent, n);
                written.push(Written { row, chunks });
            }
        }
        let ino = self.ino(d);
        let kind = match r.kind {
            FileKind::File => NodeKind::File(content.unwrap_or_default()),
            FileKind::Dir => NodeKind::Dir,
            FileKind::Symlink => NodeKind::Symlink(r.symlink_target.clone().unwrap_or_default()),
            FileKind::Tombstone => unreachable!(),
        };
        let exec = match r.kind {
            FileKind::File => r.exec,
            _ => true,
        };
        // A directory that's already there stays (same inode); anything else is replaced.
        if r.kind == FileKind::Dir && self.devs[d].disk.get(&r.path).is_some_and(|n| n.kind == NodeKind::Dir) {
            let n = self.devs[d].disk[&r.path].clone();
            let (row, chunks) = Self::row_for(&r.path, &n, &key, LocalState::InSync);
            written.push(Written { row, chunks });
            return;
        }
        let n = Node { kind, exec, mtime: r.mtime_ns, ctime: ctime(), ino };
        let (row, chunks) = Self::row_for(&r.path, &n, &key, LocalState::InSync);
        self.devs[d].disk.insert(r.path.clone(), n);
        written.push(Written { row, chunks });
    }

    // ---- settling ----

    /// Heal every link and run until nothing changes; then compare all trees.
    pub fn settle(&mut self) -> Result<(), String> {
        self.note("---- settle ----".into());
        self.failing = false;
        let mut resynced = false;
        let keys: Vec<_> = self.links.keys().copied().collect();
        for (a, b) in keys {
            self.link_up(a, b);
        }
        for round in 0..200 {
            self.stats.settle_rounds = round + 1;
            let mut progress = false;
            for d in 0..self.devs.len() {
                let before = self.devs[d].folder.replica.frontier().clone();
                self.scan(d)?;
                progress |= self.devs[d].folder.replica.frontier() != &before;
            }
            while self.deliver_one()? {
                progress = true;
            }
            for d in 0..self.devs.len() {
                // Like the daemon's pump: paths tried this round are skipped, so
                // jobs stuck on missing content can't starve the rest.
                for j in std::mem::take(&mut self.devs[d].inflight) {
                    self.devs[d].busy.remove(&j.path);
                    progress |= self.finish(d, vec![j])?;
                }
                let mut tried: HashSet<String> = HashSet::new();
                loop {
                    let jobs = {
                        let dev = &mut self.devs[d];
                        let mut skip = dev.busy.clone();
                        skip.extend(tried.iter().cloned());
                        dev.folder.replica.plan(&mut dev.idx, &skip, 16).map_err(|e| e.to_string())?
                    };
                    if jobs.is_empty() {
                        break;
                    }
                    for j in jobs {
                        tried.insert(j.path.clone());
                        progress |= self.finish(d, vec![j])?;
                    }
                }
                if self.cfg.git {
                    progress |= self.apply_repos(d)?;
                }
            }
            let quiet = self.links.values().all(|l| l.q[0].is_empty() && l.q[1].is_empty());
            if !progress && quiet {
                // One at a time, as the daemons take turns.
                let mut tended = false;
                self.note_gone();
                for d in (0..self.devs.len()).filter(|d| !self.gone.contains(d)).collect::<Vec<_>>() {
                    tended = self.cfg.removals && self.tend_keys(d)?;
                    if tended {
                        break;
                    }
                }
                if tended {
                    continue;
                }
                if resynced {
                    return self.check();
                }
                // As the daemons do every hour: what a removed device compacted is signed again.
                for d in
                    (0..self.devs.len()).filter(|d| !self.gone.is_empty() && !self.gone.contains(d)).collect::<Vec<_>>()
                {
                    self.compact(d)?;
                }
                // The periodic consistency check: it must repair whatever failed.
                resynced = true;
                for d in 0..self.devs.len() {
                    let dev = &mut self.devs[d];
                    let out = dev.folder.compare(&dev.idx);
                    self.enqueue(d, out);
                }
            }
        }
        Err(format!("didn't settle after 200 rounds\n{}", self.describe()))
    }

    /// The devices that weren't removed.
    fn here(&self) -> impl Iterator<Item = (usize, &Dev)> {
        self.devs.iter().enumerate().filter(|(i, _)| !self.gone.contains(i))
    }

    /// Who's removed is what device 0 (which never is) thinks once all have settled: a
    /// removal is forgotten if all who knew of it lose their index. A device that was told
    /// that it's removed stays away all the same.
    fn note_gone(&mut self) -> BTreeSet<usize> {
        let m = self.devs[0].folder.replica.members();
        let removed: BTreeSet<usize> = (0..self.devs.len()).filter(|d| !m.is_trusted(&self.devs[*d].id)).collect();
        let away = (0..self.devs.len()).filter(|d| {
            let dev = &self.devs[*d];
            !dev.folder.replica.members().is_trusted(&dev.id)
        });
        self.gone = away.chain(removed.iter().copied()).collect();
        removed
    }

    fn check(&mut self) -> Result<(), String> {
        let shut_out = self.note_gone();
        // Content that a reset wiped before anyone fetched it is gone for good:
        // records pointing at it stay pending (we never invent a deletion), and
        // those paths can differ. Everything else must converge.
        let mut on_disk: HashSet<wormdrive_chunk::ContentHash> = HashSet::new();
        for (_, dev) in self.here() {
            for n in dev.disk.values() {
                if let NodeKind::File(data) = &n.kind {
                    on_disk.insert(digest_bytes(data, &self.key).content_hash);
                }
            }
        }
        // Log entries can be gone for good too (written by a replica that was reset
        // before anyone else held them). A `.git` record whose batch or whose
        // author's frontier needs one waits for it, and holds its repository.
        let mut best: BTreeMap<ShortId, u64> = BTreeMap::new();
        for (_, dev) in self.here() {
            for (o, &c) in dev.folder.replica.frontier() {
                let e = best.entry(*o).or_default();
                *e = (*e).max(c);
            }
        }
        // What's missing of a removed device's log isn't waited for.
        let removed: HashSet<ShortId> = (self.devs.iter())
            .flat_map(|d| d.idx.devices().unwrap_or_default())
            .filter(|(_, id, _)| self.gone.iter().any(|g| self.devs[*g].id == *id))
            .map(|(s, _, _)| s)
            .collect();
        let needs_lost_entry = |dev: &Dev, o: ShortId, seq: u64| -> bool {
            if best.get(&o).copied().unwrap_or(0) < seq {
                return true;
            }
            let Some(first) = dev.idx.log_record(o, seq).ok().flatten() else { return true };
            let mut s = seq;
            loop {
                let Some(r) = dev.idx.log_record(o, s).ok().flatten() else { return !removed.contains(&o) };
                if first.batch.is_none() || r.batch != first.batch {
                    return false;
                }
                if let Some(deps) = &r.batch_end {
                    return deps.iter().any(|(d, &c)| best.get(d).copied().unwrap_or(0) < c && !removed.contains(d));
                }
                s += 1;
            }
        };
        let mut lost: BTreeSet<String> = BTreeSet::new();
        let mut waiting: Vec<(usize, String)> = Vec::new();
        for (i, dev) in self.here() {
            let paths = dev.idx.pending_paths(None, usize::MAX).map_err(|e| e.to_string())?;
            for path in paths {
                let mut is_lost = false;
                for (o, seq) in dev.idx.pending_for(&path).map_err(|e| e.to_string())? {
                    let r = dev.idx.log_record(o, seq).ok().flatten();
                    if let Some(r) = r
                        && r.kind == FileKind::File
                        && r.content_hash.is_some_and(|h| !on_disk.contains(&h))
                    {
                        is_lost = true;
                    }
                    if wormdrive_git::is_git_path(&path) && needs_lost_entry(dev, o, seq) {
                        is_lost = true;
                    }
                }
                if is_lost {
                    lost.insert(path);
                } else {
                    waiting.push((i, path));
                }
            }
            if dev.idx.has_local_newer().map_err(|e| e.to_string())? {
                return Err(format!("d{i} has unpublished changes\n{}", self.describe()));
            }
        }
        // A repository applies as a unit: one lost path holds the rest of it.
        let lost_repos: BTreeSet<String> =
            lost.iter().filter_map(|l| wormdrive_git::split(l).map(|(r, _)| wormdrive_git::git_dir(r))).collect();
        let in_lost_repo =
            |p: &str| wormdrive_git::split(p).is_some_and(|(r, _)| lost_repos.contains(&wormdrive_git::git_dir(r)));
        // A directory's tombstone waits for its children: fine if one is lost.
        for (i, path) in waiting {
            let prefix = format!("{path}/");
            if in_lost_repo(&path) {
                lost.insert(path);
                continue;
            }
            if !lost.iter().any(|l| l.starts_with(&prefix)) {
                return Err(format!("d{i} still has pending path {path}\n{}", self.describe()));
            }
            lost.insert(path);
        }
        self.stats.lost_paths = lost.len() as u64;
        let affected = |p: &str| {
            in_lost_repo(p)
                || lost.iter().any(|l| {
                    p == l
                        || p.strip_prefix(l.as_str()).is_some_and(|r| r.starts_with('/') || r.starts_with(".conflict-"))
                })
        };
        let view = |dev: &Dev| -> BTreeMap<String, (NodeKind, bool)> {
            dev.disk.iter().filter(|(p, _)| !affected(p)).map(|(p, n)| (p.clone(), (n.kind.clone(), n.exec))).collect()
        };
        // Device 0 is never removed.
        let first = view(&self.devs[0]);
        let writer = self.devs[0].folder.replica.keys().writer();
        if let Some(g) = shut_out.iter().find(|g| self.devs[**g].folder.replica.keys().has_key(writer.0, writer.1)) {
            return Err(format!("d{g} was removed and has the key in use\n{}", self.describe()));
        }
        for (i, dev) in self.here().skip(1) {
            if dev.folder.replica.keys().writer() != writer {
                return Err(format!("d0 and d{i} write with different keys\n{}", self.describe()));
            }
            if dev.folder.replica.digest() != self.devs[0].folder.replica.digest() {
                return Err(format!("d0 and d{i} have different members, removals or grants\n{}", self.describe()));
            }
            if view(dev) != first {
                return Err(format!("d0 and d{i} diverged\n{}", self.describe()));
            }
        }
        self.stats.final_paths = first.len();
        let dirs: Vec<&String> = self.devs[0].disk.keys().filter(|p| p.ends_with(".git")).collect();
        let circling = |dev: &Dev| dirs.iter().filter(|gd| dev.folder.replica.goes_in_circles(gd)).count() as u64;
        self.stats.circles = self.here().map(|(_, dev)| circling(dev)).sum();
        // What's checked out in each repository is what some device had, not a mix.
        let disk = &self.devs[0].disk;
        for (gd, _) in disk.iter().filter(|(p, n)| n.kind == NodeKind::Dir && p.rsplit('/').next() == Some(".git")) {
            let state = checkout(disk, gd);
            let had = |d: &Dev| d.checkouts.contains(&(gd.clone(), state.clone()));
            if !state.is_empty() && !wormdrive_git::is_git_path(gd) && !in_lost_repo(&format!("{gd}/HEAD")) {
                self.stats.checkouts += 1;
                if !self.devs.iter().any(had) {
                    self.stats.mixed.push(format!("{gd}: no device had what's checked out:\n{state}"));
                }
            }
        }
        Ok(())
    }

    /// Everything each device knows about one path: row, version, pending, log.
    pub fn explain(&self, path: &str) -> String {
        let mut s = String::new();
        for (i, dev) in self.devs.iter().enumerate() {
            let _ = writeln!(
                s,
                "d{i} {:?}: disk {:?}",
                dev.folder.replica.short(),
                dev.disk.get(path).map(|n| (&n.kind, n.exec))
            );
            if let Ok(Some((row, sync))) = dev.idx.get_synced(path) {
                let _ = writeln!(
                    s,
                    "    row {:?} state {:?} {:?} author {:?} origin {:?}",
                    row.kind, row.local_state, sync.version, sync.author, sync.origin
                );
            }
            let _ = writeln!(s, "    pending {:?}", dev.idx.pending_for(path).unwrap_or_default());
            let heads = dev.idx.log_heads().unwrap_or_default();
            for (o, _) in heads {
                for e in dev.idx.log_after(o, 0, 100_000).unwrap_or_default() {
                    if let Ok(Some(r)) = dev.idx.log_record(o, e.seq)
                        && r.path == path
                    {
                        let _ =
                            writeln!(s, "    log {:?}/{} {:?} {:?} author {:?}", o, e.seq, r.kind, r.version, r.author);
                    }
                }
            }
        }
        s
    }

    pub fn describe(&self) -> String {
        let mut s = String::new();
        for (i, dev) in self.devs.iter().enumerate() {
            let _ = writeln!(s, "d{i} ({}, replica {:?}):", dev.name, dev.folder.replica.short());
            let _ = writeln!(s, "    frontier {:?}", dev.folder.replica.frontier());
            let _ = writeln!(s, "    log heads {:?}", dev.idx.log_heads().unwrap_or_default());
            let name = |d: &DeviceId| self.devs.iter().find(|o| o.id == *d).map_or("?", |o| o.name.as_str());
            let logs = dev.idx.devices().unwrap_or_default();
            let logs: Vec<_> = logs.iter().map(|(r, d, _)| format!("{r:?} {}", name(d))).collect();
            let _ = writeln!(s, "    logs of: {}", logs.join(", "));
            let m = dev.folder.replica.members();
            for r in m.removed_devices().filter_map(|d| m.removed(d)) {
                let _ = writeln!(s, "    {} removed by {}, keeping {:?}", name(&r.device), name(&r.by), r.keep);
            }
            for (p, n) in &dev.disk {
                let k = match &n.kind {
                    NodeKind::File(data) => format!("file {:?}", String::from_utf8_lossy(&data[..data.len().min(12)])),
                    NodeKind::Dir => "dir".into(),
                    NodeKind::Symlink(t) => format!("link -> {}", String::from_utf8_lossy(t)),
                };
                let sync = dev.idx.get_synced(p).ok().flatten().map(|(_, s)| format!("{:?}", s.version));
                let _ = writeln!(s, "    {p:<40} {k}{} {}", if n.exec { " +x" } else { "" }, sync.unwrap_or_default());
            }
            if let Ok(paths) = dev.idx.pending_paths(None, 50) {
                for p in paths {
                    let keys = dev.idx.pending_for(&p).unwrap_or_default();
                    let _ = writeln!(s, "    pending {p}: {keys:?}");
                }
            }
        }
        let _ = writeln!(s, "last events:\n{}", self.trace());
        s
    }
}
