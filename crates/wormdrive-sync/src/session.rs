//! Log exchange with connected peers (docs/internals/sync-model.md, "Log exchange").
//!
//! At connect, each side sends its frontier; the other replies with the entries it's
//! missing. After that, new entries (ours, or received and new to us) are pushed to
//! every connected peer straight away.
//!
//! We keep track of what each peer holds or has been sent, so nothing is sent twice.
//! Its frontier is the truth: entries it doesn't list there, and that aren't still on
//! their way, were lost or refused, and are sent again.
//!
//! Anything big is sent a window at a time, the next one once the peer has handled the
//! last: neither side ever has a whole log in memory.
//!
//! Membership entries, removals and key grants travel the same way: everything known
//! at connect (if the peer knows something else), then whatever is new, passed on to
//! the other peers.
//!
//! The same code runs on trusted devices (over a [`Replica`]) and blind peers (over
//! a [`crate::BlindLog`]): see [`Log`].

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::ops::DerefMut;

use wormdrive_core::wire::{FolderMsg, Frontier};
use wormdrive_core::{DeviceId, Envelope, KeyGrant, MemberEntry, Removal, ShortId};
use wormdrive_index::Index;

use crate::Error;
use crate::log::{Received, SyncLog};
use crate::replica::{NewKeys, Replica};

/// What log exchange needs from a folder's log beyond what trusted devices and blind
/// peers share ([`SyncLog`]).
pub trait Log: DerefMut<Target = SyncLog> {
    /// Check and store received entries. Returns the ones new to us, to pass on.
    fn receive(&mut self, idx: &mut Index, envs: Vec<Envelope>) -> Result<(Vec<Envelope>, Received), Error>;
    /// Add key grants. Returns the new ones, and the keys among them made out to us.
    fn add_grants(&mut self, idx: &mut Index, grants: Vec<KeyGrant>) -> Result<(Vec<KeyGrant>, NewKeys), Error>;
}

/// About how much an `Entries` message holds. (One entry can be bigger.)
const MSG_BYTES: usize = 1024 * 1024;
/// Messages sent before waiting for the peer to ask for more.
const WINDOW: usize = 4;
/// Changes up to this size are pushed as they happen, even to a peer still catching up.
const PUSH_BYTES: usize = 256 * 1024;

/// Superseded entries told of at a time.
const DROPPED_MSG: usize = 4096;

/// Messages to send: (peer, message).
pub type Outbox = Vec<(DeviceId, FolderMsg)>;

/// Part of a log sent in one message: everything in it after `.1`, up to `.2`.
type Run = (ShortId, u64, u64);

#[derive(Debug, Default)]
struct Peer {
    /// Per log, a seq up to which the peer holds everything (or has been sent it).
    known: Frontier,
    /// `Entries` messages sent on this connection, and received.
    sent: u64,
    seen: u64,
    /// What was in those the peer hadn't handled when we last heard.
    on_the_way: VecDeque<(u64, Vec<Run>)>,
    /// Sending a lot: how far we are in each log, and the message the peer will answer
    /// with `More`.
    catching_up: Option<(Frontier, u64)>,
}

impl Peer {
    fn entries(&mut self, envs: Vec<Envelope>, runs: Vec<Run>, more: bool) -> FolderMsg {
        self.sent += 1;
        runs.iter().for_each(|r| self.advance(r));
        self.on_the_way.push_back((self.sent, runs));
        FolderMsg::Entries { envs, more }
    }

    fn advance(&mut self, &(log, after, to): &Run) {
        let k = self.known.entry(log).or_default();
        if after <= *k {
            *k = to.max(*k);
        }
    }
}

/// The sync side of one folder: its log (a [`Replica`], or a [`crate::BlindLog`] on a
/// blind peer) plus its connected peers.
pub struct Folder<L: Log = Replica> {
    pub replica: L,
    peers: BTreeMap<DeviceId, Peer>,
}

impl<L: Log> Folder<L> {
    pub fn new(replica: L) -> Folder<L> {
        Folder { replica, peers: BTreeMap::new() }
    }

    pub fn peers(&self) -> impl Iterator<Item = &DeviceId> {
        self.peers.keys()
    }

    pub fn is_connected(&self, peer: &DeviceId) -> bool {
        self.peers.contains_key(peer)
    }

    /// A peer that shares this folder connected: tell it what we know and hold.
    pub fn connected(&mut self, peer: DeviceId) -> Outbox {
        self.peers.insert(peer, Peer::default());
        vec![(peer, FolderMsg::Known(self.replica.digest())), (peer, self.frontier_for(&peer))]
    }

    fn frontier_for(&self, peer: &DeviceId) -> FolderMsg {
        FolderMsg::Frontier { held: self.replica.frontier().clone(), seen: self.peers.get(peer).map_or(0, |p| p.seen) }
    }

    /// Membership entries from `from` (a peer), or from this device (`None`: `worm
    /// pair` added a member). New ones are stored and passed on to every other
    /// peer, and we ask everyone for their entries again: some may have been
    /// refused while their author wasn't known to be a member.
    pub fn add_members(
        &mut self,
        idx: &mut Index,
        entries: Vec<MemberEntry>,
        from: Option<DeviceId>,
    ) -> Result<(Outbox, Vec<MemberEntry>), Error> {
        let changed = self.replica.add_members(idx, entries)?;
        let mut out = self.forward(from, || FolderMsg::Members(changed.clone()), !changed.is_empty());
        if !changed.is_empty() {
            out.extend(self.resync());
        }
        Ok((out, changed))
    }

    /// Removals from `from` (or from this device: `worm device remove`). New ones
    /// are stored and passed on.
    pub fn add_removals(
        &mut self,
        idx: &mut Index,
        removals: Vec<Removal>,
        from: Option<DeviceId>,
    ) -> Result<(Outbox, Vec<Removal>), Error> {
        let changed = self.replica.add_removals(idx, removals)?;
        let out = self.forward(from, || FolderMsg::Removals(changed.clone()), !changed.is_empty());
        Ok((out, changed))
    }

    /// Key grants from `from` (or from this device). New ones are stored and passed
    /// on; if one gave us a key, we ask everyone for entries again (some were sealed
    /// with it and refused). Returns the new keys.
    pub fn add_grants(
        &mut self,
        idx: &mut Index,
        grants: Vec<KeyGrant>,
        from: Option<DeviceId>,
    ) -> Result<(Outbox, NewKeys), Error> {
        let (fresh, keys) = self.replica.add_grants(idx, grants)?;
        let mut out = self.forward(from, || FolderMsg::Keys(fresh.clone()), !fresh.is_empty());
        if !keys.is_empty() {
            out.extend(self.resync());
        }
        Ok((out, keys))
    }

    fn forward(&self, from: Option<DeviceId>, msg: impl Fn() -> FolderMsg, any: bool) -> Outbox {
        if !any {
            return Vec::new();
        }
        self.peers.keys().filter(|p| Some(**p) != from).map(|p| (*p, msg())).collect()
    }

    pub fn disconnected(&mut self, peer: &DeviceId) {
        self.peers.remove(peer);
    }

    /// Ask every peer for anything we're missing (periodic consistency check).
    pub fn resync(&self) -> Outbox {
        self.peers.keys().map(|p| (*p, self.frontier_for(p))).collect()
    }

    /// Handle a message from `peer`. Returns replies/forwards, the entries that were
    /// new to us, and receive counters.
    pub fn on_msg(
        &mut self,
        idx: &mut Index,
        peer: DeviceId,
        msg: FolderMsg,
    ) -> Result<(Outbox, Vec<Envelope>, Received), Error> {
        if let FolderMsg::Frontier { held, .. } = &msg {
            self.replica.note_held(idx, peer, held);
        }
        let Some(p) = self.peers.get_mut(&peer) else {
            return Ok((Vec::new(), Vec::new(), Received::default()));
        };
        let nothing_new = |out| Ok((out, Vec::new(), Received::default()));
        match msg {
            FolderMsg::Known(theirs) => {
                let r = &self.replica;
                if theirs == r.digest() {
                    return nothing_new(Vec::new());
                }
                // Members first, so it can accept entries from new devices; then removals
                // and key grants, so it has the keys newer entries need.
                let m = r.members();
                nothing_new(vec![
                    (peer, FolderMsg::Members(m.all().cloned().collect())),
                    (peer, FolderMsg::Removals(m.all_removals().cloned().collect())),
                    (peer, FolderMsg::Keys(r.grants().to_vec())),
                ])
            }
            FolderMsg::Frontier { held, seen } => {
                p.known = held;
                p.on_the_way.retain(|(n, _)| *n > seen);
                let runs: Vec<Run> = p.on_the_way.iter().flat_map(|(_, r)| r.clone()).collect();
                runs.iter().for_each(|r| p.advance(r));
                let asked = p.catching_up.take().map(|(_, n)| n).filter(|n| *n > seen);
                p.catching_up = Some((p.known.clone(), asked.unwrap_or(0)));
                // Not yet at the message it will answer: the next window goes out then.
                let out = if asked.is_some() { Vec::new() } else { self.next_window(idx, peer)? };
                nothing_new(out)
            }
            FolderMsg::More => nothing_new(self.next_window(idx, peer)?),
            FolderMsg::Entries { envs, more } => {
                p.seen += 1;
                let keys: Vec<(ShortId, u64)> = envs.iter().map(|e| (e.replica, e.seq)).collect();
                // If storing them fails, we don't ask for more; our next resync will.
                let (new, stats) = self.replica.receive(idx, envs)?;
                let mut out = Vec::new();
                if more {
                    out.push((peer, FolderMsg::More));
                }
                // The peer holds what it sent, except what we refused: that must be
                // sent again once we can take it.
                let p = self.peers.get_mut(&peer).expect("checked");
                let rejected: HashSet<_> = stats.rejected.iter().copied().collect();
                for (log, seq) in keys {
                    if !rejected.contains(&(log, seq)) {
                        p.advance(&(log, seq - 1, seq));
                    }
                }
                out.extend(self.push(idx, &new, Some(peer))?);
                Ok((out, new, stats))
            }
            FolderMsg::Members(entries) => {
                let (out, changed) = self.add_members(idx, entries, Some(peer))?;
                Ok((out, Vec::new(), Received { members: changed.len(), ..Received::default() }))
            }
            FolderMsg::Removals(removals) => {
                let (out, changed) = self.add_removals(idx, removals, Some(peer))?;
                Ok((out, Vec::new(), Received { removals: changed.len(), ..Received::default() }))
            }
            FolderMsg::Keys(grants) => {
                let (out, keys) = self.add_grants(idx, grants, Some(peer))?;
                Ok((out, Vec::new(), Received { new_keys: keys, ..Received::default() }))
            }
            // Content and blind-peer housekeeping, not log: the driver handles them.
            FolderMsg::Inline(_) | FolderMsg::LiveSet(_) | FolderMsg::Missing(_) => nothing_new(Vec::new()),
        }
    }

    /// Tell a blind peer which entries were superseded since `after`, so it can drop them
    /// too. Returns where to go on from next time.
    pub fn tell_dropped(&mut self, idx: &Index, peer: DeviceId, after: i64) -> Result<(Outbox, i64), Error> {
        let Some(p) = self.peers.get_mut(&peer) else { return Ok((Vec::new(), after)) };
        let mut gone = idx.log_dropped(after, DROPPED_MSG)?;
        // Those dropped together go together.
        if gone.len() == DROPPED_MSG
            && let Some(last) = gone.last().map(|(at, _)| *at).filter(|at| *at != gone[0].0)
        {
            gone.retain(|(at, _)| *at != last);
        }
        let Some(&(at, _)) = gone.last() else { return Ok((Vec::new(), after)) };
        Ok((vec![(peer, p.entries(gone.into_iter().map(|(_, e)| e).collect(), Vec::new(), false))], at))
    }

    /// Send a peer that's catching up the next few messages.
    fn next_window(&mut self, idx: &Index, peer: DeviceId) -> Result<Outbox, Error> {
        let Some(p) = self.peers.get_mut(&peer) else { return Ok(Vec::new()) };
        let Some((mut at, _)) = p.catching_up.take() else { return Ok(Vec::new()) };
        let mut out = Vec::new();
        for i in 0..WINDOW {
            let before = at.clone();
            let envs = self.replica.read_after(idx, &mut at, MSG_BYTES)?;
            if envs.is_empty() {
                break;
            }
            // Past a gap in our own log, the peer isn't taken to hold everything.
            let runs = at
                .iter()
                .map(|(log, &to)| {
                    let ours = self.replica.frontier().get(log).copied().unwrap_or(0);
                    (*log, before.get(log).copied().unwrap_or(0), to.min(ours))
                })
                .filter(|(_, after, to)| to > after)
                .collect();
            // Asked for after the first, so the next window is there in time.
            out.push((peer, p.entries(envs, runs, i == 0)));
        }
        if !out.is_empty() {
            p.catching_up = Some((at, p.sent + 1 - out.len() as u64));
        }
        Ok(out)
    }

    /// Send `envs` to every connected peer (except `except`) that may not have them.
    pub fn push(&mut self, idx: &Index, envs: &[Envelope], except: Option<DeviceId>) -> Result<Outbox, Error> {
        let mut out = Vec::new();
        let mut behind = Vec::new();
        for (id, p) in self.peers.iter_mut().filter(|(id, _)| Some(**id) != except) {
            let send: Vec<&Envelope> =
                envs.iter().filter(|e| e.seq > p.known.get(&e.replica).copied().unwrap_or(0)).collect();
            if send.iter().map(|e| e.wire_size()).sum::<usize>() <= PUSH_BYTES {
                if !send.is_empty() {
                    let runs = send.iter().map(|e| (e.replica, e.seq - 1, e.seq)).collect();
                    out.push((*id, p.entries(send.into_iter().cloned().collect(), runs, false)));
                }
                continue;
            }
            // A lot: a window at a time.
            let known = p.known.clone();
            let (at, _) = p.catching_up.get_or_insert_with(|| {
                behind.push(*id);
                (known, 0)
            });
            for e in send {
                let at = at.entry(e.replica).or_default();
                *at = (*at).min(e.seq - 1);
            }
        }
        for id in behind {
            out.extend(self.next_window(idx, id)?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use wormdrive_core::wire::Role;
    use wormdrive_core::{FileKind, FolderId, Record, ShortId, VersionVector};
    use wormdrive_crypto::{DeviceKey, FolderKey, FolderKeys, grant_key, sign_member, sign_removal};

    use crate::blind::BlindLog;
    use crate::replica::Crypto;
    use wormdrive_index::{FileRow, LocalState};

    const FOLDER: FolderId = FolderId([1; 16]);

    fn keys() -> Arc<FolderKeys> {
        Arc::new(FolderKeys::new(FOLDER, &[(0, [5; 32].into())]).unwrap())
    }

    fn dev(n: u8) -> DeviceKey {
        DeviceKey::from_secret(&[n; 32])
    }

    /// Everyone in the tests is a member, added by device 1.
    fn members() -> Vec<MemberEntry> {
        let root = dev(1);
        (1..=9)
            .map(|n| sign_member(&root, FOLDER, &dev(n).identity(), &format!("d{n}"), Role::Trusted, n as i64))
            .collect()
    }

    fn entry(origin: u8, replica: ShortId, seq: u64) -> Envelope {
        keys().seal_record(&dev(origin), replica, seq, &rec(replica, seq))
    }

    fn rec(replica: ShortId, seq: u64) -> Record {
        Record {
            path: format!("d{seq}"),
            version: [(replica, seq)].into_iter().collect::<VersionVector>(),
            kind: FileKind::Dir,
            exec: true,
            mtime_ns: 0,
            size: 0,
            content_hash: None,
            chunks: Vec::new(),
            symlink_target: None,
            author: replica,
            committed_ns: 0,
            batch: None,
            batch_end: None,
        }
    }

    fn folder(id: u8, replica: u32) -> (Folder, Index) {
        let mut idx = Index::open_in_memory().unwrap();
        let crypto = Crypto { keys: keys(), signer: dev(id), root: dev(1).root_id() };
        let mut r = Replica::open_seeded(&mut idx, crypto, "x", ShortId(replica)).unwrap();
        r.add_members(&mut idx, members()).unwrap();
        (Folder::new(r), idx)
    }

    fn entries(envs: Vec<Envelope>) -> FolderMsg {
        FolderMsg::Entries { envs, more: false }
    }

    fn frontier(held: &[(ShortId, u64)], seen: u64) -> FolderMsg {
        FolderMsg::Frontier { held: held.iter().copied().collect(), seen }
    }

    /// Pass messages between two folders until there are none left.
    fn exchange(a: &mut (Folder, Index), b: &mut (Folder, Index), from_a: Outbox, from_b: Outbox) {
        let (ida, idb) = (a.0.replica.me(), b.0.replica.me());
        let mut q: VecDeque<(bool, FolderMsg)> = from_a.into_iter().map(|(_, m)| (true, m)).collect();
        q.extend(from_b.into_iter().map(|(_, m)| (false, m)));
        while let Some((to_b, m)) = q.pop_front() {
            let (to, from) = if to_b { (&mut *b, ida) } else { (&mut *a, idb) };
            if let Ok((out, _, _)) = to.0.on_msg(&mut to.1, from, m) {
                q.extend(out.into_iter().map(|(_, m)| (!to_b, m)));
            }
        }
    }

    /// What the others still need of a file that's ignored here, or changed and not
    /// published yet, is in the live set: blind peers would drop it otherwise.
    #[test]
    fn live_chunks_of_files_that_differ_here() {
        use wormdrive_chunk::{ChunkId, ChunkRef, ContentHash};
        let mut f = folder(1, 1);
        let id = |n: u8| ChunkId([n; 32]);
        let row = |path: &str, state| FileRow {
            path: path.into(),
            kind: FileKind::File,
            size: 3,
            mtime_ns: 1,
            ctime_ns: 1,
            inode: 1,
            mode: 0o644,
            content_hash: Some(ContentHash([1; 32])),
            symlink_target: None,
            local_state: state,
            racy: false,
        };
        let names = [("ignored", 1), ("changed", 2)];
        f.1.write(|w| {
            names.iter().try_for_each(|(p, n)| {
                w.upsert_file(&row(p, LocalState::LocalNewer))?;
                w.set_chunks(p, &[ChunkRef { id: id(*n), offset: 0, len: 3 }])
            })
        })
        .unwrap();
        let envs = f.0.replica.author_local(&mut f.1, false).unwrap();
        assert_eq!(f.1.live_chunks().unwrap().1, [id(1), id(2)]);
        // As the scanner leaves them.
        f.1.write(|w| {
            w.upsert_file(&row("ignored", LocalState::Ignored))?;
            w.delete_chunks("ignored")?;
            w.upsert_file(&row("changed", LocalState::LocalNewer))?;
            w.set_chunks("changed", &[ChunkRef { id: id(3), offset: 0, len: 3 }])
        })
        .unwrap();
        let (knows, ids) = f.1.live_chunks().unwrap();
        assert_eq!(ids, [id(1), id(2), id(3)]);
        assert_eq!(knows, [(ShortId(1), envs.len() as u64)].into());
    }

    /// Which devices know everything a blind peer holds, so that it can drop what they
    /// don't need.
    #[test]
    fn entries_a_device_doesnt_know() {
        let mut idx = Index::open_in_memory().unwrap();
        let mut list = members();
        list.push(sign_member(&dev(1), FOLDER, &dev(50).identity(), "nas", Role::Blind, 60));
        let mut b = Folder::new(BlindLog::open(&idx, FOLDER, dev(1).root_id(), dev(50).id()).unwrap());
        let one = dev(1).id();
        b.connected(one);
        b.on_msg(&mut idx, one, FolderMsg::Members(list)).unwrap();
        let envs = vec![entry(1, ShortId(11), 1), entry(2, ShortId(22), 1), entry(2, ShortId(22), 2)];
        assert_eq!(b.on_msg(&mut idx, one, entries(envs)).unwrap().1.len(), 3);
        let unknown = |b: &Folder<BlindLog>, held: &[(u32, u64)]| {
            b.replica.unknown_to(&held.iter().map(|(r, s)| (ShortId(*r), *s)).collect())
        };
        assert_eq!(unknown(&b, &[]), 3);
        assert_eq!(unknown(&b, &[(11, 1), (22, 1)]), 1);
        assert_eq!(unknown(&b, &[(11, 5), (22, 2), (33, 9)]), 0);
        // Of a removed device's, only what its removal kept counts: nobody gets the rest.
        let gone = sign_removal(&dev(1), FOLDER, dev(2).id(), vec![(ShortId(22), 1)], 70);
        b.on_msg(&mut idx, one, FolderMsg::Removals(vec![gone])).unwrap();
        assert_eq!(unknown(&b, &[(11, 1), (22, 1)]), 0);
        assert!(unknown(&b, &[(11, 1)]) > 0);
    }

    /// Author `n` directories on `f`.
    fn author(f: &mut (Folder, Index), from: usize, n: usize) -> Vec<Envelope> {
        f.1.write(|w| {
            for i in from..from + n {
                w.upsert_file(&FileRow {
                    path: format!("dir{i}"),
                    kind: FileKind::Dir,
                    size: 0,
                    mtime_ns: 1,
                    ctime_ns: 1,
                    inode: 1,
                    mode: 0o40755,
                    content_hash: None,
                    symlink_target: None,
                    local_state: LocalState::LocalNewer,
                    racy: false,
                })?;
            }
            Ok(())
        })
        .unwrap();
        f.0.replica.author_local(&mut f.1, false).unwrap()
    }

    /// Two members, connected and in sync.
    fn pair() -> ((Folder, Index), (Folder, Index)) {
        let (mut a, mut b) = (folder(1, 1), folder(2, 2));
        let (oa, ob) = (a.0.connected(dev(2).id()), b.0.connected(dev(1).id()));
        exchange(&mut a, &mut b, oa, ob);
        (a, b)
    }

    /// Entries a full disk kept us from storing aren't claimed, and the next
    /// resync on the same connection brings them.
    #[test]
    fn entries_lost_to_a_full_disk_are_sent_again() {
        let (mut a, mut b) = pair();
        let envs = author(&mut a, 0, 5);
        let out = a.0.push(&a.1, &envs, None).unwrap();
        b.1.fail_commits(1);
        exchange(&mut a, &mut b, out, Vec::new());
        assert_eq!(b.0.replica.frontier().get(&ShortId(1)), None);
        let envs = author(&mut a, 5, 1);
        let out = a.0.push(&a.1, &envs, None).unwrap();
        exchange(&mut a, &mut b, out, Vec::new());
        let ask = b.0.resync();
        exchange(&mut a, &mut b, Vec::new(), ask);
        assert_eq!(b.0.replica.frontier().get(&ShortId(1)), Some(&6));
        assert_eq!(b.0.replica.frontier(), &b.1.frontier().unwrap());
    }

    /// A failed write of our own entries leaves no gap in our log.
    #[test]
    fn a_failed_write_leaves_no_gap_in_our_log() {
        let (mut f, mut idx) = folder(1, 1);
        let mut a = (f, idx);
        author(&mut a, 0, 2);
        a.1.fail_commits(2); // the rows, then (again) the entries
        assert!(a.1.write(|_| Ok(())).is_err());
        a.1.fail_commits(0);
        a.1.write(|w| w.set_local_state("dir0", LocalState::LocalNewer)).unwrap();
        a.1.fail_commits(1);
        (f, idx) = a;
        assert!(f.replica.author_local(&mut idx, false).is_err());
        let envs = f.replica.author_local(&mut idx, false).unwrap();
        assert_eq!(envs.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![3]);
    }

    /// Removals that couldn't be stored aren't taken as known.
    #[test]
    fn a_removal_that_was_not_stored_is_taken_again() {
        let (mut f, mut idx) = folder(1, 1);
        let r = sign_removal(&dev(1), FOLDER, dev(3).id(), vec![], 50);
        idx.fail_commits(1);
        assert!(f.add_removals(&mut idx, vec![r.clone()], None).is_err());
        assert_eq!(f.add_removals(&mut idx, vec![r], None).unwrap().1.len(), 1);
        assert_eq!(idx.removals().unwrap().len(), 1);
    }

    /// A long log goes out in messages of bounded size, a few at a time, and
    /// arrives whole.
    #[test]
    fn a_long_log_is_sent_in_pieces() {
        let (mut a, mut b) = (folder(1, 1), folder(2, 2));
        let name = "x".repeat(200);
        a.1.write(|w| {
            (0..40_000u32).try_for_each(|i| {
                w.upsert_file(&FileRow {
                    path: format!("{i}{name}"),
                    kind: FileKind::Dir,
                    size: 0,
                    mtime_ns: 1,
                    ctime_ns: 1,
                    inode: 1,
                    mode: 0o40755,
                    content_hash: None,
                    symlink_target: None,
                    local_state: LocalState::LocalNewer,
                    racy: false,
                })
            })
        })
        .unwrap();
        a.0.replica.author_local(&mut a.1, false).unwrap();
        a.0.connected(dev(2).id());
        let (out, _, _) = a.0.on_msg(&mut a.1, dev(2).id(), frontier(&[], 0)).unwrap();
        assert_eq!(out.len(), WINDOW);
        for (_, m) in &out {
            assert!(wormdrive_core::wire::encode(m).len() < 2 * MSG_BYTES);
        }
        let ask = b.0.connected(dev(1).id());
        a.0.disconnected(&dev(2).id());
        let hello = a.0.connected(dev(2).id());
        exchange(&mut a, &mut b, hello, ask);
        assert_eq!(b.0.replica.frontier().get(&ShortId(1)), Some(&40_000));
        // Everything that followed was a conversation, not a second copy.
        assert!(a.0.peers[&dev(2).id()].sent < 60);
    }

    fn sent_seqs(out: &Outbox, to: DeviceId) -> Vec<u64> {
        out.iter()
            .filter(|(p, _)| *p == to)
            .flat_map(|(_, m)| match m {
                FolderMsg::Entries { envs, .. } => envs.iter().map(|e| e.seq).collect(),
                _ => Vec::new(),
            })
            .collect()
    }

    /// A relay whose log has a gap answers a frontier with what it has past the
    /// gap; when the gap's entry arrives later it must still be pushed.
    #[test]
    fn gap_entries_are_pushed_after_frontier_reply() {
        let (src, c, b) = (dev(9).id(), dev(3).id(), dev(2).id());
        let src_rep = ShortId(99);
        let (mut relay, mut idx) = folder(1, 1);
        relay.connected(src);
        relay.connected(c);
        // The relay gets 1 and 3 (2 is still in flight elsewhere).
        relay.on_msg(&mut idx, src, entries(vec![entry(9, src_rep, 1), entry(9, src_rep, 3)])).unwrap();
        // b connects holding nothing: it's sent 1 and 3.
        relay.connected(b);
        let (out, _, _) = relay.on_msg(&mut idx, b, frontier(&[], 0)).unwrap();
        assert_eq!(sent_seqs(&out, b), vec![1, 3]);
        // 2 arrives (from c): b must get it.
        let (out, _, _) = relay.on_msg(&mut idx, c, entries(vec![entry(9, src_rep, 2)])).unwrap();
        assert_eq!(sent_seqs(&out, b), vec![2]);
    }

    /// Entries from outsiders, forged or altered entries are refused, and a peer
    /// isn't assumed to hold them.
    #[test]
    fn refuses_forged_and_outsider_entries() {
        let (mut f, mut idx) = folder(1, 1);
        let peer = dev(2).id();
        f.connected(peer);
        // Device 20 isn't a member.
        let outsider = keys().seal_record(&DeviceKey::from_secret(&[20; 32]), ShortId(50), 1, &rec(ShortId(50), 1));
        let mut altered = entry(9, ShortId(51), 1);
        altered.payload[40] ^= 1;
        let mut wrong_signer = entry(9, ShortId(52), 1);
        wrong_signer.origin = dev(3).id();
        let other_key = FolderKeys::new(FOLDER, &[(0, [6; 32].into())]).unwrap();
        let wrong_key = other_key.seal_record(&dev(9), ShortId(53), 1, &rec(ShortId(53), 1));
        let good = entry(9, ShortId(54), 1);
        let (_, new, stats) =
            f.on_msg(&mut idx, peer, entries(vec![outsider, altered, wrong_signer, wrong_key, good])).unwrap();
        assert_eq!(new.len(), 1);
        assert_eq!(stats.unknown, 1);
        assert_eq!(stats.invalid, 3);
        assert_eq!(f.replica.frontier().get(&ShortId(54)), Some(&1));
        assert_eq!(f.replica.frontier().get(&ShortId(51)), None);
        // The peer isn't taken to hold the altered 51:1: when the real one arrives
        // from someone else, it's passed on.
        let c = dev(3).id();
        f.connected(c);
        let (out, new, _) = f.on_msg(&mut idx, c, entries(vec![entry(9, ShortId(51), 1)])).unwrap();
        assert_eq!(new.len(), 1);
        assert_eq!(sent_seqs(&out, peer), vec![1]);
    }

    /// An entry refused because its author wasn't a member yet is accepted once
    /// the membership entry arrives: the peer, asked again, sends it again.
    #[test]
    fn entries_wait_for_membership() {
        let (mut a, mut b) = pair();
        let newcomer = DeviceKey::from_secret(&[30; 32]);
        let add = sign_member(&dev(2), FOLDER, &newcomer.identity(), "new", Role::Trusted, 100);
        // b knows the newcomer and has its entry; a doesn't yet.
        b.0.add_members(&mut b.1, vec![add.clone()], None).unwrap();
        let e = keys().seal_record(&newcomer, ShortId(60), 1, &rec(ShortId(60), 1));
        let (new, _) = b.0.replica.receive(&mut b.1, vec![e]).unwrap();
        let out = b.0.push(&b.1, &new, None).unwrap();
        exchange(&mut a, &mut b, Vec::new(), out);
        assert_eq!(a.0.replica.frontier().get(&ShortId(60)), None);
        let (out, _) = a.0.add_members(&mut a.1, vec![add], None).unwrap();
        exchange(&mut a, &mut b, out, Vec::new());
        assert_eq!(a.0.replica.frontier().get(&ShortId(60)), Some(&1));
        assert_eq!(a.0.replica.name_of(ShortId(60)), "new");
    }

    fn received_seqs(new: &[Envelope]) -> Vec<u64> {
        new.iter().map(|e| e.seq).collect()
    }

    /// 1 removes 3 and rotates: 2 gets the removal and its key from 1, then takes
    /// 1's entries under the new key; 3's entries past what the removal kept are
    /// refused, those within it accepted.
    #[test]
    fn removal_and_rotation() {
        let (mut f2, mut idx2) = folder(2, 2);
        let (one, three) = (dev(1).id(), dev(3).id());
        f2.connected(one);
        f2.connected(three);
        // 3 wrote two entries before it was removed.
        let (_, new, _) =
            f2.on_msg(&mut idx2, three, entries(vec![entry(3, ShortId(30), 1), entry(3, ShortId(30), 2)])).unwrap();
        assert_eq!(new.len(), 2);
        let removal = sign_removal(&dev(1), FOLDER, three, vec![(ShortId(30), 2)], 50);
        let k1: FolderKey = [42u8; 32].into();
        let grants: Vec<_> = [dev(1), dev(2)]
            .iter()
            .map(|d| d.identity())
            .map(|to| grant_key(&dev(1), FOLDER, 1, &k1, &to, 50).unwrap())
            .collect();
        let new_keys = keys().with_key(1, k1.clone());
        // An entry under the new key before the key: waits.
        let e_new = new_keys.seal_record(&dev(1), ShortId(10), 1, &rec(ShortId(10), 1));
        let (_, new, st) = f2.on_msg(&mut idx2, one, entries(vec![e_new.clone()])).unwrap();
        assert!(new.is_empty());
        assert_eq!((st.unknown, st.invalid), (1, 0));
        let (out, _, st) = f2.on_msg(&mut idx2, one, FolderMsg::Removals(vec![removal])).unwrap();
        assert_eq!(st.removals, 1);
        assert!(out.iter().any(|(p, m)| *p == three && matches!(m, FolderMsg::Removals(_))), "passed on");
        assert!(!f2.replica.members().is_trusted(&three));
        let (out, _, st) = f2.on_msg(&mut idx2, one, FolderMsg::Keys(grants)).unwrap();
        assert_eq!(st.new_keys, vec![1]);
        assert_eq!(f2.replica.keys().current_epoch(), 1);
        assert!(out.iter().any(|(p, m)| *p == one && matches!(m, FolderMsg::Frontier { .. })), "asks again");
        let (_, new, _) = f2.on_msg(&mut idx2, one, entries(vec![e_new])).unwrap();
        assert_eq!(received_seqs(&new), vec![1]);
        // 3 keeps writing with the old key: refused past seq 2.
        let (_, new, st) = f2.on_msg(&mut idx2, three, entries(vec![entry(3, ShortId(30), 3)])).unwrap();
        assert!(new.is_empty());
        assert_eq!(st.unknown, 1);
        // Our own entries now use the new epoch.
        let env = f2.replica.keys().seal_record(&dev(2), ShortId(2), 1, &rec(ShortId(2), 1));
        assert_eq!(env.epoch, 1);
    }

    /// A member that no one granted the new key gets it from any that has it.
    #[test]
    fn a_missing_grant_is_made_up_for() {
        let (mut a, mut b) = pair();
        let k1: FolderKey = [42u8; 32].into();
        let mine = grant_key(&dev(1), FOLDER, 1, &k1, &dev(1).identity(), 50).unwrap();
        a.0.add_grants(&mut a.1, vec![mine], None).unwrap();
        let all = a.0.replica.missing_grants();
        assert!(all.contains(&(1, dev(2).id())) && !all.contains(&(1, dev(1).id())));
        let g = all.iter().flat_map(|m| a.0.replica.grant(m).unwrap()).collect();
        let (out, _) = a.0.add_grants(&mut a.1, g, None).unwrap();
        assert!(a.0.replica.missing_grants().is_empty());
        exchange(&mut a, &mut b, out, Vec::new());
        assert!(b.0.replica.keys().has_key(1, &k1));
    }

    /// Superseded entries lose their payload once everyone has what replaced them, a
    /// blind peer is told, and a new device still gets the whole log, through it.
    #[test]
    fn superseded_entries_are_dropped() {
        let (mut a, mut b) = (folder(1, 1), folder(2, 2));
        for _ in 0..3 {
            author(&mut a, 0, 1);
        }
        let all = |f: &Folder| f.replica.members().entries().map(|m| m.device).collect::<Vec<_>>();
        let compact = |f: &(Folder, Index)| f.1.log_dropped(0, 99).unwrap().len();
        a.0.replica.compact(&mut a.1, (ShortId(0), 0), 99, 0).unwrap();
        assert_eq!(compact(&a), 0, "others may not have it");
        let held = a.0.replica.frontier().clone();
        for m in all(&a.0).into_iter().filter(|m| *m != dev(1).id()) {
            a.0.connected(m);
            a.0.on_msg(&mut a.1, m, FolderMsg::Frontier { held: held.clone(), seen: 0 }).unwrap();
        }
        // A blind peer has them whole.
        let mut bidx = Index::open_in_memory().unwrap();
        let mut list = members();
        list.push(sign_member(&dev(1), FOLDER, &dev(50).identity(), "nas", Role::Blind, 60));
        let mut blind = Folder::new(BlindLog::open(&bidx, FOLDER, dev(1).root_id(), dev(50).id()).unwrap());
        blind.connected(dev(1).id());
        blind.on_msg(&mut bidx, dev(1).id(), FolderMsg::Members(list.clone())).unwrap();
        let whole = a.1.log_after(ShortId(1), 0, 1 << 20).unwrap();
        blind.on_msg(&mut bidx, dev(1).id(), entries(whole)).unwrap();

        a.0.replica.compact(&mut a.1, (ShortId(0), 0), 99, 0).unwrap();
        assert_eq!(compact(&a), 2);
        a.0.connected(dev(50).id());
        let (out, at) = a.0.tell_dropped(&a.1, dev(50).id(), 0).unwrap();
        assert!(a.0.tell_dropped(&a.1, dev(50).id(), at).unwrap().0.is_empty());
        for (_, m) in out {
            blind.on_msg(&mut bidx, dev(1).id(), m).unwrap();
        }
        let left = bidx.log_after(ShortId(1), 0, 1 << 20).unwrap();
        assert_eq!(left.iter().map(|e| e.payload.is_empty()).collect::<Vec<_>>(), [true, true, false]);

        b.0.add_members(&mut b.1, list, None).unwrap();
        b.0.connected(dev(50).id());
        // One that claims a live entry was superseded needs a trusted member's word.
        let last = left[2].clone();
        let forged = FolderKeys::drop_payload(&dev(50), &last);
        let (_, _, st) = b.0.on_msg(&mut b.1, dev(50).id(), entries(vec![forged])).unwrap();
        assert_eq!((st.new, st.unknown), (0, 1));
        b.0.on_msg(&mut b.1, dev(50).id(), entries(left)).unwrap();
        assert_eq!(b.0.replica.frontier().get(&ShortId(1)), Some(&3));
        assert_eq!(b.1.pending_count().unwrap(), 1);
    }

    /// Trusted 1 → blind 5 → trusted 2: the blind peer stores what it can't read
    /// and passes it on; 2 gets everything, members and grants included.
    #[test]
    fn blind_peer_stores_and_forwards() {
        let mut bidx = Index::open_in_memory().unwrap();
        let blind_dev = DeviceKey::from_secret(&[50; 32]);
        let mut list = members();
        list.push(sign_member(&dev(1), FOLDER, &blind_dev.identity(), "nas", Role::Blind, 60));
        let log = BlindLog::open(&bidx, FOLDER, dev(1).root_id(), blind_dev.id()).unwrap();
        let mut blind = Folder::new(log);
        let (one, two) = (dev(1).id(), dev(2).id());
        blind.connected(one);
        blind.on_msg(&mut bidx, one, FolderMsg::Members(list)).unwrap();
        assert_eq!(blind.replica.members().role(&blind_dev.id()), Some(Role::Blind));
        let grant = grant_key(&dev(1), FOLDER, 1, &[1; 32].into(), &dev(2).identity(), 1).unwrap();
        blind.on_msg(&mut bidx, one, FolderMsg::Keys(vec![grant])).unwrap();
        let (_, new, st) =
            blind.on_msg(&mut bidx, one, entries(vec![entry(1, ShortId(11), 1), entry(1, ShortId(11), 2)])).unwrap();
        assert_eq!((new.len(), st.invalid), (2, 0));
        // A tampered entry is refused even without the key.
        let mut bad = entry(1, ShortId(11), 3);
        bad.payload[5] ^= 1;
        let (_, _, st) = blind.on_msg(&mut bidx, one, entries(vec![bad])).unwrap();
        assert_eq!(st.invalid, 1);
        assert!(bidx.log_record(ShortId(11), 1).unwrap().is_none(), "nothing decrypted");

        // 2 connects later: it gets members, grants and entries from the blind peer.
        let (mut f2, mut idx2) = folder(2, 2);
        let mut q: VecDeque<(bool, FolderMsg)> = blind.connected(two).into_iter().map(|(_, m)| (true, m)).collect();
        q.extend(f2.connected(blind_dev.id()).into_iter().map(|(_, m)| (false, m)));
        while let Some((to_two, m)) = q.pop_front() {
            let (out, _, _) = if to_two {
                f2.on_msg(&mut idx2, blind_dev.id(), m).unwrap()
            } else {
                blind.on_msg(&mut bidx, two, m).unwrap()
            };
            q.extend(out.into_iter().map(|(_, m)| (!to_two, m)));
        }
        assert_eq!(f2.replica.keys().current_epoch(), 1);
        assert_eq!(f2.replica.frontier().get(&ShortId(11)), Some(&2));
    }
}
