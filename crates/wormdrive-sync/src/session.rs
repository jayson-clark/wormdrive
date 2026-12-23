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
    /// The membership list changed.
    fn members_changed(&mut self) {}
    /// The log this device writes.
    fn own_log(&self) -> Option<ShortId> {
        None
    }
    /// A peer has other entries of a log of ours than we do, past `agreed`. It's about to
    /// send them.
    fn doubt(&mut self, _log: ShortId, _agreed: u64) {}
}

/// About how much an `Entries` message holds. (One entry can be bigger.)
const MSG_BYTES: usize = 1024 * 1024;
/// Messages sent before waiting for the peer to ask for more.
const WINDOW: usize = 4;
/// Changes up to this size are pushed as they happen, even to a peer still catching up.
const PUSH_BYTES: usize = 256 * 1024;

/// Superseded entries told of at a time.
const DROPPED_MSG: usize = 4096;

/// Entries a peer wrote twice, to tell it of ([`FolderMsg::Frontier`]).
const YOURS_MAX: usize = 64;

/// Messages to send: (peer, message).
pub type Outbox = Vec<(DeviceId, FolderMsg)>;

/// Part of a log sent in one message: everything in it after `.1`, up to `.2`.
type Run = (ShortId, u64, u64);

#[derive(Debug, Default)]
struct Peer {
    /// It said what it holds, and that agrees with our own log. Until then it's sent none of
    /// that: it could have others with the same numbers ([`Folder::compare_own`]).
    heard: bool,
    /// It was asked for those.
    asked: bool,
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

/// How the signature of a log entry starts. (It stays when the payload is dropped.)
fn signed(idx: &Index, log: ShortId, seq: u64) -> Option<[u8; 16]> {
    idx.log_get(log, seq).ok()??.signature.get(..16)?.try_into().ok()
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
    pub fn connected(&mut self, idx: &Index, peer: DeviceId) -> Outbox {
        self.peers.insert(peer, Peer::default());
        vec![(peer, FolderMsg::Known(self.replica.digest())), (peer, self.frontier_for(idx, &peer))]
    }

    fn frontier_for(&self, idx: &Index, peer: &DeviceId) -> FolderMsg {
        let held = self.replica.holds();
        let mut yours = Vec::new();
        for log in self.replica.maybe_by(peer) {
            let from = held.get(&log).copied().unwrap_or(0);
            let last = idx.log_first(log, from).unwrap_or_default();
            let seqs = last.into_iter().chain(self.replica.twice(log).filter(|s| Some(*s) != last).take(YOURS_MAX));
            yours.extend(seqs.filter_map(|seq| Some((log, seq, signed(idx, log, seq)?))));
        }
        FolderMsg::Frontier { held, seen: self.peers.get(peer).map_or(0, |p| p.seen), yours }
    }

    /// Does what `peer` holds of our own logs agree with ours? If not, this index was rolled
    /// back after entries went out (a restored snapshot). Then `held` is changed to what we
    /// last agreed on, and asking with that brings everything after it ([`Log::doubt`]).
    /// Returns the logs that differ.
    fn compare_own(
        &mut self,
        idx: &Index,
        peer: DeviceId,
        held: &mut Frontier,
        yours: &[(ShortId, u64, [u8; 16])],
    ) -> Frontier {
        let mut differ = Frontier::new();
        if self.replica.own_log().is_none() {
            return differ;
        }
        for (log, seq, sig) in yours {
            if self.replica.device_of(*log) == Some(self.replica.me()) && signed(idx, *log, *seq) != Some(*sig) {
                let before = self.replica.held_by(&peer).and_then(|f| f.get(log)).copied().unwrap_or(0);
                let agreed = differ.entry(*log).or_insert(before);
                *agreed = (*agreed).min(seq.saturating_sub(1));
            }
        }
        for (log, agreed) in &differ {
            held.insert(*log, *agreed);
            self.replica.doubt(*log, *agreed);
        }
        differ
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
        if !changed.is_empty() {
            self.replica.members_changed();
        }
        let mut out = self.forward(from, || FolderMsg::Members(changed.clone()), !changed.is_empty());
        if !changed.is_empty() {
            out.extend(self.resync(idx));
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
        if !changed.is_empty() {
            self.replica.members_changed();
        }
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
            out.extend(self.resync(idx));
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

    /// The periodic consistency check: compare what we know and hold with every peer. It
    /// repairs whatever couldn't be stored when it came (a full disk).
    pub fn compare(&mut self, idx: &Index) -> Outbox {
        // (Once per connection for logs that ended: peers go on having different versions.)
        self.peers.values_mut().filter(|p| !p.heard).for_each(|p| p.asked = false);
        let known = self.replica.digest();
        self.peers.keys().map(|p| (*p, FolderMsg::Known(known))).chain(self.resync(idx)).collect()
    }

    /// Ask every peer for entries we're missing.
    pub fn resync(&self, idx: &Index) -> Outbox {
        self.peers.keys().map(|p| (*p, self.frontier_for(idx, p))).collect()
    }

    /// Handle a message from `peer`. Returns replies/forwards, the entries that were
    /// new to us, and receive counters.
    pub fn on_msg(
        &mut self,
        idx: &mut Index,
        peer: DeviceId,
        mut msg: FolderMsg,
    ) -> Result<(Outbox, Vec<Envelope>, Received), Error> {
        let mut differ = Frontier::new();
        if let FolderMsg::Frontier { held, yours, .. } = &mut msg {
            differ = self.compare_own(idx, peer, held, yours);
            self.replica.note_held(idx, peer, held);
        }
        let mut ask = (!differ.is_empty()).then(|| self.frontier_for(idx, &peer));
        if let Some(FolderMsg::Frontier { held, .. }) = &mut ask {
            held.extend(differ.iter().map(|(log, agreed)| (*log, *agreed)));
        }
        let heard = self.replica.own_log().is_none_or(|l| !differ.contains_key(&l));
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
                    (peer, FolderMsg::Keys(r.valid_grants().cloned().collect())),
                ])
            }
            FolderMsg::Frontier { held, seen, .. } => {
                p.known = held;
                p.on_the_way.retain(|(n, _)| *n > seen);
                let runs: Vec<Run> = p.on_the_way.iter().flat_map(|(_, r)| r.clone()).collect();
                runs.iter().for_each(|r| p.advance(r));
                let asked = p.catching_up.take().map(|(_, n)| n).filter(|n| *n > seen);
                p.catching_up = Some((p.known.clone(), asked.unwrap_or(0)));
                p.heard = heard;
                // (Two that were both rolled back would go on asking each other.)
                let ask = ask.filter(|_| !std::mem::replace(&mut p.asked, true));
                // Not yet at the message it will answer: the next window goes out then.
                let mut out = if asked.is_some() { Vec::new() } else { self.next_window(idx, peer)? };
                out.extend(ask.map(|m| (peer, m)));
                nothing_new(out)
            }
            FolderMsg::More => nothing_new(self.next_window(idx, peer)?),
            FolderMsg::Entries { envs, more } => {
                p.seen += 1;
                let keys: Vec<(ShortId, u64)> = envs.iter().map(|e| (e.replica, e.seq)).collect();
                // If storing them fails, we don't ask for more; our next resync will.
                let (new, stats) = self.replica.receive(idx, envs)?;
                let (mut out, mut waiting) = (Vec::new(), Vec::new());
                if more {
                    out.push((peer, FolderMsg::More));
                }
                // The peer holds what it sent, except what we refused: that must be
                // sent again once we can take it.
                let p = self.peers.get_mut(&peer).expect("checked");
                p.asked &= !stats.later;
                let rejected: HashSet<_> = stats.rejected.iter().copied().collect();
                for (log, seq) in keys {
                    if !rejected.contains(&(log, seq)) {
                        p.advance(&(log, seq - 1, seq));
                    }
                }
                out.extend(self.push(idx, &new, Some(peer))?);
                if stats.again || stats.twice {
                    out.extend(self.resync(idx));
                }
                if stats.new_log {
                    for (id, p) in self.peers.iter_mut().filter(|(_, p)| p.asked && !p.heard) {
                        p.heard = true;
                        p.catching_up = Some((p.known.clone(), 0));
                        waiting.push(*id);
                    }
                    for p in waiting {
                        out.extend(self.next_window(idx, p)?);
                    }
                }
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
        if let Some(own) = self.replica.own_log().filter(|_| !p.heard) {
            at.insert(own, u64::MAX >> 1);
        }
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
        let own = self.replica.own_log();
        for (id, p) in self.peers.iter_mut().filter(|(id, _)| Some(**id) != except) {
            let send = envs.iter().filter(|e| p.heard || Some(e.replica) != own);
            let send: Vec<&Envelope> = send.filter(|e| e.seq > p.known.get(&e.replica).copied().unwrap_or(0)).collect();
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
    use wormdrive_core::{FileKind, FolderId, ListId, Record, ShortId, VersionVector};
    use wormdrive_crypto::{DeviceKey, FolderKey, FolderKeys, grant_key, sign_member, sign_removal};

    use crate::blind::BlindLog;
    use crate::replica::{Crypto, Outcome, Written};
    use wormdrive_index::{FileRow, LocalState};

    const FOLDER: FolderId = FolderId([1; 16]);

    fn keys() -> Arc<FolderKeys> {
        Arc::new(FolderKeys::new(FOLDER, &[(0, [5; 32].into())]).unwrap())
    }

    fn list_id() -> ListId {
        ListId { folder: FOLDER, root: dev(1).root_id() }
    }

    fn dev(n: u8) -> DeviceKey {
        DeviceKey::from_secret(&[n; 32])
    }

    /// Everyone in the tests is a member, added by device 1.
    fn members() -> Vec<MemberEntry> {
        let root = dev(1);
        (1..=9)
            .map(|n| sign_member(&root, list_id(), &dev(n).identity(), &format!("d{n}"), Role::Trusted, n as i64))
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
            batch_logs: Vec::new(),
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
        FolderMsg::Frontier { held: held.iter().copied().collect(), seen, yours: Vec::new() }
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

    /// A `touch` isn't published, so it has no say in a conflict: the others don't know of it.
    #[test]
    fn a_touch_doesnt_decide_a_conflict() {
        let mut f = folder(1, 1);
        let row = |mtime_ns, local_state| FileRow {
            path: "f".into(),
            kind: FileKind::File,
            size: 1,
            mtime_ns,
            ctime_ns: 1,
            inode: 1,
            mode: 0o644,
            content_hash: Some(wormdrive_chunk::ContentHash([1; 32])),
            symlink_target: None,
            local_state,
            racy: false,
        };
        f.1.write(|w| w.upsert_file(&row(10, LocalState::LocalNewer))).unwrap();
        f.0.replica.author_local(&mut f.1, false).unwrap();
        f.1.write(|w| w.upsert_file(&row(30, LocalState::InSync))).unwrap();
        let theirs = Record {
            path: "f".into(),
            kind: FileKind::File,
            mtime_ns: 20,
            size: 1,
            content_hash: Some(wormdrive_chunk::ContentHash([2; 32])),
            ..rec(ShortId(2), 1)
        };
        let env = keys().seal_record(&dev(2), ShortId(2), 1, &theirs);
        assert_eq!(hear(&mut f, entries(vec![env])).new, 1);
        let jobs = f.0.replica.plan(&mut f.1, &HashSet::new(), 10).unwrap();
        assert_eq!((jobs.len(), jobs[0].target.mtime_ns, jobs[0].write), (1, 20, true));
    }

    /// On a filesystem where every file looks like a program (exFAT), one is what it was
    /// before.
    #[test]
    fn programs_where_all_files_look_like_one() {
        let mut f = folder(1, 1);
        let row = |path: &str, mode| FileRow {
            path: path.into(),
            kind: FileKind::File,
            size: 0,
            mtime_ns: 1,
            ctime_ns: 1,
            inode: 1,
            mode,
            content_hash: None,
            symlink_target: None,
            local_state: LocalState::LocalNewer,
            racy: false,
        };
        let mut save = |rows: &[FileRow]| {
            f.1.write(|w| rows.iter().try_for_each(|r| w.upsert_file(r))).unwrap();
            let p = f.0.replica.author_local_except(&mut f.1, false, &[]).unwrap();
            f.0.replica.no_exec();
            p.records.iter().map(|r| (r.path.clone(), r.exec)).collect::<Vec<_>>()
        };
        let (doc, tool, new) = ("doc".to_string(), "tool".to_string(), "new".to_string());
        assert_eq!(save(&[row("doc", 0o644), row("tool", 0o755)]), [(doc.clone(), false), (tool.clone(), true)]);
        let all = ["doc", "new", "tool"].map(|p| row(p, 0o777));
        assert_eq!(save(&all), [(doc, false), (new, false), (tool, true)]);
    }

    /// Which devices know everything a blind peer holds, so that it can drop what they
    /// don't need.
    #[test]
    fn entries_a_device_doesnt_know() {
        let mut idx = Index::open_in_memory().unwrap();
        let mut list = members();
        list.push(sign_member(&dev(1), list_id(), &dev(50).identity(), "nas", Role::Blind, 60));
        let mut b = Folder::new(BlindLog::open(&idx, FOLDER, dev(1).root_id(), dev(50).id()).unwrap());
        let one = dev(1).id();
        b.connected(&idx, one);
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
        let gone = sign_removal(&dev(1), list_id(), dev(2).id(), vec![(ShortId(22), 1)], 70);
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
        let (oa, ob) = (a.0.connected(&a.1, dev(2).id()), b.0.connected(&b.1, dev(1).id()));
        exchange(&mut a, &mut b, oa, ob);
        (a, b)
    }

    /// A snapshot is restored, and a file that had changed since is changed again. The entry
    /// has a number that was used, for the version the peer has. Both versions are kept.
    #[test]
    fn a_number_used_twice_is_noticed() {
        let (mut a, mut b) = pair();
        let envs = author(&mut a, 0, 1);
        let out = a.0.push(&a.1, &envs, None).unwrap();
        exchange(&mut a, &mut b, out, Vec::new());
        let snapshot = a.1.copy().unwrap();
        let path = a.1.load_files().unwrap().into_keys().next().unwrap();
        let change = |f: &mut (Folder, Index), size: u64| {
            let mut row = f.1.get_file(&path).unwrap().unwrap();
            (row.size, row.local_state) = (size, LocalState::LocalNewer);
            f.1.write(|w| w.upsert_file(&row)).unwrap();
            f.0.replica.author_local(&mut f.1, false).unwrap()
        };
        let lost = change(&mut a, 1000);
        let out = a.0.push(&a.1, &lost, None).unwrap();
        exchange(&mut a, &mut b, out, Vec::new());
        // Back to the snapshot.
        b.0.disconnected(&dev(1).id());
        a.1 = snapshot;
        let crypto = Crypto { keys: keys(), signer: dev(1), root: dev(1).root_id() };
        a.0 = Folder::new(Replica::open_seeded(&mut a.1, crypto, "x", ShortId(77)).unwrap());
        let again = change(&mut a, 2000);
        assert_eq!((again[0].replica, again[0].seq), (lost[0].replica, lost[0].seq), "used twice");
        assert_ne!(again[0].signature, lost[0].signature);
        let (oa, ob) = (a.0.connected(&a.1, dev(2).id()), b.0.connected(&b.1, dev(1).id()));
        exchange(&mut a, &mut b, oa, ob);
        assert_ne!(a.0.replica.short(), ShortId(1), "a new log");
        let envs = a.0.replica.author_local(&mut a.1, false).unwrap();
        let out = a.0.push(&a.1, &envs, None).unwrap();
        exchange(&mut a, &mut b, out, Vec::new());
        // Neither replaces the other.
        for f in [&a, &b] {
            let version = |e: &Envelope| f.1.log_record(e.replica, e.seq).unwrap().unwrap().version;
            assert_eq!(f.1.log_get(lost[0].replica, lost[0].seq).unwrap().unwrap().signature, lost[0].signature);
            assert_eq!(version(&envs[0]).compare(&version(&lost[0])), wormdrive_core::Causal::Concurrent);
        }
    }

    /// The device that wrote an entry twice is told, also after a restart, and also if later
    /// entries of its log are the same.
    #[test]
    fn an_entry_written_twice_is_remembered() {
        let (mut a, mut b) = pair();
        let snapshot = a.1.copy().unwrap();
        let first = author(&mut a, 0, 1);
        a.1 = snapshot;
        let crypto = |n| Crypto { keys: keys(), signer: dev(n), root: dev(1).root_id() };
        a.0 = Folder::new(Replica::open_seeded(&mut a.1, crypto(1), "x", ShortId(77)).unwrap());
        let second = author(&mut a, 1, 2);
        assert_eq!((first[0].replica, first[0].seq), (second[0].replica, second[0].seq));
        b.0.connected(&b.1, dev(1).id());
        for envs in [first.clone(), second] {
            b.0.on_msg(&mut b.1, dev(1).id(), FolderMsg::Entries { envs, more: false }).unwrap();
        }
        b.0 = Folder::new(Replica::open_seeded(&mut b.1, crypto(2), "y", ShortId(78)).unwrap());
        let out = b.0.connected(&b.1, dev(1).id());
        let yours = out.iter().find_map(|(_, m)| match m {
            FolderMsg::Frontier { yours, .. } => Some(yours.clone()),
            _ => None,
        });
        let told = |seq| yours.iter().flatten().any(|(log, s, _)| (*log, *s) == (first[0].replica, seq));
        assert!(told(1) && told(2), "{yours:?}");
    }

    /// 3 says that 1's log is its own, to 2, which hadn't heard of that log yet. 1's files
    /// arrive all the same: if 3 is still a member, if it was removed since, and if its
    /// removal kept what it wrote there.
    #[test]
    fn a_log_that_another_device_claimed() {
        let kept = |keep| Some(sign_removal(&dev(1), list_id(), dev(3).id(), keep, 50));
        for (removal, moves) in [(None, true), (kept(vec![(ShortId(1), 2)]), true), (kept(vec![]), false)] {
            let (mut a, mut b) = (folder(1, 1), folder(2, 2));
            assert_eq!(hear(&mut b, entries(vec![entry(3, ShortId(1), 1), entry(3, ShortId(1), 2)])).new, 2);
            // (As long as 3 is a member, and 1 wrote no more than it, it looks as if 2 had that.)
            let n = if removal.is_some() { 2 } else { 3 };
            if let Some(r) = removal {
                hear(&mut a, FolderMsg::Removals(vec![r.clone()]));
                hear(&mut b, FolderMsg::Removals(vec![r]));
            }
            author(&mut a, 0, n);
            let (oa, ob) = (a.0.connected(&a.1, dev(2).id()), b.0.connected(&b.1, dev(1).id()));
            exchange(&mut a, &mut b, oa, ob);
            let log = a.0.replica.short();
            assert_eq!(log != ShortId(1), moves);
            let envs = a.0.replica.author_local(&mut a.1, false).unwrap();
            assert_eq!(envs.len(), if moves { n } else { 0 });
            let out = a.0.push(&a.1, &envs, None).unwrap();
            exchange(&mut a, &mut b, out, Vec::new());
            assert_eq!(b.0.replica.frontier().get(&log), Some(&(n as u64)));
            assert_eq!(b.0.replica.device_of(log), Some(dev(1).id()));
            // Once is enough.
            a.0.disconnected(&dev(2).id());
            b.0.disconnected(&dev(1).id());
            let (oa, ob) = (a.0.connected(&a.1, dev(2).id()), b.0.connected(&b.1, dev(1).id()));
            exchange(&mut a, &mut b, oa, ob);
            assert_eq!(a.0.replica.short(), log);
            assert!(a.0.replica.author_local(&mut a.1, false).unwrap().is_empty());
        }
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
        let ask = b.0.resync(&b.1);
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
        let r = sign_removal(&dev(1), list_id(), dev(3).id(), vec![], 50);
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
        a.0.connected(&a.1, dev(2).id());
        let (out, _, _) = a.0.on_msg(&mut a.1, dev(2).id(), frontier(&[], 0)).unwrap();
        assert_eq!(out.len(), WINDOW);
        for (_, m) in &out {
            assert!(wormdrive_core::wire::encode(m).len() < 2 * MSG_BYTES);
        }
        let ask = b.0.connected(&b.1, dev(1).id());
        a.0.disconnected(&dev(2).id());
        let hello = a.0.connected(&a.1, dev(2).id());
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
        relay.connected(&idx, src);
        relay.connected(&idx, c);
        // The relay gets 1 and 3 (2 is still in flight elsewhere).
        relay.on_msg(&mut idx, src, entries(vec![entry(9, src_rep, 1), entry(9, src_rep, 3)])).unwrap();
        // b connects holding nothing: it's sent 1 and 3.
        relay.connected(&idx, b);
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
        f.connected(&idx, peer);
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
        f.connected(&idx, c);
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
        let add = sign_member(&dev(2), list_id(), &newcomer.identity(), "new", Role::Trusted, 100);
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
        f2.connected(&idx2, one);
        f2.connected(&idx2, three);
        // 3 wrote two entries before it was removed.
        let (_, new, _) =
            f2.on_msg(&mut idx2, three, entries(vec![entry(3, ShortId(30), 1), entry(3, ShortId(30), 2)])).unwrap();
        assert_eq!(new.len(), 2);
        let removal = sign_removal(&dev(1), list_id(), three, vec![(ShortId(30), 2)], 50);
        let k1: FolderKey = [42u8; 32].into();
        let grants: Vec<_> = [dev(1), dev(2)]
            .iter()
            .map(|d| d.identity())
            .map(|to| grant_key(&dev(1), list_id(), 1, &without(&k1, &[3]), &to, 50).unwrap())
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
        let mine = grant_key(&dev(1), list_id(), 1, &k1, &dev(1).identity(), 50).unwrap();
        a.0.add_grants(&mut a.1, vec![mine], None).unwrap();
        let all = a.0.replica.missing_grants();
        let key = (1, k1.fingerprint());
        assert!(all.contains(&(key, dev(2).id())) && !all.contains(&(key, dev(1).id())));
        let g = all.iter().map(|m| a.0.replica.grant(m).unwrap()).collect();
        let (out, _) = a.0.add_grants(&mut a.1, g, None).unwrap();
        assert!(a.0.replica.missing_grants().is_empty());
        exchange(&mut a, &mut b, out, Vec::new());
        assert!(b.0.replica.keys().has_key(1, &k1));
    }

    /// A key granted for the list this folder had before it was recovered elsewhere: devices
    /// that are lost may have it.
    #[test]
    fn grants_for_another_list_dont_count() {
        let mut a = folder(2, 2);
        let k: FolderKey = [42u8; 32].into();
        let old = ListId { root: dev(9).root_id(), ..list_id() };
        for (list, taken) in [(old, false), (list_id(), true)] {
            let g = grant_key(&dev(1), list, 1, &k, &dev(2).identity(), 50).unwrap();
            a.0.add_grants(&mut a.1, vec![g], None).unwrap();
            assert_eq!(a.0.replica.keys().has_key(1, &k), taken);
        }
    }

    /// `f` gets a message from device 4.
    fn hear(f: &mut (Folder, Index), m: FolderMsg) -> Received {
        f.0.connected(&f.1, dev(4).id());
        f.0.on_msg(&mut f.1, dev(4).id(), m).unwrap().2
    }

    fn grants(by: u8, epoch: u32, k: &FolderKey, without: &[u8], to: &[u8]) -> Vec<KeyGrant> {
        let k = self::without(k, without);
        to.iter().map(|t| grant_key(&dev(by), list_id(), epoch, &k, &dev(*t).identity(), 50).unwrap()).collect()
    }

    /// `k`, made to shut out these.
    fn without(k: &FolderKey, out: &[u8]) -> FolderKey {
        let mut k = k.clone();
        k.made.without = out.iter().map(|d| dev(*d).id()).collect();
        k
    }

    fn removal(by: u8, of: u8) -> Removal {
        sign_removal(&dev(by), list_id(), dev(of).id(), vec![], 50)
    }

    /// 1 removes 3 while 2 removes 4, so each of the new keys went to a removed device.
    /// One of the others makes another.
    #[test]
    fn removals_at_the_same_time() {
        let (ka, kb): (FolderKey, FolderKey) = ([42; 32].into(), [43; 32].into());
        let mut f = folder(5, 5);
        hear(&mut f, FolderMsg::Removals(vec![removal(1, 3)]));
        hear(&mut f, FolderMsg::Keys(grants(1, 1, &ka, &[3], &[5])));
        assert!(!f.0.replica.needs_new_key() && *f.0.replica.keys().writer().1 == ka);
        hear(&mut f, FolderMsg::Removals(vec![removal(2, 4)]));
        hear(&mut f, FolderMsg::Keys(grants(2, 1, &kb, &[4], &[5])));
        assert!(f.0.replica.needs_new_key());
        let new = f.0.replica.new_key().unwrap();
        let to: Vec<DeviceId> = new.iter().map(|g| g.to).collect();
        assert!(to.contains(&dev(1).id()) && !to.contains(&dev(3).id()) && !to.contains(&dev(4).id()));
        f.0.add_grants(&mut f.1, new, None).unwrap();
        assert!(!f.0.replica.needs_new_key());
        let k = f.0.replica.keys().writer().1.clone();
        assert!(k != ka && k != kb && f.0.replica.keys().writer().0 == 2);
    }

    /// A key a removed device gave out isn't written with, whatever its epoch. Not even if it
    /// says that it had shut itself out.
    #[test]
    fn a_far_epoch_from_a_removed_device() {
        let (kt, k1): (FolderKey, FolderKey) = ([66; 32].into(), [42; 32].into());
        let mut f = folder(2, 2);
        hear(&mut f, FolderMsg::Keys(grants(3, u32::MAX, &kt, &[], &[2])));
        assert_eq!(f.0.replica.keys().current_epoch(), u32::MAX);
        let liar: FolderKey = [67; 32].into();
        hear(&mut f, FolderMsg::Keys(grants(3, u32::MAX, &liar, &[3], &[2])));
        hear(&mut f, FolderMsg::Removals(vec![removal(1, 3)]));
        assert!(f.0.replica.needs_new_key());
        hear(&mut f, FolderMsg::Keys(grants(1, 1, &k1, &[3], &[2])));
        assert!(!f.0.replica.needs_new_key() && f.0.replica.keys().current_epoch() == 1);
        // The next one doesn't wrap around to 0.
        hear(&mut f, FolderMsg::Removals(vec![removal(1, 5)]));
        assert!(f.0.replica.needs_new_key());
        let new = f.0.replica.new_key().unwrap();
        assert_eq!(new[0].epoch, u32::MAX);
        f.0.add_grants(&mut f.1, new, None).unwrap();
        assert!(!f.0.replica.needs_new_key());
        assert!(![&kt, &liar, &k1].contains(&f.0.replica.keys().writer().1));
    }

    #[test]
    fn the_first_key_stays() {
        let mut f = folder(2, 2);
        let id = f.0.replica.keys().chunk_key().id(b"x");
        for i in 0..8 {
            assert!(hear(&mut f, FolderMsg::Keys(grants(3, 0, &[100 + i; 32].into(), &[], &[2]))).new_keys.is_empty());
        }
        assert_eq!(f.0.replica.keys().chunk_key().id(b"x"), id);
        assert!(f.0.replica.grants().is_empty(), "nor kept or passed on");
    }

    /// 2 was away while 3 made a key, wasn't there to take it, and then 3 was removed.
    /// The others see that it lacks that key.
    #[test]
    fn a_key_from_a_device_since_removed() {
        let (k1, k2): (FolderKey, FolderKey) = ([42; 32].into(), [43; 32].into());
        let all = [1, 2, 4, 5, 6, 7, 8];
        let (mut a, mut b) = pair();
        for m in [FolderMsg::Removals(vec![removal(3, 9)]), FolderMsg::Keys(grants(3, 1, &k1, &[9], &all))] {
            hear(&mut a, m);
        }
        assert_eq!(author(&mut a, 0, 1)[0].epoch, 1);
        a.0.add_removals(&mut a.1, vec![removal(1, 3)], None).unwrap();
        a.0.add_grants(&mut a.1, grants(1, 2, &k2, &[3, 9], &all), None).unwrap();
        let (oa, ob) = (a.0.connected(&a.1, dev(2).id()), b.0.connected(&b.1, dev(1).id()));
        exchange(&mut a, &mut b, oa, ob);
        assert!(b.0.replica.keys().has_key(2, &k2) && !b.0.replica.keys().has_key(1, &k1));
        assert_eq!(a.0.replica.digest(), b.0.replica.digest(), "nothing to send again at each connect");
        let missing = a.0.replica.missing_grants();
        assert!(missing.contains(&((1, k1.fingerprint()), dev(2).id())));
        let g = missing.iter().map(|m| a.0.replica.grant(m).unwrap()).collect();
        let (out, _) = a.0.add_grants(&mut a.1, g, None).unwrap();
        exchange(&mut a, &mut b, out, Vec::new());
        assert_eq!(b.0.replica.frontier().get(&ShortId(1)), Some(&1), "the entry arrives");
        assert_eq!(b.0.replica.keys().current_epoch(), 2);
        assert!(a.0.replica.missing_grants().is_empty());
    }

    /// Two keys for one epoch: a member that got only one is given the other.
    #[test]
    fn half_an_epoch_is_noticed() {
        let (ka, kb): (FolderKey, FolderKey) = ([42; 32].into(), [43; 32].into());
        let mut a = folder(1, 1);
        let g = [grants(1, 1, &ka, &[], &[1, 2]), grants(2, 1, &kb, &[], &[1, 3])].concat();
        a.0.add_grants(&mut a.1, g, None).unwrap();
        let missing = a.0.replica.missing_grants();
        let lacks = |k: &FolderKey, d: u8| missing.contains(&((1, k.fingerprint()), dev(d).id()));
        assert!(lacks(&ka, 3) && !lacks(&ka, 2) && lacks(&kb, 4));
        assert!(!lacks(&kb, 2) && !lacks(&kb, 3), "2 made it");
        // What's sealed with the one it lacks is waited for.
        let mut b = folder(3, 3);
        hear(&mut b, FolderMsg::Keys(grants(2, 1, &kb, &[], &[3])));
        let e = keys().with_key(1, ka).seal_record(&dev(1), ShortId(1), 1, &rec(ShortId(1), 1));
        let st = hear(&mut b, entries(vec![e]));
        assert_eq!((st.unknown, st.invalid), (1, 0));
    }

    /// The new key arrives before the removal that it was made for. The removed device
    /// still looks like a member, but isn't given it.
    #[test]
    fn the_new_key_isnt_handed_to_the_removed_device() {
        let k1: FolderKey = [42; 32].into();
        let mut f = folder(2, 2);
        hear(&mut f, FolderMsg::Keys(grants(1, 1, &k1, &[3], &[2])));
        assert!(f.0.replica.members().is_trusted(&dev(3).id()));
        assert!(f.0.replica.missing_grants().is_empty());
        hear(&mut f, FolderMsg::Removals(vec![removal(1, 3)]));
        let missing = f.0.replica.missing_grants();
        assert!(!missing.is_empty() && missing.iter().all(|(_, d)| *d != dev(3).id()));
        // Nor if the one who made it was removed since.
        let mut f = folder(2, 2);
        hear(&mut f, FolderMsg::Keys(grants(4, 1, &k1, &[3], &[2])));
        hear(&mut f, FolderMsg::Removals(vec![removal(1, 4)]));
        assert!(f.0.replica.missing_grants().is_empty());
        // Nor after our index was lost: then it isn't written with either, until we know of
        // the removal again.
        let mut f = folder(2, 2);
        f.0.replica.set_keys(Arc::new(keys().with_key(1, without(&k1, &[3]))));
        assert!(f.0.replica.missing_grants().is_empty() && f.0.replica.keys().current_epoch() == 0);
        hear(&mut f, FolderMsg::Removals(vec![removal(1, 3)]));
        assert!(!f.0.replica.missing_grants().is_empty() && f.0.replica.keys().current_epoch() == 1);
    }

    /// What 2 had of 3's changes beyond what 3's removal keeps becomes 2's own.
    #[test]
    fn changes_past_a_removal_are_taken_over() {
        let mut f = folder(2, 2);
        let env = |log: u32, seq: u64, path: &str| {
            let mut r = rec(ShortId(log), seq);
            r.path = path.into();
            keys().seal_record(&dev(3), ShortId(log), seq, &r)
        };
        // Two logs of the same device (its index was lost in between) agree on `f3`.
        let both = vec![env(30, 1, "f1"), env(30, 3, "f3"), env(31, 1, "f3")];
        assert_eq!(hear(&mut f, entries(both)).new, 3);
        // `f2` is another device's, changed by this one.
        let mut r = rec(ShortId(40), 1);
        r.path = "f2".into();
        let first = keys().seal_record(&dev(4), ShortId(40), 1, &r);
        r.version = [(ShortId(40), 1), (ShortId(30), 2)].into_iter().collect();
        let second = keys().seal_record(&dev(3), ShortId(30), 2, &r);
        assert_eq!(hear(&mut f, entries(vec![first, second])).new, 2);
        let jobs = f.0.replica.plan(&mut f.1, &HashSet::new(), 10).unwrap();
        assert_eq!(jobs.len(), 3);
        let done = jobs.into_iter().map(|job| {
            let row = FileRow {
                path: job.path.clone(),
                kind: job.target.kind,
                size: job.target.size,
                mtime_ns: job.target.mtime_ns,
                ctime_ns: 0,
                inode: 1,
                mode: 0o100644,
                content_hash: job.target.content_hash,
                symlink_target: None,
                local_state: LocalState::InSync,
                racy: false,
            };
            Outcome::Done { job, written: vec![Written { row, chunks: Vec::new() }] }
        });
        let done = done.collect();
        f.0.replica.commit(&mut f.1, done).unwrap();
        assert!(f.0.replica.author_local(&mut f.1, false).unwrap().is_empty());
        let r = sign_removal(&dev(1), list_id(), dev(3).id(), vec![(ShortId(30), 1)], 50);
        hear(&mut f, FolderMsg::Removals(vec![r]));
        f.0.replica.compact(&mut f.1, (ShortId(0), 0), 99, i64::MAX).unwrap();
        assert!(f.1.log_dropped(0, 99).unwrap().is_empty(), "the others only have the first `f2`");
        let ours = f.0.replica.author_local(&mut f.1, false).unwrap();
        assert!(ours.iter().all(|e| e.replica == ShortId(2)));
        let paths: Vec<_> = ours.iter().map(|e| f.0.replica.keys().open_record(e).unwrap().path).collect();
        assert_eq!(paths, ["f2", "f3"]);
        assert!(f.0.replica.author_local(&mut f.1, false).unwrap().is_empty(), "once");
    }

    /// A removal that didn't arrive (it couldn't be stored) is noticed while connected, not
    /// only at the next connection.
    #[test]
    fn the_periodic_check_finds_a_missed_removal() {
        let (mut a, mut b) = (folder(1, 1), folder(2, 2));
        a.0.connected(&a.1, dev(2).id());
        b.0.connected(&b.1, dev(1).id());
        a.0.add_removals(&mut a.1, vec![removal(1, 3)], None).unwrap();
        let mut to_b: Vec<FolderMsg> = b.0.compare(&b.1).into_iter().map(|(_, m)| m).collect();
        for _ in 0..3 {
            let mut to_a = Vec::new();
            for m in to_b.drain(..) {
                to_a.extend(a.0.on_msg(&mut a.1, dev(2).id(), m).unwrap().0);
            }
            for (_, m) in to_a {
                to_b.extend(b.0.on_msg(&mut b.1, dev(1).id(), m).unwrap().0.into_iter().map(|(_, m)| m));
            }
        }
        assert!(!b.0.replica.members().is_trusted(&dev(3).id()));
    }

    /// A repository waits for the rest of a batch, unless a removal cut it off there. And
    /// for what its author had, unless that's from a removed device (here, one never heard
    /// of before).
    #[test]
    fn a_batch_cut_short_by_a_removal() {
        let mut f = folder(2, 2);
        let env = |by: u8, log: u32, path: &str, batch: u64, end: Option<(u32, u8)>| {
            let mut r = rec(ShortId(log), 1);
            (r.path, r.batch) = (path.into(), Some(batch));
            r.batch_end = end.map(|(l, _)| [(ShortId(l), 5)].into_iter().collect());
            r.batch_logs = end.map(|(l, d)| (ShortId(l), dev(d).id())).into_iter().collect();
            keys().seal_record(&dev(by), ShortId(log), 1, &r)
        };
        let sent = vec![env(3, 30, "a/.git/x", 7, None), env(4, 40, "b/.git/x", 8, Some((31, 3)))];
        assert_eq!(hear(&mut f, entries(sent)).new, 2);
        let waits = |f: &mut (Folder, Index), dir| {
            matches!(f.0.replica.plan_git(&mut f.1, dir, None).unwrap(), crate::GitPlan::Wait(_))
        };
        assert!(waits(&mut f, "a/.git") && waits(&mut f, "b/.git"));
        let r = sign_removal(&dev(1), list_id(), dev(3).id(), vec![(ShortId(30), 1)], 50);
        hear(&mut f, FolderMsg::Removals(vec![r]));
        assert!(!waits(&mut f, "a/.git") && !waits(&mut f, "b/.git"));
    }

    /// Two devices moved a branch, and a third kept another value under the name the loser
    /// gets: both values are kept.
    #[test]
    fn two_losing_values_for_one_name() {
        let mut f = folder(2, 4);
        let main = "a/.git/refs/heads/main";
        let env = |by: u8, log: u32, path: &str, text: &[u8]| {
            let mut r = rec(ShortId(log), 1);
            (r.path, r.batch, r.kind) = (path.into(), Some(7), FileKind::File);
            (r.content_hash, r.size) = (Some(wormdrive_chunk::content_hash(text)), text.len() as u64);
            r.batch_end = Some([(ShortId(log), 1)].into_iter().collect());
            keys().seal_record(&dev(by), ShortId(log), 1, &r)
        };
        hear(&mut f, entries(vec![env(1, 10, main, b"one"), env(3, 30, main, b"three")]));
        let plan = |f: &mut (Folder, Index)| match f.0.replica.plan_git(&mut f.1, "a/.git", None).unwrap() {
            crate::GitPlan::Ready(jobs) => jobs,
            other => panic!("{other:?}"),
        };
        let copies = |jobs: &[crate::Job]| -> Vec<Record> {
            jobs.iter().flat_map(|j| &j.copies).map(|c| c.record.clone()).collect()
        };
        let [lost] = &copies(&plan(&mut f))[..] else { panic!() };
        hear(&mut f, entries(vec![env(4, 40, &lost.path, b"four")]));
        let jobs = plan(&mut f);
        assert!(jobs.iter().any(|j| j.path == lost.path && j.write));
        let [beside] = &copies(&jobs)[..] else { panic!("{jobs:?}") };
        assert_eq!(beside.content_hash, lost.content_hash);
        assert!(beside.path.starts_with(&format!("{}-", lost.path)), "{}", beside.path);
    }

    /// Entries of a removed device that came past a gap no one will ever fill don't hold a
    /// repository, or an older version of the same file.
    #[test]
    fn whats_past_a_removed_devices_gap_is_forgotten() {
        let mut f = folder(2, 2);
        let log = ShortId(30);
        let env = |seq: u64, path: &str, batch: Option<u64>| {
            let mut r = rec(log, seq);
            (r.path, r.batch) = (path.into(), batch);
            r.batch_end = batch.map(|_| [(log, seq)].into_iter().collect());
            keys().seal_record(&dev(3), log, seq, &r)
        };
        let sent = vec![env(1, "x", None), env(4, "x", None), env(5, "a/.git/x", Some(7))];
        assert_eq!(hear(&mut f, entries(sent)).new, 3);
        // The first is put aside for the later one.
        f.0.replica.plan(&mut f.1, &HashSet::new(), 10).unwrap();
        assert_eq!(f.1.pending_for("x").unwrap(), [(log, 4)]);
        assert!(matches!(f.0.replica.plan_git(&mut f.1, "a/.git", None).unwrap(), crate::GitPlan::Wait(_)));
        let r = sign_removal(&dev(1), list_id(), dev(3).id(), vec![(log, 1)], 50);
        hear(&mut f, FolderMsg::Removals(vec![r]));
        assert_eq!(f.1.pending_for("x").unwrap(), [(log, 1)]);
        assert!(matches!(f.0.replica.plan_git(&mut f.1, "a/.git", None).unwrap(), crate::GitPlan::Nothing));
        assert!(!f.1.log_has(log, 4).unwrap() && !f.1.log_has(log, 5).unwrap());
        // A removal that keeps more: they're taken again.
        let r = sign_removal(&dev(2), list_id(), dev(3).id(), vec![(log, 5)], 60);
        hear(&mut f, FolderMsg::Removals(vec![r]));
        assert_eq!(hear(&mut f, entries(vec![env(4, "x", None)])).new, 1);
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
            a.0.connected(&a.1, m);
            a.0.on_msg(&mut a.1, m, FolderMsg::Frontier { held: held.clone(), seen: 0, yours: Vec::new() }).unwrap();
        }
        // A blind peer has them whole.
        let mut bidx = Index::open_in_memory().unwrap();
        let mut list = members();
        list.push(sign_member(&dev(1), list_id(), &dev(50).identity(), "nas", Role::Blind, 60));
        let mut blind = Folder::new(BlindLog::open(&bidx, FOLDER, dev(1).root_id(), dev(50).id()).unwrap());
        blind.connected(&bidx, dev(1).id());
        blind.on_msg(&mut bidx, dev(1).id(), FolderMsg::Members(list.clone())).unwrap();
        let whole = a.1.log_after(ShortId(1), 0, 1 << 20).unwrap();
        blind.on_msg(&mut bidx, dev(1).id(), entries(whole)).unwrap();

        a.0.replica.compact(&mut a.1, (ShortId(0), 0), 99, 0).unwrap();
        assert_eq!(compact(&a), 2);
        a.0.connected(&a.1, dev(50).id());
        let (out, at) = a.0.tell_dropped(&a.1, dev(50).id(), 0).unwrap();
        assert!(a.0.tell_dropped(&a.1, dev(50).id(), at).unwrap().0.is_empty());
        for (_, m) in out {
            blind.on_msg(&mut bidx, dev(1).id(), m).unwrap();
        }
        let left = bidx.log_after(ShortId(1), 0, 1 << 20).unwrap();
        assert_eq!(left.iter().map(|e| e.payload.is_empty()).collect::<Vec<_>>(), [true, true, false]);

        b.0.add_members(&mut b.1, list, None).unwrap();
        b.0.connected(&b.1, dev(50).id());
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
        list.push(sign_member(&dev(1), list_id(), &blind_dev.identity(), "nas", Role::Blind, 60));
        let log = BlindLog::open(&bidx, FOLDER, dev(1).root_id(), blind_dev.id()).unwrap();
        let mut blind = Folder::new(log);
        let (one, two) = (dev(1).id(), dev(2).id());
        blind.connected(&bidx, one);
        blind.on_msg(&mut bidx, one, FolderMsg::Members(list)).unwrap();
        assert_eq!(blind.replica.members().role(&blind_dev.id()), Some(Role::Blind));
        let grant = grant_key(&dev(1), list_id(), 1, &[1; 32].into(), &dev(2).identity(), 1).unwrap();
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
        let mut q: VecDeque<(bool, FolderMsg)> =
            blind.connected(&bidx, two).into_iter().map(|(_, m)| (true, m)).collect();
        q.extend(f2.connected(&idx2, blind_dev.id()).into_iter().map(|(_, m)| (false, m)));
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
