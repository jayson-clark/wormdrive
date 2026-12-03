//! Log exchange with connected peers (docs/04-sync-model.md, "Log exchange").
//!
//! At connect, each side sends its frontier; the other replies with the entries it's
//! missing. After that, new entries (ours, or received and new to us) are pushed to
//! every connected peer straight away. We track what each peer is known to hold, so
//! nothing is sent twice on one connection.
//!
//! Membership entries, removals and key grants travel the same way: everything
//! known at connect, then whatever is new, passed on to the other peers.
//!
//! The same code runs on trusted devices (over a [`Replica`]) and blind peers (over
//! a [`BlindLog`]): see [`Log`].

use std::collections::HashMap;

use wormdrive_core::wire::{FolderMsg, Frontier};
use wormdrive_core::{DeviceId, Envelope, FolderId, KeyGrant, MemberEntry, Removal};
use wormdrive_crypto::Membership;
use wormdrive_index::Index;

use crate::Error;
use crate::blind::BlindLog;
use crate::replica::{Received, Replica};

/// What log exchange needs from a folder's log: a trusted [`Replica`] (which also
/// decrypts and applies) or a blind peer's [`BlindLog`].
pub trait Log {
    fn folder(&self) -> FolderId;
    fn members(&self) -> &Membership;
    fn frontier(&self) -> &Frontier;
    fn grants(&self) -> &[KeyGrant];
    fn add_members(&mut self, idx: &mut Index, entries: Vec<MemberEntry>) -> Result<Vec<MemberEntry>, Error>;
    fn add_removals(&mut self, idx: &mut Index, removals: Vec<Removal>) -> Result<Vec<Removal>, Error>;
    /// New grants, and the keys among them made out to us.
    #[allow(clippy::type_complexity)]
    fn add_grants(
        &mut self,
        idx: &mut Index,
        grants: Vec<KeyGrant>,
    ) -> Result<(Vec<KeyGrant>, Vec<(u32, [u8; 32])>), Error>;
    fn receive(&mut self, idx: &mut Index, envs: Vec<Envelope>) -> Result<(Vec<Envelope>, Received), Error>;
    fn entries_after(&self, idx: &Index, theirs: &Frontier, limit: usize) -> Result<Vec<Envelope>, Error>;
}

impl Log for Replica {
    fn folder(&self) -> FolderId {
        Replica::folder(self)
    }
    fn members(&self) -> &Membership {
        Replica::members(self)
    }
    fn frontier(&self) -> &Frontier {
        Replica::frontier(self)
    }
    fn grants(&self) -> &[KeyGrant] {
        Replica::grants(self)
    }
    fn add_members(&mut self, idx: &mut Index, entries: Vec<MemberEntry>) -> Result<Vec<MemberEntry>, Error> {
        Replica::add_members(self, idx, entries)
    }
    fn add_removals(&mut self, idx: &mut Index, removals: Vec<Removal>) -> Result<Vec<Removal>, Error> {
        Replica::add_removals(self, idx, removals)
    }
    fn add_grants(
        &mut self,
        idx: &mut Index,
        grants: Vec<KeyGrant>,
    ) -> Result<(Vec<KeyGrant>, Vec<(u32, [u8; 32])>), Error> {
        Replica::add_grants(self, idx, grants)
    }
    fn receive(&mut self, idx: &mut Index, envs: Vec<Envelope>) -> Result<(Vec<Envelope>, Received), Error> {
        Replica::receive(self, idx, envs)
    }
    fn entries_after(&self, idx: &Index, theirs: &Frontier, limit: usize) -> Result<Vec<Envelope>, Error> {
        Replica::entries_after(self, idx, theirs, limit)
    }
}

impl Log for BlindLog {
    fn folder(&self) -> FolderId {
        BlindLog::folder(self)
    }
    fn members(&self) -> &Membership {
        BlindLog::members(self)
    }
    fn frontier(&self) -> &Frontier {
        BlindLog::frontier(self)
    }
    fn grants(&self) -> &[KeyGrant] {
        BlindLog::grants(self)
    }
    fn add_members(&mut self, idx: &mut Index, entries: Vec<MemberEntry>) -> Result<Vec<MemberEntry>, Error> {
        BlindLog::add_members(self, idx, entries)
    }
    fn add_removals(&mut self, idx: &mut Index, removals: Vec<Removal>) -> Result<Vec<Removal>, Error> {
        BlindLog::add_removals(self, idx, removals)
    }
    fn add_grants(
        &mut self,
        idx: &mut Index,
        grants: Vec<KeyGrant>,
    ) -> Result<(Vec<KeyGrant>, Vec<(u32, [u8; 32])>), Error> {
        Ok((BlindLog::add_grants(self, idx, grants)?, Vec::new()))
    }
    fn receive(&mut self, idx: &mut Index, envs: Vec<Envelope>) -> Result<(Vec<Envelope>, Received), Error> {
        BlindLog::receive(self, idx, envs)
    }
    fn entries_after(&self, idx: &Index, theirs: &Frontier, limit: usize) -> Result<Vec<Envelope>, Error> {
        BlindLog::entries_after(self, idx, theirs, limit)
    }
}

/// Entries per `Entries` message.
pub const ENTRIES_PER_MSG: usize = 1024;

/// Messages to send: (peer, message).
pub type Outbox = Vec<(DeviceId, FolderMsg)>;

#[derive(Debug, Default)]
struct Peer {
    /// Per origin, a seq up to which the peer holds everything (or has been sent it
    /// on this connection).
    known: Frontier,
}

/// The sync side of one folder: its log (a [`Replica`], or a [`BlindLog`] on a
/// blind peer) plus its connected peers.
pub struct Folder<L: Log = Replica> {
    pub replica: L,
    peers: HashMap<DeviceId, Peer>,
}

impl<L: Log> Folder<L> {
    pub fn new(replica: L) -> Folder<L> {
        Folder { replica, peers: HashMap::new() }
    }

    pub fn peers(&self) -> impl Iterator<Item = &DeviceId> {
        self.peers.keys()
    }

    pub fn is_connected(&self, peer: &DeviceId) -> bool {
        self.peers.contains_key(peer)
    }

    /// A peer that shares this folder connected: tell it who's a member and what
    /// we hold. Members first, so it can accept our entries from new devices; then
    /// removals and key grants, so it has the keys our newer entries need.
    pub fn connected(&mut self, peer: DeviceId) -> Outbox {
        self.peers.insert(peer, Peer::default());
        let m = self.replica.members();
        let members: Vec<MemberEntry> = m.all().cloned().collect();
        let removals: Vec<Removal> = m.all_removals().cloned().collect();
        let mut out = vec![(peer, FolderMsg::Members(members))];
        if !removals.is_empty() {
            out.push((peer, FolderMsg::Removals(removals)));
        }
        if !self.replica.grants().is_empty() {
            out.push((peer, FolderMsg::Keys(self.replica.grants().to_vec())));
        }
        out.push((peer, FolderMsg::Frontier(self.replica.frontier().clone())));
        out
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
        let mut out = Vec::new();
        if !changed.is_empty() {
            for p in self.peers.keys() {
                if Some(*p) != from {
                    out.push((*p, FolderMsg::Members(changed.clone())));
                }
            }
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
    ) -> Result<(Outbox, crate::replica::NewKeys), Error> {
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
        self.peers.keys().map(|p| (*p, FolderMsg::Frontier(self.replica.frontier().clone()))).collect()
    }

    /// Handle a message from `peer`. Returns replies/forwards, the entries that were
    /// new to us, and receive counters.
    pub fn on_msg(
        &mut self,
        idx: &mut Index,
        peer: DeviceId,
        msg: FolderMsg,
    ) -> Result<(Outbox, Vec<Envelope>, Received), Error> {
        if !self.peers.contains_key(&peer) {
            return Ok((Vec::new(), Vec::new(), Received::default()));
        }
        match msg {
            FolderMsg::Frontier(theirs) => {
                let p = self.peers.get_mut(&peer).expect("checked");
                for (o, s) in &theirs {
                    let k = p.known.entry(*o).or_insert(0);
                    *k = (*k).max(*s);
                }
                let known = p.known.clone();
                let mut out = Vec::new();
                let mut sent = known.clone();
                let mut from = known;
                loop {
                    let batch = self.replica.entries_after(idx, &from, ENTRIES_PER_MSG)?;
                    if batch.is_empty() {
                        break;
                    }
                    for e in &batch {
                        let o = e.replica;
                        // What they're known to hold advances only over contiguous
                        // runs: our own log may have a gap here, and the gap's
                        // entries must still be sent when we get them.
                        let s = sent.entry(o).or_insert(0);
                        if e.seq == *s + 1 {
                            *s = e.seq;
                        }
                        from.insert(o, (*from.get(&o).unwrap_or(&0)).max(e.seq));
                    }
                    out.push((peer, FolderMsg::Entries(batch)));
                }
                self.peers.get_mut(&peer).expect("checked").known = sent;
                Ok((out, Vec::new(), Received::default()))
            }
            FolderMsg::Entries(envs) => {
                let keys: Vec<(wormdrive_core::ShortId, u64)> = envs.iter().map(|e| (e.replica, e.seq)).collect();
                let (new, stats) = self.replica.receive(idx, envs)?;
                // The peer holds what it sent, except what we refused: that must be
                // sent again once we can take it.
                let p = self.peers.get_mut(&peer).expect("checked");
                for (o, seq) in keys {
                    if stats.rejected.contains(&(o, seq)) {
                        continue;
                    }
                    let k = p.known.entry(o).or_insert(0);
                    if seq == *k + 1 {
                        *k = seq;
                    }
                }
                let out = self.push(&new, Some(peer));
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
            FolderMsg::Inline(_) | FolderMsg::LiveSet(_) | FolderMsg::Missing(_) => {
                Ok((Vec::new(), Vec::new(), Received::default()))
            }
        }
    }

    /// Send `envs` to every connected peer (except `except`) that may not have them.
    pub fn push(&mut self, envs: &[Envelope], except: Option<DeviceId>) -> Outbox {
        if envs.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for (id, p) in self.peers.iter_mut() {
            if Some(*id) == except {
                continue;
            }
            let mut send = Vec::new();
            for e in envs {
                // Advance only over contiguous runs: an entry past a gap may be
                // followed by the gap's entries, which must still be sent.
                let k = p.known.entry(e.replica).or_insert(0);
                if e.seq > *k {
                    if e.seq == *k + 1 {
                        *k = e.seq;
                    }
                    send.push(e.clone());
                }
            }
            for chunk in send.chunks(ENTRIES_PER_MSG) {
                out.push((*id, FolderMsg::Entries(chunk.to_vec())));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use wormdrive_core::wire::Role;
    use wormdrive_core::{FileKind, FolderId, Record, ShortId, VersionVector};
    use wormdrive_crypto::{DeviceKey, FolderKeys, grant_key, sign_member, sign_removal};

    use crate::blind::BlindLog;
    use crate::replica::Crypto;

    const FOLDER: FolderId = FolderId([1; 16]);

    fn keys() -> Arc<FolderKeys> {
        Arc::new(FolderKeys::new(FOLDER, &[(0, [5; 32])]).unwrap())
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

    fn sent_seqs(out: &Outbox, to: DeviceId) -> Vec<u64> {
        out.iter()
            .filter(|(p, _)| *p == to)
            .flat_map(|(_, m)| match m {
                FolderMsg::Entries(e) => e.iter().map(|e| e.seq).collect(),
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
        relay.on_msg(&mut idx, src, FolderMsg::Entries(vec![entry(9, src_rep, 1), entry(9, src_rep, 3)])).unwrap();
        // b connects holding nothing: it's sent 1 and 3.
        relay.connected(b);
        let (out, _, _) = relay.on_msg(&mut idx, b, FolderMsg::Frontier(Frontier::new())).unwrap();
        assert_eq!(sent_seqs(&out, b), vec![1, 3]);
        // 2 arrives (from c): b must get it.
        let (out, _, _) = relay.on_msg(&mut idx, c, FolderMsg::Entries(vec![entry(9, src_rep, 2)])).unwrap();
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
        let other_key = FolderKeys::new(FOLDER, &[(0, [6; 32])]).unwrap();
        let wrong_key = other_key.seal_record(&dev(9), ShortId(53), 1, &rec(ShortId(53), 1));
        let good = entry(9, ShortId(54), 1);
        let (_, new, stats) = f
            .on_msg(&mut idx, peer, FolderMsg::Entries(vec![outsider, altered, wrong_signer, wrong_key, good]))
            .unwrap();
        assert_eq!(new.len(), 1);
        assert_eq!(stats.unknown, 1);
        assert_eq!(stats.invalid, 3);
        assert_eq!(f.replica.frontier().get(&ShortId(54)), Some(&1));
        assert_eq!(f.replica.frontier().get(&ShortId(51)), None);
        // The peer isn't taken to hold the altered 51:1: when the real one arrives
        // from someone else, it's passed on.
        let c = dev(3).id();
        f.connected(c);
        let (out, new, _) = f.on_msg(&mut idx, c, FolderMsg::Entries(vec![entry(9, ShortId(51), 1)])).unwrap();
        assert_eq!(new.len(), 1);
        assert_eq!(sent_seqs(&out, peer), vec![1]);
    }

    /// An entry refused because its author wasn't a member yet is accepted once
    /// the membership entry arrives (the peer re-sends on the resync).
    #[test]
    fn entries_wait_for_membership() {
        let (mut f, mut idx) = folder(1, 1);
        let peer = dev(2).id();
        f.connected(peer);
        let newcomer = DeviceKey::from_secret(&[30; 32]);
        let e = keys().seal_record(&newcomer, ShortId(60), 1, &rec(ShortId(60), 1));
        let (_, new, stats) = f.on_msg(&mut idx, peer, FolderMsg::Entries(vec![e.clone()])).unwrap();
        assert!(new.is_empty());
        assert_eq!(stats.unknown, 1);
        let add = sign_member(&dev(2), FOLDER, &newcomer.identity(), "new", Role::Trusted, 100);
        let (out, _, stats) = f.on_msg(&mut idx, peer, FolderMsg::Members(vec![add])).unwrap();
        assert_eq!(stats.members, 1);
        assert!(out.iter().any(|(p, m)| *p == peer && matches!(m, FolderMsg::Frontier(_))), "asks again");
        let (_, new, _) = f.on_msg(&mut idx, peer, FolderMsg::Entries(vec![e])).unwrap();
        assert_eq!(new.len(), 1);
        assert_eq!(f.replica.name_of(ShortId(60)), "new");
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
        let (_, new, _) = f2
            .on_msg(&mut idx2, three, FolderMsg::Entries(vec![entry(3, ShortId(30), 1), entry(3, ShortId(30), 2)]))
            .unwrap();
        assert_eq!(new.len(), 2);
        let removal = sign_removal(&dev(1), FOLDER, three, vec![(ShortId(30), 2)], 50);
        let k1 = [42u8; 32];
        let grants: Vec<_> = [dev(1), dev(2)]
            .iter()
            .map(|d| d.identity())
            .map(|to| grant_key(&dev(1), FOLDER, 1, &k1, &to, 50).unwrap())
            .collect();
        let new_keys = keys().with_key(1, k1);
        // An entry under the new key before the key: waits.
        let e_new = new_keys.seal_record(&dev(1), ShortId(10), 1, &rec(ShortId(10), 1));
        let (_, new, st) = f2.on_msg(&mut idx2, one, FolderMsg::Entries(vec![e_new.clone()])).unwrap();
        assert!(new.is_empty());
        assert_eq!((st.unknown, st.invalid), (1, 0));
        let (out, _, st) = f2.on_msg(&mut idx2, one, FolderMsg::Removals(vec![removal])).unwrap();
        assert_eq!(st.removals, 1);
        assert!(out.iter().any(|(p, m)| *p == three && matches!(m, FolderMsg::Removals(_))), "passed on");
        assert!(!f2.replica.members().is_trusted(&three));
        let (out, _, st) = f2.on_msg(&mut idx2, one, FolderMsg::Keys(grants)).unwrap();
        assert_eq!(st.new_keys, vec![(1, k1)]);
        assert_eq!(f2.replica.keys().current_epoch(), 1);
        assert!(out.iter().any(|(p, m)| *p == one && matches!(m, FolderMsg::Frontier(_))), "asks again");
        let (_, new, _) = f2.on_msg(&mut idx2, one, FolderMsg::Entries(vec![e_new])).unwrap();
        assert_eq!(received_seqs(&new), vec![1]);
        // 3 keeps writing with the old key: refused past seq 2.
        let (_, new, st) = f2.on_msg(&mut idx2, three, FolderMsg::Entries(vec![entry(3, ShortId(30), 3)])).unwrap();
        assert!(new.is_empty());
        assert_eq!(st.unknown, 1);
        // Our own entries now use the new epoch.
        let env = f2.replica.keys().seal_record(&dev(2), ShortId(2), 1, &rec(ShortId(2), 1));
        assert_eq!(env.epoch, 1);
    }

    /// Trusted 1 → blind 5 → trusted 2: the blind peer stores what it can't read
    /// and passes it on; 2 gets everything, members and grants included.
    #[test]
    fn blind_peer_stores_and_forwards() {
        let mut bidx = Index::open_in_memory().unwrap();
        let blind_dev = DeviceKey::from_secret(&[50; 32]);
        let mut entries = members();
        entries.push(sign_member(&dev(1), FOLDER, &blind_dev.identity(), "nas", Role::Blind, 60));
        let log = BlindLog::open(&mut bidx, FOLDER, dev(1).root_id(), blind_dev.id()).unwrap();
        let mut blind = Folder::new(log);
        let (one, two) = (dev(1).id(), dev(2).id());
        blind.connected(one);
        blind.on_msg(&mut bidx, one, FolderMsg::Members(entries.clone())).unwrap();
        assert_eq!(blind.replica.members().role(&blind_dev.id()), Some(Role::Blind));
        let grant = grant_key(&dev(1), FOLDER, 1, &[1; 32], &dev(2).identity(), 1).unwrap();
        blind.on_msg(&mut bidx, one, FolderMsg::Keys(vec![grant])).unwrap();
        let (_, new, st) = blind
            .on_msg(&mut bidx, one, FolderMsg::Entries(vec![entry(1, ShortId(11), 1), entry(1, ShortId(11), 2)]))
            .unwrap();
        assert_eq!((new.len(), st.invalid), (2, 0));
        // A tampered entry is refused even without the key.
        let mut bad = entry(1, ShortId(11), 3);
        bad.payload[5] ^= 1;
        let (_, _, st) = blind.on_msg(&mut bidx, one, FolderMsg::Entries(vec![bad])).unwrap();
        assert_eq!(st.invalid, 1);
        assert!(bidx.log_record(ShortId(11), 1).unwrap().is_none(), "nothing decrypted");

        // 2 connects later: it gets members, grants and entries from the blind peer.
        let (mut f2, mut idx2) = folder(2, 2);
        f2.connected(blind_dev.id());
        let out = blind.connected(two);
        let mut got = 0;
        for (_, m) in out {
            let m = match m {
                FolderMsg::Frontier(_) => FolderMsg::Frontier(f2.replica.frontier().clone()),
                m => m,
            };
            let (replies, _, st) = f2.on_msg(&mut idx2, blind_dev.id(), m.clone()).unwrap();
            if matches!(m, FolderMsg::Keys(_)) {
                assert_eq!(st.new_keys.len(), 1);
            }
            if let FolderMsg::Frontier(fr) = m {
                let (entries_out, _, _) = blind.on_msg(&mut bidx, two, FolderMsg::Frontier(fr)).unwrap();
                for (_, e) in entries_out {
                    let (_, new, _) = f2.on_msg(&mut idx2, blind_dev.id(), e).unwrap();
                    got += new.len();
                }
            }
            let _ = replies;
        }
        assert_eq!(got, 2);
        assert_eq!(f2.replica.frontier().get(&ShortId(11)), Some(&2));
    }
}
