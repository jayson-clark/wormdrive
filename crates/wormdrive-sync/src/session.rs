//! Log exchange with connected peers (docs/04-sync-model.md, "Log exchange").
//!
//! At connect, each side sends its frontier; the other replies with the entries it's
//! missing. After that, new entries (ours, or received and new to us) are pushed to
//! every connected peer straight away. We track what each peer is known to hold, so
//! nothing is sent twice on one connection.

use std::collections::HashMap;

use wormdrive_core::wire::{FolderMsg, Frontier};
use wormdrive_core::{DeviceId, Envelope, MemberEntry};
use wormdrive_index::Index;

use crate::Error;
use crate::replica::{Received, Replica};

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

/// The sync side of one folder: a [`Replica`] plus its connected peers.
pub struct Folder {
    pub replica: Replica,
    peers: HashMap<DeviceId, Peer>,
}

impl Folder {
    pub fn new(replica: Replica) -> Folder {
        Folder { replica, peers: HashMap::new() }
    }

    pub fn peers(&self) -> impl Iterator<Item = &DeviceId> {
        self.peers.keys()
    }

    pub fn is_connected(&self, peer: &DeviceId) -> bool {
        self.peers.contains_key(peer)
    }

    /// A peer that shares this folder connected: tell it who's a member and what
    /// we hold. Members first, so it can accept our entries from new devices.
    pub fn connected(&mut self, peer: DeviceId) -> Outbox {
        self.peers.insert(peer, Peer::default());
        let members: Vec<MemberEntry> = self.replica.members().entries().cloned().collect();
        vec![(peer, FolderMsg::Members(members)), (peer, FolderMsg::Frontier(self.replica.frontier().clone()))]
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
            // Content, not log: the driver keeps it for staging.
            FolderMsg::Inline(_) => Ok((Vec::new(), Vec::new(), Received::default())),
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
    use wormdrive_crypto::{DeviceKey, FolderKeys, sign_member};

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
        (1..=9).map(|n| sign_member(&root, FOLDER, dev(n).id(), &format!("d{n}"), Role::Trusted, n as i64)).collect()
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
        }
    }

    fn folder(id: u8, replica: u32) -> (Folder, Index) {
        let mut idx = Index::open_in_memory().unwrap();
        let crypto = Crypto { keys: keys(), signer: dev(id), root: dev(1).id() };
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
        let add = sign_member(&dev(2), FOLDER, newcomer.id(), "new", Role::Trusted, 100);
        let (out, _, stats) = f.on_msg(&mut idx, peer, FolderMsg::Members(vec![add])).unwrap();
        assert_eq!(stats.members, 1);
        assert!(out.iter().any(|(p, m)| *p == peer && matches!(m, FolderMsg::Frontier(_))), "asks again");
        let (_, new, _) = f.on_msg(&mut idx, peer, FolderMsg::Entries(vec![e])).unwrap();
        assert_eq!(new.len(), 1);
        assert_eq!(f.replica.name_of(ShortId(60)), "new");
    }
}
