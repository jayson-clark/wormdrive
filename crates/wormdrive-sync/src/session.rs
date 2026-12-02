//! Log exchange with connected peers (docs/04-sync-model.md, "Log exchange").
//!
//! At connect, each side sends its frontier; the other replies with the entries it's
//! missing. After that, new entries (ours, or received and new to us) are pushed to
//! every connected peer straight away. We track what each peer is known to hold, so
//! nothing is sent twice on one connection.

use std::collections::HashMap;

use wormdrive_core::wire::{FolderMsg, Frontier};
use wormdrive_core::{DeviceId, Envelope};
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

    /// A peer that shares this folder connected: tell it what we hold.
    pub fn connected(&mut self, peer: DeviceId) -> Outbox {
        self.peers.insert(peer, Peer::default());
        vec![(peer, FolderMsg::Frontier(self.replica.frontier().clone()))]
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
                let p = self.peers.get_mut(&peer).expect("checked");
                for e in &envs {
                    let k = p.known.entry(e.replica).or_insert(0);
                    if e.seq == *k + 1 {
                        *k = e.seq;
                    }
                }
                let (new, stats) = self.replica.receive(idx, envs)?;
                let out = self.push(&new, Some(peer));
                Ok((out, new, stats))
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
    use wormdrive_core::{FileKind, FolderId, Record, ShortId, VersionVector};

    const FOLDER: FolderId = FolderId([1; 16]);

    fn entry(origin: DeviceId, replica: ShortId, seq: u64) -> Envelope {
        let r = Record {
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
        };
        Envelope::seal(FOLDER, origin, replica, seq, &r)
    }

    fn folder(id: u8, replica: u32) -> (Folder, Index) {
        let mut idx = Index::open_in_memory().unwrap();
        let r = Replica::open_seeded(&mut idx, FOLDER, DeviceId([id; 32]), "x", ShortId(replica)).unwrap();
        (Folder::new(r), idx)
    }

    fn sent_seqs(out: &Outbox, to: DeviceId) -> Vec<u64> {
        out.iter()
            .filter(|(p, _)| *p == to)
            .flat_map(|(_, m)| match m {
                FolderMsg::Entries(e) => e.iter().map(|e| e.seq).collect(),
                FolderMsg::Frontier(_) | FolderMsg::Inline(_) => Vec::new(),
            })
            .collect()
    }

    /// A relay whose log has a gap answers a frontier with what it has past the
    /// gap; when the gap's entry arrives later it must still be pushed.
    #[test]
    fn gap_entries_are_pushed_after_frontier_reply() {
        let (src, c, b) = (DeviceId([9; 32]), DeviceId([3; 32]), DeviceId([2; 32]));
        let src_rep = ShortId(99);
        let (mut relay, mut idx) = folder(1, 1);
        relay.connected(src);
        relay.connected(c);
        // The relay gets 1 and 3 (2 is still in flight elsewhere).
        relay.on_msg(&mut idx, src, FolderMsg::Entries(vec![entry(src, src_rep, 1), entry(src, src_rep, 3)])).unwrap();
        // b connects holding nothing: it's sent 1 and 3.
        relay.connected(b);
        let (out, _, _) = relay.on_msg(&mut idx, b, FolderMsg::Frontier(Frontier::new())).unwrap();
        assert_eq!(sent_seqs(&out, b), vec![1, 3]);
        // 2 arrives (from c): b must get it.
        let (out, _, _) = relay.on_msg(&mut idx, c, FolderMsg::Entries(vec![entry(src, src_rep, 2)])).unwrap();
        assert_eq!(sent_seqs(&out, b), vec![2]);
    }
}
