//! The chunk fetcher (docs/internals/networking.md, "Prioritization").
//!
//! One per folder. Staging tasks ask it for the chunks they couldn't find locally;
//! it batches them into requests and spreads those over the connected peers:
//!
//! - **Priority:** chunks of smaller files first (a save shouldn't queue behind a
//!   2 GB download), then first come, first served.
//! - **Peers:** the record's origin first, if it has room, else the lowest-RTT peer
//!   with room. Each peer gets at most [`PER_PEER`] requests in flight, so a big
//!   transfer uses every peer that has the content.
//! - **Dedup:** a chunk wanted by several files is fetched once.
//! - **Missing chunks** are asked of the next peer; once every connected peer has
//!   said no, the waiters get [`Got::Missing`] and their jobs retry later. Losing
//!   a peer doesn't fail anything for [`GRACE`], since connections get replaced.
//!
//! Replies stream back as they arrive, so a big file is written while it downloads
//! and memory stays bounded by what's in flight.
//!
//! Blind peers answer with sealed chunks; they're opened with the folder keys,
//! which also checks them against their id.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::mpsc;
use wormdrive_chunk::ChunkId;
use wormdrive_core::wire::ChunkResp;
use wormdrive_core::{DeviceId, FolderId};
use wormdrive_net::{Net, NetError};

use crate::SharedKeys;

/// How long chunks wait for a peer to (re)connect before their waiters hear that
/// no one has them.
const GRACE: Duration = Duration::from_secs(5);
/// Requests in flight per peer.
pub const PER_PEER: usize = 16;
/// Chunks per request.
const BATCH_CHUNKS: usize = 64;
/// Bytes per request (chunks are up to 256 KiB). With [`PER_PEER`] requests that's
/// up to 16 MiB in flight per peer: enough for a fast long link, small enough that a
/// big transfer spills over to other peers.
const BATCH_BYTES: u64 = 1024 * 1024;

/// One reply for a waiter.
#[derive(Debug)]
pub enum Got {
    Chunk(ChunkId, Arc<Vec<u8>>),
    /// No connected peer has it.
    Missing,
}

/// Lower is sooner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Prio {
    /// Size of the file the chunk belongs to.
    pub size: u64,
    /// Arrival order.
    pub seq: u64,
}

struct Want {
    len: u32,
    prio: Prio,
    prefer: Option<DeviceId>,
    waiters: Vec<mpsc::UnboundedSender<Got>>,
    /// Peers that said they don't have it (or kept failing).
    tried: HashSet<DeviceId>,
    /// Failed requests (stream errors) per peer: a replaced connection fails what
    /// was in flight on it without saying anything about the peer's content.
    errors: HashMap<DeviceId, u32>,
    inflight: bool,
}

#[derive(Default)]
struct State {
    peers: Vec<DeviceId>,
    queue: BinaryHeap<Reverse<(Prio, ChunkId)>>,
    wants: HashMap<ChunkId, Want>,
    inflight: HashMap<DeviceId, usize>,
    seq: u64,
}

#[derive(Clone)]
pub struct Fetcher {
    folder: FolderId,
    keys: SharedKeys,
    net: Net,
    rt: tokio::runtime::Handle,
    state: Arc<Mutex<State>>,
    /// Verified chunk bytes received (each chunk once, however many files want it).
    received: Arc<AtomicU64>,
}

impl Fetcher {
    pub fn new(folder: FolderId, keys: SharedKeys, net: Net, rt: tokio::runtime::Handle) -> Fetcher {
        Fetcher {
            folder,
            keys,
            net,
            rt,
            state: Arc::new(Mutex::new(State::default())),
            received: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Chunk bytes received from peers since start.
    pub fn received(&self) -> u64 {
        self.received.load(Ordering::Relaxed)
    }

    /// Is there anyone to ask?
    pub fn has_peers(&self) -> bool {
        !self.state.lock().expect("fetch state").peers.is_empty()
    }

    /// The peers that share this folder right now.
    pub fn set_peers(&self, peers: Vec<DeviceId>) {
        self.state.lock().expect("fetch state").peers = peers;
        // A peer that dropped may be back in a moment (a connection replaced by a
        // newer one looks like disconnect + connect): give queued chunks a grace
        // period before telling their waiters no one has them, or their jobs start
        // over and fetch again what they already had.
        self.check_later();
        self.dispatch();
    }

    /// Answer exhausted waiters after [`GRACE`].
    fn check_later(&self) {
        let this = self.clone();
        self.rt.spawn(async move {
            tokio::time::sleep(GRACE).await;
            let mut st = this.state.lock().expect("fetch state");
            this.fail_exhausted(&mut st, None);
            drop(st);
            this.dispatch();
        });
    }

    /// Ask for `chunks` (id, length) of a file of `size` bytes. Every id gets exactly
    /// one [`Got`] on the returned channel (duplicates in `chunks` count once).
    pub fn fetch(
        &self,
        chunks: &[(ChunkId, u32)],
        size: u64,
        prefer: Option<DeviceId>,
    ) -> mpsc::UnboundedReceiver<Got> {
        let (tx, rx) = mpsc::unbounded_channel();
        {
            let mut st = self.state.lock().expect("fetch state");
            st.seq += 1;
            let prio = Prio { size, seq: st.seq };
            let mut seen = HashSet::new();
            for (id, len) in chunks {
                if !seen.insert(*id) {
                    continue;
                }
                match st.wants.get_mut(id) {
                    Some(w) => {
                        w.waiters.push(tx.clone());
                        if prio < w.prio && !w.inflight {
                            w.prio = prio;
                            st.queue.push(Reverse((prio, *id)));
                        }
                    }
                    None => {
                        st.wants.insert(
                            *id,
                            Want {
                                len: *len,
                                prio,
                                prefer,
                                waiters: vec![tx.clone()],
                                tried: HashSet::new(),
                                errors: HashMap::new(),
                                inflight: false,
                            },
                        );
                        st.queue.push(Reverse((prio, *id)));
                    }
                }
            }
            if st.peers.is_empty() {
                drop(st);
                self.check_later();
            }
        }
        self.dispatch();
        rx
    }

    /// Answer waiters of chunks (of `ids`, or any) that no connected peer can still be
    /// asked for.
    fn fail_exhausted(&self, st: &mut State, ids: Option<&[ChunkId]>) {
        let dead = |id: &ChunkId| {
            st.wants.get(id).is_some_and(|w| !w.inflight && st.peers.iter().all(|p| w.tried.contains(p)))
        };
        let dead: Vec<ChunkId> = match ids {
            Some(ids) => ids.iter().filter(|id| dead(id)).copied().collect(),
            None => st.wants.keys().filter(|id| dead(id)).copied().collect(),
        };
        for id in dead {
            if let Some(w) = st.wants.remove(&id) {
                for t in w.waiters {
                    let _ = t.send(Got::Missing);
                }
            }
        }
    }

    /// Start as many requests as peers have room for.
    fn dispatch(&self) {
        loop {
            let Some((peer, ids)) = self.next_request() else { return };
            let this = self.clone();
            self.rt.spawn(async move { this.run_request(peer, ids).await });
        }
    }

    fn next_request(&self) -> Option<(DeviceId, Vec<ChunkId>)> {
        let mut st = self.state.lock().expect("fetch state");
        let rtt = |p: &DeviceId| self.net.rtt(p).unwrap_or(Duration::from_secs(1));
        let mut skipped = Vec::new();
        let mut chosen: Option<DeviceId> = None;
        let mut ids = Vec::new();
        let mut bytes = 0u64;
        while let Some(Reverse((prio, id))) = st.queue.pop() {
            let Some(w) = st.wants.get(&id) else { continue };
            if w.inflight || w.prio != prio {
                continue; // stale queue entry
            }
            if w.waiters.iter().all(|t| t.is_closed()) {
                st.wants.remove(&id);
                continue;
            }
            let peer = match chosen {
                Some(p) => {
                    if w.tried.contains(&p) {
                        skipped.push(Reverse((prio, id)));
                        continue;
                    }
                    p
                }
                None => {
                    let room = |p: &DeviceId| st.inflight.get(p).copied().unwrap_or(0) < PER_PEER;
                    let candidates: Vec<DeviceId> =
                        st.peers.iter().filter(|p| !w.tried.contains(p) && room(p)).copied().collect();
                    let pick = match w.prefer.filter(|p| candidates.contains(p)) {
                        Some(p) => Some(p),
                        None => candidates.iter().min_by_key(|p| rtt(p)).copied(),
                    };
                    match pick {
                        Some(p) => {
                            chosen = Some(p);
                            p
                        }
                        None => {
                            // Every peer it can still go to is busy: wait for a slot.
                            skipped.push(Reverse((prio, id)));
                            if skipped.len() > 256 {
                                break;
                            }
                            continue;
                        }
                    }
                }
            };
            debug_assert_eq!(Some(peer), chosen);
            let w = st.wants.get_mut(&id).expect("present");
            w.inflight = true;
            bytes += w.len as u64;
            ids.push(id);
            if ids.len() >= BATCH_CHUNKS || bytes >= BATCH_BYTES {
                break;
            }
        }
        for s in skipped {
            st.queue.push(s);
        }
        let peer = chosen?;
        if ids.is_empty() {
            return None;
        }
        *st.inflight.entry(peer).or_insert(0) += 1;
        Some((peer, ids))
    }

    async fn run_request(&self, peer: DeviceId, ids: Vec<ChunkId>) {
        let mut answered: HashSet<ChunkId> = HashSet::new();
        let res = self
            .net
            .get_chunks_each(&peer, self.folder, ids.clone(), |resp| {
                let keys = self.keys.read().expect("keys").clone();
                let (id, data) = match resp {
                    ChunkResp::Data { id, bytes } => (id, Some(bytes).filter(|b| keys.chunk_key().id(b) == id)),
                    // Opening checks the content against the id.
                    ChunkResp::Sealed { id, bytes } => (id, keys.open_chunk(&id, &bytes).ok()),
                    ChunkResp::Missing { id } => (id, None),
                    ChunkResp::Stored { .. } => return false,
                };
                if !ids.contains(&id) || !answered.insert(id) {
                    return false;
                }
                let mut st = self.state.lock().expect("fetch state");
                let ok = data.filter(|b| st.wants.get(&id).is_some_and(|w| w.len as usize == b.len()));
                match ok {
                    Some(bytes) => {
                        if let Some(w) = st.wants.remove(&id) {
                            self.received.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                            let bytes = Arc::new(bytes);
                            for t in w.waiters {
                                let _ = t.send(Got::Chunk(id, bytes.clone()));
                            }
                        }
                    }
                    None => requeue(&mut st, id, peer, true),
                }
                true
            })
            .await;
        let mut st = self.state.lock().expect("fetch state");
        settle(&mut st, &ids, &answered, peer, &res);
        if let Some(n) = st.inflight.get_mut(&peer) {
            *n = n.saturating_sub(1);
        }
        self.fail_exhausted(&mut st, Some(&ids));
        drop(st);
        self.dispatch();
    }
}

/// Stream errors from one peer before it counts as not having a chunk.
const MAX_ERRORS: u32 = 3;

/// `peer` didn't deliver `id`: it said it doesn't have it (`missing`), or the
/// request failed. Queue it again.
fn requeue(st: &mut State, id: ChunkId, peer: DeviceId, missing: bool) {
    if let Some(w) = st.wants.get_mut(&id) {
        let errors = w.errors.entry(peer).or_insert(0);
        *errors += 1;
        if missing || *errors >= MAX_ERRORS {
            w.tried.insert(peer);
        }
        w.inflight = false;
        let prio = w.prio;
        st.queue.push(Reverse((prio, id)));
    }
}

/// A request ended: what it didn't answer goes to another peer. One that breaks the protocol
/// isn't asked for these again.
fn settle(st: &mut State, ids: &[ChunkId], answered: &HashSet<ChunkId>, peer: DeviceId, res: &Result<(), NetError>) {
    let broken = matches!(res, Ok(()) | Err(NetError::Protocol(_)));
    for id in ids.iter().filter(|id| !answered.contains(id)) {
        requeue(st, *id, peer, broken);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A chunk that a peer was asked for and didn't answer is asked for again, however the
    /// request ended.
    #[test]
    fn nothing_stays_in_flight() {
        let peer = DeviceId([1; 32]);
        let ids = [ChunkId([1; 32]), ChunkId([2; 32])];
        let ends = [
            (Ok(()), true),
            (Err(NetError::Protocol("a reply that wasn't asked for".into())), true),
            (Err(NetError::Timeout), false),
        ];
        for (res, not_again) in ends {
            let mut st = State::default();
            let prio = Prio { size: 1, seq: 1 };
            let want = || Want {
                len: 1,
                prio,
                prefer: None,
                waiters: Vec::new(),
                tried: HashSet::new(),
                errors: HashMap::new(),
                inflight: true,
            };
            st.wants.insert(ids[1], want()); // the first one was delivered
            settle(&mut st, &ids, &[ids[0]].into(), peer, &res);
            let w = &st.wants[&ids[1]];
            assert!(!w.inflight, "{res:?}");
            assert_eq!(w.tried.contains(&peer), not_again, "{res:?}");
            assert_eq!(st.queue.into_vec(), [Reverse((prio, ids[1]))]);
        }
    }
}
