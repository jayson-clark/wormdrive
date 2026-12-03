//! A folder this device is a blind peer for (docs/05-networking.md, "Blind peers"):
//! no keys, no working tree. It stores every member's sealed log and the sealed
//! chunks trusted members push, serves both, and collects garbage by the live sets
//! trusted members send.
//!
//! ```text
//!  net ──NetEvent──▶ blind folder thread: log exchange (Folder<BlindLog>),
//!                    live sets → Missing replies, GC
//!  chunk server ───▶ BlindStore (pack files + index): Get → Sealed, Put → Stored
//! ```

use std::collections::HashMap;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use wormdrive_chunk::ChunkId;
use wormdrive_core::wire::{FolderMsg, LIVESET_PART, LiveSet};
use wormdrive_core::{DeviceId, FolderId, now_ns};
use wormdrive_index::Index;
use wormdrive_net::{Net, NetEvent};
use wormdrive_sync::packs::PackStore;
use wormdrive_sync::{BlindLog, Folder};

use crate::PeerBook;
use crate::folder::Ev;
use crate::log::{Log, bytes};

/// Frontier consistency check.
const RESYNC_EVERY: Duration = Duration::from_secs(300);
/// Garbage collection (docs/05: chunks outside the live set go after 7 days).
const GC_EVERY: Duration = Duration::from_secs(3600);
pub const GC_GRACE_NS: i64 = 7 * 86_400 * 1_000_000_000;
/// Live-set parts kept per live set (at 64k ids each: 64M chunks).
const MAX_PARTS: u32 = 1024;
/// New membership entries written by `worm` (none yet for blind folders, but the
/// index may be shared with a CLI reading it).
const HOUSEKEEPING_EVERY: Duration = Duration::from_secs(10);

/// The folder's index and packs, shared by the folder thread and the chunk server.
pub struct BlindStore {
    pub idx: Index,
    pub packs: PackStore,
}

pub type SharedStore = Arc<Mutex<BlindStore>>;

pub struct BlindActor {
    pub label: String,
    pub folder: Folder<BlindLog>,
    pub store: SharedStore,
    pub net: Net,
    pub log: Log,
    pub book: Arc<PeerBook>,
    pub verbose: bool,
    names: HashMap<DeviceId, String>,
    next_resync: Instant,
    next_gc: Instant,
    next_housekeeping: Instant,
}

impl BlindActor {
    pub fn new(
        label: String,
        folder: Folder<BlindLog>,
        store: SharedStore,
        net: Net,
        log: Log,
        book: Arc<PeerBook>,
        verbose: bool,
    ) -> BlindActor {
        let now = Instant::now();
        BlindActor {
            label,
            folder,
            store,
            net,
            log,
            book,
            verbose,
            names: HashMap::new(),
            next_resync: now + RESYNC_EVERY,
            next_gc: now + Duration::from_secs(60),
            next_housekeeping: now + HOUSEKEEPING_EVERY,
        }
    }

    fn id(&self) -> FolderId {
        self.folder.replica.folder()
    }

    fn send(&self, out: Vec<(DeviceId, FolderMsg)>) {
        for (peer, msg) in out {
            self.net.send(&peer, self.id(), msg);
        }
    }

    fn name(&self, d: &DeviceId) -> String {
        self.names
            .get(d)
            .cloned()
            .or_else(|| self.folder.replica.members().get(d).map(|e| e.name.clone()))
            .unwrap_or_else(|| d.fmt_short())
    }

    pub fn run(mut self, rx: Receiver<Ev>) {
        loop {
            match rx.recv_timeout(Duration::from_secs(1)) {
                Ok(Ev::Stop) | Err(RecvTimeoutError::Disconnected) => return,
                Ok(Ev::Net(e)) => self.on_net(e),
                Ok(_) => {}
                Err(RecvTimeoutError::Timeout) => {}
            }
            let now = Instant::now();
            if now >= self.next_resync {
                self.next_resync = now + RESYNC_EVERY;
                let out = self.folder.resync();
                self.send(out);
            }
            if now >= self.next_gc {
                self.next_gc = now + GC_EVERY;
                self.gc();
            }
            if now >= self.next_housekeeping {
                self.next_housekeeping = now + HOUSEKEEPING_EVERY;
                self.reload_members();
            }
        }
    }

    fn on_net(&mut self, e: NetEvent) {
        match e {
            NetEvent::Connected { peer, name, folders, addrs } => {
                if !folders.contains(&self.id()) {
                    return;
                }
                self.book.learn(&peer, &name, addrs);
                self.names.insert(peer, name.clone());
                let path = self.net.peer_stats(&peer).map(|s| s.path).unwrap_or_default();
                self.log.line(&format!("{}: connected to {name} ({path})", self.label));
                let out = self.folder.connected(peer);
                self.send(out);
            }
            NetEvent::Disconnected { peer, reason } => {
                if self.folder.is_connected(&peer) {
                    self.log.line(&format!("{}: disconnected from {}: {reason}", self.label, self.name(&peer)));
                }
                self.folder.disconnected(&peer);
            }
            NetEvent::Folder { peer, msg: FolderMsg::LiveSet(l), .. } => self.on_liveset(peer, l),
            // Content never comes this way to a blind peer, and it has no use for
            // Missing (it's the one that sends it).
            NetEvent::Folder { msg: FolderMsg::Inline(_) | FolderMsg::Missing(_), .. } => {}
            NetEvent::Folder { peer, msg, .. } => {
                let res = {
                    let mut st = self.store.lock().expect("blind store");
                    self.folder.on_msg(&mut st.idx, peer, msg)
                };
                match res {
                    Ok((out, new, stats)) => {
                        self.send(out);
                        if stats.members > 0 || stats.removals > 0 {
                            self.members_changed();
                        }
                        if stats.invalid > 0 {
                            self.log.line(&format!(
                                "{}: refused {} record(s) from {} that failed signature checks",
                                self.label,
                                stats.invalid,
                                self.name(&peer)
                            ));
                        }
                        if !new.is_empty() && (self.verbose || new.len() > 3) {
                            self.log.line(&format!(
                                "{}: stored {} record(s) from {}",
                                self.label,
                                new.len(),
                                self.name(&peer)
                            ));
                        }
                    }
                    Err(e) => self.log.line(&format!("{}: receive failed: {e}", self.label)),
                }
            }
        }
    }

    fn reload_members(&mut self) {
        let res = {
            let mut st = self.store.lock().expect("blind store");
            let (Ok(m), Ok(r)) = (st.idx.members(), st.idx.removals()) else { return };
            self.folder.add_members(&mut st.idx, m, None).and_then(|(mut out, a)| {
                let (o, b) = self.folder.add_removals(&mut st.idx, r, None)?;
                out.extend(o);
                Ok((out, !a.is_empty() || !b.is_empty()))
            })
        };
        if let Ok((out, changed)) = res {
            self.send(out);
            if changed {
                self.members_changed();
            }
        }
    }

    fn members_changed(&mut self) {
        let folder = self.id();
        let m = self.folder.replica.members();
        let me = self.folder.replica.me();
        if m.role(&me).is_none() {
            self.log.line(&format!("{}: this device was removed from the folder; not serving it any more", self.label));
            self.book.access.remove_folder(&folder);
        } else {
            self.book.access.set_folder(folder, 0, m.entries());
        }
        for d in m.removed_devices() {
            if self.net.is_connected(d) {
                self.net.reconnect(d);
            }
        }
        for e in m.entries() {
            if e.device != me && self.net.is_connected(&e.device) && !self.folder.is_connected(&e.device) {
                self.net.reconnect(&e.device);
            }
        }
        self.book.refresh();
    }

    /// A part of a live set from a trusted member. Once every part of a live set
    /// newer than ours is here, it becomes the live set: we tell the sender which
    /// of its chunks we lack, and collect garbage.
    fn on_liveset(&mut self, peer: DeviceId, l: LiveSet) {
        if l.folder != self.id()
            || l.device != peer
            || l.part >= MAX_PARTS
            || l.ids.len() > LIVESET_PART
            || !self.folder.replica.members().is_trusted(&peer)
            || !self.folder.replica.members().get(&peer).is_some_and(|m| wormdrive_crypto::verify_liveset(&l, &m.keys))
        {
            return;
        }
        let mut st = self.store.lock().expect("blind store");
        if st.idx.liveset_at().ok().flatten().is_some_and(|at| at >= l.at_ns) {
            return;
        }
        if st.idx.write(|w| w.liveset_part_put(l.at_ns, &l.device, l.part, l.last, &l.ids)).is_err() {
            return;
        }
        let Ok(parts) = st.idx.liveset_parts(l.at_ns, &l.device) else { return };
        let complete = parts.last().is_some_and(|(p, last, _)| *last && *p as usize + 1 == parts.len())
            && parts.iter().enumerate().all(|(i, (p, _, _))| *p as usize == i);
        if !complete {
            return;
        }
        let ids: Vec<ChunkId> = parts.into_iter().flat_map(|(_, _, ids)| ids).collect();
        let n = ids.len();
        if let Err(e) = st.idx.write(|w| w.liveset_replace(l.at_ns, &ids)) {
            return self.log.line(&format!("{}: storing the live set failed: {e}", self.label));
        }
        let missing = st.idx.liveset_missing().unwrap_or_default();
        drop(st);
        if self.verbose || !missing.is_empty() {
            self.log.line(&format!(
                "{}: live set from {}: {n} chunk(s), {} missing here",
                self.label,
                self.name(&peer),
                missing.len()
            ));
        }
        for part in missing.chunks(LIVESET_PART) {
            self.net.send(&peer, self.id(), FolderMsg::Missing(part.to_vec()));
        }
        self.gc();
    }

    fn gc(&mut self) {
        let mut st = self.store.lock().expect("blind store");
        // No live set yet: nothing is known to be garbage.
        if !st.idx.liveset_at().ok().flatten().is_some() {
            return;
        }
        let before = now_ns() - GC_GRACE_NS;
        let BlindStore { idx, packs } = &mut *st;
        match packs.gc(idx, before) {
            Ok(g) if g.chunks > 0 || g.packs_rewritten > 0 => self.log.line(&format!(
                "{}: gc: dropped {} chunk(s) ({}), rewrote {} pack(s)",
                self.label,
                g.chunks,
                bytes(g.bytes),
                g.packs_rewritten
            )),
            Ok(_) => {}
            Err(e) => self.log.line(&format!("{}: gc failed: {e}", self.label)),
        }
    }
}
