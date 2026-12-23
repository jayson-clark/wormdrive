//! A folder this device is a blind peer for (docs/internals/networking.md, "Blind peers"):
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
/// Garbage collection (docs/internals/networking.md: chunks outside the live set go after 7 days).
pub const GC_GRACE_NS: i64 = 7 * 86_400 * 1_000_000_000;
/// Live-set parts kept per live set (at 64k ids each: 64M chunks).
const MAX_PARTS: u32 = 1024;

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
                let out = self.folder.compare(&self.store.lock().expect("blind store").idx);
                self.send(out);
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
                let out = self.folder.connected(&self.store.lock().expect("blind store").idx, peer);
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

    fn members_changed(&mut self) {
        let folder = self.id();
        let m = self.folder.replica.members();
        let me = self.folder.replica.me();
        if m.role(&me).is_none() {
            self.log.line(&format!("{}: this device was removed from the folder; not serving it any more", self.label));
            self.book.access.remove_folder(&folder);
        } else {
            self.book.access.set_folder(folder, m.entries());
        }
        for d in self.folder.peers().copied().filter(|d| m.get(d).is_none()).collect::<Vec<_>>() {
            self.net.reconnect(&d);
        }
        self.net.drop_strangers();
        for e in m.entries() {
            if e.device != me && self.net.is_connected(&e.device) && !self.folder.is_connected(&e.device) {
                self.net.reconnect(&e.device);
            }
        }
        self.book.refresh();
    }

    /// A part of a live set from a trusted member. Once every part is here, we tell the
    /// sender which of its chunks we lack. If it knew every entry we hold, it becomes the
    /// live set, and what's garbage by it goes. Otherwise (a new device, one that was
    /// away) it can't tell what the others still need, and nothing goes.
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
        let stored = st.idx.write(|w| {
            w.liveset_parts_remove(&l.device, Some(l.at_ns))?; // of one that was cut short
            w.liveset_part_put(l.at_ns, &l.device, l.part, l.last, &l.ids)
        });
        if stored.is_err() {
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
        // By our own clock and what the sender knew, not by when it says it was made: a
        // device whose clock is ahead would shut out all others.
        let unknown = self.folder.replica.unknown_to(&l.knows);
        let res = st.idx.write(|w| {
            w.liveset_parts_remove(&l.device, None)?;
            if unknown == 0 { w.liveset_replace(now_ns(), &ids) } else { Ok(()) }
        });
        if let Err(e) = res {
            return self.log.line(&format!("{}: storing the live set failed: {e}", self.label));
        }
        let missing = st.idx.sealed_missing(&ids).unwrap_or_default();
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
        if unknown == 0 {
            self.gc();
        } else if self.verbose {
            let name = self.name(&peer);
            self.log.line(&format!("{}: {name} doesn't know {unknown} change(s) yet; dropping nothing", self.label));
        }
    }

    /// Only right after a live set came in: content pushed later isn't in it.
    fn gc(&mut self) {
        let mut st = self.store.lock().expect("blind store");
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
