//! Keeping blind peers supplied (docs/internals/networking.md, "Blind peers").

use super::*;

/// Sealed bytes per push request to a blind peer (and up to one chunk more).
const PUSH_BATCH: usize = 1024 * 1024;
/// Push requests in flight per blind peer.
const PUSH_PARALLEL: usize = 4;
/// Requests in a row that may fail (of one task) before the rest waits for the next live set.
const PUSH_ERRORS: u32 = 3;

/// What each blind peer still has to get. Every chunk is in it once, however often it's
/// published or asked for.
#[derive(Default)]
pub struct Pushes(Mutex<HashMap<DeviceId, Queue>>);

#[derive(Default)]
struct Queue {
    waiting: VecDeque<ChunkId>,
    /// Those waiting, and those on their way.
    known: HashSet<ChunkId>,
    /// Chunks in the last live set it got: it can't be missing more than that.
    live: usize,
    workers: usize,
    /// Why pushing stopped, if it did.
    failed: Option<String>,
    /// Since the queue was last empty.
    sent: usize,
    bytes: u64,
}

impl Queue {
    /// New content goes first: the rest can take hours.
    fn publish(&mut self, ids: &[ChunkId]) {
        for id in ids.iter().rev() {
            if self.known.insert(*id) {
                self.waiting.push_front(*id);
            }
        }
    }

    /// What the peer says it's missing.
    fn missing(&mut self, ids: &[ChunkId]) {
        for id in ids {
            if self.known.len() >= self.live {
                return;
            }
            if self.known.insert(*id) {
                self.waiting.push_back(*id);
            }
        }
    }

    /// How many more workers to start.
    fn hire(&mut self) -> usize {
        let n = PUSH_PARALLEL.min(self.waiting.len()).saturating_sub(self.workers);
        self.workers += n;
        n
    }

    fn delivered(&mut self, ids: &[ChunkId], bytes: u64) {
        self.sent += ids.len();
        self.bytes += bytes;
        self.forget(ids);
    }

    fn forget(&mut self, ids: &[ChunkId]) {
        for id in ids {
            self.known.remove(id);
        }
    }

    /// A request failed, and is tried again: its chunks wait again.
    fn again(&mut self, ids: &[ChunkId]) {
        for id in ids.iter().rev() {
            self.waiting.push_front(*id);
        }
    }

    /// There's no point in going on: the peer asks for all of it after the next live set.
    fn give_up(&mut self, ids: &[ChunkId], why: String) {
        self.forget(ids);
        for id in std::mem::take(&mut self.waiting) {
            self.known.remove(&id);
        }
        self.failed = Some(why);
        self.workers -= 1;
    }
}

impl Pushes {
    fn with<T>(&self, peer: &DeviceId, f: impl FnOnce(&mut Queue) -> T) -> T {
        f(self.0.lock().expect("pushes").entry(*peer).or_default())
    }
}

impl FolderActor {
    pub(super) fn is_blind(&self, peer: &DeviceId) -> bool {
        self.folder.replica.members().role(peer) == Some(Role::Blind)
    }

    /// Connected blind peers.
    pub(super) fn blind_peers(&self) -> Vec<DeviceId> {
        self.folder.peers().filter(|p| self.is_blind(p)).copied().collect()
    }

    /// Push the content of what we just published to `peers` (blind).
    pub(super) fn push_published(&self, ids: &[ChunkId], peers: &[DeviceId]) {
        for p in peers {
            self.pushes.with(p, |q| q.publish(ids));
            self.push_waiting(*p);
        }
    }

    /// Push what `peer` (blind) says it's missing.
    pub(super) fn push_missing(&self, ids: &[ChunkId], peer: DeviceId) {
        self.pushes.with(&peer, |q| q.missing(ids));
        self.push_waiting(peer);
    }

    /// Seal what's waiting for `peer` and push it, unless enough tasks already do.
    fn push_waiting(&self, peer: DeviceId) {
        let name = self.peer_names.get(&peer).cloned().unwrap_or_else(|| peer.fmt_short());
        for _ in 0..self.pushes.with(&peer, Queue::hire) {
            let push = Push {
                pushes: self.pushes.clone(),
                ctx: self.ctx.clone(),
                net: self.net.clone(),
                folder: self.folder.replica.folder(),
                peer,
            };
            let (log, verbose) = (self.log.clone(), self.verbose);
            let to = format!("{}: ", self.label);
            let name = name.clone();
            self.rt.spawn(async move {
                push.run().await;
                // The last one to stop tells what they did together.
                let (failed, sent, total) = push.pushes.with(&peer, |q| {
                    if q.workers > 0 {
                        return (None, 0, 0);
                    }
                    (q.failed.take(), std::mem::take(&mut q.sent), std::mem::take(&mut q.bytes))
                });
                if let Some(e) = failed {
                    log.line(&format!("{to}pushing content to {name} failed: {e}"));
                }
                if sent > 0 && (verbose || total > 1024 * 1024) {
                    log.line(&format!("{to}→ pushed {sent} chunk(s) ({}) to {name}", bytes(total)));
                }
            });
        }
    }

    /// Send `peers` (blind) a signed live set: every chunk the folder still needs.
    pub(super) fn send_liveset(&self, peers: Vec<DeviceId>) {
        if peers.is_empty() {
            return;
        }
        let ctx = self.ctx.clone();
        let net = self.net.clone();
        let folder = self.folder.replica.folder();
        let pushes = self.pushes.clone();
        self.rt.spawn(async move {
            let c2 = ctx.clone();
            let live = tokio::task::spawn_blocking(move || c2.ro.lock().expect("ro index").live_chunks().ok())
                .await
                .ok()
                .flatten();
            let Some((knows, ids)) = live else { return };
            for p in &peers {
                pushes.with(p, |q| q.live = ids.len());
            }
            let at_ns = now_ns();
            let parts: Vec<&[ChunkId]> = if ids.is_empty() { vec![&[]] } else { ids.chunks(LIVESET_PART).collect() };
            let n = parts.len();
            for (i, part) in parts.into_iter().enumerate() {
                let l = wormdrive_crypto::sign_liveset(
                    &ctx.signer,
                    LiveSet {
                        folder,
                        device: ctx.signer.id(),
                        at_ns,
                        knows: knows.clone(),
                        part: i as u32,
                        last: i + 1 == n,
                        ids: part.to_vec(),
                        signature: Vec::new(),
                    },
                );
                for p in &peers {
                    net.send(p, folder, FolderMsg::LiveSet(l.clone()));
                }
            }
        });
    }
}

/// One of the tasks that empty a blind peer's queue.
struct Push {
    pushes: Arc<Pushes>,
    ctx: Arc<StageCtx>,
    net: Net,
    folder: wormdrive_core::FolderId,
    peer: DeviceId,
}

impl Push {
    /// Until nothing is waiting any more, or it's no use.
    async fn run(&self) {
        let peer = self.peer;
        let mut errors = 0;
        loop {
            let (pushes, ctx) = (self.pushes.clone(), self.ctx.clone());
            // Read and seal off the runtime.
            let batch = match tokio::task::spawn_blocking(move || next_batch(&pushes, &ctx, &peer)).await {
                Ok(Some(b)) => b,
                Ok(None) => return,
                Err(e) => return self.pushes.with(&peer, |q| q.give_up(&[], e.to_string())),
            };
            let ids: Vec<ChunkId> = batch.iter().map(|(id, _)| *id).collect();
            let n = batch.iter().map(|(_, b)| b.len() as u64).sum();
            match self.net.put_chunks(&peer, self.folder, batch).await {
                Ok(_) => {
                    errors = 0;
                    self.pushes.with(&peer, |q| q.delivered(&ids, n));
                }
                Err(e) => {
                    errors += 1;
                    if errors == PUSH_ERRORS || !self.net.is_connected(&peer) {
                        return self.pushes.with(&peer, |q| q.give_up(&ids, e.to_string()));
                    }
                    self.pushes.with(&peer, |q| q.again(&ids));
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        }
    }
}

/// The next chunks for `peer`, sealed. None if nothing is waiting: the worker is let go in
/// the same moment, so that whoever adds something then starts a new one.
fn next_batch(pushes: &Pushes, ctx: &StageCtx, peer: &DeviceId) -> Option<Vec<(ChunkId, Vec<u8>)>> {
    let keys = ctx.keys.read().expect("keys").clone();
    let (mut out, mut size) = (Vec::new(), 0);
    while size < PUSH_BATCH {
        let next = pushes.with(peer, |q| {
            let id = q.waiting.pop_front();
            if id.is_none() && out.is_empty() {
                q.workers -= 1;
            }
            id
        });
        let Some(id) = next else { break };
        match read_chunk(&ctx.root, &ctx.trash, &ctx.ro, &ctx.key, &id) {
            Some(plain) => {
                let sealed = keys.seal_chunk(&id, &plain);
                size += sealed.len();
                out.push((id, sealed));
            }
            // Changed or deleted since.
            None => pushes.with(peer, |q| q.forget(&[id])),
        }
    }
    (!out.is_empty()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(r: std::ops::Range<u8>) -> Vec<ChunkId> {
        r.map(|n| ChunkId([n; 32])).collect()
    }

    #[test]
    fn each_chunk_waits_once() {
        let mut q = Queue { live: 20, ..Queue::default() };
        q.missing(&ids(0..10));
        assert_eq!(q.hire(), PUSH_PARALLEL);
        // On its way, and asked for again after the next live set.
        let sent = q.waiting.pop_front().unwrap();
        q.missing(&ids(0..10));
        q.publish(&ids(0..10));
        assert_eq!(q.waiting, ids(1..10));
        assert_eq!(q.hire(), 0);
        // It has it, and lost it later.
        q.delivered(&[sent], 1);
        q.missing(&[sent]);
        assert_eq!(q.waiting.len(), 10);
    }

    #[test]
    fn new_content_goes_first() {
        let mut q = Queue { live: 5, ..Queue::default() };
        q.missing(&ids(0..5));
        q.publish(&ids(10..12));
        assert_eq!(Vec::from(q.waiting), [ids(10..12), ids(0..5)].concat());
    }

    #[test]
    fn it_cant_miss_more_than_there_is() {
        let mut q = Queue::default();
        q.missing(&ids(0..100));
        assert!(q.waiting.is_empty());
        q.live = 3;
        q.missing(&ids(0..100));
        q.missing(&ids(100..200));
        assert_eq!(q.waiting, ids(0..3));
    }

    #[test]
    fn what_failed_waits_again() {
        let mut q = Queue { live: 5, ..Queue::default() };
        q.missing(&ids(0..5));
        assert_eq!(q.hire(), PUSH_PARALLEL);
        let batch: Vec<ChunkId> = q.waiting.drain(..2).collect();
        q.again(&batch);
        assert_eq!(q.waiting, ids(0..5));
        // Given up, all of it can be asked for again.
        let batch: Vec<ChunkId> = q.waiting.drain(..2).collect();
        q.give_up(&batch, "gone".into());
        assert!(q.waiting.is_empty() && q.known.is_empty());
        q.missing(&ids(0..5));
        assert_eq!((q.waiting.len(), q.hire()), (5, 1));
    }
}
