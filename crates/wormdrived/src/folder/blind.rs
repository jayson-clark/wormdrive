//! Keeping blind peers supplied (docs/internals/networking.md, "Blind peers").

use super::*;

/// Sealed bytes per push request to a blind peer.
pub(super) const PUSH_BATCH: usize = 1024 * 1024;

impl FolderActor {
    pub(super) fn is_blind(&self, peer: &DeviceId) -> bool {
        self.folder.replica.members().role(peer) == Some(Role::Blind)
    }

    /// Connected blind peers.
    pub(super) fn blind_peers(&self) -> Vec<DeviceId> {
        self.folder.peers().filter(|p| self.is_blind(p)).copied().collect()
    }

    /// Seal the chunks we have among `ids` and push them to `peers` (blind).
    pub(super) fn push_sealed(&self, ids: Vec<ChunkId>, peers: Vec<DeviceId>) {
        if ids.is_empty() || peers.is_empty() {
            return;
        }
        let ctx = self.ctx.clone();
        let net = self.net.clone();
        let folder = self.folder.replica.folder();
        let log = self.log.clone();
        let label = self.label.clone();
        let verbose = self.verbose;
        let names: Vec<String> =
            peers.iter().map(|p| self.peer_names.get(p).cloned().unwrap_or_else(|| p.fmt_short())).collect();
        self.rt.spawn(async move {
            let (mut sent, mut total, mut failed) = (0usize, 0u64, None);
            for batch in ids.chunks(256) {
                let c2 = ctx.clone();
                let batch = batch.to_vec();
                // Read and seal off the runtime; batches of about PUSH_BATCH bytes.
                let sealed: Vec<Vec<(ChunkId, Vec<u8>)>> = tokio::task::spawn_blocking(move || {
                    let keys = c2.keys.read().expect("keys").clone();
                    let mut out: Vec<Vec<(ChunkId, Vec<u8>)>> = vec![Vec::new()];
                    let mut size = 0usize;
                    for id in batch {
                        let Some(plain) = read_chunk(&c2.root, &c2.trash, &c2.ro, &c2.key, &id) else { continue };
                        let s = keys.seal_chunk(&id, &plain);
                        if size + s.len() > PUSH_BATCH && size > 0 {
                            out.push(Vec::new());
                            size = 0;
                        }
                        size += s.len();
                        out.last_mut().expect("non-empty").push((id, s));
                    }
                    out
                })
                .await
                .unwrap_or_default();
                for part in sealed.into_iter().filter(|p| !p.is_empty()) {
                    let n: u64 = part.iter().map(|(_, b)| b.len() as u64).sum();
                    for p in &peers {
                        match net.put_chunks(p, folder, part.clone()).await {
                            Ok(_) => {}
                            Err(e) => failed = Some(e.to_string()),
                        }
                    }
                    sent += part.len();
                    total += n;
                }
            }
            if let Some(e) = failed {
                log.line(&format!("{label}: pushing content to {} failed: {e}", names.join(", ")));
            } else if verbose || total > 1024 * 1024 {
                log.line(&format!("{label}: → pushed {sent} chunk(s) ({}) to {}", bytes(total), names.join(", ")));
            }
        });
    }

    /// Send `peers` (blind) a signed live set: every chunk the folder still needs.
    pub(super) fn send_liveset(&self, peers: Vec<DeviceId>) {
        if peers.is_empty() {
            return;
        }
        let ctx = self.ctx.clone();
        let net = self.net.clone();
        let folder = self.folder.replica.folder();
        self.rt.spawn(async move {
            let c2 = ctx.clone();
            let live = tokio::task::spawn_blocking(move || c2.ro.lock().expect("ro index").live_chunks().ok())
                .await
                .ok()
                .flatten();
            let Some((knows, ids)) = live else { return };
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
