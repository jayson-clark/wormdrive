//! One connection: authentication, hello, then messages and chunks until it closes.

use std::collections::BTreeSet;

use super::*;

/// Both sides prove they hold their post-quantum keys. Returns the fingerprint of the
/// peer's. Without this, TLS identifies the peer by Ed25519 alone.
pub(super) async fn authenticate(
    inner: &Inner,
    conn: &Connection,
    peer: &DeviceId,
    send: &mut SendStream,
    recv: &mut RecvStream,
) -> Result<[u8; 32], &'static str> {
    if !quantum_safe(conn) {
        return Err("post-quantum key exchange required");
    }
    let mine = auth_msg(conn, &inner.me, peer).ok_or("no session secret")?;
    let auth = Control::Auth { keys: inner.signer.identity().keys, signature: inner.signer.sign_hybrid(&mine) };
    write_frame(send, &wire::encode(&auth)).await.map_err(|_| "connection lost")?;
    let body = match tokio::time::timeout(HELLO_TIMEOUT, read_frame(recv, SMALL_FRAME)).await {
        Ok(Ok(b)) => b,
        _ => return Err("no authentication"),
    };
    match wire::decode::<Control>(&body) {
        Ok(Control::Auth { keys, signature }) => {
            let theirs = auth_msg(conn, peer, &inner.me).ok_or("no session secret")?;
            if !wormdrive_crypto::verify_hybrid(peer, &keys, &theirs, &signature) {
                return Err("authentication failed");
            }
            let keys = keys.fingerprint();
            // It signed with the keys it sent; are they the member's?
            if !inner.access.knows_keys(peer, &keys) {
                return Err("not this member's keys");
            }
            Ok(keys)
        }
        _ => Err("bad authentication"),
    }
}

/// Run one connection: authentication, Hello exchange, then the control stream, chunk streams and
/// pings, until it closes.
pub(super) async fn run_session(
    net: Net,
    conn: Connection,
    peer: DeviceId,
    mut send: SendStream,
    mut recv: RecvStream,
    preferred: bool,
) {
    let inner = &net.inner;
    let keys = match authenticate(inner, &conn, &peer, &mut send, &mut recv).await {
        Ok(k) => k,
        Err(why) => {
            if debug() {
                wormdrive_core::report(&format!("wormdrive-net: refused {}: {why}", peer.fmt_short()));
            }
            return conn.close(5u32.into(), why.as_bytes());
        }
    };
    // Hello both ways.
    if write_frame(&mut send, &wire::encode(&hello(inner, &peer, &keys))).await.is_err() {
        return;
    }
    let their = match tokio::time::timeout(HELLO_TIMEOUT, read_frame(&mut recv, SMALL_FRAME)).await {
        Ok(Ok(body)) => match wire::decode::<Control>(&body) {
            Ok(c) => c,
            Err(_) => return conn.close(2u32.into(), b"bad hello"),
        },
        _ => return conn.close(2u32.into(), b"no hello"),
    };
    let Control::Hello { protocol, device, name, instance, folders, addrs } = their else {
        return conn.close(2u32.into(), b"expected hello");
    };
    if device != peer {
        return conn.close(2u32.into(), b"bad hello");
    }
    let name = wormdrive_core::printable(&name[..name.floor_char_boundary(MAX_NAME)]);
    if protocol != PROTOCOL {
        wormdrive_core::report(&format!(
            "wormdrive: {name} speaks protocol {protocol}, this device {PROTOCOL}: update wormdrive on both devices"
        ));
        return conn.close(3u32.into(), b"protocol version mismatch");
    }
    // Folders we both have, where the peer is a member with the role it claims. Each once,
    // however often it says so.
    let shared: BTreeSet<FolderId> = folders
        .iter()
        .filter(|f| {
            inner.access.proven_role(&f.folder, &peer, &keys) == Some(f.role)
                && inner.access.role(&f.folder, &inner.me).is_some()
        })
        .map(|f| f.folder)
        .collect();
    let shared: Vec<FolderId> = shared.into_iter().collect();
    if shared.is_empty() {
        return conn.close(4u32.into(), b"no shared folders");
    }

    // Register, resolving duplicate connections.
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let queued = Arc::new(AtomicUsize::new(0));
    let tx = Queue { tx, bytes: queued.clone(), conn: conn.clone() };
    let generation = inner.generation.fetch_add(1, Ordering::SeqCst) + 1;
    let stats = Arc::new(Mutex::new(PeerStats { name: name.clone(), ..PeerStats::default() }));
    let plain = |a: &String| a.len() < 256 && a.chars().all(|c| c.is_ascii_graphic());
    let addrs: Vec<String> = addrs.into_iter().take(16).filter(plain).collect();
    {
        let mut peers = inner.peers.lock().expect("peers lock");
        // Two live connections from the same peer instance: simultaneous dials, so
        // keep the preferred one. A new instance always wins (the old connection
        // is dead and just hasn't timed out yet).
        if let Some(old) = peers.get(&peer)
            && old.instance == instance
            && (old.preferred || !preferred)
            && old.conn.close_reason().is_none()
        {
            drop(peers);
            conn.close(0u32.into(), b"duplicate");
            return;
        }
        let old = peers.insert(
            peer,
            PeerConn { conn: conn.clone(), tx: tx.clone(), preferred, instance, generation, stats: stats.clone() },
        );
        // Under the lock, here and below: in the order it happened.
        if let Some(old) = old {
            old.conn.close(0u32.into(), b"duplicate");
            (inner.events)(NetEvent::Disconnected { peer, reason: "replaced by a newer connection".into() });
        }
        (inner.events)(NetEvent::Connected { peer, name, folders: shared.clone(), addrs });
    }

    // Writer.
    let writer = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if write_frame(&mut send, &msg).await.is_err() {
                break;
            }
            queued.fetch_sub(msg.len(), Ordering::Relaxed);
        }
    });
    // Pings.
    let ping_tx = tx.clone();
    let pinger = tokio::spawn(async move {
        let mut id = 0u64;
        loop {
            id += 1;
            if !ping_tx.send(&Control::Ping { id, sent_ns: now_ns() }) {
                break;
            }
            tokio::time::sleep(if id < 5 { Duration::from_millis(300) } else { PING_EVERY }).await;
        }
    });
    // Chunk streams the peer opens.
    let chunk_net = net.clone();
    let chunk_conn = conn.clone();
    let shared_for_chunks = shared.clone();
    let server_stats = stats.clone();
    let server = tokio::spawn(async move {
        while let Ok((s, r)) = chunk_conn.accept_bi().await {
            let net = chunk_net.clone();
            let shared = shared_for_chunks.clone();
            let stats = server_stats.clone();
            tokio::spawn(async move { serve_chunks(net, peer, s, r, shared, stats).await });
        }
    });

    // Reader (this task).
    let room = Arc::new(Semaphore::new(MAX_UNHANDLED));
    let reason = loop {
        let body = match read_frame(&mut recv, MAX_FRAME).await {
            Ok(b) => b,
            Err(e) => break e.to_string(),
        };
        let msg: Control = match wire::decode(&body) {
            Ok(m) => m,
            Err(e) => break format!("bad message: {e}"),
        };
        match msg {
            Control::Folder { folder, msg } => {
                if shared.contains(&folder) && inner.access.role(&folder, &peer).is_some() {
                    let n = body.len() as u32;
                    let room = tokio::select! {
                        r = room.clone().acquire_many_owned(n) => r.expect("never closed"),
                        e = conn.closed() => break e.to_string(),
                    };
                    (inner.events)(NetEvent::Folder { peer, folder, msg, room: Arc::new(room) });
                }
            }
            Control::Ping { id, sent_ns } => {
                tx.send(&Control::Pong { id, sent_ns, remote_ns: now_ns() });
            }
            Control::Pong { sent_ns, remote_ns, .. } => {
                let now = now_ns();
                let rtt = Duration::from_nanos(now.saturating_sub(sent_ns).max(0) as u64);
                let mut s = stats.lock().expect("stats");
                // The best ping lately: the clocks drift.
                if s.best_rtt.is_none_or(|b| rtt <= 2 * b) {
                    s.best_rtt = Some(rtt);
                    s.clock_offset_ns = Some((sent_ns + now) / 2 - remote_ns);
                }
            }
            Control::Hello { .. } | Control::Auth { .. } => break "unexpected hello".into(),
        }
    };

    writer.abort();
    pinger.abort();
    server.abort();
    conn.close(0u32.into(), b"bye");
    let current = {
        let mut peers = inner.peers.lock().expect("peers lock");
        match peers.get(&peer) {
            Some(p) if p.generation == generation => {
                peers.remove(&peer);
                (inner.events)(NetEvent::Disconnected { peer, reason });
                true
            }
            _ => false,
        }
    };
    if current && let Some((_, n)) = inner.dialing.lock().expect("dialing lock").get(&peer) {
        n.notify_waiters();
        n.notify_one();
    }
}

pub(super) fn describe_path(conn: &Connection) -> String {
    let paths = conn.paths();
    let mut out = Vec::new();
    for p in paths.iter() {
        if p.is_selected() {
            out.push(format!("{:?}", p.remote_addr()));
        }
    }
    out.join(", ")
}

/// What kind of path is in use, and its address.
pub(super) fn route(conn: &Connection) -> Option<(&'static str, String)> {
    let paths = conn.paths();
    let p = paths.iter().find(|p| p.is_selected())?;
    Some(match p.remote_addr() {
        iroh::TransportAddr::Relay(url) => ("relay", url.to_string()),
        iroh::TransportAddr::Ip(a) => {
            let ip = a.ip().to_canonical();
            let kind = if tailscale::Tailnet::is_tailnet_ip(&ip) {
                "tailnet"
            } else if is_local(&ip) {
                "lan"
            } else {
                "direct"
            };
            (kind, SocketAddr::new(ip, a.port()).to_string())
        }
        other => ("direct", format!("{other:?}")),
    })
}

/// An address on this machine or its local network.
pub(super) fn is_local(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_private() || v.is_loopback() || v.is_link_local(),
        IpAddr::V6(v) => v.is_loopback() || v.is_unique_local() || v.is_unicast_link_local(),
    }
}

/// Bytes of chunks written at a time.
pub(super) const WRITE: usize = 64 * 1024;
/// Longest name of a device that's used, in bytes.
const MAX_NAME: usize = 255;

pub(super) async fn serve_chunks(
    net: Net,
    peer: DeviceId,
    mut send: SendStream,
    mut recv: RecvStream,
    shared: Vec<FolderId>,
    stats: Arc<Mutex<PeerStats>>,
) {
    // Only a trusted member storing chunks with a blind peer has much to say.
    let access = &net.inner.access;
    let stores = |f: &FolderId| {
        access.role(f, &peer) == Some(Role::Trusted) && access.role(f, &net.inner.me) == Some(Role::Blind)
    };
    let max = if shared.iter().any(stores) { MAX_FRAME } else { SMALL_FRAME };
    let Ok(Ok(body)) = tokio::time::timeout(2 * STALLED, read_frame(&mut recv, max)).await else { return };
    let Ok(req) = wire::decode::<ChunkReq>(&body) else { return };
    let folder = match &req {
        ChunkReq::Get { folder, .. } | ChunkReq::Put { folder, .. } => *folder,
    };
    let Some(theirs) = net.inner.access.role(&folder, &peer) else { return };
    if !shared.contains(&folder) {
        return;
    }
    let ids = match req {
        ChunkReq::Get { ids, .. } => ids,
        ChunkReq::Put { chunks, .. } => {
            // Only trusted members write to a blind peer's store.
            if theirs != Role::Trusted {
                return;
            }
            let n: u64 = chunks.iter().map(|(_, b)| b.len() as u64).sum();
            let src = net.inner.chunks.clone();
            let count = tokio::task::spawn_blocking(move || src.put_sealed(&folder, chunks)).await.unwrap_or(0);
            stats.lock().expect("stats").chunk_bytes_in += n;
            let _ = write_frame(&mut send, &wire::encode(&ChunkResp::Stored { count })).await;
            let _ = send.finish();
            return;
        }
    };
    // Plaintext only to trusted members; sealed chunks to anyone in the folder.
    let trusted = theirs == Role::Trusted;
    let mut ids = ids.into_iter();
    while !ids.as_slice().is_empty() {
        let src = net.inner.chunks.clone();
        // Small chunks go out together: one by one, each would be a packet of its own.
        let read = tokio::task::spawn_blocking(move || {
            let (mut frames, mut bytes_out) = (Vec::new(), 0);
            while frames.len() < WRITE
                && let Some(id) = ids.next()
            {
                let plain = if trusted { src.get(&folder, &id) } else { None };
                let resp = match plain {
                    Some(bytes) => ChunkResp::Data { id, bytes },
                    None => match src.get_sealed(&folder, &id) {
                        Some(bytes) => ChunkResp::Sealed { id, bytes },
                        None => ChunkResp::Missing { id },
                    },
                };
                if let ChunkResp::Data { bytes, .. } | ChunkResp::Sealed { bytes, .. } = &resp {
                    bytes_out += bytes.len() as u64;
                }
                frames.extend(wire::encode(&resp));
            }
            (frames, bytes_out, ids)
        });
        let Ok((frames, bytes_out, left)) = read.await else { return };
        ids = left;
        stats.lock().expect("stats").chunk_bytes_out += bytes_out;
        for part in frames.chunks(WRITE) {
            if !matches!(tokio::time::timeout(STALLED, write_frame(&mut send, part)).await, Ok(Ok(()))) {
                return;
            }
        }
    }
    let _ = send.finish();
}

/// What `from` signs to prove it's at its end of this very TLS session: whoever sits
/// in between has two sessions, with different exported secrets.
pub(super) fn auth_msg(conn: &Connection, from: &DeviceId, to: &DeviceId) -> Option<Vec<u8>> {
    let mut secret = [0u8; 32];
    conn.export_keying_material(&mut secret, b"EXPORTER-wormdrive-auth", b"").ok()?;
    let mut m = b"wormdrive/v2/connection-auth".to_vec();
    m.extend_from_slice(&secret);
    m.extend_from_slice(&from.0);
    m.extend_from_slice(&to.0);
    Some(m)
}

pub(super) fn hello(inner: &Inner, peer: &DeviceId, keys: &[u8; 32]) -> Control {
    Control::Hello {
        protocol: PROTOCOL,
        device: inner.me,
        name: inner.cfg.name.clone(),
        instance: inner.instance,
        folders: inner.access.hello_folders(peer, keys),
        addrs: inner.advertised.lock().expect("advertised lock").clone(),
    }
}
