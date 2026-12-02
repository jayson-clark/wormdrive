//! The network layer (docs/05-networking.md): an iroh endpoint, one QUIC connection
//! per peer, the control stream, chunk request streams, and RTT / clock-offset probes.
//!
//! The rest of wormdrive sees peers as [`DeviceId`]s and [`NetEvent`]s. iroh's API is
//! wrapped here, so its changes stay in one crate.
//!
//! Who may connect, and for which folders, comes from [`Access`]: each folder's
//! membership list as the folder threads know it (docs/05, "Authorization"). TLS
//! already proved the remote's device id; a device that isn't a member of any of our
//! folders is disconnected, and folder messages and chunk requests count only for
//! folders where the peer is a member.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iroh::endpoint::{Connection, RecvStream, SendStream, presets};
use iroh::{Endpoint, EndpointAddr, PublicKey, SecretKey};
use tokio::sync::{Notify, mpsc};
use wormdrive_chunk::ChunkId;
use wormdrive_core::wire::{
    self, ALPN, ChunkReq, ChunkResp, Control, FolderHello, FolderMsg, MAX_FRAME, PROTOCOL, Role,
};
use wormdrive_core::{DeviceId, FolderId, now_ns};

pub use iroh;

/// Default UDP listen port (docs/05, "Fixed listen port").
pub const DEFAULT_PORT: u16 = 7464;

const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const PING_EVERY: Duration = Duration::from_secs(2);
const BACKOFF_MAX: Duration = Duration::from_secs(60);

#[derive(Debug, thiserror::Error)]
pub enum NetError {
    #[error("not connected to {0:?}")]
    NotConnected(DeviceId),
    #[error("binding the endpoint: {0}")]
    Bind(String),
    #[error("connection: {0}")]
    Conn(String),
    #[error("protocol: {0}")]
    Protocol(String),
    #[error("timed out")]
    Timeout,
}

#[derive(Debug, Clone)]
pub struct PeerConfig {
    pub id: DeviceId,
    pub name: String,
    /// Extra `host:port` addresses to try (docs/05, "Static peer addresses").
    pub addrs: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct NetConfig {
    /// The device's Ed25519 secret key.
    pub secret: [u8; 32],
    pub name: String,
    /// UDP port; 0 picks a free one. Falls back to a free one if taken.
    pub port: u16,
    /// Devices to keep connected to ([`Net::set_peers`] changes it).
    pub peers: Vec<PeerConfig>,
    /// Use iroh's public relays and DNS discovery (off: LAN / static addresses only).
    pub internet: bool,
    /// mDNS discovery on the local network.
    pub mdns: bool,
}

/// What's going on with a peer connection.
#[derive(Debug, Clone, Default)]
pub struct PeerStats {
    pub name: String,
    /// Smoothed RTT of the control stream's ping.
    pub rtt: Option<Duration>,
    /// Our clock minus theirs, from the lowest-RTT ping (ns).
    pub clock_offset_ns: Option<i64>,
    pub best_rtt: Option<Duration>,
    /// Remote address of the path in use, when known.
    pub path: String,
    /// Chunk payload bytes received from / sent to this peer on this connection.
    pub chunk_bytes_in: u64,
    pub chunk_bytes_out: u64,
}

#[derive(Debug, Clone)]
pub enum NetEvent {
    Connected {
        peer: DeviceId,
        name: String,
        /// Folders we both have, and the peer is a member of.
        folders: Vec<FolderId>,
    },
    Disconnected {
        peer: DeviceId,
        reason: String,
    },
    Folder {
        peer: DeviceId,
        folder: FolderId,
        msg: FolderMsg,
    },
}

#[derive(Debug, Clone, Default)]
struct FolderAccess {
    epoch: u32,
    members: HashMap<DeviceId, (Role, String)>,
}

/// Our folders and their members, shared with the folder threads, which update it
/// as membership lists change.
#[derive(Debug, Default)]
pub struct Access {
    folders: std::sync::RwLock<HashMap<FolderId, FolderAccess>>,
}

impl Access {
    /// Set a folder's members: `(device, role, name)`.
    pub fn set_folder(
        &self,
        folder: FolderId,
        key_epoch: u32,
        members: impl IntoIterator<Item = (DeviceId, Role, String)>,
    ) {
        let a = FolderAccess { epoch: key_epoch, members: members.into_iter().map(|(d, r, n)| (d, (r, n))).collect() };
        self.folders.write().expect("access lock").insert(folder, a);
    }

    pub fn role(&self, folder: &FolderId, device: &DeviceId) -> Option<Role> {
        self.folders.read().expect("access lock").get(folder).and_then(|f| f.members.get(device).map(|m| m.0))
    }

    /// Every device that's a member of one of our folders, with its name.
    pub fn devices(&self) -> Vec<(DeviceId, String)> {
        let f = self.folders.read().expect("access lock");
        let mut out: HashMap<DeviceId, String> = HashMap::new();
        for a in f.values() {
            for (d, (_, n)) in &a.members {
                out.entry(*d).or_insert_with(|| n.clone());
            }
        }
        let mut v: Vec<_> = out.into_iter().collect();
        v.sort();
        v
    }

    /// Is `device` a member of any of our folders?
    pub fn knows(&self, device: &DeviceId) -> bool {
        self.folders.read().expect("access lock").values().any(|f| f.members.contains_key(device))
    }

    /// Our folders `peer` is a member of (it needn't learn the ids of the others).
    fn hello_folders(&self, peer: &DeviceId) -> Vec<FolderHello> {
        let f = self.folders.read().expect("access lock");
        let mut v: Vec<FolderHello> = f
            .iter()
            .filter(|(_, a)| a.members.contains_key(peer))
            .map(|(id, a)| FolderHello { folder: *id, role: Role::Trusted, key_epoch: a.epoch })
            .collect();
        v.sort_by_key(|h| h.folder);
        v
    }
}

/// Serves chunks from the local working tree (docs/03, "The local index").
pub trait ChunkSource: Send + Sync + 'static {
    /// The chunk's plaintext, verified against its id, or None.
    fn get(&self, folder: &FolderId, id: &ChunkId) -> Option<Vec<u8>>;
}

type EventFn = dyn Fn(NetEvent) + Send + Sync;

struct PeerConn {
    conn: Connection,
    tx: mpsc::UnboundedSender<Control>,
    /// The connection the smaller device id dialed wins duplicates.
    preferred: bool,
    /// The peer's process instance (from its Hello).
    instance: u64,
    generation: u64,
    stats: Arc<Mutex<PeerStats>>,
}

struct Inner {
    endpoint: Endpoint,
    me: DeviceId,
    cfg: NetConfig,
    access: Arc<Access>,
    peers: Mutex<HashMap<DeviceId, PeerConn>>,
    /// Devices we dial, each with its dial loop's wake-up: woken when the peer
    /// disconnects (to redial), its addresses change, or on shutdown.
    dialing: Mutex<HashMap<DeviceId, (PeerConfig, Arc<Notify>)>>,
    events: Box<EventFn>,
    chunks: Arc<dyn ChunkSource>,
    generation: AtomicU64,
    closing: std::sync::atomic::AtomicBool,
    instance: u64,
}

/// A running network layer. Cheap to clone.
#[derive(Clone)]
pub struct Net {
    inner: Arc<Inner>,
}

impl Net {
    pub async fn start(
        cfg: NetConfig,
        access: Arc<Access>,
        chunks: Arc<dyn ChunkSource>,
        events: impl Fn(NetEvent) + Send + Sync + 'static,
    ) -> Result<Net, NetError> {
        let secret = SecretKey::from_bytes(&cfg.secret);
        let me = DeviceId(*secret.public().as_bytes());
        let endpoint = match bind(&cfg, secret.clone(), cfg.port).await {
            Ok(e) => e,
            Err(e) if cfg.port != 0 => {
                eprintln!("wormdrive: can't listen on UDP port {} ({e}); using a random port", cfg.port);
                bind(&cfg, secret, 0).await?
            }
            Err(e) => return Err(e),
        };
        let peers = cfg.peers.clone();
        let inner = Arc::new(Inner {
            endpoint,
            me,
            cfg,
            access,
            peers: Mutex::new(HashMap::new()),
            dialing: Mutex::new(HashMap::new()),
            events: Box::new(events),
            chunks,
            generation: AtomicU64::new(0),
            closing: false.into(),
            instance: {
                let mut b = [0u8; 8];
                getrandom::fill(&mut b).expect("getrandom");
                u64::from_le_bytes(b)
            },
        });
        let net = Net { inner };
        tokio::spawn(accept_loop(net.clone()));
        net.set_peers(peers);
        Ok(net)
    }

    /// The devices to keep connected to: new ones are dialed, changed addresses
    /// are used on the next attempt, and ones no longer listed aren't redialed.
    /// Must be called within the runtime.
    pub fn set_peers(&self, peers: Vec<PeerConfig>) {
        let mut dialing = self.inner.dialing.lock().expect("dialing lock");
        let keep: std::collections::HashSet<DeviceId> = peers.iter().map(|p| p.id).collect();
        dialing.retain(|id, (_, n)| {
            let k = keep.contains(id);
            if !k {
                n.notify_one();
            }
            k
        });
        for p in peers {
            if p.id == self.inner.me {
                continue;
            }
            match dialing.get_mut(&p.id) {
                Some((old, n)) => {
                    if old.addrs != p.addrs || old.name != p.name {
                        *old = p;
                        n.notify_one();
                    }
                }
                None => {
                    let n = Arc::new(Notify::new());
                    dialing.insert(p.id, (p.clone(), n));
                    tokio::spawn(dial_loop(self.clone(), p.id));
                }
            }
        }
    }

    /// Drop the connection to `peer` (it's redialed): its Hello is checked again
    /// against the current membership lists.
    pub fn reconnect(&self, peer: &DeviceId) {
        let conn = self.inner.peers.lock().expect("peers lock").get(peer).map(|p| p.conn.clone());
        if let Some(c) = conn {
            c.close(0u32.into(), b"membership changed");
        }
    }

    pub fn id(&self) -> DeviceId {
        self.inner.me
    }

    /// The addresses we're bound to (for status output and tests).
    pub fn bound(&self) -> Vec<SocketAddr> {
        self.inner.endpoint.bound_sockets()
    }

    /// Queue a folder message to a connected peer. False if not connected.
    pub fn send(&self, peer: &DeviceId, folder: FolderId, msg: FolderMsg) -> bool {
        let peers = self.inner.peers.lock().expect("peers lock");
        match peers.get(peer) {
            Some(p) => p.tx.send(Control::Folder { folder, msg }).is_ok(),
            None => false,
        }
    }

    pub fn is_connected(&self, peer: &DeviceId) -> bool {
        self.inner.peers.lock().expect("peers lock").contains_key(peer)
    }

    pub fn stats(&self) -> Vec<(DeviceId, PeerStats)> {
        let peers = self.inner.peers.lock().expect("peers lock");
        peers.iter().map(|(id, p)| (*id, p.stats.lock().expect("stats").clone())).collect()
    }

    pub fn peer_stats(&self, peer: &DeviceId) -> Option<PeerStats> {
        let peers = self.inner.peers.lock().expect("peers lock");
        peers.get(peer).map(|p| p.stats.lock().expect("stats").clone())
    }

    /// Fetch chunks from a peer over a new stream. Replies come in request order.
    pub async fn get_chunks(
        &self,
        peer: &DeviceId,
        folder: FolderId,
        ids: Vec<ChunkId>,
    ) -> Result<Vec<ChunkResp>, NetError> {
        let mut out = Vec::with_capacity(ids.len());
        self.get_chunks_each(peer, folder, ids, |r| out.push(r)).await?;
        Ok(out)
    }

    /// Fetch chunks from a peer over a new stream, handing each reply to `each` as
    /// it arrives (in request order). An error means the replies stopped early.
    pub async fn get_chunks_each(
        &self,
        peer: &DeviceId,
        folder: FolderId,
        ids: Vec<ChunkId>,
        mut each: impl FnMut(ChunkResp),
    ) -> Result<(), NetError> {
        let (conn, stats) = {
            let peers = self.inner.peers.lock().expect("peers lock");
            let p = peers.get(peer).ok_or(NetError::NotConnected(*peer))?;
            (p.conn.clone(), p.stats.clone())
        };
        let n = ids.len();
        let (mut send, mut recv) = tokio::time::timeout(CONNECT_TIMEOUT, conn.open_bi())
            .await
            .map_err(|_| NetError::Timeout)?
            .map_err(|e| NetError::Conn(e.to_string()))?;
        write_frame(&mut send, &wire::encode(&ChunkReq::Get { folder, ids })).await?;
        send.finish().map_err(|e| NetError::Conn(e.to_string()))?;
        for _ in 0..n {
            // A stalled stream (not a slow one: each reply is at most one chunk).
            let body = tokio::time::timeout(Duration::from_secs(60), read_frame(&mut recv))
                .await
                .map_err(|_| NetError::Timeout)??;
            let resp: ChunkResp = wire::decode(&body).map_err(|e| NetError::Protocol(e.to_string()))?;
            if let ChunkResp::Data { bytes, .. } = &resp {
                stats.lock().expect("stats").chunk_bytes_in += bytes.len() as u64;
            }
            each(resp);
        }
        Ok(())
    }

    pub async fn shutdown(&self) {
        self.inner.closing.store(true, Ordering::SeqCst);
        let conns: Vec<Connection> = {
            let mut peers = self.inner.peers.lock().expect("peers lock");
            peers.drain().map(|(_, p)| p.conn).collect()
        };
        for c in conns {
            c.close(0u32.into(), b"shutdown");
        }
        for (_, n) in self.inner.dialing.lock().expect("dialing lock").values() {
            n.notify_waiters();
            n.notify_one();
        }
        self.inner.endpoint.close().await;
    }
}

/// `WORMDRIVE_NET_DEBUG=1`: log connection attempts and failures.
fn debug() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("WORMDRIVE_NET_DEBUG").is_some_and(|v| v != "0"))
}

async fn bind(cfg: &NetConfig, secret: SecretKey, port: u16) -> Result<Endpoint, NetError> {
    let mut b = if cfg.internet { Endpoint::builder(presets::N0) } else { Endpoint::builder(presets::Minimal) };
    b = b.secret_key(secret).alpns(vec![ALPN.to_vec()]);
    if port != 0 {
        b = b.bind_addr(SocketAddr::from(([0, 0, 0, 0], port))).map_err(|e| NetError::Bind(e.to_string()))?;
    }
    if cfg.mdns {
        b = b.address_lookup(iroh_mdns_address_lookup::MdnsAddressLookup::builder());
    }
    b.bind().await.map_err(|e| NetError::Bind(e.to_string()))
}

async fn write_frame(s: &mut SendStream, framed: &[u8]) -> Result<(), NetError> {
    s.write_all(framed).await.map_err(|e| NetError::Conn(e.to_string()))
}

async fn read_frame(r: &mut RecvStream) -> Result<Vec<u8>, NetError> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await.map_err(|e| NetError::Conn(e.to_string()))?;
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(NetError::Protocol(format!("frame of {len} bytes")));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await.map_err(|e| NetError::Conn(e.to_string()))?;
    Ok(body)
}

fn hello(inner: &Inner, peer: &DeviceId) -> Control {
    Control::Hello {
        protocol: PROTOCOL,
        device: inner.me,
        name: inner.cfg.name.clone(),
        instance: inner.instance,
        folders: inner.access.hello_folders(peer),
    }
}

async fn accept_loop(net: Net) {
    while let Some(incoming) = net.inner.endpoint.accept().await {
        let net = net.clone();
        tokio::spawn(async move {
            let conn = match incoming.await {
                Ok(c) => c,
                Err(_) => return,
            };
            let peer = DeviceId(*conn.remote_id().as_bytes());
            if !net.inner.access.knows(&peer) {
                if debug() {
                    eprintln!("wormdrive-net: refused {}: not a member of any folder here", peer.fmt_short());
                }
                conn.close(1u32.into(), b"not a member");
                return;
            }
            let stream = tokio::time::timeout(HELLO_TIMEOUT, conn.accept_bi()).await;
            let Ok(Ok((send, recv))) = stream else {
                conn.close(1u32.into(), b"no control stream");
                return;
            };
            let preferred = peer < net.inner.me; // they dialed: preferred if they're smaller
            run_session(net, conn, peer, send, recv, preferred).await;
        });
    }
}

async fn dial_loop(net: Net, id: DeviceId) {
    // The smaller id dials first; the other side waits a moment so the two
    // don't usually connect twice.
    if net.inner.me > id {
        tokio::time::sleep(Duration::from_millis(700)).await;
    }
    let mut backoff = Duration::from_secs(1);
    loop {
        if net.inner.closing.load(Ordering::SeqCst) {
            return;
        }
        // Current settings; gone means we stopped wanting this peer.
        let Some((peer, notify)) = net.inner.dialing.lock().expect("dialing lock").get(&id).cloned() else {
            return;
        };
        if net.is_connected(&peer.id) {
            notify.notified().await;
            backoff = Duration::from_secs(1);
            continue;
        }
        let pk = match PublicKey::from_bytes(&peer.id.0) {
            Ok(pk) => pk,
            Err(_) => return,
        };
        let mut addr = EndpointAddr::new(pk);
        for a in &peer.addrs {
            if let Ok(resolved) = tokio::net::lookup_host(a.as_str()).await {
                for sa in resolved {
                    addr = addr.with_ip_addr(sa);
                }
            }
        }
        let attempt = async {
            let conn = net.inner.endpoint.connect(addr, ALPN).await.map_err(|e| e.to_string())?;
            let (send, recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
            Ok::<_, String>((conn, send, recv))
        };
        match tokio::time::timeout(CONNECT_TIMEOUT, attempt).await {
            Ok(Ok((conn, send, recv))) => {
                let preferred = net.inner.me < peer.id;
                let net2 = net.clone();
                tokio::spawn(async move { run_session(net2, conn, peer.id, send, recv, preferred).await });
                // Give the session time to register before checking again.
                tokio::time::sleep(Duration::from_millis(200)).await;
                if !net.is_connected(&peer.id) {
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(BACKOFF_MAX);
                }
            }
            other => {
                if debug() {
                    let why = match other {
                        Ok(Err(e)) => e,
                        Err(_) => "timed out".into(),
                        Ok(Ok(_)) => unreachable!(),
                    };
                    eprintln!("wormdrive-net: dialing {} failed: {why}", peer.name);
                }
                tokio::select! {
                    _ = tokio::time::sleep(backoff) => {}
                    _ = notify.notified() => {}
                }
                backoff = (backoff * 2).min(BACKOFF_MAX);
            }
        }
    }
}

/// Run one connection: Hello exchange, then the control stream, chunk streams and
/// pings, until it closes.
async fn run_session(
    net: Net,
    conn: Connection,
    peer: DeviceId,
    mut send: SendStream,
    mut recv: RecvStream,
    preferred: bool,
) {
    let inner = &net.inner;
    // Hello both ways.
    if write_frame(&mut send, &wire::encode(&hello(inner, &peer))).await.is_err() {
        return;
    }
    let their = match tokio::time::timeout(HELLO_TIMEOUT, read_frame(&mut recv)).await {
        Ok(Ok(body)) => match wire::decode::<Control>(&body) {
            Ok(c) => c,
            Err(_) => return conn.close(2u32.into(), b"bad hello"),
        },
        _ => return conn.close(2u32.into(), b"no hello"),
    };
    let Control::Hello { protocol, device, name, instance, folders } = their else {
        return conn.close(2u32.into(), b"expected hello");
    };
    if device != peer {
        return conn.close(2u32.into(), b"bad hello");
    }
    if protocol != PROTOCOL {
        eprintln!(
            "wormdrive: {name} speaks protocol {protocol}, this device {PROTOCOL}: update wormdrive on both devices"
        );
        return conn.close(3u32.into(), b"protocol version mismatch");
    }
    // Folders we both have, where the peer is a member with the role it claims.
    // (Blind peers come with M5; until then only trusted members share folders.)
    let shared: Vec<FolderId> = folders
        .iter()
        .filter(|f| f.role == Role::Trusted && inner.access.role(&f.folder, &peer) == Some(Role::Trusted))
        .map(|f| f.folder)
        .collect();
    if shared.is_empty() {
        return conn.close(4u32.into(), b"no shared folders");
    }

    // Register, resolving duplicate connections.
    let (tx, mut rx) = mpsc::unbounded_channel::<Control>();
    let generation = inner.generation.fetch_add(1, Ordering::SeqCst) + 1;
    let stats =
        Arc::new(Mutex::new(PeerStats { name: name.clone(), path: describe_path(&conn), ..PeerStats::default() }));
    let replaced = {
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
        old.map(|o| o.conn)
    };
    if let Some(old) = replaced {
        old.close(0u32.into(), b"duplicate");
        (inner.events)(NetEvent::Disconnected { peer, reason: "replaced by a newer connection".into() });
    }
    (inner.events)(NetEvent::Connected { peer, name, folders: shared.clone() });

    // Writer.
    let writer = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if write_frame(&mut send, &wire::encode(&msg)).await.is_err() {
                break;
            }
        }
    });
    // Pings.
    let ping_tx = tx.clone();
    let pinger = tokio::spawn(async move {
        let mut id = 0u64;
        loop {
            id += 1;
            if ping_tx.send(Control::Ping { id, sent_ns: now_ns() }).is_err() {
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
    let reason = loop {
        let body = match read_frame(&mut recv).await {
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
                    (inner.events)(NetEvent::Folder { peer, folder, msg });
                }
            }
            Control::Ping { id, sent_ns } => {
                let _ = tx.send(Control::Pong { id, sent_ns, remote_ns: now_ns() });
            }
            Control::Pong { sent_ns, remote_ns, .. } => {
                let now = now_ns();
                let rtt = Duration::from_nanos(now.saturating_sub(sent_ns).max(0) as u64);
                let mut s = stats.lock().expect("stats");
                s.rtt = Some(match s.rtt {
                    Some(old) => (old * 7 + rtt) / 8,
                    None => rtt,
                });
                if s.best_rtt.is_none_or(|b| rtt <= b) {
                    s.best_rtt = Some(rtt);
                    s.clock_offset_ns = Some((sent_ns + now) / 2 - remote_ns);
                }
                s.path = describe_path(&conn);
            }
            Control::Bye { reason } => break reason,
            Control::Hello { .. } => break "unexpected hello".into(),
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
                true
            }
            _ => false,
        }
    };
    if current {
        (inner.events)(NetEvent::Disconnected { peer, reason });
        if let Some((_, n)) = inner.dialing.lock().expect("dialing lock").get(&peer) {
            n.notify_waiters();
            n.notify_one();
        }
    }
}

fn describe_path(conn: &Connection) -> String {
    let paths = conn.paths();
    let mut out = Vec::new();
    for p in paths.iter() {
        if p.is_selected() {
            out.push(format!("{:?}", p.remote_addr()));
        }
    }
    out.join(", ")
}

async fn serve_chunks(
    net: Net,
    peer: DeviceId,
    mut send: SendStream,
    mut recv: RecvStream,
    shared: Vec<FolderId>,
    stats: Arc<Mutex<PeerStats>>,
) {
    let Ok(body) = read_frame(&mut recv).await else { return };
    let Ok(ChunkReq::Get { folder, ids }) = wire::decode::<ChunkReq>(&body) else { return };
    // Plaintext chunks only to trusted members (blind peers get sealed ones, M5).
    if !shared.contains(&folder) || net.inner.access.role(&folder, &peer) != Some(Role::Trusted) {
        return;
    }
    for id in ids {
        let src = net.inner.chunks.clone();
        let data = tokio::task::spawn_blocking(move || src.get(&folder, &id)).await.ok().flatten();
        let resp = match data {
            Some(bytes) => {
                stats.lock().expect("stats").chunk_bytes_out += bytes.len() as u64;
                ChunkResp::Data { id, bytes }
            }
            None => ChunkResp::Missing { id },
        };
        if write_frame(&mut send, &wire::encode(&resp)).await.is_err() {
            return;
        }
    }
    let _ = send.finish();
}
