//! The network layer (docs/internals/networking.md): an iroh endpoint, one QUIC connection
//! per peer, the control stream, chunk request streams, and RTT / clock-offset probes.
//!
//! The rest of wormdrive sees peers as [`DeviceId`]s and [`NetEvent`]s. iroh's API is
//! wrapped here, so its changes stay in one crate.
//!
//! Who may connect, and for which folders, comes from [`Access`]: each folder's
//! membership list as the folder threads know it (docs/internals/networking.md, "Authorization"). TLS
//! already proved the remote's device id; a device that isn't a member of any of our
//! folders is disconnected, and folder messages and chunk requests count only for
//! folders where the peer is a member.
//!
//! How the endpoint reaches the world depends on the [`NetMode`] (docs/internals/networking.md,
//! "Tailnet-only mode"): iroh's discovery and relays (or self-hosted ones), LAN
//! only, or the tailnet only. Each side's `Hello` also carries addresses it can be
//! dialed at (tailnet, LAN), which the daemon keeps as dial hints.
//!
//! Blind peers (docs/internals/networking.md, "Blind peers") get no plaintext: chunk requests from them
//! are answered from the sealed store only, and they accept sealed chunks pushed by
//! trusted members ([`Net::put_chunks`]).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iroh::endpoint::{BindOpts, Connection, RecvStream, SendStream, presets};
use iroh::{Endpoint, EndpointAddr, PublicKey, RelayMode, RelayUrl, SecretKey, Watcher};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc};
use wormdrive_chunk::ChunkId;
use wormdrive_core::wire::{
    self, ALPN, ChunkReq, ChunkResp, Control, FolderHello, FolderMsg, MAX_FRAME, PROTOCOL, Role,
};
use wormdrive_core::{DeviceId, FolderId, MemberEntry, now_ns};
use wormdrive_crypto::DeviceKey;
use zeroize::Zeroizing;

pub use wormdrive_core::config::NetMode;

mod access;
mod dial;
mod session;
pub mod tailscale;

pub use access::Access;
use dial::{dial_loop, watch_network};
use session::{describe_path, route, run_session};

/// Default UDP listen port (docs/internals/networking.md, "Fixed listen port").
pub const DEFAULT_PORT: u16 = 7464;

const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Pings only measure the clocks' difference, which drifts slowly. QUIC keeps the
/// connection alive, and knows the round-trip time.
const PING_EVERY: Duration = Duration::from_secs(600);
const BACKOFF_MAX: Duration = Duration::from_secs(60);
/// Largest greeting, and largest request for chunks.
const SMALL_FRAME: usize = 1024 * 1024;
/// Messages waiting to be sent to a peer, in bytes. One that falls this far behind is
/// disconnected, and catches up when it's back.
const MAX_QUEUED: usize = 2 * MAX_FRAME;
/// Connections being set up at a time that others started.
const MAX_HANDSHAKES: usize = 64;
/// Messages from a peer that the folders haven't handled yet, in bytes. Reading stops
/// until they have.
const MAX_UNHANDLED: usize = MAX_FRAME;
/// How long a peer may take none of a chunk it asked for.
const STALLED: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 60 });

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
    /// Extra `host:port` addresses to try (docs/internals/networking.md, "Static peer addresses").
    pub addrs: Vec<String>,
}

#[derive(Clone)]
pub struct NetConfig {
    /// The device's Ed25519 secret key.
    pub secret: Zeroizing<[u8; 32]>,
    pub name: String,
    /// UDP port; 0 picks a free one. Falls back to a free one if taken.
    pub port: u16,
    /// Devices to keep connected to ([`Net::set_peers`] changes it).
    pub peers: Vec<PeerConfig>,
    pub mode: NetMode,
    /// Self-hosted relays to use instead of iroh's public ones (default mode only).
    pub relays: Vec<String>,
    /// mDNS discovery on the local network (not in tailnet-only mode).
    pub mdns: bool,
    /// Tailnet-only mode: the tailnet addresses to listen on (all of them, and
    /// nothing else).
    pub tailnet_ips: Vec<IpAddr>,
}

/// What's going on with a peer connection.
#[derive(Debug, Clone, Default)]
pub struct PeerStats {
    pub name: String,
    /// Smoothed RTT of the path in use.
    pub rtt: Option<Duration>,
    /// Our clock minus theirs, from the lowest-RTT ping (ns).
    pub clock_offset_ns: Option<i64>,
    pub best_rtt: Option<Duration>,
    /// Remote address of the path in use, when known.
    pub path: String,
    /// How it's reached: "lan", "tailnet", "direct" or "relay", and the address.
    pub route: Option<(&'static str, String)>,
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
        /// Where the peer says it can be reached (dial hints).
        addrs: Vec<String>,
    },
    Disconnected {
        peer: DeviceId,
        reason: String,
    },
    Folder {
        peer: DeviceId,
        folder: FolderId,
        msg: FolderMsg,
        /// Dropped once it's handled, to let the next ones in.
        room: Arc<OwnedSemaphorePermit>,
    },
}

/// Serves chunks: plaintext from the local working tree (docs/internals/change-detection.md, "The local
/// index") on trusted devices, sealed ones from the pack store on blind peers.
pub trait ChunkSource: Send + Sync + 'static {
    /// The chunk's plaintext, verified against its id, or None.
    fn get(&self, folder: &FolderId, id: &ChunkId) -> Option<Vec<u8>>;
    /// The sealed chunk, on a blind peer.
    fn get_sealed(&self, _folder: &FolderId, _id: &ChunkId) -> Option<Vec<u8>> {
        None
    }
    /// Store sealed chunks a trusted member pushed (blind peers). Returns how many
    /// were new or already there.
    fn put_sealed(&self, _folder: &FolderId, _chunks: Vec<(ChunkId, Vec<u8>)>) -> u32 {
        0
    }
}

/// Called with the peer map locked: it mustn't block, or call [`Net`].
type EventFn = dyn Fn(NetEvent) + Send + Sync;

/// Messages to a peer, encoded.
#[derive(Clone)]
struct Queue {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    bytes: Arc<AtomicUsize>,
    conn: Connection,
}

impl Queue {
    fn send(&self, msg: &Control) -> bool {
        let m = wire::encode(msg);
        if self.bytes.fetch_add(m.len(), Ordering::Relaxed) + m.len() > MAX_QUEUED {
            self.conn.close(6u32.into(), b"too far behind");
            return false;
        }
        self.tx.send(m).is_ok()
    }
}

struct PeerConn {
    conn: Connection,
    tx: Queue,
    /// The connection the smaller device id dialed wins duplicates.
    preferred: bool,
    /// The peer's process instance (from its Hello).
    instance: u64,
    generation: u64,
    stats: Arc<Mutex<PeerStats>>,
}

impl PeerConn {
    fn rtt(&self) -> Option<Duration> {
        self.conn.paths().iter().find(|p| p.is_selected()).map(|p| p.rtt())
    }

    fn stats_now(&self) -> PeerStats {
        PeerStats {
            rtt: self.rtt(),
            path: describe_path(&self.conn),
            route: route(&self.conn),
            ..self.stats.lock().expect("stats").clone()
        }
    }
}

struct Inner {
    endpoint: Endpoint,
    me: DeviceId,
    signer: DeviceKey,
    /// Peers can be found without addresses (global discovery), so stored
    /// addresses are only hints.
    discovery: bool,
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
    /// Addresses we tell peers in `Hello`.
    advertised: Mutex<Vec<String>>,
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
                wormdrive_core::report(&format!(
                    "wormdrive: can't listen on UDP port {} ({e}); using a random port",
                    cfg.port
                ));
                bind(&cfg, secret, 0).await?
            }
            Err(e) => return Err(e),
        };
        let peers = cfg.peers.clone();
        let inner = Arc::new(Inner {
            endpoint,
            me,
            signer: DeviceKey::from_secret(&cfg.secret),
            discovery: cfg.mode == NetMode::Default,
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
            advertised: Mutex::new(Vec::new()),
        });
        let net = Net { inner };
        tokio::spawn(accept_loop(net.clone()));
        tokio::spawn(watch_network(net.clone()));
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

    /// The addresses to tell peers about in `Hello` (connections made from now on).
    pub fn set_advertised(&self, addrs: Vec<String>) {
        *self.inner.advertised.lock().expect("advertised lock") = addrs;
    }

    /// The port from the config and the one in use, if the first was taken.
    pub fn other_port(&self) -> Option<(u16, u16)> {
        let (want, port) = (self.inner.cfg.port, self.port());
        (want != 0 && want != port).then_some((want, port))
    }

    /// The UDP port we're bound to.
    pub fn port(&self) -> u16 {
        self.bound().first().map(|a| a.port()).unwrap_or(self.inner.cfg.port)
    }

    /// The relay we're connected to, if any.
    #[cfg(test)]
    pub fn home_relay(&self) -> Option<String> {
        use iroh::Watcher;
        self.inner.endpoint.home_relay_status().get().iter().find(|r| r.is_connected()).map(|r| r.url().to_string())
    }

    /// The addresses we're bound to (for status output and tests).
    pub fn bound(&self) -> Vec<SocketAddr> {
        self.inner.endpoint.bound_sockets()
    }

    /// Disconnect devices that aren't in any of our folders any more.
    pub fn drop_strangers(&self) {
        let peers = self.inner.peers.lock().expect("peers lock");
        for (_, p) in peers.iter().filter(|(d, _)| !self.inner.access.knows(d)) {
            p.conn.close(0u32.into(), b"not a member");
        }
    }

    /// Queue a folder message to a connected peer. False if it isn't connected, or not a
    /// member (any more).
    pub fn send(&self, peer: &DeviceId, folder: FolderId, msg: FolderMsg) -> bool {
        if self.inner.access.role(&folder, peer).is_none() {
            return false;
        }
        let tx = self.inner.peers.lock().expect("peers lock").get(peer).map(|p| p.tx.clone());
        tx.is_some_and(|tx| tx.send(&Control::Folder { folder, msg }))
    }

    pub fn is_connected(&self, peer: &DeviceId) -> bool {
        let peers = self.inner.peers.lock().expect("peers lock");
        peers.get(peer).is_some_and(|p| p.conn.close_reason().is_none())
    }

    /// Round-trip time to a connected peer.
    pub fn rtt(&self, peer: &DeviceId) -> Option<Duration> {
        self.inner.peers.lock().expect("peers lock").get(peer)?.rtt()
    }

    pub fn peer_stats(&self, peer: &DeviceId) -> Option<PeerStats> {
        let peers = self.inner.peers.lock().expect("peers lock");
        peers.get(peer).map(PeerConn::stats_now)
    }

    /// Fetch chunks from a peer over a new stream, handing each reply to `each` as
    /// it arrives (in request order). It returns false for a reply that wasn't asked for:
    /// that ends the request. An error means the replies stopped early.
    pub async fn get_chunks_each(
        &self,
        peer: &DeviceId,
        folder: FolderId,
        ids: Vec<ChunkId>,
        mut each: impl FnMut(ChunkResp) -> bool,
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
            let body = tokio::time::timeout(Duration::from_secs(60), read_frame(&mut recv, MAX_FRAME))
                .await
                .map_err(|_| NetError::Timeout)??;
            let resp: ChunkResp = wire::decode(&body).map_err(|e| NetError::Protocol(e.to_string()))?;
            if let ChunkResp::Data { bytes, .. } | ChunkResp::Sealed { bytes, .. } = &resp {
                stats.lock().expect("stats").chunk_bytes_in += bytes.len() as u64;
            }
            if !each(resp) {
                return Err(NetError::Protocol("a reply that wasn't asked for".into()));
            }
        }
        Ok(())
    }

    /// Push sealed chunks to a blind peer over a new stream. Returns how many it
    /// stored.
    pub async fn put_chunks(
        &self,
        peer: &DeviceId,
        folder: FolderId,
        chunks: Vec<(ChunkId, Vec<u8>)>,
    ) -> Result<u32, NetError> {
        let (conn, stats) = {
            let peers = self.inner.peers.lock().expect("peers lock");
            let p = peers.get(peer).ok_or(NetError::NotConnected(*peer))?;
            (p.conn.clone(), p.stats.clone())
        };
        let n: u64 = chunks.iter().map(|(_, b)| b.len() as u64).sum();
        let (mut send, mut recv) = tokio::time::timeout(CONNECT_TIMEOUT, conn.open_bi())
            .await
            .map_err(|_| NetError::Timeout)?
            .map_err(|e| NetError::Conn(e.to_string()))?;
        // A peer that stops reading doesn't hold this forever (a slow one can take its time).
        for part in wire::encode(&ChunkReq::Put { folder, chunks }).chunks(session::WRITE) {
            tokio::time::timeout(STALLED, write_frame(&mut send, part)).await.map_err(|_| NetError::Timeout)??;
        }
        send.finish().map_err(|e| NetError::Conn(e.to_string()))?;
        let body = tokio::time::timeout(Duration::from_secs(120), read_frame(&mut recv, MAX_FRAME))
            .await
            .map_err(|_| NetError::Timeout)??;
        match wire::decode::<ChunkResp>(&body).map_err(|e| NetError::Protocol(e.to_string()))? {
            ChunkResp::Stored { count } => {
                stats.lock().expect("stats").chunk_bytes_out += n;
                Ok(count)
            }
            _ => Err(NetError::Protocol("expected Stored".into())),
        }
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

/// Non-loopback IPv4 addresses of this machine's interfaces (LAN, tailnet, VPN).
pub fn local_ips() -> Vec<std::net::IpAddr> {
    let mut out = Vec::new();
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills a linked list we free with freeifaddrs; we only read
    // entries whose ifa_addr is non-null and AF_INET, as sockaddr_in.
    unsafe {
        if libc::getifaddrs(&mut ifap) != 0 {
            return out;
        }
        let mut cur = ifap;
        while !cur.is_null() {
            let a = (*cur).ifa_addr;
            if !a.is_null() && (*a).sa_family as i32 == libc::AF_INET {
                let sin = &*(a as *const libc::sockaddr_in);
                let ip = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                if !ip.is_loopback() && !ip.is_link_local() && !out.contains(&ip.into()) {
                    out.push(ip.into());
                }
            }
            cur = (*cur).ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    out
}

/// `WORMDRIVE_NET_DEBUG=1`: log connection attempts and failures.
fn debug() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("WORMDRIVE_NET_DEBUG").is_some_and(|v| v != "0"))
}

/// TLS with post-quantum key exchange first. The classical groups stay for relays and
/// discovery servers, which carry only ciphertext; connections to peers must use the
/// post-quantum one ([`quantum_safe`]).
fn tls_provider() -> rustls::crypto::CryptoProvider {
    use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
    let mut p = default_provider();
    p.kx_groups = vec![kx_group::X25519MLKEM768, kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];
    p
}

/// Was the connection's key agreed on with X25519 and ML-KEM-768 together?
fn quantum_safe(conn: &Connection) -> bool {
    conn.handshake_data()
        .and_then(|d| d.downcast::<noq::crypto::rustls::HandshakeData>().ok())
        .is_some_and(|d| d.negotiated_key_exchange_group == Some(rustls::NamedGroup::X25519MLKEM768))
}

async fn bind(cfg: &NetConfig, secret: SecretKey, port: u16) -> Result<Endpoint, NetError> {
    let bind_err = |e: iroh::endpoint::InvalidSocketAddr| NetError::Bind(e.to_string());
    let mut b = match cfg.mode {
        NetMode::Default => {
            let mut b = Endpoint::builder(presets::N0);
            if !cfg.relays.is_empty() {
                let urls = cfg
                    .relays
                    .iter()
                    .map(|u| u.parse::<RelayUrl>().map_err(|e| NetError::Bind(format!("relay {u:?}: {e}"))))
                    .collect::<Result<Vec<_>, _>>()?;
                b = b.relay_mode(RelayMode::custom(urls));
            }
            b
        }
        // Nothing published, no relays, no port mapping on the router.
        NetMode::LanOnly | NetMode::TailnetOnly => Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .portmapper_config(iroh::endpoint::PortmapperConfig::Disabled),
    };
    b = b.secret_key(secret).alpns(vec![ALPN.to_vec()]).crypto_provider(Arc::new(tls_provider()));
    if cfg.mode == NetMode::TailnetOnly {
        if cfg.tailnet_ips.is_empty() {
            return Err(NetError::Bind("tailnet-only mode, but no tailnet address (is Tailscale running?)".into()));
        }
        // Only the tailnet interface: 100.64.0.0/10 and fd7a:115c:a1e0::/48.
        b = b.clear_ip_transports();
        let (mut v4, mut v6) = (false, false);
        for ip in &cfg.tailnet_ips {
            let (prefix, first) = match ip {
                IpAddr::V4(_) => (10, !std::mem::replace(&mut v4, true)),
                IpAddr::V6(_) => (48, !std::mem::replace(&mut v6, true)),
            };
            if first {
                let opts = BindOpts::default().set_prefix_len(prefix).set_is_default_route(true);
                b = b.bind_addr_with_opts(SocketAddr::new(*ip, port), opts).map_err(bind_err)?;
            }
        }
    } else if port != 0 {
        // The fixed port on both families (firewall rules and static addresses
        // name it; left alone, IPv6 would get a random one).
        b = b
            .bind_addr(SocketAddr::from(([0, 0, 0, 0], port)))
            .map_err(bind_err)?
            // Without IPv6 on this machine, the port still counts for IPv4.
            .bind_addr_with_opts(
                SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port)),
                BindOpts::default().set_is_required(false),
            )
            .map_err(bind_err)?;
    }
    if cfg.mdns && cfg.mode != NetMode::TailnetOnly {
        b = b.address_lookup(iroh_mdns_address_lookup::MdnsAddressLookup::builder());
    }
    b.bind().await.map_err(|e| NetError::Bind(e.to_string()))
}

async fn write_frame(s: &mut SendStream, framed: &[u8]) -> Result<(), NetError> {
    s.write_all(framed).await.map_err(|e| NetError::Conn(e.to_string()))
}

async fn read_frame(r: &mut RecvStream, max: usize) -> Result<Vec<u8>, NetError> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await.map_err(|e| NetError::Conn(e.to_string()))?;
    let len = u32::from_le_bytes(len) as usize;
    if len > max {
        return Err(NetError::Protocol(format!("frame of {len} bytes")));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await.map_err(|e| NetError::Conn(e.to_string()))?;
    Ok(body)
}

async fn accept_loop(net: Net) {
    let room = Arc::new(Semaphore::new(MAX_HANDSHAKES));
    while let Some(incoming) = net.inner.endpoint.accept().await {
        // Each one costs a key exchange, also for strangers. With many at once, only those
        // that show that their address is theirs, and no more than there's room for.
        if room.available_permits() < MAX_HANDSHAKES / 2 && !incoming.remote_addr_validated() {
            let _ = incoming.retry();
            continue;
        }
        let Ok(place) = room.clone().try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        let net = net.clone();
        tokio::spawn(async move {
            let Ok(Ok(conn)) = tokio::time::timeout(HELLO_TIMEOUT, async { incoming.await }).await else { return };
            drop(place);
            let peer = DeviceId(*conn.remote_id().as_bytes());
            if !net.inner.access.knows(&peer) {
                if debug() {
                    wormdrive_core::report(&format!(
                        "wormdrive-net: refused {}: not a member of any folder here",
                        peer.fmt_short()
                    ));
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

#[cfg(test)]
mod tests {
    use super::dial::Here;
    use super::session::auth_msg;
    use super::*;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn which_stored_addresses_are_dialed() {
        let here = Here {
            ports: vec![7464],
            ips: vec!["10.0.0.58".parse().unwrap(), "2601:540:e000:8d80::47ef".parse().unwrap()],
        };
        // Ourselves: never.
        assert!(!here.worth_dialing(&sa("127.0.0.1:7464"), true));
        assert!(!here.worth_dialing(&sa("10.0.0.58:7464"), false));
        // Another daemon on this machine (tests, two configs): yes.
        assert!(here.worth_dialing(&sa("127.0.0.1:7477"), true));
        // A LAN address from another network: only without discovery.
        assert!(!here.worth_dialing(&sa("192.168.1.157:7464"), true));
        assert!(here.worth_dialing(&sa("192.168.1.157:7464"), false));
        assert!(!here.worth_dialing(&sa("[fe80::1]:7464"), true));
        // On our subnet, or global: yes.
        assert!(here.worth_dialing(&sa("10.0.0.20:7464"), true));
        assert!(here.worth_dialing(&sa("173.88.82.20:7464"), true));
        assert!(here.worth_dialing(&sa("[2603:6011:2c01:9618::1]:7464"), true));
        assert!(here.worth_dialing(&sa("100.67.41.82:7464"), true));
    }

    struct NoChunks;
    impl ChunkSource for NoChunks {
        fn get(&self, _: &FolderId, _: &ChunkId) -> Option<Vec<u8>> {
            None
        }
    }

    const FOLDER: FolderId = FolderId([9; 16]);

    /// A device whose folder has `a` (the root) and `b` as members.
    async fn device(secret: [u8; 32], peers: Vec<PeerConfig>) -> (Net, std::sync::mpsc::Receiver<NetEvent>) {
        device_in(NetMode::LanOnly, secret, peers).await
    }

    async fn device_in(
        mode: NetMode,
        secret: [u8; 32],
        peers: Vec<PeerConfig>,
    ) -> (Net, std::sync::mpsc::Receiver<NetEvent>) {
        let (a, b) = (DeviceKey::from_secret(&[1; 32]), DeviceKey::from_secret(&[2; 32]));
        let access = Arc::new(Access::new(DeviceKey::from_secret(&secret).id()));
        let members = [&a, &b].map(|d| {
            wormdrive_crypto::sign_member(
                &a,
                wormdrive_core::ListId { folder: FOLDER, root: a.root_id() },
                &d.identity(),
                "d",
                Role::Trusted,
                1,
            )
        });
        access.set_folder(FOLDER, &members);
        let cfg = NetConfig {
            secret: secret.into(),
            name: "d".into(),
            port: 0,
            peers,
            mode,
            relays: Vec::new(),
            mdns: false,
            tailnet_ips: Vec::new(),
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let net = Net::start(cfg, access, Arc::new(NoChunks), move |e| {
            let _ = tx.send(e);
        })
        .await
        .unwrap();
        (net, rx)
    }

    fn local(net: &Net) -> SocketAddr {
        SocketAddr::new("127.0.0.1".parse().unwrap(), net.bound().iter().find(|a| a.is_ipv4()).unwrap().port())
    }

    async fn wait_connected(net: &Net, peer: &DeviceId) -> bool {
        for _ in 0..100 {
            if net.is_connected(peer) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        false
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn members_connect_quantum_safely() {
        let (a, _ea) = device([1; 32], Vec::new()).await;
        let peer = PeerConfig { id: a.id(), name: "a".into(), addrs: vec![local(&a).to_string()] };
        let (b, _eb) = device([2; 32], vec![peer]).await;
        assert!(wait_connected(&a, &b.id()).await && wait_connected(&b, &a.id()).await);
        let conn = a.inner.peers.lock().unwrap().get(&b.id()).unwrap().conn.clone();
        assert!(quantum_safe(&conn));
        a.shutdown().await;
        b.shutdown().await;
    }

    /// A device that's off the list gets nothing more, and is disconnected.
    /// So is one that doesn't keep up.
    #[tokio::test(flavor = "multi_thread")]
    async fn strangers_and_laggards_are_dropped() {
        let (a, _ea) = device([1; 32], Vec::new()).await;
        let peer = PeerConfig { id: a.id(), name: "a".into(), addrs: vec![local(&a).to_string()] };
        let (b, eb) = device([2; 32], vec![peer]).await;
        assert!(wait_connected(&a, &b.id()).await);
        // b's events hold their room until someone takes them.
        let big = || FolderMsg::Inline(vec![(ChunkId([0; 32]), vec![0; 4 << 20])]);
        let mut sent = 0;
        while a.send(&b.id(), FOLDER, big()) {
            sent += 1;
            assert!(sent < 100, "queued without end");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let held = eb.try_iter().filter(|e| matches!(e, NetEvent::Folder { .. })).count();
        assert!(held <= 16, "{held} held");

        assert!(wait_connected(&a, &b.id()).await, "it comes back");
        let root = DeviceKey::from_secret(&[1; 32]);
        let only = wormdrive_crypto::sign_member(
            &root,
            wormdrive_core::ListId { folder: FOLDER, root: root.root_id() },
            &root.identity(),
            "a",
            Role::Trusted,
            1,
        );
        a.inner.access.set_folder(FOLDER, [&only]);
        assert!(!a.send(&b.id(), FOLDER, FolderMsg::More));
        let conn = a.inner.peers.lock().unwrap().get(&b.id()).unwrap().conn.clone();
        a.drop_strangers();
        assert!(conn.close_reason().is_some());
        a.shutdown().await;
        b.shutdown().await;
    }

    /// iroh's public relays and discovery still work with our TLS settings, and two
    /// devices that only know each other's ids connect quantum-safely through them.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the internet"]
    async fn works_over_the_internet() {
        let (a, _ea) = device_in(NetMode::Default, [1; 32], Vec::new()).await;
        for _ in 0..100 {
            if a.home_relay().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert!(a.home_relay().is_some(), "no relay");
        let peer = PeerConfig { id: a.id(), name: "a".into(), addrs: Vec::new() };
        let (b, _eb) = device_in(NetMode::Default, [2; 32], vec![peer]).await;
        for _ in 0..3 {
            if wait_connected(&b, &a.id()).await {
                break;
            }
        }
        let conn = b.inner.peers.lock().unwrap().get(&a.id()).expect("connected").conn.clone();
        assert!(quantum_safe(&conn));
        a.shutdown().await;
        b.shutdown().await;
    }

    /// Dial `a` with b's Ed25519 key, as someone who broke it could.
    async fn dial_as_b(a: &Net, provider: rustls::crypto::CryptoProvider) -> (Endpoint, Connection) {
        let ep = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .secret_key(SecretKey::from_bytes(&[2; 32]))
            .crypto_provider(Arc::new(provider))
            .bind()
            .await
            .unwrap();
        let addr = EndpointAddr::new(PublicKey::from_bytes(&a.id().0).unwrap()).with_ip_addr(local(a));
        let conn = ep.connect(addr, ALPN).await.unwrap();
        (ep, conn)
    }

    async fn close_reason(conn: &Connection) -> String {
        tokio::time::timeout(Duration::from_secs(10), conn.closed()).await.expect("should be refused").to_string()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_stolen_ed25519_key_is_refused() {
        let (a, events) = device([1; 32], Vec::new()).await;
        let (_ep, conn) = dial_as_b(&a, tls_provider()).await;
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let (b, forger) = (DeviceKey::from_secret(&[2; 32]), DeviceKey::generate());
        let msg = auth_msg(&conn, &b.id(), &a.id()).unwrap();
        let mut signature = b.sign(&msg).to_vec();
        signature.extend_from_slice(&forger.sign_hybrid(&msg)[64..]);
        let auth = Control::Auth { keys: forger.identity().keys, signature };
        write_frame(&mut send, &wire::encode(&auth)).await.unwrap();
        let reason = close_reason(&conn).await;
        assert!(reason.contains("not this member's keys"), "{reason}");
        // It got a's own proof, and nothing after it.
        let first = read_frame(&mut recv, MAX_FRAME).await;
        assert!(first.is_err() || matches!(wire::decode(&first.unwrap()), Ok(Control::Auth { .. })));
        assert!(read_frame(&mut recv, MAX_FRAME).await.is_err());
        assert!(events.try_recv().is_err());
        a.shutdown().await;
    }

    /// A peer that doesn't do its part of a transfer: requests to it end.
    #[tokio::test(flavor = "multi_thread")]
    async fn transfers_with_a_broken_peer_end() {
        let (a, _events) = device([1; 32], Vec::new()).await;
        let (_ep, conn) = dial_as_b(&a, tls_provider()).await;
        let (mut send, _recv) = conn.open_bi().await.unwrap();
        let b = DeviceKey::from_secret(&[2; 32]);
        let signature = b.sign_hybrid(&auth_msg(&conn, &b.id(), &a.id()).unwrap());
        write_frame(&mut send, &wire::encode(&Control::Auth { keys: b.identity().keys, signature })).await.unwrap();
        let hello = Control::Hello {
            protocol: PROTOCOL,
            device: b.id(),
            name: "b".into(),
            instance: 1,
            folders: vec![FolderHello { folder: FOLDER, role: Role::Trusted }],
            addrs: Vec::new(),
        };
        write_frame(&mut send, &wire::encode(&hello)).await.unwrap();
        assert!(wait_connected(&a, &b.id()).await);
        // It takes nothing (more than fits in the connection's buffers).
        let chunks = (0..60).map(|n| (ChunkId([n; 32]), vec![0; 1 << 20])).collect();
        let put = tokio::time::timeout(Duration::from_secs(30), a.put_chunks(&b.id(), FOLDER, chunks)).await;
        assert!(matches!(put.expect("ends"), Err(NetError::Timeout)));
        // It answers something else.
        let (ids, id) = (vec![ChunkId([1; 32])], b.id());
        let get = a.get_chunks_each(&id, FOLDER, ids, |r| !matches!(r, ChunkResp::Stored { .. }));
        let answer = async {
            conn.accept_bi().await.unwrap(); // the one above
            let (mut s, _r) = conn.accept_bi().await.unwrap();
            write_frame(&mut s, &wire::encode(&ChunkResp::Stored { count: 1 })).await.unwrap();
            s.finish().unwrap();
            std::future::pending::<()>().await
        };
        let got = tokio::select! { g = get => g, () = answer => unreachable!() };
        assert!(matches!(got, Err(NetError::Protocol(_))), "{got:?}");
        a.shutdown().await;
    }

    /// A folder counts once, however often a greeting names it: what comes of it takes memory
    /// for each. And the name in it can't write lines into the log.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_greeting_that_repeats_itself() {
        let (a, events) = device([1; 32], Vec::new()).await;
        let (_ep, conn) = dial_as_b(&a, tls_provider()).await;
        let (mut send, _recv) = conn.open_bi().await.unwrap();
        let b = DeviceKey::from_secret(&[2; 32]);
        let signature = b.sign_hybrid(&auth_msg(&conn, &b.id(), &a.id()).unwrap());
        let auth = Control::Auth { keys: b.identity().keys, signature };
        write_frame(&mut send, &wire::encode(&auth)).await.unwrap();
        let hello = Control::Hello {
            protocol: PROTOCOL,
            device: b.id(),
            name: format!("b\n[1.0s] {}", "x".repeat(10_000)),
            instance: 1,
            folders: vec![FolderHello { folder: FOLDER, role: Role::Trusted }; 10_000],
            addrs: vec!["10.0.0.1:7464".into(), "10.0.0.2\n:1".into()],
        };
        write_frame(&mut send, &wire::encode(&hello)).await.unwrap();
        let ev = tokio::task::spawn_blocking(move || events.recv_timeout(Duration::from_secs(10))).await.unwrap();
        let Ok(NetEvent::Connected { name, folders, addrs, .. }) = ev else { panic!("not connected") };
        assert_eq!(folders, [FOLDER]);
        assert!(name.len() < 300 && !name.contains('\n'), "{name}");
        assert_eq!(addrs, ["10.0.0.1:7464"]);
        a.shutdown().await;
    }

    /// A signature made for another session (a man in the middle passing it on).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_relayed_proof_is_refused() {
        let (a, _events) = device([1; 32], Vec::new()).await;
        let (_e1, other) = dial_as_b(&a, tls_provider()).await;
        let (_e2, conn) = dial_as_b(&a, tls_provider()).await;
        let (mut send, _recv) = conn.open_bi().await.unwrap();
        let b = DeviceKey::from_secret(&[2; 32]);
        let signature = b.sign_hybrid(&auth_msg(&other, &b.id(), &a.id()).unwrap());
        let auth = Control::Auth { keys: b.identity().keys, signature };
        write_frame(&mut send, &wire::encode(&auth)).await.unwrap();
        let reason = close_reason(&conn).await;
        assert!(reason.contains("authentication failed"), "{reason}");
        a.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn classical_key_exchange_is_refused() {
        let (a, _events) = device([1; 32], Vec::new()).await;
        let mut classical = tls_provider();
        classical.kx_groups.remove(0);
        let (_ep, conn) = dial_as_b(&a, classical).await;
        let (mut send, _recv) = conn.open_bi().await.unwrap();
        write_frame(&mut send, &[0]).await.unwrap();
        let reason = close_reason(&conn).await;
        assert!(reason.contains("post-quantum key exchange required"), "{reason}");
        a.shutdown().await;
    }
}
