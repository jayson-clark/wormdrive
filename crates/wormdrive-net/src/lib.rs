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
//!
//! How the endpoint reaches the world depends on the [`NetMode`] (docs/05,
//! "Tailnet-only mode"): iroh's discovery and relays (or self-hosted ones), LAN
//! only, or the tailnet only. Each side's `Hello` also carries addresses it can be
//! dialed at (tailnet, LAN), which the daemon keeps as dial hints.
//!
//! Blind peers (docs/05, "Blind peers") get no plaintext: chunk requests from them
//! are answered from the sealed store only, and they accept sealed chunks pushed by
//! trusted members ([`Net::put_chunks`]).

pub mod tailscale;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iroh::endpoint::{BindOpts, Connection, RecvStream, SendStream, presets};
use iroh::{Endpoint, EndpointAddr, PublicKey, RelayMode, RelayUrl, SecretKey};
use tokio::sync::{Notify, mpsc};
use wormdrive_chunk::ChunkId;
use wormdrive_core::wire::{
    self, ALPN, ChunkReq, ChunkResp, Control, FolderHello, FolderMsg, MAX_FRAME, PROTOCOL, Role,
};
use wormdrive_core::{DeviceId, FolderId, MemberEntry, now_ns};
use wormdrive_crypto::DeviceKey;

pub use iroh;
pub use wormdrive_core::config::NetMode;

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
    /// Smoothed RTT of the control stream's ping.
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
    },
}

#[derive(Debug, Clone, Default)]
struct FolderAccess {
    epoch: u32,
    members: HashMap<DeviceId, Member>,
}

#[derive(Debug, Clone)]
struct Member {
    role: Role,
    name: String,
    /// Fingerprint of its post-quantum keys: a connection must prove it holds them.
    keys: [u8; 32],
}

/// Our folders and their members, shared with the folder threads, which update it
/// as membership lists change.
#[derive(Debug)]
pub struct Access {
    me: DeviceId,
    folders: std::sync::RwLock<HashMap<FolderId, FolderAccess>>,
}

impl Access {
    pub fn new(me: DeviceId) -> Access {
        Access { me, folders: Default::default() }
    }

    /// Forget a folder (e.g. this device was removed from it).
    pub fn remove_folder(&self, folder: &FolderId) {
        self.folders.write().expect("access lock").remove(folder);
    }

    /// Set a folder's members.
    pub fn set_folder<'a>(&self, folder: FolderId, key_epoch: u32, members: impl IntoIterator<Item = &'a MemberEntry>) {
        let members = members
            .into_iter()
            .map(|e| (e.device, Member { role: e.role, name: e.name.clone(), keys: e.keys.fingerprint() }))
            .collect();
        let a = FolderAccess { epoch: key_epoch, members };
        self.folders.write().expect("access lock").insert(folder, a);
    }

    pub fn role(&self, folder: &FolderId, device: &DeviceId) -> Option<Role> {
        self.folders.read().expect("access lock").get(folder).and_then(|f| f.members.get(device).map(|m| m.role))
    }

    /// Every device that's a member of one of our folders, with its name.
    pub fn devices(&self) -> Vec<(DeviceId, String)> {
        let f = self.folders.read().expect("access lock");
        let mut out: HashMap<DeviceId, String> = HashMap::new();
        for a in f.values() {
            for (d, m) in &a.members {
                out.entry(*d).or_insert_with(|| m.name.clone());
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

    /// Does any of our folders have `device` as a member, with these keys?
    fn knows_keys(&self, device: &DeviceId, keys: &[u8; 32]) -> bool {
        let f = self.folders.read().expect("access lock");
        f.values().any(|f| f.members.get(device).is_some_and(|m| m.keys == *keys))
    }

    /// `device`'s role in a folder, if its keys there are the ones it proved to hold.
    fn proven_role(&self, folder: &FolderId, device: &DeviceId, keys: &[u8; 32]) -> Option<Role> {
        let f = self.folders.read().expect("access lock");
        f.get(folder)?.members.get(device).filter(|m| m.keys == *keys).map(|m| m.role)
    }

    /// Our folders `peer` (which proved it holds `keys`) is a member of, with our role
    /// in each. It needn't learn the ids of the others.
    fn hello_folders(&self, peer: &DeviceId, keys: &[u8; 32]) -> Vec<FolderHello> {
        let f = self.folders.read().expect("access lock");
        let mut v: Vec<FolderHello> = f
            .iter()
            .filter(|(_, a)| a.members.get(peer).is_some_and(|m| m.keys == *keys))
            .filter_map(|(id, a)| {
                let role = a.members.get(&self.me)?.role;
                Some(FolderHello { folder: *id, role, key_epoch: a.epoch })
            })
            .collect();
        v.sort_by_key(|h| h.folder);
        v
    }
}

/// Serves chunks: plaintext from the local working tree (docs/03, "The local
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
                eprintln!("wormdrive: can't listen on UDP port {} ({e}); using a random port", cfg.port);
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

    /// The UDP port we're bound to.
    pub fn port(&self) -> u16 {
        self.bound().first().map(|a| a.port()).unwrap_or(self.inner.cfg.port)
    }

    /// The relay we're connected to, if any.
    pub fn home_relay(&self) -> Option<String> {
        use iroh::Watcher;
        self.inner.endpoint.home_relay_status().get().iter().find(|r| r.is_connected()).map(|r| r.url().to_string())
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
            if let ChunkResp::Data { bytes, .. } | ChunkResp::Sealed { bytes, .. } = &resp {
                stats.lock().expect("stats").chunk_bytes_in += bytes.len() as u64;
            }
            each(resp);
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
        write_frame(&mut send, &wire::encode(&ChunkReq::Put { folder, chunks })).await?;
        send.finish().map_err(|e| NetError::Conn(e.to_string()))?;
        let body = tokio::time::timeout(Duration::from_secs(120), read_frame(&mut recv))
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

/// What `from` signs to prove it's at its end of this very TLS session: whoever sits
/// in between has two sessions, with different exported secrets.
fn auth_msg(conn: &Connection, from: &DeviceId, to: &DeviceId) -> Option<Vec<u8>> {
    let mut secret = [0u8; 32];
    conn.export_keying_material(&mut secret, b"EXPORTER-wormdrive-auth", b"").ok()?;
    let mut m = b"wormdrive/v2/connection-auth".to_vec();
    m.extend_from_slice(&secret);
    m.extend_from_slice(&from.0);
    m.extend_from_slice(&to.0);
    Some(m)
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
            .bind_addr(SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port)))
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

fn hello(inner: &Inner, peer: &DeviceId, keys: &[u8; 32]) -> Control {
    Control::Hello {
        protocol: PROTOCOL,
        device: inner.me,
        name: inner.cfg.name.clone(),
        instance: inner.instance,
        folders: inner.access.hello_folders(peer, keys),
        addrs: inner.advertised.lock().expect("advertised lock").clone(),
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

/// Where we are right now, to judge stored addresses before handing them to iroh.
///
/// iroh keeps every direct address it's given for a device, including ones that
/// failed, and a handshake that reaches some *other* endpoint (us, or whoever has
/// that LAN address on the network we've moved to) fails the whole dial. So:
/// never our own address, and with discovery on, a private address only if we're
/// on that subnet now; discovery and relays find the device otherwise.
struct Here {
    ports: Vec<u16>,
    ips: Vec<IpAddr>,
}

impl Here {
    fn now(net: &Net) -> Here {
        Here { ports: net.inner.endpoint.bound_sockets().iter().map(|s| s.port()).collect(), ips: local_ips() }
    }

    fn worth_dialing(&self, sa: &SocketAddr, discovery: bool) -> bool {
        let ip = sa.ip();
        if self.ports.contains(&sa.port()) && (ip.is_loopback() || self.ips.contains(&ip)) {
            return false;
        }
        if !discovery || ip.is_loopback() || !is_local_range(&ip) {
            return true;
        }
        self.ips.iter().any(|mine| same_subnet(mine, &ip))
    }
}

/// Private, link-local or unique-local: an address that means something only on
/// one network.
fn is_local_range(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// Same /24 (IPv4) or /64 (IPv6); we don't know the real netmask, and these are
/// what home and office networks use.
fn same_subnet(a: &IpAddr, b: &IpAddr) -> bool {
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => a.octets()[..3] == b.octets()[..3],
        (IpAddr::V6(a), IpAddr::V6(b)) => a.segments()[..4] == b.segments()[..4],
        _ => false,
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
        let here = Here::now(&net);
        for a in &peer.addrs {
            if let Ok(resolved) = tokio::net::lookup_host(a.as_str()).await {
                for sa in resolved.filter(|sa| here.worth_dialing(sa, net.inner.discovery)) {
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

/// Both sides prove they hold their post-quantum keys. Returns the fingerprint of the
/// peer's. Without this, TLS identifies the peer by Ed25519 alone.
async fn authenticate(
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
    let body = match tokio::time::timeout(HELLO_TIMEOUT, read_frame(recv)).await {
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
        // Before protocol 6, Hello came first.
        Ok(Control::Hello { protocol, name, .. }) => {
            eprintln!(
                "wormdrive: {name} speaks protocol {protocol}, this device {PROTOCOL}: update wormdrive on both devices"
            );
            Err("protocol version mismatch")
        }
        _ => Err("bad authentication"),
    }
}

/// Run one connection: authentication, Hello exchange, then the control stream, chunk streams and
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
    let keys = match authenticate(inner, &conn, &peer, &mut send, &mut recv).await {
        Ok(k) => k,
        Err(why) => {
            if debug() {
                eprintln!("wormdrive-net: refused {}: {why}", peer.fmt_short());
            }
            return conn.close(5u32.into(), why.as_bytes());
        }
    };
    // Hello both ways.
    if write_frame(&mut send, &wire::encode(&hello(inner, &peer, &keys))).await.is_err() {
        return;
    }
    let their = match tokio::time::timeout(HELLO_TIMEOUT, read_frame(&mut recv)).await {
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
    if protocol != PROTOCOL {
        eprintln!(
            "wormdrive: {name} speaks protocol {protocol}, this device {PROTOCOL}: update wormdrive on both devices"
        );
        return conn.close(3u32.into(), b"protocol version mismatch");
    }
    // Folders we both have, where the peer is a member with the role it claims.
    let shared: Vec<FolderId> = folders
        .iter()
        .filter(|f| {
            inner.access.proven_role(&f.folder, &peer, &keys) == Some(f.role)
                && inner.access.role(&f.folder, &inner.me).is_some()
        })
        .map(|f| f.folder)
        .collect();
    if shared.is_empty() {
        return conn.close(4u32.into(), b"no shared folders");
    }

    // Register, resolving duplicate connections.
    let (tx, mut rx) = mpsc::unbounded_channel::<Control>();
    let generation = inner.generation.fetch_add(1, Ordering::SeqCst) + 1;
    let stats = Arc::new(Mutex::new(PeerStats {
        name: name.clone(),
        path: describe_path(&conn),
        route: route(&conn),
        ..PeerStats::default()
    }));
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
    let addrs: Vec<String> = addrs.into_iter().take(16).filter(|a| a.len() < 256).collect();
    (inner.events)(NetEvent::Connected { peer, name, folders: shared.clone(), addrs });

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
                s.route = route(&conn);
                let path = describe_path(&conn);
                if path != s.path {
                    if debug() {
                        eprintln!(
                            "wormdrive-net: path to {} is now {path} (was {}), rtt {:.0?}",
                            s.name,
                            if s.path.is_empty() { "-" } else { &s.path },
                            rtt
                        );
                    }
                    s.path = path;
                }
            }
            Control::Bye { reason } => break reason,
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

/// What kind of path is in use, and its address.
fn route(conn: &Connection) -> Option<(&'static str, String)> {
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
fn is_local(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_private() || v.is_loopback() || v.is_link_local(),
        IpAddr::V6(v) => v.is_loopback() || v.is_unique_local() || v.is_unicast_link_local(),
    }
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
    for id in ids {
        let src = net.inner.chunks.clone();
        // Plaintext only to trusted members; sealed chunks to anyone in the folder.
        let trusted = theirs == Role::Trusted;
        let data = tokio::task::spawn_blocking(move || {
            if trusted && let Some(p) = src.get(&folder, &id) {
                return Some(ChunkResp::Data { id, bytes: p });
            }
            src.get_sealed(&folder, &id).map(|bytes| ChunkResp::Sealed { id, bytes })
        })
        .await
        .ok()
        .flatten();
        let resp = match data {
            Some(r) => {
                if let ChunkResp::Data { bytes, .. } | ChunkResp::Sealed { bytes, .. } = &r {
                    stats.lock().expect("stats").chunk_bytes_out += bytes.len() as u64;
                }
                r
            }
            None => ChunkResp::Missing { id },
        };
        if write_frame(&mut send, &wire::encode(&resp)).await.is_err() {
            return;
        }
    }
    let _ = send.finish();
}

#[cfg(test)]
mod tests {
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
        let members = [&a, &b].map(|d| wormdrive_crypto::sign_member(&a, FOLDER, &d.identity(), "d", Role::Trusted, 1));
        access.set_folder(FOLDER, 0, &members);
        let cfg = NetConfig {
            secret,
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
        let first = read_frame(&mut recv).await;
        assert!(first.is_err() || matches!(wire::decode(&first.unwrap()), Ok(Control::Auth { .. })));
        assert!(read_frame(&mut recv).await.is_err());
        assert!(events.try_recv().is_err());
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
