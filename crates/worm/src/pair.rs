//! Creating folders, pairing devices, and the recovery kit (docs/internals/security.md).
//!
//! `worm pair` listens on TCP (the device's port, 7464 by default) for one new
//! device; `worm join` connects to it. The connection itself is untrusted: the
//! handshake in `wormdrive-crypto` authenticates both ends by the code. The daemon isn't involved: `worm pair` writes the new member into each folder's index,
//! and the running daemon picks it up within a couple of seconds.
//!
//! `worm join --blind` sets this device up as a blind peer (docs/internals/networking.md): it gets the
//! folder ids and membership lists, never keys.

use std::io::{BufRead, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use wormdrive_core::config::{self, Config, FolderConfig, PeerEntry};
use wormdrive_core::wire::Role;
use wormdrive_core::{DeviceId, FolderId, ListId, MemberEntry, Removal, now_ns};
use wormdrive_crypto::pair::{self, Code, FolderGrant, Grant, Joiner, Offer, PairError, PeerInfo};
use wormdrive_crypto::recovery::{self, KdfParams, KitContents, KitFolder};
use wormdrive_crypto::{DeviceKey, FolderKey, FolderKeys, Membership, keystore, new_key, sign_member};
use wormdrive_index::Index;
use zeroize::Zeroizing;

use crate::fmt::tilde;

pub fn device_key() -> Result<DeviceKey> {
    let secret = keystore::device_secret()?;
    Ok(DeviceKey::from_secret(&secret))
}

fn index_for(id: &FolderId) -> Result<Index> {
    let dir = config::folder_dir(id)?;
    config::private_dir(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let p = dir.join("index.db");
    Index::open(&p).with_context(|| format!("opening {}", p.display()))
}

pub fn put_members(id: &FolderId, entries: &[MemberEntry]) -> Result<()> {
    put_roster(id, entries, &[])
}

/// Store membership entries and removals in the folder's index.
pub fn put_roster(id: &FolderId, entries: &[MemberEntry], removals: &[Removal]) -> Result<()> {
    let mut idx = index_for(id)?;
    idx.write(|w| {
        for e in entries {
            w.member_put(e)?;
        }
        for r in removals {
            w.removal_put(r)?;
        }
        Ok(())
    })?;
    Ok(())
}

/// The folder's membership list, from its index.
pub fn membership(f: &FolderConfig) -> Result<Membership> {
    let id = f.folder_id()?;
    let idx = index_for(&id)?;
    Ok(Membership::load(id, f.root_id()?, idx.members()?, idx.removals()?))
}

/// `~/x` for paths under the home directory, so a folder maps between
/// `/Users/me/x` and `/home/me/x`.
fn home_relative(p: &Path) -> String {
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
        && let Ok(rest) = p.strip_prefix(&home)
    {
        return if rest.as_os_str().is_empty() { "~".into() } else { format!("~/{}", rest.display()) };
    }
    p.display().to_string()
}

fn expand_home(s: &str) -> PathBuf {
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        if s == "~" {
            return home;
        }
        if let Some(rest) = s.strip_prefix("~/") {
            return home.join(rest);
        }
    }
    PathBuf::from(s)
}

/// wormdrive's own directories can't be synced. (If they're somewhere in a folder, they're
/// left out.)
fn not_our_own(root: &Path) -> Result<()> {
    if let Some(d) = config::own_dirs().iter().find(|d| root.starts_with(d)) {
        bail!("{} is wormdrive's own (keys and settings of this device)", tilde(d));
    }
    Ok(())
}

/// `worm folder create`: a new folder with a fresh key, this device as its root.
pub fn create_folder(dir: &Path, git: Option<String>) -> Result<()> {
    let root = crate::canonical_dir(dir)?;
    not_our_own(&root)?;
    let me = device_key()?;
    let id = FolderId::random();
    Config::update(&config::config_path()?, |cfg| new_folder(cfg, &me, id, &root, git))?;
    println!("Syncing {} as folder {}.", tilde(&root), &id.to_hex()[..8]);
    println!("\nTo add another device: run `worm pair` here, then `worm join` with the code on the other one.");
    crate::service::config_changed();
    Ok(())
}

fn new_folder(cfg: &mut Config, me: &DeviceKey, id: FolderId, root: &Path, git: Option<String>) -> Result<()> {
    if cfg.folder_for(root).is_some() {
        bail!("{} is already a folder", tilde(root));
    }
    let keys = FolderKeys::generate(id);
    keystore::save_folder_keys(&id, &keys.export())?;
    let genesis = sign_member(
        me,
        ListId { folder: id, root: me.root_id() },
        &me.identity(),
        &cfg.device.name,
        Role::Trusted,
        now_ns(),
    );
    put_members(&id, &[genesis])?;
    cfg.folders.push(FolderConfig {
        id: id.to_hex(),
        root: me.root_id().to_string(),
        path: root.to_path_buf(),
        git,
        blind: false,
        ignore: None,
    });
    Ok(())
}

pub use wormdrive_net::local_ips;

/// A line of `worm pair --json`: `{"code": …}`, `{"paired": …}` or `{"error": …}`.
pub fn event(what: &str, value: &str) {
    println!("{}", serde_json::json!({ what: value }));
}

fn say(json: bool, text: &str) {
    if !json {
        println!("{text}");
    }
}

/// `worm pair`: let one new device join, with a code. `tailnet`: listen only on
/// the tailnet (the default in tailnet-only mode).
pub fn pair(dirs: &[PathBuf], qr: bool, port: Option<u16>, tailnet: bool, json: bool) -> Result<()> {
    let cfg_path = config::config_path()?;
    let cfg = Config::load(&cfg_path)?;
    let me = device_key()?;
    // Which folders to share.
    let mut folders: Vec<FolderConfig> = if dirs.is_empty() {
        cfg.folders.iter().filter(|f| !f.blind).cloned().collect()
    } else {
        dirs.iter()
            .map(|d| {
                let root = crate::canonical_dir(d)?;
                cfg.folder_for(&root).cloned().with_context(|| format!("{} is not a folder", tilde(&root)))
            })
            .collect::<Result<_>>()?
    };
    folders.retain(|f| match membership(f) {
        Ok(m) if m.is_trusted(&me.id()) => true,
        Ok(_) => {
            eprintln!("skipping {}: this device isn't a member", tilde(&f.path));
            false
        }
        Err(e) => {
            eprintln!("skipping {}: {e:#}", tilde(&f.path));
            false
        }
    });
    if folders.is_empty() {
        bail!("no folders to share; create one with `worm folder create <dir>`");
    }

    let want = port.unwrap_or(cfg.device.port);
    let tailnet_only = tailnet || cfg.net_mode()? == wormdrive_core::config::NetMode::TailnetOnly;
    let bind_ip: std::net::IpAddr = if tailnet_only {
        let t = wormdrive_net::tailscale::status().context("--tailnet: Tailscale isn't running here")?;
        *t.ips.iter().find(|i| i.is_ipv4()).or(t.ips.first()).context("no tailnet address")?
    } else {
        std::net::Ipv4Addr::UNSPECIFIED.into()
    };
    let listener = TcpListener::bind((bind_ip, want))
        .or_else(|_| TcpListener::bind((bind_ip, 0)))
        .context("listening for the new device")?;
    let port = listener.local_addr()?.port();
    let ips: Vec<std::net::IpAddr> = if tailnet_only { vec![bind_ip] } else { local_ips() };
    let addrs: Vec<String> = ips.iter().map(|ip| SocketAddr::new(*ip, port).to_string()).collect();
    let code = Code::new(addrs);
    let names: Vec<String> = folders.iter().map(|f| tilde(&f.path)).collect();
    if json {
        event("code", &code.display());
    }
    say(json, &format!("Sharing {} with one new device.", names.join(", ")));
    say(json, &format!("\nOn the new device, run:\n\n  worm join {}\n", code.display()));
    if qr && !json {
        print_qr(&code.display())?;
    }
    say(
        json,
        &format!(
            "The code works once and expires in {} minutes. Waiting on TCP port {port}…",
            pair::CODE_TTL_SECS / 60
        ),
    );

    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + Duration::from_secs(pair::CODE_TTL_SECS);
    let shared = Arc::new(Inviting { cfg_path, me, folders, code, used: AtomicBool::new(false) });
    let (tx, rx) = std::sync::mpsc::channel();
    let mut open: Vec<(Instant, TcpStream)> = Vec::new();
    loop {
        // However slowly it talks, a connection gets a minute.
        open.retain(|(since, s)| {
            let fresh = since.elapsed() < Duration::from_secs(60);
            if !fresh {
                let _ = s.shutdown(std::net::Shutdown::Both);
            }
            fresh
        });
        if Instant::now() >= deadline {
            bail!("the code expired; run `worm pair` again");
        }
        // SAFETY: getppid has no preconditions.
        if json && unsafe { libc::getppid() } == 1 {
            bail!("cancelled");
        }
        match listener.accept() {
            // Each on its own thread: one that says nothing holds up no one.
            Ok((stream, remote)) if Arc::strong_count(&shared) <= MAX_ATTEMPTS => {
                let held = stream.try_clone()?;
                open.push((Instant::now(), stream.try_clone()?));
                let (shared, tx) = (shared.clone(), tx.clone());
                std::thread::spawn(move || {
                    let res = attempt(&shared, stream, remote);
                    let _ = held.shutdown(std::net::Shutdown::Both);
                    let _ = tx.send((remote, res));
                });
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e.into()),
        }
        let Ok((remote, res)) = rx.recv_timeout(Duration::from_millis(100)) else { continue };
        match res {
            Ok(j) => {
                if json {
                    event("paired", &j.name);
                    return Ok(());
                }
                println!(
                    "\nPaired with {} ({}). It's now a {}member of {}.",
                    j.name,
                    j.device.fmt_short(),
                    if j.blind { "blind " } else { "" },
                    names.join(", ")
                );
                if j.blind {
                    println!("It holds no keys: it stores and forwards sealed records and content only.");
                }
                return Ok(());
            }
            // Not someone with the code: keep waiting.
            Err((PairError::WrongCode, None)) => {}
            Err((PairError::Version(v), _)) => eprintln!("ignored a join attempt from {remote}: pairing version {v}"),
            Err((e, None)) => bail!("pairing with {remote} failed: {e}. The code is used up; run `worm pair` again"),
            Err((e, Some(j))) => bail!(
                "{} ({}) didn't confirm: {e}. It's a member of {} now{}. If it's yours, run `worm pair` again. If it \
                 isn't, or you don't know: `worm device remove {}`",
                j.name,
                j.device.fmt_short(),
                names.join(", "),
                if j.blind { "" } else { ", and may have the keys" },
                j.device.fmt_short()
            ),
        }
    }
}

/// Connections handled at once.
const MAX_ATTEMPTS: usize = 32;

/// What each connection to `worm pair` needs.
struct Inviting {
    cfg_path: PathBuf,
    me: DeviceKey,
    folders: Vec<FolderConfig>,
    code: Code,
    /// Someone proved they have the code.
    used: AtomicBool,
}

/// How an attempt failed, and who may have the folders' keys now.
type Failed = (PairError, Option<Box<Joiner>>);

fn attempt(s: &Inviting, mut stream: TcpStream, remote: SocketAddr) -> std::result::Result<Joiner, Failed> {
    let set_up = |stream: &TcpStream| {
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(Duration::from_secs(30)))?;
        stream.set_write_timeout(Some(Duration::from_secs(30)))
    };
    set_up(&stream).map_err(|e| (e.into(), None))?;
    let mut late = false;
    let mut granted = None;
    let res = pair::invite(&mut stream, &s.code, &s.me, |j| {
        late = s.used.swap(true, Ordering::SeqCst);
        if late {
            return Err("that code was just used".into());
        }
        let mut entries = Vec::new();
        let give = offer(&s.cfg_path, &s.me, &s.folders, j, remote, &mut entries).and_then(|o| {
            // It's a member from here on, whether it confirms or not: one that takes the keys
            // and hangs up has to be on the list, or nobody would know to remove it.
            for (id, e) in &entries {
                put_members(id, std::slice::from_ref(e))?;
            }
            Ok(o)
        });
        granted = give.is_ok().then(|| Box::new(j.clone()));
        give.map_err(|e| format!("{e:#}"))
    });
    if granted.is_some() {
        crate::service::index_changed();
    }
    // The first one with the code decides how this ends.
    if late { Err((PairError::WrongCode, None)) } else { res.map_err(|e| (e, granted)) }
}

fn print_qr(text: &str) -> Result<()> {
    use qrcode::render::unicode::Dense1x2;
    let q = qrcode::QrCode::new(text.as_bytes()).context("making the QR code")?;
    println!("{}", q.render::<Dense1x2>().quiet_zone(true).build());
    Ok(())
}

/// The inviter's decision, once the joiner proved it has the code: sign it into each
/// folder's membership, note its address, and build the grant.
fn offer(
    cfg_path: &Path,
    me: &DeviceKey,
    folders: &[FolderConfig],
    j: &Joiner,
    remote: SocketAddr,
    entries: &mut Vec<(FolderId, MemberEntry)>,
) -> Result<Offer> {
    if j.device == me.id() {
        bail!("that's this device");
    }
    let at = now_ns();
    let mut grants = Vec::new();
    let mut member_devices: Vec<DeviceId> = Vec::new();
    let role = if j.blind { Role::Blind } else { Role::Trusted };
    for f in folders {
        let id = f.folder_id()?;
        if membership(f)?.removed(&j.device).is_some() {
            bail!(
                "{} was removed from {}. To pair it again, give it a new identity: `worm device reset`, on it",
                j.name,
                tilde(&f.path)
            );
        }
        let mut m = membership(f)?;
        if m.role(&j.device).is_none() {
            // Stored before the keys go out ([`attempt`]).
            let entry = sign_member(me, m.list(), &j.identity, &j.name, role, at);
            m.add([entry.clone()]);
            entries.push((id, entry));
        }
        if m.role(&j.device) != Some(role) {
            bail!(
                "{} is already in {} with another role. To change it, remove it, then run `worm device reset` on it",
                j.name,
                tilde(&f.path)
            );
        }
        member_devices.extend(m.entries().map(|e| e.device));
        grants.push(FolderGrant {
            id,
            root: f.root_id()?,
            path: home_relative(&f.path),
            git: f.git.clone(),
            keys: if j.blind { Vec::new() } else { keystore::load_folder_keys(&id)? },
            members: m.all().cloned().collect(),
            removals: m.all_removals().cloned().collect(),
        });
    }
    // Remember where the new device is.
    let addr = SocketAddr::new(remote.ip(), j.port).to_string();
    let hex = j.device.to_hex();
    let cfg = Config::update(cfg_path, |cfg| {
        let mut taken: Vec<String> = cfg.peers.iter().filter(|p| p.id != hex).map(|p| p.name.clone()).collect();
        taken.push(cfg.device.name.clone());
        let mut entry = cfg.peers.iter().find(|p| p.id == hex).cloned().unwrap_or(PeerEntry {
            name: unique_name(&j.name, &taken),
            id: hex.clone(),
            addrs: Vec::new(),
        });
        if !entry.addrs.contains(&addr) {
            entry.addrs.insert(0, addr);
        }
        cfg.peers.retain(|p| p.id != hex);
        cfg.peers.push(entry);
        anyhow::Ok(cfg.clone())
    })?;

    // Addresses the joiner can use for us and the folders' other members.
    let mut peers = vec![PeerInfo {
        device: me.id(),
        name: cfg.device.name.clone(),
        addrs: local_ips().into_iter().map(|ip| SocketAddr::new(ip, cfg.device.port).to_string()).collect(),
    }];
    for p in &cfg.peers {
        if let Ok(d) = p.device_id()
            && d != j.device
            && member_devices.contains(&d)
        {
            peers.push(PeerInfo { device: d, name: p.name.clone(), addrs: p.addrs.clone() });
        }
    }
    Ok(Offer { name: cfg.device.name.clone(), folders: grants, peers })
}

fn unique_name(want: &str, taken: &[String]) -> String {
    let base = if want.trim().is_empty() { "device".to_string() } else { want.trim().to_string() };
    let mut name = base.clone();
    let mut n = 2;
    while taken.contains(&name) {
        name = format!("{base}-{n}");
        n += 1;
    }
    name
}

/// `worm join`: become a member of the folders another device shares (a blind
/// member with `blind`).
pub fn join(code: &str, from: Option<&str>, to: Option<&Path>, blind: bool) -> Result<()> {
    let code = Code::parse(code)?;
    if blind && to.is_some() {
        bail!("--to makes no sense for a blind peer: it keeps no files, only sealed data");
    }
    let cfg_path = config::config_path()?;
    let cfg = Config::load(&cfg_path)?;
    let me = device_key()?;
    let targets = from.map(|f| vec![with_port(f.trim())]).unwrap_or_else(|| code.addrs.clone());
    if targets.is_empty() {
        bail!("that code has no addresses: enter all of it, or add `--from <host>`");
    }
    let mut set_up: Vec<(PathBuf, FolderId)> = Vec::new();
    let mut stream = connect(targets)?;
    stream.set_read_timeout(Some(Duration::from_secs(60)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    let remote = stream.peer_addr()?;
    let grant = pair::join(&mut stream, &code, &me, &cfg.device.name, cfg.device.port, blind, |g| {
        Config::update(&cfg_path, |cfg| accept_grant(cfg, &me, g, to, remote, blind, &mut set_up))
            .map_err(|e| format!("{e:#}"))
    })?;
    println!("Paired with {} ({}).", grant.inviter_name, grant.inviter.fmt_short());
    for (p, id) in &set_up {
        if blind {
            println!("  blind peer for folder {} (sealed data in {})", &id.to_hex()[..8], tilde(p));
        } else {
            println!("  syncing {} (folder {})", tilde(p), &id.to_hex()[..8]);
        }
    }
    crate::service::config_changed();
    Ok(())
}

/// `host`, `host:port`, `ip`, `ip:port` or `[ipv6]:port`, with the default port
/// added if there's none.
fn with_port(s: &str) -> String {
    if s.parse::<SocketAddr>().is_ok() {
        return s.to_string();
    }
    if let Ok(ip) = s.parse::<std::net::IpAddr>() {
        return SocketAddr::new(ip, wormdrive_net::DEFAULT_PORT).to_string();
    }
    match s.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() && !h.contains(':') => s.to_string(),
        _ => format!("{s}:{}", wormdrive_net::DEFAULT_PORT),
    }
}

/// The first of `targets` to answer: some are on networks we aren't on.
fn connect(targets: Vec<String>) -> Result<TcpStream> {
    let (tx, rx) = std::sync::mpsc::channel();
    for t in targets {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let r = t.to_socket_addrs().with_context(|| format!("can't resolve {t}")).and_then(|addrs| {
                let mut last = anyhow::anyhow!("no address for {t}");
                for a in addrs {
                    match TcpStream::connect_timeout(&a, Duration::from_secs(5)) {
                        Ok(s) => return Ok(s),
                        Err(e) => last = anyhow::anyhow!("{a}: {e}"),
                    }
                }
                Err(last)
            });
            let _ = tx.send(r);
        });
    }
    drop(tx);
    let mut last = anyhow::anyhow!("no address");
    for r in rx {
        match r {
            Ok(s) => return Ok(s),
            Err(e) => last = e,
        }
    }
    Err(last.context("connecting to the other device (is `worm pair` running there?)"))
}

/// Store what the inviter granted: keys, membership, config. Runs before we
/// confirm, so a failure here is reported to the inviter.
fn accept_grant(
    cfg: &mut Config,
    me: &DeviceKey,
    g: &Grant,
    to: Option<&Path>,
    remote: SocketAddr,
    blind: bool,
    set_up: &mut Vec<(PathBuf, FolderId)>,
) -> Result<()> {
    if g.folders.is_empty() {
        bail!("nothing was shared");
    }
    let here = |f: &FolderGrant| cfg.folders.iter().find(|c| c.id == f.id.to_hex());
    let new = g.folders.iter().filter(|f| here(f).is_none()).count();
    if to.is_some() && new > 1 {
        bail!("--to works for one folder; {new} were shared");
    }
    // Check everything before writing anything.
    let mut plans = Vec::new();
    let want = if blind { Role::Blind } else { Role::Trusted };
    for f in &g.folders {
        let m = Membership::load(f.id, f.root, f.members.clone(), f.removals.clone());
        if m.role(&me.id()) != Some(want) || !m.is_trusted(&g.inviter) {
            bail!("the membership list for folder {} doesn't include us", &f.id.to_hex()[..8]);
        }
        if blind {
            if !f.keys.is_empty() {
                bail!("the other device sent keys to a blind peer; refusing them");
            }
        } else {
            FolderKeys::new(f.id, &f.keys)?;
        }
        if let Some(c) = here(f) {
            if c.blind != blind {
                bail!("this device is already in folder {} with another role", &c.id[..8]);
            }
            if c.root_id()? != f.root {
                bail!(
                    "this device has folder {} from before it was recovered on another one, which started a new \
                     member list. Run `worm folder remove --purge {}` here (your files stay), then pair again",
                    &c.id[..8],
                    tilde(&c.path)
                );
            }
            // Pairing again brings back what was lost here, or never arrived.
            let keys = if blind {
                Vec::new()
            } else {
                let have = keystore::folders_with_keys()?.contains(&f.id.to_hex());
                let mut all = if have { keystore::load_folder_keys(&f.id)? } else { Vec::new() };
                all.extend(f.keys.iter().cloned());
                FolderKeys::new(f.id, &all)?.export()
            };
            plans.push((f, m, None, keys));
            continue;
        }
        let path = if blind {
            config::folder_dir(&f.id)?
        } else {
            let path = match to {
                Some(t) => t.to_path_buf(),
                None => expand_home(&f.path),
            };
            std::fs::create_dir_all(&path).with_context(|| format!("creating {}", path.display()))?;
            let path = crate::canonical_dir(&path)?;
            if let Some(other) = cfg.folder_for(&path) {
                bail!("{} is already folder {}", tilde(&path), &other.id[..8]);
            }
            not_our_own(&path)?;
            path
        };
        plans.push((f, m, Some(path), f.keys.clone()));
    }
    for (f, m, path, keys) in plans {
        if !blind {
            keystore::save_folder_keys(&f.id, &keys)?;
        }
        put_roster(&f.id, &m.all().cloned().collect::<Vec<_>>(), &m.all_removals().cloned().collect::<Vec<_>>())?;
        let Some(path) = path else { continue };
        cfg.folders.push(FolderConfig {
            id: f.id.to_hex(),
            root: f.root.to_string(),
            path: path.clone(),
            git: if blind { None } else { f.git.clone() },
            blind,
            ignore: None,
        });
        set_up.push((path, f.id));
    }
    // Address book: the inviter at the address we reached it on, plus what it told us.
    for p in &g.peers {
        if p.device == me.id() {
            continue;
        }
        let hex = p.device.to_hex();
        let mut addrs = p.addrs.clone();
        if p.device == g.inviter {
            // Its wormdrive port is the one in the addresses it gave (the pairing
            // port may differ).
            let port = p
                .addrs
                .first()
                .and_then(|a| a.parse::<SocketAddr>().ok())
                .map(|a| a.port())
                .unwrap_or(wormdrive_net::DEFAULT_PORT);
            let seen = SocketAddr::new(remote.ip(), port).to_string();
            if !addrs.contains(&seen) {
                addrs.insert(0, seen);
            }
        }
        let mut taken: Vec<String> = cfg.peers.iter().filter(|x| x.id != hex).map(|x| x.name.clone()).collect();
        taken.push(cfg.device.name.clone());
        let mut e = cfg.peers.iter().find(|x| x.id == hex).cloned().unwrap_or(PeerEntry {
            name: unique_name(&p.name, &taken),
            id: hex.clone(),
            addrs: Vec::new(),
        });
        for a in addrs {
            if !e.addrs.contains(&a) {
                e.addrs.push(a);
            }
        }
        cfg.peers.retain(|x| x.id != hex);
        cfg.peers.push(e);
    }
    Ok(())
}

/// `worm recovery-kit`: write the kit file and show the phrase once.
pub fn recovery_kit(out: Option<&Path>) -> Result<()> {
    let cfg = Config::load(&config::config_path()?)?;
    let mut folders = Vec::new();
    for f in cfg.folders.iter().filter(|f| !f.blind) {
        let Ok(root) = f.root_id() else { continue };
        let id = f.folder_id()?;
        let m = membership(f)?;
        folders.push(KitFolder {
            id,
            root,
            path: home_relative(&f.path),
            git: f.git.clone(),
            keys: keystore::load_folder_keys(&id)?,
            members: m.all().cloned().collect(),
            removals: m.all_removals().cloned().collect(),
        });
    }
    if folders.is_empty() {
        bail!("no folders to put in a kit");
    }
    let path = match out {
        Some(p) => p.to_path_buf(),
        None => std::env::current_dir()?
            .join(format!("wormdrive-recovery-{}.kit", wormdrive_core::record::utc_minute(now_ns()).replace('-', ""))),
    };
    if path.symlink_metadata().is_ok() {
        bail!("{} exists already; choose another name", path.display());
    }
    let contents = KitContents { created_ns: now_ns(), device: cfg.device.name.clone(), folders };
    let phrase = recovery::new_phrase();
    let text = recovery::seal_kit(&phrase, &contents, KdfParams::default())?;
    keystore::write_private(&path, text.as_bytes())?;
    recovery::kit_made(&contents)?;
    println!("Wrote {} ({} folder(s)).", path.display(), contents.folders.len());
    println!("\nRecovery phrase (write it on paper; it's shown only now and stored nowhere):\n");
    let words: Vec<&str> = phrase.split(' ').collect();
    for (i, row) in words.chunks(6).enumerate() {
        let cells: Vec<String> =
            row.iter().enumerate().map(|(j, w)| format!("{:>2}. {w:<10}", i * 6 + j + 1)).collect();
        println!("  {}", cells.join(" "));
    }
    println!(
        "\nKeep the file and the phrase apart. Together they decrypt every folder in the kit; a kit made now \
         doesn't cover folders added later."
    );
    Ok(())
}

/// `old` and a new key, which is the one to write with.
fn new_writer(me: &DeviceKey, members: &Membership, old: &FolderKeys) -> Result<Vec<(u32, FolderKey)>> {
    loop {
        let (key, _) = new_key(me, members, old.next_epoch(), now_ns())?;
        let keys = old.with_key(old.next_epoch(), key.clone());
        // Only at the last epoch there is can an old key come before it.
        if *keys.writer().1 == key {
            return Ok(keys.export());
        }
    }
}

/// `worm recover`: set up the folders in a kit on this device.
pub fn recover(kit: &Path) -> Result<()> {
    let text = std::fs::read_to_string(kit).with_context(|| format!("reading {}", kit.display()))?;
    eprint!("Recovery phrase (24 words): ");
    std::io::stderr().flush()?;
    // (With room for all of it: growing would leave copies behind.)
    let mut line = Zeroizing::new(String::with_capacity(1024));
    std::io::stdin().lock().read_line(&mut line)?;
    let contents = recovery::open_kit(&line, &text).map_err(|e| match e {
        wormdrive_crypto::CryptoError::Decrypt => anyhow::anyhow!("that phrase doesn't open this kit"),
        _ => anyhow::anyhow!("not a valid recovery phrase or kit file"),
    })?;
    let me = device_key()?;
    println!("Kit from {}, {} folder(s).", contents.device, contents.folders.len());
    Config::update(&config::config_path()?, |cfg| set_up_from(cfg, &me, &contents))?;
    println!("\nThe keys are restored. Content comes back from a blind peer or from a device you pair with.");
    crate::service::config_changed();
    Ok(())
}

fn set_up_from(cfg: &mut Config, me: &DeviceKey, contents: &KitContents) -> Result<()> {
    for f in &contents.folders {
        if cfg.folders.iter().any(|c| c.id == f.id.to_hex()) {
            println!("  {} (folder {}): already set up here", f.path, &f.id.to_hex()[..8]);
            continue;
        }
        let mut m = Membership::load(f.id, f.root, f.members.clone(), f.removals.clone());
        // A new device starts a new membership list with itself as the root: the
        // devices in the kit's list are presumed lost. Any that survive must pair
        // with this device again, and get the new key then. What the old keys say about
        // who had been removed is about the old list.
        let (root, keys, note) = if m.is_trusted(&me.id()) {
            (f.root, f.keys.clone(), "")
        } else {
            let g = sign_member(
                me,
                ListId { folder: f.id, root: me.root_id() },
                &me.identity(),
                &cfg.device.name,
                Role::Trusted,
                now_ns(),
            );
            m = Membership::new(f.id, me.root_id());
            m.add([g]);
            let old: Vec<_> = f.keys.iter().map(|(e, k)| (*e, FolderKey::from_bytes(*k.bytes()))).collect();
            let keys = new_writer(me, &m, &FolderKeys::new(f.id, &old)?)?;
            (me.root_id(), keys, " (new membership list and key: devices that still have it must pair again)")
        };
        let path = expand_home(&f.path);
        std::fs::create_dir_all(&path).with_context(|| format!("creating {}", path.display()))?;
        let path = crate::canonical_dir(&path)?;
        keystore::save_folder_keys(&f.id, &keys)?;
        put_roster(&f.id, &m.all().cloned().collect::<Vec<_>>(), &m.all_removals().cloned().collect::<Vec<_>>())?;
        cfg.folders.push(FolderConfig {
            id: f.id.to_hex(),
            root: root.to_string(),
            path: path.clone(),
            git: f.git.clone(),
            blind: false,
            ignore: None,
        });
        println!("  {} (folder {}){note}", tilde(&path), &f.id.to_hex()[..8]);
    }
    Ok(())
}
