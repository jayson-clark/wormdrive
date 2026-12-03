//! Creating folders, pairing devices, and the recovery kit (docs/06).
//!
//! `worm pair` listens on TCP (the device's port, 7464 by default) for one new
//! device; `worm join` connects to it. The connection itself is untrusted: the
//! SPAKE2 handshake in `wormdrive-crypto` authenticates both ends by the code. The
//! daemon isn't involved: `worm pair` writes the new member into each folder's index,
//! and the running daemon picks it up within a couple of seconds.
//!
//! Without `--from`, `worm join` looks for the inviter on the tailnet: it tries the
//! pairing port of each online tailnet machine, and only the one showing this code's
//! nameplate answers (the others turn it away without using their code up).
//!
//! `worm join --blind` sets this device up as a blind peer (docs/05): it gets the
//! folder ids and membership lists, never keys.

use std::io::{BufRead, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use wormdrive_core::config::{self, Config, FolderConfig, PeerEntry};
use wormdrive_core::wire::Role;
use wormdrive_core::{DeviceId, FolderId, MemberEntry, Removal, now_ns};
use wormdrive_crypto::pair::{self, Code, FolderGrant, Grant, Joiner, Offer, PairError, PeerInfo};
use wormdrive_crypto::recovery::{self, KdfParams, KitContents, KitFolder};
use wormdrive_crypto::{DeviceKey, FolderKeys, Membership, sign_member};
use wormdrive_index::Index;

use crate::fmt::tilde;

pub fn device_key() -> Result<DeviceKey> {
    Ok(DeviceKey::from_secret(&config::device_secret()?))
}

fn index_for(id: &FolderId) -> Result<Index> {
    let dir = config::folder_dir(id)?;
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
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
    let mut m = Membership::new(id, f.root_device()?);
    m.add(idx.members()?);
    m.add_removals(idx.removals()?);
    Ok(m)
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

/// `worm folder create`: a new folder with a fresh key, this device as its root.
pub fn create_folder(dir: &Path, git: Option<String>) -> Result<()> {
    let path = config::config_path()?;
    let mut cfg = Config::load(&path)?;
    let root = crate::canonical_dir(dir)?;
    if cfg.folder_for(&root).is_some() {
        bail!("{} is already a folder", tilde(&root));
    }
    let me = device_key()?;
    let id = FolderId::random();
    let keys = FolderKeys::generate(id);
    config::save_folder_keys(&id, &keys.export())?;
    let genesis = sign_member(&me, id, me.id(), &cfg.device.name, Role::Trusted, now_ns());
    put_members(&id, &[genesis])?;
    cfg.folders.push(FolderConfig {
        id: id.to_hex(),
        root: Some(me.id().to_hex()),
        key: None,
        path: root.clone(),
        git,
        blind: false,
    });
    cfg.save(&path)?;
    println!("Syncing {} as folder {}.", tilde(&root), &id.to_hex()[..8]);
    println!("\nTo add another device: run `worm pair` here, then `worm join` with the code on the other one.");
    crate::service::config_changed();
    Ok(())
}

pub use wormdrive_net::local_ips;

fn random_nameplate() -> u16 {
    let mut b = [0u8; 2];
    wormdrive_core::ids::getrandom_fill(&mut b);
    1 + u16::from_le_bytes(b) % 99
}

/// `worm pair`: let one new device join, with a code. `tailnet`: listen only on
/// the tailnet (the default in tailnet-only mode).
pub fn pair(dirs: &[PathBuf], token: bool, qr: bool, port: Option<u16>, tailnet: bool, attached: bool) -> Result<()> {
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
    let ts = wormdrive_net::tailscale::status();
    let tailnet_only = tailnet || cfg.net_mode()? == wormdrive_core::config::NetMode::TailnetOnly;
    let bind_ip: std::net::IpAddr = if tailnet_only {
        let t = ts.as_ref().context("--tailnet: Tailscale isn't running here")?;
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
    let nameplate = random_nameplate();
    let code = if token || qr { Code::new_token(nameplate, addrs.clone()) } else { Code::new_words(nameplate) };

    let names: Vec<String> = folders.iter().map(|f| tilde(&f.path)).collect();
    println!("Sharing {} with one new device.", names.join(", "));
    if code.is_token() {
        println!("\nOn the new device, run:\n\n  worm join {}\n", code.display());
        if qr {
            print_qr(&code.display())?;
        }
    } else if ts.is_some() && port == wormdrive_net::DEFAULT_PORT {
        // On the tailnet, `worm join` finds us by itself.
        println!("\nOn the new device, run:\n\n  worm join {}\n", code.display());
        println!("(it finds this device on your tailnet; elsewhere add --from one of: {})", addrs.join(", "));
    } else {
        let host = match (&ts, tailnet_only) {
            (Some(t), true) if !t.dns_name.is_empty() => t.dns_name.trim_end_matches('.').to_string(),
            // Macs answer to their Bonjour name on the local network, not the bare one.
            _ if cfg!(target_os = "macos") => {
                config::hostname().map(|h| format!("{h}.local")).unwrap_or_else(|| "this-host".into())
            }
            _ => config::hostname().unwrap_or_else(|| "this-host".into()),
        };
        let port_part = if port == wormdrive_net::DEFAULT_PORT { String::new() } else { format!(":{port}") };
        println!("\nOn the new device, run:\n\n  worm join {} --from {host}{port_part}\n", code.display());
        if !addrs.is_empty() {
            println!("(or --from one of: {})", addrs.join(", "));
        }
    }
    println!("The code works once and expires in {} minutes. Waiting on TCP port {port}…", pair::CODE_TTL_SECS / 60);

    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + Duration::from_secs(pair::CODE_TTL_SECS);
    loop {
        if Instant::now() >= deadline {
            bail!("the code expired; run `worm pair` again");
        }
        // SAFETY: getppid has no preconditions.
        if attached && unsafe { libc::getppid() } == 1 {
            bail!("cancelled");
        }
        let (mut stream, remote) = match listener.accept() {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(Duration::from_secs(30)))?;
        stream.set_write_timeout(Some(Duration::from_secs(30)))?;
        let res = pair::invite(&mut stream, &code, &me, |j| {
            offer(&cfg_path, &me, &folders, j, remote).map_err(|e| format!("{e:#}"))
        });
        match res {
            Ok(j) => {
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
                println!("A running wormdrived picks it up within a few seconds.");
                return Ok(());
            }
            Err(PairError::WrongNameplate(_)) | Err(PairError::NoAttempt) => {}
            Err(PairError::Version(v)) => eprintln!("ignored a join attempt from {remote}: pairing version {v}"),
            Err(e) => bail!("pairing with {remote} failed: {e}. The code is used up; run `worm pair` again"),
        }
    }
}

fn print_qr(text: &str) -> Result<()> {
    use qrcode::render::unicode::Dense1x2;
    let q = qrcode::QrCode::new(text.as_bytes()).context("making the QR code")?;
    println!("{}", q.render::<Dense1x2>().quiet_zone(true).build());
    Ok(())
}

/// The inviter's decision, once the joiner proved it has the code: add it to each
/// folder's membership (stored now), note its address, and build the grant.
fn offer(cfg_path: &Path, me: &DeviceKey, folders: &[FolderConfig], j: &Joiner, remote: SocketAddr) -> Result<Offer> {
    if j.device == me.id() {
        bail!("that's this device");
    }
    let mut cfg = Config::load(cfg_path)?;
    let at = now_ns();
    let mut grants = Vec::new();
    let mut member_devices: Vec<DeviceId> = Vec::new();
    let role = if j.blind { Role::Blind } else { Role::Trusted };
    for f in folders {
        let id = f.folder_id()?;
        if membership(f)?.removed(&j.device).is_some() {
            bail!("{} was removed from {}; it can't join again with the same device key", j.name, tilde(&f.path));
        }
        let entry = sign_member(me, id, j.device, &j.name, role, at);
        put_members(&id, std::slice::from_ref(&entry))?;
        let m = membership(f)?;
        member_devices.extend(m.entries().map(|e| e.device));
        grants.push(FolderGrant {
            id,
            root: f.root_device()?,
            path: home_relative(&f.path),
            git: f.git.clone(),
            keys: if j.blind { Vec::new() } else { config::load_folder_keys(&id)? },
            members: m.all().cloned().collect(),
            removals: m.all_removals().cloned().collect(),
        });
    }
    // Remember where the new device is.
    let addr = SocketAddr::new(remote.ip(), j.port).to_string();
    let hex = j.device.to_hex();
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
    cfg.save(cfg_path)?;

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
    let mut targets: Vec<String> = Vec::new();
    if let Some(f) = from {
        targets.push(with_port(f.trim()));
    }
    targets.extend(code.addrs.iter().cloned());
    let mut set_up: Vec<(PathBuf, FolderId)> = Vec::new();
    let attempt = |stream: &mut TcpStream, set_up: &mut Vec<(PathBuf, FolderId)>| {
        stream.set_read_timeout(Some(Duration::from_secs(60)))?;
        stream.set_write_timeout(Some(Duration::from_secs(30)))?;
        let remote = stream.peer_addr()?;
        Ok::<_, std::io::Error>(pair::join(stream, &code, &me, &cfg.device.name, cfg.device.port, blind, |g| {
            accept_grant(&cfg_path, &me, g, to, remote, blind, set_up).map_err(|e| format!("{e:#}"))
        }))
    };
    let result = if targets.is_empty() {
        // No address: look for the inviter on the tailnet.
        let Some(ts) = wormdrive_net::tailscale::status() else {
            bail!("where is the other device? Add `--from <host>` (its name or IP on your LAN or tailnet)");
        };
        let candidates = tailnet_listeners(&ts);
        if candidates.is_empty() {
            bail!(
                "no machine on your tailnet is waiting with `worm pair` (port {}). Is it running? Or add `--from \
                 <host>`",
                wormdrive_net::DEFAULT_PORT
            );
        }
        let mut found = None;
        for (host, mut stream) in candidates {
            match attempt(&mut stream, &mut set_up)? {
                Err(PairError::WrongNameplate(_)) | Err(PairError::Version(_)) => continue,
                other => {
                    found = Some(other);
                    eprintln!("found it on the tailnet: {host}");
                    break;
                }
            }
        }
        found.context("no machine on your tailnet is showing that code. Check it, or add `--from <host>`")?
    } else {
        let mut stream = connect(&targets)?;
        attempt(&mut stream, &mut set_up)?
    };
    let grant = result.map_err(|e| match e {
        PairError::WrongCode => {
            anyhow::anyhow!("the code didn't match. It's used up now: run `worm pair` again on the other device")
        }
        other => anyhow::anyhow!("{other}"),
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

/// Online tailnet machines with the pairing port open, connected.
fn tailnet_listeners(ts: &wormdrive_net::tailscale::Tailnet) -> Vec<(String, TcpStream)> {
    let (tx, rx) = std::sync::mpsc::channel();
    let mut n = 0;
    for p in ts.peers.iter().filter(|p| p.online) {
        for ip in p.ips.iter().filter(|i| i.is_ipv4()).take(1) {
            let (tx, ip, host) = (tx.clone(), *ip, p.dns_name.clone());
            n += 1;
            std::thread::spawn(move || {
                let a = SocketAddr::new(ip, wormdrive_net::DEFAULT_PORT);
                let _ = tx.send(TcpStream::connect_timeout(&a, Duration::from_secs(2)).ok().map(|s| (host, s)));
            });
        }
    }
    drop(tx);
    (0..n).filter_map(|_| rx.recv().ok().flatten()).collect()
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

fn connect(targets: &[String]) -> Result<TcpStream> {
    let mut last = None;
    for t in targets {
        let Ok(addrs) = t.to_socket_addrs() else {
            last = Some(anyhow::anyhow!("can't resolve {t}"));
            continue;
        };
        for a in addrs {
            match TcpStream::connect_timeout(&a, Duration::from_secs(5)) {
                Ok(s) => return Ok(s),
                Err(e) => last = Some(anyhow::anyhow!("{a}: {e}")),
            }
        }
    }
    Err(last
        .unwrap_or_else(|| anyhow::anyhow!("no address"))
        .context("connecting to the other device (is `worm pair` running there?)"))
}

/// Store what the inviter granted: keys, membership, config. Runs before we
/// confirm, so a failure here is reported to the inviter.
fn accept_grant(
    cfg_path: &Path,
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
    if to.is_some() && g.folders.len() > 1 {
        bail!("--to works for one folder; {} were shared", g.folders.len());
    }
    let mut cfg = Config::load(cfg_path)?;
    // Check everything before writing anything.
    let mut plans = Vec::new();
    let want = if blind { Role::Blind } else { Role::Trusted };
    for f in &g.folders {
        let mut m = Membership::new(f.id, f.root);
        m.add(f.members.clone());
        m.add_removals(f.removals.clone());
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
        if cfg.folders.iter().any(|c| c.id == f.id.to_hex()) {
            bail!("folder {} is already set up here", &f.id.to_hex()[..8]);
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
            path
        };
        plans.push((f, m, path));
    }
    for (f, m, path) in plans {
        if !blind {
            config::save_folder_keys(&f.id, &f.keys)?;
        }
        put_roster(&f.id, &m.all().cloned().collect::<Vec<_>>(), &m.all_removals().cloned().collect::<Vec<_>>())?;
        cfg.folders.push(FolderConfig {
            id: f.id.to_hex(),
            root: Some(f.root.to_hex()),
            key: None,
            path: path.clone(),
            git: if blind { None } else { f.git.clone() },
            blind,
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
    cfg.save(cfg_path)?;
    Ok(())
}

/// `worm recovery-kit`: write the kit file and show the phrase once.
pub fn recovery_kit(out: Option<&Path>) -> Result<()> {
    let cfg = Config::load(&config::config_path()?)?;
    let mut folders = Vec::new();
    for f in cfg.folders.iter().filter(|f| !f.blind) {
        let Ok(root) = f.root_device() else { continue };
        let id = f.folder_id()?;
        folders.push(KitFolder {
            id,
            root,
            path: home_relative(&f.path),
            keys: config::load_folder_keys(&id)?,
            members: membership(f)?.entries().cloned().collect(),
        });
    }
    if folders.is_empty() {
        bail!("no folders to put in a kit");
    }
    let contents = KitContents { created_ns: now_ns(), device: cfg.device.name.clone(), folders };
    let phrase = recovery::new_phrase();
    let text = recovery::seal_kit(&phrase, &contents, KdfParams::default())?;
    let path = match out {
        Some(p) => p.to_path_buf(),
        None => std::env::current_dir()?
            .join(format!("wormdrive-recovery-{}.kit", wormdrive_core::record::utc_minute(now_ns()).replace('-', ""))),
    };
    config::write_private(&path, text.as_bytes())?;
    std::fs::write(config::data_dir()?.join("recovery-kit-made"), format!("{}\n", path.display()))?;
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

/// `worm recover`: set up the folders in a kit on this device.
pub fn recover(kit: &Path) -> Result<()> {
    let text = std::fs::read_to_string(kit).with_context(|| format!("reading {}", kit.display()))?;
    eprint!("Recovery phrase (24 words): ");
    std::io::stderr().flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    let contents = recovery::open_kit(&line, &text).map_err(|e| match e {
        wormdrive_crypto::CryptoError::Decrypt => anyhow::anyhow!("that phrase doesn't open this kit"),
        _ => anyhow::anyhow!("not a valid recovery phrase or kit file"),
    })?;
    let cfg_path = config::config_path()?;
    let mut cfg = Config::load(&cfg_path)?;
    let me = device_key()?;
    println!("Kit from {}, {} folder(s).", contents.device, contents.folders.len());
    for f in &contents.folders {
        if cfg.folders.iter().any(|c| c.id == f.id.to_hex()) {
            println!("  {} (folder {}): already set up here", f.path, &f.id.to_hex()[..8]);
            continue;
        }
        let mut m = Membership::new(f.id, f.root);
        m.add(f.members.clone());
        // A new device starts a new membership list with itself as the root: the
        // devices in the kit's list are presumed lost. Any that survive must pair
        // with this device again.
        let (root, entries, note) = if m.is_trusted(&me.id()) {
            (f.root, m.entries().cloned().collect::<Vec<_>>(), "")
        } else {
            let g = sign_member(&me, f.id, me.id(), &cfg.device.name, Role::Trusted, now_ns());
            (me.id(), vec![g], " (new membership list: devices that still have it must pair again)")
        };
        let path = expand_home(&f.path);
        std::fs::create_dir_all(&path).with_context(|| format!("creating {}", path.display()))?;
        let path = crate::canonical_dir(&path)?;
        config::save_folder_keys(&f.id, &f.keys)?;
        put_members(&f.id, &entries)?;
        cfg.folders.push(FolderConfig {
            id: f.id.to_hex(),
            root: Some(root.to_hex()),
            key: None,
            path: path.clone(),
            git: None,
            blind: false,
        });
        println!("  {} (folder {}){note}", tilde(&path), &f.id.to_hex()[..8]);
    }
    cfg.save(&cfg_path)?;
    println!("\nThe keys are restored. Content comes back from a blind peer (M5) or from a device you pair with.");
    Ok(())
}
