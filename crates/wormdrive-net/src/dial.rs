//! Staying connected to every peer.

use super::*;

/// Where we are right now, to judge stored addresses before handing them to iroh.
///
/// iroh keeps every direct address it's given for a device, including ones that
/// failed, and a handshake that reaches some *other* endpoint (us, or whoever has
/// that LAN address on the network we've moved to) fails the whole dial. So:
/// never our own address, and with discovery on, a private address only if we're
/// on that subnet now; discovery and relays find the device otherwise.
pub(super) struct Here {
    pub(super) ports: Vec<u16>,
    pub(super) ips: Vec<IpAddr>,
}

impl Here {
    pub(super) fn now(net: &Net) -> Here {
        Here { ports: net.inner.endpoint.bound_sockets().iter().map(|s| s.port()).collect(), ips: local_ips() }
    }

    pub(super) fn worth_dialing(&self, sa: &SocketAddr, discovery: bool) -> bool {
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
pub(super) fn is_local_range(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// Same /24 (IPv4) or /64 (IPv6); we don't know the real netmask, and these are
/// what home and office networks use.
pub(super) fn same_subnet(a: &IpAddr, b: &IpAddr) -> bool {
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => a.octets()[..3] == b.octets()[..3],
        (IpAddr::V6(a), IpAddr::V6(b)) => a.segments()[..4] == b.segments()[..4],
        _ => false,
    }
}

/// Wait before dialing again, or until something changed. Returns the next wait.
pub(super) async fn wait(backoff: Duration, notify: &Notify) -> Duration {
    tokio::select! {
        _ = tokio::time::sleep(backoff) => (backoff * 2).min(BACKOFF_MAX),
        _ = notify.notified() => Duration::from_secs(1),
    }
}

/// A new network: peers that couldn't be reached may be reachable now.
pub(super) async fn watch_network(net: Net) {
    let mut addr = net.inner.endpoint.watch_addr();
    while addr.updated().await.is_ok() && !net.inner.closing.load(Ordering::SeqCst) {
        for (_, n) in net.inner.dialing.lock().expect("dialing lock").values() {
            n.notify_one();
        }
    }
}

pub(super) async fn dial_loop(net: Net, id: DeviceId) {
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
                    backoff = wait(backoff, &notify).await;
                }
            }
            other => {
                if debug() {
                    let why = match other {
                        Ok(Err(e)) => e,
                        Err(_) => "timed out".into(),
                        Ok(Ok(_)) => unreachable!(),
                    };
                    wormdrive_core::report(&format!("wormdrive-net: dialing {} failed: {why}", peer.name));
                }
                backoff = wait(backoff, &notify).await;
            }
        }
    }
}
