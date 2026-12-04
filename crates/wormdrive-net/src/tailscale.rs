//! Tailscale detection (docs/internals/networking.md, "Automatic Tailscale integration").
//!
//! Asks the local `tailscaled` for this machine's tailnet addresses and its peers,
//! through `tailscale status --json` (the CLI talks to the LocalAPI for us, the same
//! way on Linux and on macOS, where the App Store build keeps its socket private).
//! Nothing here grants trust: tailnet addresses are only more places to dial a
//! device whose id we already know.
//!
//! `$WORMDRIVE_TAILSCALE` names the CLI to run; `WORMDRIVE_TAILSCALE=off` turns the
//! integration off.

use std::io::Read;
use std::net::IpAddr;
use std::process::{Command, Stdio};
use std::time::Duration;

use serde::Deserialize;

/// How long to wait for `tailscale status`.
const TIMEOUT: Duration = Duration::from_secs(3);

/// This machine's view of its tailnet.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tailnet {
    /// This machine's tailnet addresses (100.x, fd7a:115c:a1e0::/48).
    pub ips: Vec<IpAddr>,
    /// Its MagicDNS name, without the trailing dot.
    pub dns_name: String,
    pub peers: Vec<TailnetPeer>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailnetPeer {
    pub host: String,
    pub dns_name: String,
    pub ips: Vec<IpAddr>,
    pub online: bool,
    pub os: String,
}

impl Tailnet {
    /// Is `ip` one of a tailnet's addresses (CGNAT 100.64.0.0/10, or Tailscale's
    /// ULA prefix fd7a:115c:a1e0::/48)?
    pub fn is_tailnet_ip(ip: &IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                o[0] == 100 && (64..128).contains(&o[1])
            }
            IpAddr::V6(v6) => {
                let s = v6.segments();
                s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0
            }
        }
    }

    /// Is the peer at `addr` (an IP or a MagicDNS name, with or without port)
    /// online? None if it isn't one of our tailnet's peers.
    pub fn online(&self, addr: &str) -> Option<bool> {
        let host = host_part(addr);
        let ip: Option<IpAddr> = host.parse().ok();
        self.peers
            .iter()
            .find(|p| ip.is_some_and(|ip| p.ips.contains(&ip)) || (!p.dns_name.is_empty() && p.dns_name == host))
            .map(|p| p.online)
    }

    /// Our `host:port` addresses on the tailnet: each IP, then the MagicDNS name.
    pub fn addrs(&self, port: u16) -> Vec<String> {
        let mut out: Vec<String> = self.ips.iter().map(|ip| std::net::SocketAddr::new(*ip, port).to_string()).collect();
        if !self.dns_name.is_empty() {
            out.push(format!("{}:{port}", self.dns_name));
        }
        out
    }
}

/// `host` of `host:port`, `[v6]:port`, `v6`, or `host`.
fn host_part(addr: &str) -> &str {
    if let Some(rest) = addr.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    if addr.parse::<IpAddr>().is_ok() {
        return addr;
    }
    match addr.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => h.trim_end_matches('.'),
        _ => addr.trim_end_matches('.'),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Status {
    backend_state: Option<String>,
    #[serde(rename = "Self")]
    me: Option<Node>,
    #[serde(default)]
    peer: Option<std::collections::HashMap<String, Node>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Node {
    #[serde(default)]
    host_name: String,
    #[serde(rename = "DNSName", default)]
    dns_name: String,
    #[serde(rename = "TailscaleIPs", default)]
    tailscale_ips: Vec<String>,
    #[serde(default)]
    online: bool,
    #[serde(rename = "OS", default)]
    os: String,
}

fn cli_candidates() -> Vec<String> {
    if let Some(v) = std::env::var_os("WORMDRIVE_TAILSCALE") {
        let v = v.to_string_lossy().to_string();
        return if v == "off" || v.is_empty() { Vec::new() } else { vec![v] };
    }
    let mut c = vec!["tailscale".to_string()];
    if cfg!(target_os = "macos") {
        c.push("/Applications/Tailscale.app/Contents/MacOS/Tailscale".into());
    }
    c
}

/// Parse `tailscale status --json`. None unless the backend is running.
pub fn parse_status(json: &[u8]) -> Option<Tailnet> {
    let s: Status = serde_json::from_slice(json).ok()?;
    if s.backend_state.as_deref() != Some("Running") {
        return None;
    }
    let me = s.me?;
    let ips = |v: &[String]| v.iter().filter_map(|i| i.parse::<IpAddr>().ok()).collect::<Vec<_>>();
    let mut peers: Vec<TailnetPeer> = s
        .peer
        .unwrap_or_default()
        .into_values()
        .map(|n| TailnetPeer {
            ips: ips(&n.tailscale_ips),
            host: n.host_name,
            dns_name: n.dns_name.trim_end_matches('.').to_string(),
            online: n.online,
            os: n.os,
        })
        .collect();
    peers.sort_by(|a, b| a.dns_name.cmp(&b.dns_name));
    let t = Tailnet { ips: ips(&me.tailscale_ips), dns_name: me.dns_name.trim_end_matches('.').to_string(), peers };
    (!t.ips.is_empty()).then_some(t)
}

/// The tailnet, if `tailscaled` is running and reachable. Blocks for up to a few
/// seconds; call it off the async runtime.
pub fn status() -> Option<Tailnet> {
    for cli in cli_candidates() {
        let mut cmd = Command::new(&cli);
        cmd.args(["status", "--json"]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
        let Ok(mut child) = cmd.spawn() else { continue };
        let Some(mut stdout) = child.stdout.take() else { continue };
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut out = Vec::new();
            let _ = tx.send(stdout.read_to_end(&mut out).map(|_| out));
        });
        let out = rx.recv_timeout(TIMEOUT);
        // Done, or stuck.
        let _ = child.kill();
        let _ = child.wait();
        match out {
            Ok(Ok(out)) if !out.is_empty() => {
                if let Some(t) = parse_status(&out) {
                    return Some(t);
                }
            }
            _ => continue,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
      "BackendState": "Running",
      "Self": {"HostName": "mac", "DNSName": "mac.tail1234.ts.net.",
               "TailscaleIPs": ["100.67.41.82", "fd7a:115c:a1e0::df3b:2952"], "Online": true, "OS": "macOS"},
      "Peer": {
        "nodekey:1": {"HostName": "apt", "DNSName": "apt.tail1234.ts.net.",
                      "TailscaleIPs": ["100.93.168.77"], "Online": true, "OS": "linux"},
        "nodekey:2": {"HostName": "ipad", "DNSName": "ipad.tail1234.ts.net.",
                      "TailscaleIPs": ["100.116.117.115"], "Online": false, "OS": "iOS"}
      }
    }"#;

    #[test]
    fn parses_status() {
        let t = parse_status(SAMPLE.as_bytes()).unwrap();
        assert_eq!(t.dns_name, "mac.tail1234.ts.net");
        assert_eq!(t.ips.len(), 2);
        assert_eq!(t.peers.len(), 2);
        assert_eq!(t.online("100.93.168.77:7464"), Some(true));
        assert_eq!(t.online("ipad.tail1234.ts.net:7464"), Some(false));
        assert_eq!(t.online("192.168.1.2:7464"), None);
        assert_eq!(t.addrs(7464)[0], "100.67.41.82:7464");
        assert_eq!(t.addrs(7464)[1], "[fd7a:115c:a1e0::df3b:2952]:7464");
        assert_eq!(t.addrs(7464)[2], "mac.tail1234.ts.net:7464");
        let stopped = SAMPLE.replace("Running", "Stopped");
        assert!(parse_status(stopped.as_bytes()).is_none());
    }

    #[test]
    fn tailnet_ranges() {
        assert!(Tailnet::is_tailnet_ip(&"100.64.0.1".parse().unwrap()));
        assert!(Tailnet::is_tailnet_ip(&"100.127.255.1".parse().unwrap()));
        assert!(!Tailnet::is_tailnet_ip(&"100.128.0.1".parse().unwrap()));
        assert!(!Tailnet::is_tailnet_ip(&"192.168.1.1".parse().unwrap()));
        assert!(Tailnet::is_tailnet_ip(&"fd7a:115c:a1e0::1".parse().unwrap()));
        assert_eq!(host_part("[fd7a:115c:a1e0::1]:7464"), "fd7a:115c:a1e0::1");
        assert_eq!(host_part("apt.ts.net.:7464"), "apt.ts.net");
    }
}
