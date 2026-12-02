//! Device configuration and where state lives (docs/01-architecture.md, "Where
//! state lives").
//!
//! ```toml
//! [device]
//! name = "laptop"
//! port = 7464                 # UDP listen port
//! trash_days = 30             # keep what sync replaced or deleted this long
//!
//! [network]                   # docs/05, "Tailnet-only mode"
//! mode = "default"            # "default" | "tailnet-only" | "lan-only"
//! relays = ["https://relay.example.com"]   # self-hosted iroh relays (default: iroh's public ones)
//!
//! [guard]                     # big-directory guard (docs/02)
//! files = 5000                # hold a directory that gains more than this many files
//! mb = 500                    # … or this many MB
//! window_secs = 60            # … within this long
//!
//! [[folder]]
//! id = "…"                    # FolderId (hex)
//! root = "…"                  # DeviceId of the device that created it (membership root)
//! path = "/Users/me/code"
//! git = "sync"                # "sync" | "ignore": whether .git directories sync
//!
//! [[folder]]                  # on a blind peer (docs/05, "Blind peers"): no path, no keys
//! id = "…"
//! root = "…"
//! blind = true
//!
//! [[peer]]                    # address book: names and addresses of known devices.
//! name = "desktop"            # Trust comes from folder membership (pairing), not from here.
//! id = "…"                    # DeviceId / iroh EndpointId (hex)
//! addrs = ["192.168.1.20:7464", "desktop.tail1234.ts.net:7464"]
//! ```

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{DeviceId, FolderId};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub device: DeviceConfig,
    #[serde(default, rename = "folder")]
    pub folders: Vec<FolderConfig>,
    #[serde(default, rename = "peer")]
    pub peers: Vec<PeerEntry>,
    #[serde(default)]
    pub guard: GuardSettings,
    #[serde(default)]
    pub network: NetworkSettings,
}

/// How the device reaches its peers (docs/05, "Tailnet-only mode").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetMode {
    /// LAN discovery, global discovery (DNS/pkarr) and relays.
    Default,
    /// Only the tailnet: listen on its addresses, no discovery or relays outside it.
    TailnetOnly,
    /// LAN discovery and static addresses; nothing published, no relays.
    LanOnly,
}

impl NetMode {
    pub fn as_str(self) -> &'static str {
        match self {
            NetMode::Default => "default",
            NetMode::TailnetOnly => "tailnet-only",
            NetMode::LanOnly => "lan-only",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetworkSettings {
    /// "default" | "tailnet-only" | "lan-only". Unset: "default", or "lan-only" if
    /// `device.internet = false` (the M2–M4 setting).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// Self-hosted iroh relay URLs, used instead of iroh's public relays.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relays: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct GuardSettings {
    #[serde(default = "default_guard_files")]
    pub files: u64,
    #[serde(default = "default_guard_mb")]
    pub mb: u64,
    #[serde(default = "default_guard_window")]
    pub window_secs: u64,
}

impl Default for GuardSettings {
    fn default() -> Self {
        GuardSettings { files: default_guard_files(), mb: default_guard_mb(), window_secs: default_guard_window() }
    }
}

fn default_guard_files() -> u64 {
    5_000
}

fn default_guard_mb() -> u64 {
    500
}

fn default_guard_window() -> u64 {
    60
}

fn default_trash_days() -> u64 {
    30
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceConfig {
    #[serde(default = "default_name")]
    pub name: String,
    #[serde(default = "default_port")]
    pub port: u16,
    /// Before M5: false meant LAN / static addresses only. `[network] mode` now.
    #[serde(default = "default_true")]
    pub internet: bool,
    #[serde(default = "default_true")]
    pub mdns: bool,
    #[serde(default = "default_trash_days")]
    pub trash_days: u64,
}

impl Default for DeviceConfig {
    fn default() -> Self {
        DeviceConfig {
            name: default_name(),
            port: default_port(),
            internet: true,
            mdns: true,
            trash_days: default_trash_days(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FolderConfig {
    pub id: String,
    /// The device that created the folder: its membership list starts there
    /// (docs/06, "Membership"). Missing in folders set up before M4.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<String>,
    /// Pre-M4 folders kept the folder key here. Keys now live in the keystore
    /// ([`folder_keys_path`]); a folder with a key here must be set up again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    pub path: PathBuf,
    /// Whether `.git` directories sync (docs/07): "sync" (default) or "ignore".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git: Option<String>,
    /// This device is a blind peer for the folder: it stores and forwards sealed
    /// records and chunks, without keys or a working tree. `path` is unused.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub blind: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerEntry {
    pub name: String,
    pub id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addrs: Vec<String>,
}

fn default_name() -> String {
    hostname().unwrap_or_else(|| "device".into())
}

fn default_port() -> u16 {
    7464
}

fn default_true() -> bool {
    true
}

impl FolderConfig {
    pub fn folder_id(&self) -> Result<FolderId, ConfigError> {
        self.id.parse().map_err(|_| ConfigError::Invalid(format!("folder id {:?}", self.id)))
    }

    /// The membership root, or an error explaining that a pre-M4 folder must be set
    /// up again.
    pub fn root_device(&self) -> Result<DeviceId, ConfigError> {
        match &self.root {
            Some(r) => r.parse().map_err(|_| ConfigError::Invalid(format!("root device {r:?} of folder {}", self.id))),
            None => Err(ConfigError::Invalid(format!(
                "folder {} ({}) was set up before pairing existed (M4). Set it up again: on one device \
                 `worm folder remove <dir>` then `worm folder create <dir>`, and on the others `worm folder remove \
                 <dir>` then `worm join` with the code from `worm pair`. Files stay where they are; identical \
                 files merge without transfers",
                &self.id[..self.id.len().min(8)],
                self.path.display()
            ))),
        }
    }

    /// Does `.git` sync in this folder?
    pub fn git_sync(&self) -> Result<bool, ConfigError> {
        match self.git.as_deref() {
            None | Some("sync") => Ok(true),
            Some("ignore") => Ok(false),
            Some(other) => {
                Err(ConfigError::Invalid(format!("git = {other:?} for {} (use \"sync\" or \"ignore\")", self.id)))
            }
        }
    }
}

impl PeerEntry {
    pub fn device_id(&self) -> Result<DeviceId, ConfigError> {
        self.id.parse().map_err(|_| ConfigError::Invalid(format!("peer id {:?}", self.id)))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{path}: {err}")]
    Io { path: PathBuf, err: std::io::Error },
    #[error("{path}: {err}")]
    Parse { path: PathBuf, err: String },
    #[error("invalid {0}")]
    Invalid(String),
    #[error("HOME is not set")]
    NoHome,
}

impl Config {
    /// Load `path`, or the defaults if it doesn't exist.
    pub fn load(path: &Path) -> Result<Config, ConfigError> {
        match std::fs::read_to_string(path) {
            Ok(s) => toml::from_str(&s).map_err(|e| ConfigError::Parse { path: path.into(), err: e.to_string() }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(err) => Err(ConfigError::Io { path: path.into(), err }),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        let s =
            toml::to_string_pretty(self).map_err(|e| ConfigError::Parse { path: path.into(), err: e.to_string() })?;
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d).map_err(|err| ConfigError::Io { path: d.into(), err })?;
        }
        let tmp = path.with_extension("toml.tmp");
        std::fs::write(&tmp, s).map_err(|err| ConfigError::Io { path: tmp.clone(), err })?;
        std::fs::rename(&tmp, path).map_err(|err| ConfigError::Io { path: path.into(), err })
    }

    pub fn folder_for(&self, path: &Path) -> Option<&FolderConfig> {
        self.folders.iter().find(|f| !f.blind && f.path == path)
    }

    pub fn net_mode(&self) -> Result<NetMode, ConfigError> {
        match self.network.mode.as_deref() {
            None if !self.device.internet => Ok(NetMode::LanOnly),
            None | Some("default") => Ok(NetMode::Default),
            Some("tailnet-only") => Ok(NetMode::TailnetOnly),
            Some("lan-only") => Ok(NetMode::LanOnly),
            Some(other) => Err(ConfigError::Invalid(format!(
                "network mode {other:?} (use \"default\", \"tailnet-only\" or \"lan-only\")"
            ))),
        }
    }
}

/// Addresses peers told us they can be reached at (in their `Hello`), kept between
/// runs: `<data dir>/addrs.toml`. The config's `[[peer]]` entries are the user's;
/// this file is the daemon's.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LearnedAddrs {
    #[serde(default, rename = "peer")]
    pub peers: Vec<PeerEntry>,
}

impl LearnedAddrs {
    pub fn path() -> Result<PathBuf, ConfigError> {
        Ok(data_dir()?.join("addrs.toml"))
    }

    pub fn load() -> LearnedAddrs {
        let Ok(p) = Self::path() else { return LearnedAddrs::default() };
        std::fs::read_to_string(p).ok().and_then(|s| toml::from_str(&s).ok()).unwrap_or_default()
    }

    pub fn save(&self) -> Result<(), ConfigError> {
        let path = Self::path()?;
        let s =
            toml::to_string_pretty(self).map_err(|e| ConfigError::Parse { path: path.clone(), err: e.to_string() })?;
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d).map_err(|err| ConfigError::Io { path: d.into(), err })?;
        }
        let tmp = path.with_extension("toml.tmp");
        std::fs::write(&tmp, s).map_err(|err| ConfigError::Io { path: tmp.clone(), err })?;
        std::fs::rename(&tmp, &path).map_err(|err| ConfigError::Io { path, err })
    }

    pub fn addrs_of(&self, id: &DeviceId) -> Vec<String> {
        let hex = id.to_hex();
        self.peers.iter().filter(|p| p.id == hex).flat_map(|p| p.addrs.iter().cloned()).collect()
    }

    /// Replace a device's addresses. True if they changed.
    pub fn set(&mut self, id: &DeviceId, name: &str, addrs: Vec<String>) -> bool {
        let hex = id.to_hex();
        if self.addrs_of(id) == addrs {
            return false;
        }
        self.peers.retain(|p| p.id != hex);
        if !addrs.is_empty() {
            self.peers.push(PeerEntry { name: name.to_string(), id: hex, addrs });
        }
        true
    }
}

fn home() -> Result<PathBuf, ConfigError> {
    std::env::var_os("HOME").filter(|v| !v.is_empty()).map(PathBuf::from).ok_or(ConfigError::NoHome)
}

/// `$WORMDRIVE_DATA_DIR`, else the platform data dir.
pub fn data_dir() -> Result<PathBuf, ConfigError> {
    if let Some(d) = std::env::var_os("WORMDRIVE_DATA_DIR").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(d));
    }
    let home = home()?;
    if cfg!(target_os = "macos") {
        return Ok(home.join("Library/Application Support/wormdrive"));
    }
    let base = std::env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".local/share"));
    Ok(base.join("wormdrive"))
}

/// `$WORMDRIVE_CONFIG_DIR`, else `$XDG_CONFIG_HOME/wormdrive`, else `~/.config/wormdrive`.
pub fn config_dir() -> Result<PathBuf, ConfigError> {
    if let Some(d) = std::env::var_os("WORMDRIVE_CONFIG_DIR").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(d));
    }
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or(home()?.join(".config"));
    Ok(base.join("wormdrive"))
}

pub fn config_path() -> Result<PathBuf, ConfigError> {
    Ok(config_dir()?.join("config.toml"))
}

/// Per-folder state: `folders/<FolderId>/` (index.db, trash/).
pub fn folder_dir(id: &FolderId) -> Result<PathBuf, ConfigError> {
    Ok(data_dir()?.join("folders").join(id.to_hex()))
}

/// A folder's keys, per epoch (`keys/<FolderId>`, mode 0600): one `<epoch> <hex key>`
/// line each. Kept out of `config.toml` so the config can be shared or shown.
/// The OS keychain is the planned home for these (docs/06, "Keys").
pub fn folder_keys_path(id: &FolderId) -> Result<PathBuf, ConfigError> {
    Ok(data_dir()?.join("keys").join(id.to_hex()))
}

/// Read a folder's keys: `(epoch, key)`, oldest epoch first.
pub fn load_folder_keys(id: &FolderId) -> Result<Vec<(u32, [u8; 32])>, ConfigError> {
    let path = folder_keys_path(id)?;
    let s = std::fs::read_to_string(&path).map_err(|err| ConfigError::Io { path: path.clone(), err })?;
    let mut out = Vec::new();
    for line in s.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let (e, k) = line.split_once(' ').ok_or_else(|| ConfigError::Invalid(format!("{}", path.display())))?;
        let e: u32 = e.parse().map_err(|_| ConfigError::Invalid(format!("{}", path.display())))?;
        let k = crate::ids::parse_hex::<32>(k).map_err(|_| ConfigError::Invalid(format!("{}", path.display())))?;
        out.push((e, k));
    }
    out.sort_by_key(|(e, _)| *e);
    if out.is_empty() {
        return Err(ConfigError::Invalid(format!("{}: no keys", path.display())));
    }
    Ok(out)
}

/// Write a folder's keys (replacing the file atomically, mode 0600).
pub fn save_folder_keys(id: &FolderId, keys: &[(u32, [u8; 32])]) -> Result<(), ConfigError> {
    let path = folder_keys_path(id)?;
    let mut body =
        String::from("# wormdrive folder keys: <epoch> <key>. Secret: anyone with these can read the folder.\n");
    for (e, k) in keys {
        body.push_str(&format!("{e} {}\n", crate::ids::hex(k)));
    }
    write_private(&path, body.as_bytes())
}

/// Write `data` to `path` (mode 0600, via a temp file and rename).
pub fn write_private(path: &Path, data: &[u8]) -> Result<(), ConfigError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d).map_err(|err| ConfigError::Io { path: d.into(), err })?;
    }
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|err| ConfigError::Io { path: tmp.clone(), err })?;
    f.write_all(data).and_then(|_| f.sync_all()).map_err(|err| ConfigError::Io { path: tmp.clone(), err })?;
    std::fs::rename(&tmp, path).map_err(|err| ConfigError::Io { path: path.into(), err })
}

/// The device's secret key, created on first use (`device.key`, mode 0600).
/// The OS keychain is the planned home for it (docs/06, "Keys").
pub fn device_secret() -> Result<[u8; 32], ConfigError> {
    let path = data_dir()?.join("device.key");
    match std::fs::read(&path) {
        Ok(b) => {
            let hex = String::from_utf8_lossy(&b);
            crate::ids::parse_hex::<32>(hex.trim()).map_err(|_| ConfigError::Invalid(format!("{}", path.display())))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut k = [0u8; 32];
            crate::ids::getrandom_fill(&mut k);
            if let Some(d) = path.parent() {
                std::fs::create_dir_all(d).map_err(|err| ConfigError::Io { path: d.into(), err })?;
            }
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .map_err(|err| ConfigError::Io { path: path.clone(), err })?;
            f.write_all(crate::ids::hex(&k).as_bytes()).map_err(|err| ConfigError::Io { path: path.clone(), err })?;
            Ok(k)
        }
        Err(err) => Err(ConfigError::Io { path, err }),
    }
}

pub fn hostname() -> Option<String> {
    let mut buf = [0u8; 256];
    // SAFETY: buf is valid for its length; gethostname NUL-terminates on success.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
    if rc != 0 {
        return None;
    }
    let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
    let s = String::from_utf8_lossy(&buf[..end]).to_string();
    let s = s.strip_suffix(".local").unwrap_or(&s).to_string();
    (!s.is_empty()).then_some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let c: Config = toml::from_str(
            r#"
            [device]
            name = "mac"
            [[folder]]
            id = "00112233445566778899aabbccddeeff"
            root = "0000000000000000000000000000000000000000000000000000000000000003"
            path = "/tmp/x"
            [[peer]]
            name = "apt"
            id = "0000000000000000000000000000000000000000000000000000000000000002"
            addrs = ["10.0.0.1:7464"]
            "#,
        )
        .unwrap();
        assert_eq!(c.device.port, 7464);
        assert!(c.device.internet);
        assert_eq!(c.net_mode().unwrap(), NetMode::Default);
        assert_eq!(c.folders[0].folder_id().unwrap().0[0], 0x00);
        assert_eq!(c.folders[0].root_device().unwrap().0[31], 3);
        assert_eq!(c.peers[0].device_id().unwrap().0[31], 2);
        let back: Config = toml::from_str(&toml::to_string_pretty(&c).unwrap()).unwrap();
        assert_eq!(back.peers[0].addrs, vec!["10.0.0.1:7464"]);
        assert!(!back.folders[0].blind);
    }

    #[test]
    fn network_modes() {
        let c: Config = toml::from_str("[device]\ninternet = false\n").unwrap();
        assert_eq!(c.net_mode().unwrap(), NetMode::LanOnly);
        let c: Config = toml::from_str("[network]\nmode = \"tailnet-only\"\n").unwrap();
        assert_eq!(c.net_mode().unwrap(), NetMode::TailnetOnly);
        let c: Config = toml::from_str("[network]\nmode = \"cloud\"\n").unwrap();
        assert!(c.net_mode().is_err());
    }
}
