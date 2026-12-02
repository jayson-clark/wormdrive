//! Device configuration and where state lives (docs/01-architecture.md, "Where
//! state lives").
//!
//! ```toml
//! [device]
//! name = "laptop"
//! port = 7464                 # UDP listen port
//! internet = true             # iroh relays + DNS discovery (false: LAN / static addrs only)
//! trash_days = 30             # keep what sync replaced or deleted this long
//!
//! [guard]                     # big-directory guard (docs/02)
//! files = 5000                # hold a directory that gains more than this many files
//! mb = 500                    # … or this many MB
//! window_secs = 60            # … within this long
//!
//! [[folder]]
//! id = "…"                    # FolderId (hex)
//! key = "…"                   # folder key (hex). M2 placeholder until pairing (M4)
//! path = "/Users/me/code"
//! git = "sync"                # "sync" | "ignore": whether .git directories sync
//!
//! [[peer]]
//! name = "desktop"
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
    pub key: String,
    pub path: PathBuf,
    /// Whether `.git` directories sync (docs/07): "sync" (default) or "ignore".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

    pub fn folder_key(&self) -> Result<[u8; 32], ConfigError> {
        crate::ids::parse_hex::<32>(&self.key).map_err(|_| ConfigError::Invalid(format!("folder key for {}", self.id)))
    }

    /// Does `.git` sync in this folder?
    pub fn git_sync(&self) -> Result<bool, ConfigError> {
        match self.git.as_deref() {
            None | Some("sync") => Ok(true),
            Some("ignore") => Ok(false),
            Some(other) => Err(ConfigError::Invalid(format!("git = {other:?} for {} (use \"sync\" or \"ignore\")", self.id))),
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
        self.folders.iter().find(|f| f.path == path)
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

/// The device's secret key, created on first use (`device.key`, mode 0600).
/// M4 moves it into the OS keychain where available.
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
            key = "0000000000000000000000000000000000000000000000000000000000000001"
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
        assert_eq!(c.folders[0].folder_id().unwrap().0[0], 0x00);
        assert_eq!(c.folders[0].folder_key().unwrap()[31], 1);
        assert_eq!(c.peers[0].device_id().unwrap().0[31], 2);
        let back: Config = toml::from_str(&toml::to_string_pretty(&c).unwrap()).unwrap();
        assert_eq!(back.peers[0].addrs, vec!["10.0.0.1:7464"]);
    }
}
