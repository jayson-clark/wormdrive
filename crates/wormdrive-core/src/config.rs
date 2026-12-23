//! Device configuration and where state lives (docs/internals/architecture.md, "Where
//! state lives").
//!
//! ```toml
//! [device]
//! name = "laptop"
//! port = 7464                 # UDP listen port
//! trash_days = 30             # keep what sync replaced or deleted this long
//!
//! [network]                   # docs/internals/networking.md, "Tailnet-only mode"
//! mode = "default"            # "default" | "tailnet-only" | "lan-only"
//! relays = ["https://relay.example.com"]   # self-hosted iroh relays (default: iroh's public ones)
//!
//! [guard]                     # big-directory guard (docs/guide/ignoring-files.md)
//! files = 5000                # hold a directory that gains more than this many files
//! mb = 500                    # … or this many MB
//! window_secs = 60            # … within this long
//!
//! [[folder]]
//! id = "…"                    # FolderId (hex)
//! root = "…"                  # the device that created it, and its keys' fingerprint (membership root)
//! path = "/Users/me/code"
//! git = "sync"                # "sync" | "ignore": whether .git directories sync
//!
//! [[folder]]                  # on a blind peer (docs/internals/networking.md, "Blind peers"): no path, no keys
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
use toml_edit::DocumentMut;

use crate::{DeviceId, FolderId, RootId};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

/// How the device reaches its peers (docs/internals/networking.md, "Tailnet-only mode").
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
#[serde(deny_unknown_fields)]
pub struct NetworkSettings {
    /// "default" | "tailnet-only" | "lan-only". Unset: "default".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// Self-hosted iroh relay URLs, used instead of iroh's public relays.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relays: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
pub struct DeviceConfig {
    #[serde(default = "default_name")]
    pub name: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_true")]
    pub mdns: bool,
    #[serde(default = "default_trash_days")]
    pub trash_days: u64,
    /// Look for a new release once a day (only in network mode "default").
    #[serde(default = "default_true")]
    pub update_check: bool,
    /// Only be a blind peer: refuse to run while this device holds any folder's keys.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub blind_only: bool,
}

impl Default for DeviceConfig {
    fn default() -> Self {
        DeviceConfig {
            name: default_name(),
            port: default_port(),
            mdns: true,
            trash_days: default_trash_days(),
            update_check: true,
            blind_only: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FolderConfig {
    pub id: String,
    /// The device that created the folder, with its post-quantum keys' fingerprint:
    /// its membership list starts there (docs/internals/security.md, "Membership").
    pub root: String,
    /// Required, except for blind folders.
    #[serde(default, skip_serializing_if = "is_empty")]
    pub path: PathBuf,
    /// Whether `.git` directories sync (docs/internals/git.md): "sync" (default) or "ignore".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git: Option<String>,
    /// This device is a blind peer for the folder: it stores and forwards sealed
    /// records and chunks, without keys or a working tree. `path` is unused.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub blind: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ignore: Option<IgnoreSettings>,
}

/// `[folder.ignore]`: what this device doesn't sync (docs/guide/ignoring-files.md).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IgnoreSettings {
    /// In gitignore syntax, above `.gitignore` and below `.wormignore`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<String>,
    /// Sync `.env` and the like although git ignores them.
    #[serde(default = "default_true", skip_serializing_if = "Clone::clone")]
    pub rescue: bool,
    #[serde(default = "default_true", skip_serializing_if = "Clone::clone")]
    pub use_gitignore: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerEntry {
    pub name: String,
    pub id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addrs: Vec<String>,
}

fn is_empty(p: &Path) -> bool {
    p.as_os_str().is_empty()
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

    pub fn root_id(&self) -> Result<RootId, ConfigError> {
        self.root.parse().map_err(|_| ConfigError::Invalid(format!("root {:?} of folder {}", self.root, self.id)))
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

/// Make the `[[key]]` tables of `doc` say `items`, keeping those that already do.
fn put_tables<T: Serialize>(doc: &mut DocumentMut, key: &str, items: &[T]) -> Result<(), String> {
    let old = match doc.get(key) {
        None => Vec::new(),
        Some(i) if i.as_array().is_some_and(|a| a.is_empty()) => Vec::new(),
        Some(i) => {
            let tables = i.clone().into_array_of_tables();
            tables.map_err(|_| format!("`{key}` isn't a list of tables"))?.into_iter().collect()
        }
    };
    let values = |t: &toml_edit::Table| -> Vec<(String, String)> {
        let mut v: Vec<_> = t.iter().map(|(k, v)| (k.to_string(), normal(v))).collect();
        v.sort();
        v
    };
    let mut out = toml_edit::ArrayOfTables::new();
    for item in items {
        let new = toml_edit::ser::to_document(item).map_err(|e| e.to_string())?.as_table().clone();
        let mut t = old.iter().find(|o| values(o) == values(&new)).cloned().unwrap_or(new);
        t.set_position(None);
        for (_, v) in t.iter_mut() {
            if let Some(v) = v.as_table_mut() {
                v.set_position(None);
            }
        }
        out.push(t);
    }
    if out.is_empty() {
        doc.remove(key);
    } else {
        doc.insert(key, toml_edit::Item::ArrayOfTables(out));
    }
    Ok(())
}

/// A value without comments and spacing around it.
fn normal(v: &toml_edit::Item) -> String {
    let mut v = v.clone().into_value().unwrap_or_else(|_| "".into());
    v.decor_mut().clear();
    if let Some(a) = v.as_array_mut() {
        a.fmt();
    }
    v.to_string()
}

impl Config {
    /// Load `path`, or the defaults if it doesn't exist.
    pub fn load(path: &Path) -> Result<Config, ConfigError> {
        match std::fs::read_to_string(path) {
            Ok(s) => {
                let c: Config =
                    toml::from_str(&s).map_err(|e| ConfigError::Parse { path: path.into(), err: e.to_string() })?;
                for f in &c.folders {
                    let wrong = |err: String| ConfigError::Parse { path: path.into(), err };
                    f.folder_id().map_err(|e| wrong(e.to_string()))?;
                    if !f.blind && is_empty(&f.path) {
                        return Err(wrong(format!("folder {} has no path", f.id)));
                    }
                }
                Ok(c)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(err) => Err(ConfigError::Io { path: path.into(), err }),
        }
    }

    /// Load `path`, change it with `f`, and save it if that went well. Others who do the same
    /// wait: whatever they changed before is there, and stays. So `f` must not ask anyone.
    pub fn update<T, E: From<ConfigError>>(path: &Path, f: impl FnOnce(&mut Config) -> Result<T, E>) -> Result<T, E> {
        // The directory is what's locked: the file itself is replaced.
        let dir = path.parent().filter(|d| !is_empty(d)).unwrap_or(Path::new("."));
        let io = |err| ConfigError::Io { path: dir.into(), err };
        std::fs::create_dir_all(dir).map_err(io)?;
        let lock = std::fs::File::open(dir).map_err(io)?;
        match lock.lock() {
            Err(e) if e.kind() != std::io::ErrorKind::Unsupported => return Err(io(e).into()),
            _ => {}
        }
        let mut cfg = Config::load(path)?;
        let out = f(&mut cfg)?;
        cfg.save(path)?;
        Ok(out)
    }

    /// Write the folders and peers, leaving the rest of the file (settings, comments) and
    /// the entries that didn't change as they are. (To change one that others may be changing
    /// too: [`Config::update`].)
    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        let parse = |err: String| ConfigError::Parse { path: path.into(), err };
        let old = match std::fs::read_to_string(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            r => r.map_err(|err| ConfigError::Io { path: path.into(), err })?,
        };
        let mut doc: DocumentMut = old.parse().map_err(|e: toml_edit::TomlError| parse(e.to_string()))?;
        put_tables(&mut doc, "folder", &self.folders).map_err(parse)?;
        put_tables(&mut doc, "peer", &self.peers).map_err(parse)?;
        let new = doc.to_string();
        if new == old {
            return Ok(());
        }
        // A link (into someone's dotfiles) stays one.
        let path = &link_target(path);
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d).map_err(|err| ConfigError::Io { path: d.into(), err })?;
        }
        let tmp = path.with_extension(format!("toml.{}.tmp", std::process::id()));
        let written = std::fs::write(&tmp, new).and_then(|()| match std::fs::metadata(path) {
            Ok(m) => std::fs::set_permissions(&tmp, m.permissions()),
            Err(_) => Ok(()),
        });
        written.and_then(|()| std::fs::rename(&tmp, path)).map_err(|err| {
            let _ = std::fs::remove_file(&tmp);
            ConfigError::Io { path: path.into(), err }
        })
    }

    pub fn folder_for(&self, path: &Path) -> Option<&FolderConfig> {
        self.folders.iter().find(|f| !f.blind && f.path == path)
    }

    /// The folder that `path` is in: the innermost one.
    pub fn folder_around(&self, path: &Path) -> Option<&FolderConfig> {
        let around = self.folders.iter().filter(|f| !f.blind && path.starts_with(&f.path));
        around.max_by_key(|f| f.path.components().count())
    }

    pub fn net_mode(&self) -> Result<NetMode, ConfigError> {
        match self.network.mode.as_deref() {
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

/// What's at the end of a chain of links, whether it exists or not.
fn link_target(path: &Path) -> PathBuf {
    let mut p = path.to_path_buf();
    // (As many as the system follows.)
    for _ in 0..32 {
        let Ok(to) = std::fs::read_link(&p) else { break };
        p = p.parent().unwrap_or(Path::new("")).join(to);
    }
    p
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

/// Where wormdrive keeps its own files, as far as they exist: keys, indexes, the config. They
/// never sync: they'd give this device's identity to others.
pub fn own_dirs() -> Vec<PathBuf> {
    [data_dir(), config_dir()].into_iter().flatten().filter_map(|d| std::fs::canonicalize(d).ok()).collect()
}

/// Make a directory in the data dir. Only this user can look into the data dir: the indexes
/// have the names of all files.
pub fn private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    if let Ok(data) = data_dir()
        && dir.starts_with(&data)
        && std::fs::metadata(&data)?.permissions().mode() & 0o077 != 0
    {
        // (Some disks have no permissions.)
        let _ = std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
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

/// The folders that have state on this device (an index, trash, sealed data), in the config
/// or not.
pub fn folders_with_state() -> Result<Vec<String>, ConfigError> {
    let dir = data_dir()?.join("folders");
    match std::fs::read_dir(&dir) {
        // (`path-…` is what `worm scan` keeps.)
        Ok(d) => Ok(d.flatten().filter_map(|e| e.file_name().into_string().ok()).filter(|n| n.len() == 32).collect()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(err) => Err(ConfigError::Io { path: dir, err }),
    }
}

/// Per-folder state: `folders/<FolderId>/` (index.db, trash/).
pub fn folder_dir(id: &FolderId) -> Result<PathBuf, ConfigError> {
    Ok(data_dir()?.join("folders").join(id.to_hex()))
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

    /// Lists written inline (`peer = []`) can be saved over.
    #[test]
    fn inline_lists() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("config.toml");
        std::fs::write(
            &p,
            "peer = []\nfolder = [{ id = \"00000000000000000000000000000000\", root = \"r\", path = \"/a\" }]\n",
        )
        .unwrap();
        let mut c = Config::load(&p).unwrap();
        c.save(&p).unwrap();
        assert_eq!(Config::load(&p).unwrap().folders.len(), 1);
        c.folders.clear();
        c.save(&p).unwrap();
        assert!(Config::load(&p).unwrap().folders.is_empty());
    }

    #[test]
    fn roundtrip() {
        let c: Config = toml::from_str(
            r#"
            [device]
            name = "mac"
            [[folder]]
            id = "00112233445566778899aabbccddeeff"
            root = "0000000000000000000000000000000000000000000000000000000000000003:0000000000000000000000000000000000000000000000000000000000000004"
            path = "/tmp/x"
            [[peer]]
            name = "apt"
            id = "0000000000000000000000000000000000000000000000000000000000000002"
            addrs = ["10.0.0.1:7464"]
            "#,
        )
        .unwrap();
        assert_eq!(c.device.port, 7464);
        assert_eq!(c.net_mode().unwrap(), NetMode::Default);
        assert_eq!(c.folders[0].folder_id().unwrap().0[0], 0x00);
        let root = c.folders[0].root_id().unwrap();
        assert_eq!((root.device.0[31], root.keys[31]), (3, 4));
        assert_eq!(root.to_string().parse(), Ok(root));
        assert_eq!(c.peers[0].device_id().unwrap().0[31], 2);
        let back: Config = toml::from_str(&toml::to_string_pretty(&c).unwrap()).unwrap();
        assert_eq!(back.peers[0].addrs, vec!["10.0.0.1:7464"]);
        assert!(!back.folders[0].blind);
    }

    /// A typo is an error, and what the user wrote survives a save.
    #[test]
    fn the_users_part_is_theirs() {
        assert!(toml::from_str::<Config>("[network]\nmod = \"tailnet-only\"\n").is_err());
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("config.toml");
        let mine = "# mine\n[device]\nname = \"mac\" # ours\n\n[[peer]]\n# the NAS\nname = \"nas\"\nid = \"02\"\naddrs = [ \"10.0.0.1:1\" ]\n";
        std::fs::write(&p, mine).unwrap();
        let mut c = Config::load(&p).unwrap();
        c.save(&p).unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), mine);
        c.peers.push(PeerEntry { name: "b".into(), id: "03".into(), addrs: Vec::new() });
        c.save(&p).unwrap();
        let now = std::fs::read_to_string(&p).unwrap();
        assert!(now.starts_with(mine), "{now}");
        assert_eq!(Config::load(&p).unwrap().peers, c.peers);
        c.peers.remove(0);
        c.save(&p).unwrap();
        assert_eq!(Config::load(&p).unwrap().peers, c.peers);
    }

    /// Everything that shows an id relies on it being one.
    #[test]
    fn ids_are_checked() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("config.toml");
        std::fs::write(&p, "[[folder]]\nid = \"0é\"\nroot = \"r\"\npath = \"/a\"\n").unwrap();
        assert!(matches!(Config::load(&p), Err(ConfigError::Parse { .. })));
    }

    /// A folder's own rules stay with that folder, however the list changes.
    #[test]
    fn ignore_settings_survive_a_save() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("config.toml");
        let mine = "[[folder]]\nid = \"01010101010101010101010101010101\"\nroot = \"r\"\npath = \"/a\"\n\n[folder.ignore]\n# discs\nrules = [\"*.iso\"]\n\n\
                    [[folder]]\nid = \"02020202020202020202020202020202\"\nroot = \"r\"\npath = \"/b\"\n";
        std::fs::write(&p, mine).unwrap();
        let mut c = Config::load(&p).unwrap();
        let rules = IgnoreSettings { rules: vec!["*.iso".into()], rescue: true, use_gitignore: true };
        assert_eq!(c.folders[0].ignore, Some(rules));
        c.save(&p).unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), mine);
        c.folders.swap(0, 1);
        c.folders.push(FolderConfig { id: "03".repeat(16), path: "/a/c".into(), ignore: None, ..c.folders[0].clone() });
        c.save(&p).unwrap();
        let back = Config::load(&p).unwrap();
        assert_eq!(format!("{:?}", back.folders), format!("{:?}", c.folders));
        assert!(std::fs::read_to_string(&p).unwrap().contains("# discs"));
        assert_eq!(back.folder_around(Path::new("/a/c/d")).unwrap().id, "03".repeat(16));
        assert_eq!(back.folder_around(Path::new("/a/x")).unwrap().id, "01".repeat(16));
    }

    #[test]
    fn network_modes() {
        let c: Config = toml::from_str("[network]\nmode = \"lan-only\"\n").unwrap();
        assert_eq!(c.net_mode().unwrap(), NetMode::LanOnly);
        let c: Config = toml::from_str("[network]\nmode = \"tailnet-only\"\n").unwrap();
        assert_eq!(c.net_mode().unwrap(), NetMode::TailnetOnly);
        let c: Config = toml::from_str("[network]\nmode = \"cloud\"\n").unwrap();
        assert!(c.net_mode().is_err());
    }
}
