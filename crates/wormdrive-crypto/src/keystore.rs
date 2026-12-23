//! The device's secrets on disk (docs/internals/security.md, "Keys"): `device.key` and `keys/<FolderId>` in
//! the data dir, mode 0600. The OS keychain is their planned home.

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use wormdrive_core::config::{ConfigError, data_dir};
use wormdrive_core::{DeviceId, FolderId, ids};
use zeroize::Zeroizing;

use crate::{FolderKey, random};

type Result<T> = std::result::Result<T, ConfigError>;

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> ConfigError {
    let path = path.to_path_buf();
    move |err| ConfigError::Io { path, err }
}

fn invalid(path: &Path) -> ConfigError {
    ConfigError::Invalid(format!("key file {}", path.display()))
}

/// A folder's keys, per epoch: one `<epoch> <hex key>` line each. Kept out of
/// `config.toml` so the config can be shared or shown.
fn folder_keys_path(id: &FolderId) -> Result<PathBuf> {
    Ok(data_dir()?.join("keys").join(id.to_hex()))
}

/// The folders whose keys are stored on this device.
pub fn folders_with_keys() -> Result<Vec<String>> {
    let dir = data_dir()?.join("keys");
    match std::fs::read_dir(&dir) {
        Ok(d) => Ok(d.flatten().filter_map(|e| e.file_name().into_string().ok()).filter(|n| n.len() == 32).collect()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(io(&dir)(e)),
    }
}

/// Read a folder's keys: `(epoch, key)`, oldest epoch first. After each key come the
/// devices that made or handed it on (`+id`) and those it shuts out (`-id`).
pub fn load_folder_keys(id: &FolderId) -> Result<Vec<(u32, FolderKey)>> {
    let path = folder_keys_path(id)?;
    let s = Zeroizing::new(std::fs::read_to_string(&path).map_err(io(&path))?);
    let mut out = Vec::new();
    for line in s.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let bad = || invalid(&path);
        let mut words = line.split_whitespace();
        let e: u32 = words.next().and_then(|e| e.parse().ok()).ok_or_else(bad)?;
        let k = words.next().and_then(|k| ids::parse_hex::<32>(k).ok()).ok_or_else(bad)?;
        let mut k = FolderKey::from_bytes(k);
        for w in words {
            let (which, id) = w.split_at_checked(1).ok_or_else(bad)?;
            let id = DeviceId(ids::parse_hex::<32>(id).map_err(|_| bad())?);
            match which {
                "+" => k.made.by.insert(id),
                "-" => k.made.without.insert(id),
                _ => return Err(bad()),
            };
        }
        out.push((e, k));
    }
    out.sort_by_key(|(e, _)| *e);
    if out.is_empty() { Err(invalid(&path)) } else { Ok(out) }
}

/// Write a folder's keys, replacing the file.
pub fn save_folder_keys(id: &FolderId, keys: &[(u32, FolderKey)]) -> Result<()> {
    let mut body = Zeroizing::new(String::from(
        "# wormdrive folder keys: <epoch> <key>. Secret: anyone with these can read the folder.\n",
    ));
    // No growing: that would leave copies behind.
    body.reserve(keys.iter().map(|(_, k)| 80 + 66 * (k.made.by.len() + k.made.without.len())).sum());
    for (e, k) in keys {
        body.push_str(&format!("{e} {}", *Zeroizing::new(ids::hex(k.bytes()))));
        let by = k.made.by.iter().map(|d| format!(" +{}", d.to_hex()));
        body.extend(by.chain(k.made.without.iter().map(|d| format!(" -{}", d.to_hex()))));
        body.push('\n');
    }
    write_private(&folder_keys_path(id)?, body.as_bytes())
}

/// Delete a folder's keys.
pub fn remove_folder_keys(id: &FolderId) -> Result<()> {
    let path = folder_keys_path(id)?;
    match std::fs::remove_file(&path) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(io(&path)(e)),
        _ => Ok(()),
    }
}

/// `data` in a new file next to `path`, mode 0600 and synced.
fn temp(path: &Path, data: &[u8]) -> Result<PathBuf> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d).map_err(io(d))?;
    }
    let mut r = [0u8; 8];
    random(&mut r);
    let tmp = path.with_extension(format!("{}.tmp", ids::hex(&r)));
    let mut f: File = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp).map_err(io(&tmp))?;
    f.write_all(data).and_then(|_| f.sync_all()).map_err(io(&tmp))?;
    Ok(tmp)
}

/// Write `data` to `path`, mode 0600, all or nothing.
pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = temp(path, data)?;
    std::fs::rename(&tmp, path).map_err(io(path))
}

/// The device's secret key, created on first use.
pub fn device_secret() -> Result<Zeroizing<[u8; 32]>> {
    let path = data_dir()?.join("device.key");
    if !path.exists() {
        let mut k = Zeroizing::new([0u8; 32]);
        random(&mut *k);
        let tmp = temp(&path, Zeroizing::new(ids::hex(&*k)).as_bytes())?;
        // A link never replaces a key another process made meanwhile.
        let linked = std::fs::hard_link(&tmp, &path);
        let _ = std::fs::remove_file(&tmp);
        match linked {
            Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(io(&path)(e)),
            _ => {}
        }
    }
    let hex = Zeroizing::new(std::fs::read_to_string(&path).map_err(io(&path))?);
    ids::parse_hex::<32>(hex.trim()).map(Zeroizing::new).map_err(|_| invalid(&path))
}
