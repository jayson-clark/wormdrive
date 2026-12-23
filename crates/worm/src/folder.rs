//! `worm folder` and `worm peer`.

use super::*;

pub(super) fn check_git_mode(git: Option<&str>) -> Result<()> {
    match git {
        None | Some("sync") | Some("ignore") => Ok(()),
        Some(other) => bail!("--git {other}: use `sync` or `ignore`"),
    }
}

pub(super) fn cmd_folder(c: FolderCmd) -> Result<()> {
    let path = config::config_path()?;
    match c {
        FolderCmd::Create { dir, git } => {
            check_git_mode(git.as_deref())?;
            return pair::create_folder(&dir, git);
        }
        FolderCmd::List => {
            let cfg = Config::load(&path)?;
            for f in &cfg.folders {
                if f.blind {
                    println!("{}  blind peer (sealed data in {})", &f.id[..8], tilde(&f.path));
                    continue;
                }
                let git = if f.git_sync().unwrap_or(true) { "" } else { "  (.git not synced)" };
                println!("{}  {}{git}", &f.id[..8], tilde(&f.path));
            }
            if cfg.folders.is_empty() {
                println!("No folders. Add one with `worm folder create <dir>`.");
            }
        }
        FolderCmd::Remove { dir, purge } => {
            // By directory (which may be gone) or id (a blind folder has no directory,
            // and `--purge` may come after the folder was removed).
            let root = canonical_dir(&dir).or_else(|_| std::path::absolute(&dir))?;
            let prefix = dir.to_string_lossy().to_lowercase();
            let by_id = |id: &str| prefix.len() >= 8 && id.starts_with(&prefix);
            let removed = Config::update(&path, |cfg| {
                let i = cfg.folders.iter().position(|f| (!f.blind && f.path == root) || by_id(&f.id));
                anyhow::Ok(i.map(|i| cfg.folders.remove(i)))
            })?;
            let id = match removed {
                Some(f) => {
                    let what = if f.blind { format!("storing folder {}", &f.id[..8]) } else { tilde(&f.path) };
                    println!("Stopped {}{what}.", if f.blind { "" } else { "syncing " });
                    service::config_changed();
                    f.id
                }
                None if purge => {
                    // One that was removed before. Blind folders have no keys, and what a
                    // failed purge left may have only them.
                    let mut known = keystore::folders_with_keys()?;
                    known.extend(config::folders_with_state()?);
                    let id = known.into_iter().find(|id| by_id(id));
                    id.with_context(|| format!("no folder {} (once it's removed, by its id)", dir.display()))?
                }
                None => bail!("{} is not a folder", tilde(&root)),
            };
            let short = id[..8].to_string();
            let id: wormdrive_core::FolderId = id.parse().map_err(|_| anyhow::anyhow!("bad folder id {id}"))?;
            let state = config::folder_dir(&id)?;
            if purge {
                delete_state(&state).with_context(|| {
                    format!("deleting {}. To try again: `worm folder remove --purge {short}`", tilde(&state))
                })?;
                keystore::remove_folder_keys(&id)?;
                println!("Deleted its keys, index and trash. Your own files are untouched.");
            } else {
                println!(
                    "Your files are untouched. Its keys, index and trash stay in {}: `worm folder remove --purge {short}` \
                     deletes them.",
                    tilde(&state)
                );
            }
        }
    }
    Ok(())
}

/// Delete a folder's state. The daemon may still be letting go of it, and writing there.
fn delete_state(dir: &Path) -> std::io::Result<()> {
    let mut tries = 0;
    loop {
        match std::fs::remove_dir_all(dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty && tries < 50 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            r => return r,
        }
    }
}

pub(super) fn cmd_peer(c: PeerCmd) -> Result<()> {
    let path = config::config_path()?;
    match c {
        PeerCmd::Add { name, id, addrs } => {
            let id: DeviceId = id.parse().map_err(|_| anyhow::anyhow!("not a device id: {id}"))?;
            if id == device_id()? {
                bail!("that's this device");
            }
            Config::update(&path, |cfg| {
                cfg.peers.retain(|p| p.name != name && p.id != id.to_hex());
                cfg.peers.push(PeerEntry { name: name.clone(), id: id.to_hex(), addrs });
                anyhow::Ok(())
            })?;
            println!("Saved addresses for {name}. (It syncs only once paired: `worm pair` / `worm join`.)");
            service::config_changed();
        }
        PeerCmd::List => {
            let cfg = Config::load(&path)?;
            for p in &cfg.peers {
                println!("{:<16} {}  {}", p.name, p.id, p.addrs.join(", "));
            }
            if cfg.peers.is_empty() {
                println!("No known devices. Pair one with `worm pair` / `worm join`.");
            }
        }
        PeerCmd::Remove { name } => {
            Config::update(&path, |cfg| {
                let before = cfg.peers.len();
                cfg.peers.retain(|p| p.name != name);
                if cfg.peers.len() == before {
                    bail!("no peer named {name}");
                }
                Ok(())
            })?;
            println!("Removed peer {name}.");
            service::config_changed();
        }
    }
    Ok(())
}
