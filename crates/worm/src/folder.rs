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
    let mut cfg = Config::load(&path)?;
    match c {
        FolderCmd::Create { dir, git } => {
            check_git_mode(git.as_deref())?;
            return pair::create_folder(&dir, git);
        }
        FolderCmd::List => {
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
            let found = cfg.folders.iter().position(|f| (!f.blind && f.path == root) || by_id(&f.id));
            let id = match found {
                Some(i) => {
                    let f = cfg.folders.remove(i);
                    cfg.save(&path)?;
                    let what = if f.blind { format!("storing folder {}", &f.id[..8]) } else { tilde(&f.path) };
                    println!("Stopped {}{what}.", if f.blind { "" } else { "syncing " });
                    service::config_changed();
                    f.id
                }
                None if purge => {
                    let known = keystore::folders_with_keys()?;
                    known.into_iter().find(|id| by_id(id)).with_context(|| format!("no folder {}", dir.display()))?
                }
                None => bail!("{} is not a folder", tilde(&root)),
            };
            let id: wormdrive_core::FolderId = id.parse().map_err(|_| anyhow::anyhow!("bad folder id {id}"))?;
            let state = config::folder_dir(&id)?;
            if purge {
                // The daemon may still be letting go of it.
                keystore::remove_folder_keys(&id)?;
                match std::fs::remove_dir_all(&state) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                        return Err(e).with_context(|| format!("deleting {}", tilde(&state)));
                    }
                    _ => println!("Deleted its keys, index and trash. Your own files are untouched."),
                }
            } else {
                println!(
                    "Your files are untouched. Its keys, index and trash stay in {}: `--purge` deletes them.",
                    tilde(&state)
                );
            }
        }
    }
    Ok(())
}

pub(super) fn cmd_peer(c: PeerCmd) -> Result<()> {
    let path = config::config_path()?;
    let mut cfg = Config::load(&path)?;
    match c {
        PeerCmd::Add { name, id, addrs } => {
            let id: DeviceId = id.parse().map_err(|_| anyhow::anyhow!("not a device id: {id}"))?;
            if id == device_id()? {
                bail!("that's this device");
            }
            cfg.peers.retain(|p| p.name != name && p.id != id.to_hex());
            cfg.peers.push(PeerEntry { name: name.clone(), id: id.to_hex(), addrs });
            cfg.save(&path)?;
            println!("Saved addresses for {name}. (It syncs only once paired: `worm pair` / `worm join`.)");
            service::config_changed();
        }
        PeerCmd::List => {
            for p in &cfg.peers {
                println!("{:<16} {}  {}", p.name, p.id, p.addrs.join(", "));
            }
            if cfg.peers.is_empty() {
                println!("No known devices. Pair one with `worm pair` / `worm join`.");
            }
        }
        PeerCmd::Remove { name } => {
            let before = cfg.peers.len();
            cfg.peers.retain(|p| p.name != name);
            if cfg.peers.len() == before {
                bail!("no peer named {name}");
            }
            cfg.save(&path)?;
            println!("Removed peer {name}.");
            service::config_changed();
        }
    }
    Ok(())
}
