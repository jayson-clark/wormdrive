//! `worm device list` and `worm device remove` (docs/06, "Revocation and key
//! rotation").
//!
//! Removing a device signs a [`Removal`](wormdrive_core::Removal) into each folder's
//! membership list, signs new entries for the members only it had vouched for, and,
//! if it held keys, makes a new folder key (the next epoch) and wraps it to every
//! remaining trusted member, this device included. Everything goes into the folder's
//! index; the running daemon picks it up within a couple of seconds and passes it
//! on (blind peers carry it to devices that are offline).

use std::path::Path;

use anyhow::{Result, bail};
use wormdrive_core::config::{self, Config, FolderConfig};
use wormdrive_core::wire::Role;
use wormdrive_core::{DeviceId, MemberEntry, now_ns};
use wormdrive_crypto::{FolderKey, FolderKeys, grant_key, sign_member, sign_removal};

use crate::fmt::tilde;
use crate::pair::{device_key, membership, put_roster};

fn open_index(f: &FolderConfig) -> Result<wormdrive_index::Index> {
    let p = config::folder_dir(&f.folder_id()?)?.join("index.db");
    Ok(wormdrive_index::Index::open(&p)?)
}

fn role_name(r: Role) -> &'static str {
    match r {
        Role::Trusted => "trusted",
        Role::Blind => "blind",
    }
}

/// `worm device list`: each folder's members and removed devices.
pub fn list() -> Result<()> {
    let cfg = Config::load(&config::config_path()?)?;
    let me = device_key()?.id();
    for f in &cfg.folders {
        let Ok(m) = membership(f) else { continue };
        let label = if f.blind { format!("blind peer for {}", &f.id[..8]) } else { tilde(&f.path) };
        println!("{}  {label}", &f.id[..8]);
        for e in m.entries() {
            let this = if e.device == me { "  (this device)" } else { "" };
            println!("  {:<16} {:<8} {}{this}", e.name, role_name(e.role), e.device.fmt_short());
        }
        for d in m.removed_devices() {
            let name = m.all().find(|e| e.device == *d).map(|e| e.name.clone()).unwrap_or_else(|| d.fmt_short());
            println!("  {name:<16} removed  {}", d.fmt_short());
        }
    }
    if cfg.folders.is_empty() {
        println!("No folders.");
    }
    Ok(())
}

/// `worm device remove <name or id>`: take a device out of every folder it's in
/// (or just `only`), and rotate the keys it held.
pub fn remove(who: &str, only: Option<&Path>) -> Result<()> {
    let cfg_path = config::config_path()?;
    let mut cfg = Config::load(&cfg_path)?;
    let me = device_key()?;
    let only = only.map(crate::canonical_dir).transpose()?;
    let mut done = 0;
    let mut removed_ids: Vec<DeviceId> = Vec::new();
    for f in cfg.folders.iter().filter(|f| !f.blind) {
        if only.as_ref().is_some_and(|o| *o != f.path) {
            continue;
        }
        let m = membership(f)?;
        let Some(target) = m
            .entries()
            .find(|e| e.name == who || (who.len() >= 8 && e.device.to_hex().starts_with(&who.to_lowercase())))
            .cloned()
        else {
            continue;
        };
        if target.device == me.id() {
            bail!("that's this device. Remove it from another one of your devices");
        }
        if !m.is_trusted(&me.id()) {
            bail!("this device isn't a trusted member of {}", tilde(&f.path));
        }
        let id = f.folder_id()?;
        let idx = open_index(f)?;
        // Its log up to what we hold stays valid; anything later is refused.
        let heads = idx.log_heads()?;
        let keep: Vec<_> = idx
            .devices()?
            .into_iter()
            .filter(|(_, d, _)| *d == target.device)
            .filter_map(|(s, _, _)| heads.get(&s).map(|seq| (s, *seq)))
            .collect();
        drop(idx);
        let at = now_ns();
        let removal = sign_removal(&me, id, target.device, keep, at);
        // Members that only it vouched for (or everyone, if it was the root) get a
        // new entry from us.
        let mut after = m.clone();
        after.add_removals([removal.clone()]);
        let mut entries: Vec<MemberEntry> = Vec::new();
        if !after.is_trusted(&me.id()) {
            let mine = m.get(&me.id()).expect("trusted");
            entries.push(sign_member(&me, id, &me.identity(), &mine.name, Role::Trusted, at));
        }
        for e in m.entries().filter(|e| e.device != target.device && e.device != me.id()) {
            if after.get(&e.device).is_none() {
                entries.push(sign_member(&me, id, &e.identity(), &e.name, e.role, at));
            }
        }
        after.add(entries.clone());
        // A new key, if it held one.
        let mut granted = Vec::new();
        let mut epoch = None;
        let mut grants = Vec::new();
        if target.role == Role::Trusted {
            let keys = FolderKeys::new(id, &config::load_folder_keys(&id)?)?;
            let e = keys.current_epoch() + 1;
            let k = *FolderKey::generate().bytes();
            for m in after.entries().filter(|m| m.role == Role::Trusted) {
                grants.push(grant_key(&me, id, e, &k, &m.identity(), at)?);
                granted.push(m.name.clone());
            }
            config::save_folder_keys(&id, &keys.with_key(e, k).export())?;
            epoch = Some(e);
        }
        put_roster(&id, &entries, std::slice::from_ref(&removal))?;
        if !grants.is_empty() {
            let mut idx = open_index(f)?;
            idx.write(|w| grants.iter().try_for_each(|g| w.grant_put(g)))?;
        }
        println!("Removed {} from {}.", target.name, tilde(&f.path));
        if !entries.is_empty() {
            let names: Vec<_> = entries.iter().map(|e| e.name.clone()).collect();
            println!("  re-signed: {} (it had added them)", names.join(", "));
        }
        if let Some(e) = epoch {
            println!("  new folder key (epoch {e}) for: {}", granted.join(", "));
        }
        removed_ids.push(target.device);
        done += 1;
    }
    if done == 0 {
        bail!(
            "no device named {who} in {}; see `worm device list`",
            if only.is_some() { "that folder" } else { "any folder" }
        );
    }
    // Drop it from the address book if it's in no folder of ours any more.
    let still: Vec<DeviceId> = cfg
        .folders
        .iter()
        .filter_map(|f| membership(f).ok())
        .flat_map(|m| m.entries().map(|e| e.device).collect::<Vec<_>>())
        .collect();
    cfg.peers.retain(|p| p.device_id().map(|d| !removed_ids.contains(&d) || still.contains(&d)).unwrap_or(true));
    cfg.save(&cfg_path)?;
    println!(
        "\nA running wormdrived passes this on within a few seconds; devices that are offline get it from the \
         others (or a blind peer) when they're back."
    );
    println!(
        "The removed device keeps whatever it already had, and can still read old data it gets hold of: the new \
         key protects only what changes from now on."
    );
    if config::data_dir()?.join("recovery-kit-made").exists() {
        println!("Your recovery kit doesn't have the new key: make a new one with `worm recovery-kit`.");
    }
    Ok(())
}
