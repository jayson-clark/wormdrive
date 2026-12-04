//! `worm device list` and `worm device remove` (docs/internals/security.md, "Revocation and key
//! rotation").
//!
//! Removing a device signs a [`Removal`](wormdrive_core::Removal) into each folder's
//! membership list, signs new entries for the members only it had vouched for, and,
//! if it held keys, makes a new folder key (the next epoch) and wraps it to every
//! remaining trusted member, this device included. Everything goes into the folder's
//! index; the running daemon is told, picks it up and passes it
//! on (blind peers carry it to devices that are offline).

use std::path::Path;

use anyhow::{Result, bail};
use wormdrive_core::config::{self, Config, FolderConfig};
use wormdrive_core::wire::Role;
use wormdrive_core::{DeviceId, MemberEntry, Removal, ShortId, now_ns};
use wormdrive_crypto::{DeviceKey, FolderKey, FolderKeys, Membership, grant_key, keystore, sign_member, sign_removal};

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

/// How far we hold the log of each of a device's replicas.
fn log_kept(idx: &wormdrive_index::Index, device: &DeviceId) -> Result<Vec<(ShortId, u64)>> {
    let heads = idx.log_heads()?;
    let replicas = idx.devices()?.into_iter().filter(|(_, d, _)| d == device);
    Ok(replicas.filter_map(|(s, _, _)| heads.get(&s).map(|seq| (s, *seq))).collect())
}

/// Should a device that only the removed one vouched for stay? If that was stolen, the
/// thief may have added it.
fn keep_device(e: &MemberEntry, by: &str, keep: &[String]) -> Result<bool> {
    use std::io::{IsTerminal, Write};
    if keep.iter().any(|k| k == "all" || *k == e.name || (k.len() >= 8 && e.device.to_hex().starts_with(k))) {
        return Ok(true);
    }
    let what = format!("{} ({}, {})", e.name, role_name(e.role), e.device.fmt_short());
    if !std::io::stdin().is_terminal() {
        bail!("{by} had added {what}: say `--keep {}` if that's yours and should stay", e.name);
    }
    print!("{by} had added {what}. Is it yours, and should it stay? [y/N] ");
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(matches!(line.trim().to_lowercase().as_str(), "y" | "yes"))
}

/// What removing a device changes in one folder.
struct Change<'a> {
    f: &'a FolderConfig,
    target: MemberEntry,
    /// New entries for the members that only it vouched for.
    entries: Vec<MemberEntry>,
    /// It, and those it had added that don't stay.
    removals: Vec<Removal>,
    dropped: Vec<MemberEntry>,
    after: Membership,
}

/// Work out the changes for one folder, asking what it takes. None if `who` isn't in it.
fn plan<'a>(
    f: &'a FolderConfig,
    me: &DeviceKey,
    who: &str,
    keep: &[String],
    decided: &mut Vec<(DeviceId, bool)>,
) -> Result<Option<Change<'a>>> {
    let m = membership(f)?;
    let named =
        |e: &&MemberEntry| e.name == who || (who.len() >= 8 && e.device.to_hex().starts_with(&who.to_lowercase()));
    let Some(target) = m.entries().find(named).cloned() else { return Ok(None) };
    if target.device == me.id() {
        bail!("that's this device. Remove it from another one of your devices");
    }
    if !m.is_trusted(&me.id()) {
        bail!("this device isn't a trusted member of {}", tilde(&f.path));
    }
    let id = f.folder_id()?;
    let idx = open_index(f)?;
    // Its log up to what we hold stays valid; anything later is refused.
    let at = now_ns();
    let mut removals = vec![sign_removal(me, id, target.device, log_kept(&idx, &target.device)?, at)];
    let mut after = m.clone();
    after.add_removals(removals.clone());
    let mut entries = Vec::new();
    if !after.is_trusted(&me.id()) {
        // It was the root: we take its place.
        let mine = m.get(&me.id()).expect("trusted");
        let e = sign_member(me, id, &me.identity(), &mine.name, Role::Trusted, at);
        after.add([e.clone()]);
        entries.push(e);
        // It had itself taken the place of the first root.
        let root = m.root().device;
        if !after.is_trusted(&me.id()) && m.removed(&root).is_some() {
            let r = sign_removal(me, id, root, log_kept(&idx, &root)?, at);
            after.add_removals([r.clone()]);
            removals.push(r);
        }
        if !after.is_trusted(&me.id()) {
            bail!(
                "{} added this device to {}, so removing it would take this one out too. Run this on a device that \
                 it didn't add",
                target.name,
                tilde(&f.path)
            );
        }
    }
    // Those only it vouched for, the ones added first first: they may have added others.
    let mut others: Vec<_> = m.entries().filter(|e| e.device != target.device && e.device != me.id()).collect();
    others.sort_by_key(|e| e.at_ns);
    let mut dropped = Vec::new();
    for e in others {
        if after.get(&e.device).is_some() {
            continue;
        }
        let keep = match decided.iter().find(|(d, _)| *d == e.device) {
            Some((_, k)) => *k,
            None => keep_device(e, &target.name, keep)?,
        };
        decided.push((e.device, keep));
        if keep {
            let e = sign_member(me, id, &e.identity(), &e.name, e.role, at);
            after.add([e.clone()]);
            entries.push(e);
        } else {
            // What it wrote so far stays valid too.
            let r = sign_removal(me, id, e.device, log_kept(&idx, &e.device)?, at);
            after.add_removals([r.clone()]);
            removals.push(r);
            dropped.push(e.clone());
        }
    }
    Ok(Some(Change { f, target, entries, removals, dropped, after }))
}

/// `worm device remove <name or id>`: take a device out of every folder it's in
/// (or just `only`), and rotate the keys it held.
pub fn remove(who: &str, only: Option<&Path>, keep: &[String]) -> Result<()> {
    let cfg_path = config::config_path()?;
    let mut cfg = Config::load(&cfg_path)?;
    let me = device_key()?;
    let only = only.map(crate::canonical_dir).transpose()?;
    let mut removed_ids: Vec<DeviceId> = Vec::new();
    // Every question comes before the first change.
    let mut decided = Vec::new();
    let mut changes = Vec::new();
    for f in cfg.folders.iter().filter(|f| !f.blind && only.as_ref().is_none_or(|o| *o == f.path)) {
        changes.extend(plan(f, &me, who, keep, &mut decided)?);
    }
    let done = changes.len();
    for c in changes {
        let id = c.f.folder_id()?;
        // A new key, if one of them held one.
        let mut granted = Vec::new();
        let mut epoch = None;
        let mut grants = Vec::new();
        if c.target.role == Role::Trusted || c.dropped.iter().any(|d| d.role == Role::Trusted) {
            let keys = FolderKeys::new(id, &keystore::load_folder_keys(&id)?)?;
            let e = keys.current_epoch() + 1;
            let k = FolderKey::generate();
            for m in c.after.entries().filter(|m| m.role == Role::Trusted) {
                grants.push(grant_key(&me, id, e, &k, &m.identity(), now_ns())?);
                granted.push(m.name.clone());
            }
            keystore::save_folder_keys(&id, &keys.with_key(e, k).export())?;
            epoch = Some(e);
        }
        put_roster(&id, &c.entries, &c.removals)?;
        if !grants.is_empty() {
            let mut idx = open_index(c.f)?;
            idx.write(|w| grants.iter().try_for_each(|g| w.grant_put(g)))?;
        }
        println!("Removed {} from {}.", c.target.name, tilde(&c.f.path));
        let names = |es: &[MemberEntry]| {
            es.iter().filter(|e| e.device != me.id()).map(|e| e.name.clone()).collect::<Vec<_>>().join(", ")
        };
        let kept = names(&c.entries);
        if !kept.is_empty() {
            println!("  kept: {kept} (it had added them)");
        }
        if !c.dropped.is_empty() {
            println!("  also removed: {} (it had added them)", names(&c.dropped));
        }
        if let Some(e) = epoch {
            println!("  new folder key (epoch {e}) for: {}", granted.join(", "));
        }
        removed_ids.extend(c.removals.iter().map(|r| r.device));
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
    crate::service::index_changed();
    println!(
        "\nA running wormdrived passes this on now; devices that are offline get it from the \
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

/// `worm device reset`: a new identity, for a device that was removed and is to pair
/// again (a removal can't be undone).
pub fn reset() -> Result<()> {
    let cfg = Config::load(&config::config_path()?)?;
    let data = config::data_dir()?;
    let state = std::fs::read_dir(data.join("folders")).is_ok_and(|mut d| d.next().is_some());
    if !cfg.folders.is_empty() || state || !keystore::folders_with_keys()?.is_empty() {
        bail!(
            "this device still has folders, which belong to its old identity. Remove them first with \
             `worm folder remove --purge <folder>` (your files stay)"
        );
    }
    match std::fs::remove_file(data.join("device.key")) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    println!("This device is now {}. Restart wormdrived (`worm restart`), then pair it.", device_key()?.id().to_hex());
    Ok(())
}
