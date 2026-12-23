//! `worm device list` and `worm device remove` (docs/internals/security.md, "Revocation and key
//! rotation").
//!
//! Removing a device signs a [`Removal`](wormdrive_core::Removal) into each folder's
//! membership list, signs new entries for the members only it had vouched for, and,
//! if it held keys, makes a new folder key (the next epoch) and wraps it to every
//! remaining trusted member, this device included. Everything goes into the folder's
//! index; the running daemon is told, picks it up and passes it
//! on (blind peers carry it to devices that are offline).

use std::io::IsTerminal;
use std::path::Path;

use anyhow::{Result, bail};
use wormdrive_core::config::{self, Config, FolderConfig};
use wormdrive_core::wire::Role;
use wormdrive_core::{DeviceId, MemberEntry, Removal, ShortId, now_ns};
use wormdrive_crypto::{DeviceKey, FolderKeys, Membership, keystore, new_key, sign_member, sign_removal};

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

/// How far we hold the log of each of a device's replicas, without gaps. (Not the last
/// entry: the device picks its number, and could have left room for later ones.)
fn log_kept(idx: &wormdrive_index::Index, device: &DeviceId) -> Result<Vec<(ShortId, u64)>> {
    let held = idx.frontier()?;
    let replicas = idx.devices()?.into_iter().filter(|(_, d, _)| d == device);
    Ok(replicas.filter_map(|(s, _, _)| held.get(&s).map(|seq| (s, *seq))).collect())
}

/// The member called `who` (a name, or the start of an id).
fn find_member<'a>(m: &'a Membership, who: &str) -> Result<Option<&'a MemberEntry>> {
    let named =
        |e: &&MemberEntry| e.name == who || (who.len() >= 8 && e.device.to_hex().starts_with(&who.to_lowercase()));
    let found: Vec<_> = m.entries().filter(named).collect();
    just_one(who, &found)?;
    Ok(found.first().copied())
}

/// Refuse a name that several devices have: anyone can give theirs the name of another.
fn just_one(who: &str, found: &[&MemberEntry]) -> Result<()> {
    if found.len() > 1 {
        let ids: Vec<String> = found.iter().map(|e| format!("  {}  {}", e.device.to_hex(), e.name)).collect();
        bail!(
            "several devices are called {who}. Say which one with its id (the first 8 digits do):\n{}",
            ids.join("\n")
        );
    }
    Ok(())
}

/// The same for the devices that a name means in several folders.
fn same_device(who: &str, changes: &[Change]) -> Result<()> {
    let mut found: Vec<&MemberEntry> = changes.iter().map(|c| &c.target).collect();
    found.sort_by_key(|e| e.device);
    found.dedup_by_key(|e| e.device);
    just_one(who, &found)
}

/// Should a device that only the removed one vouched for stay? If that was stolen, the
/// thief may have added it.
fn keep_device(e: &MemberEntry, by: &str, keep: &[String]) -> Result<bool> {
    if keep.iter().any(|k| k == "all" || *k == e.name || (k.len() >= 8 && e.device.to_hex().starts_with(k))) {
        return Ok(true);
    }
    let what = format!("{} ({}, {})", e.name, role_name(e.role), e.device.fmt_short());
    if !std::io::stdin().is_terminal() {
        bail!("{by} had added {what}: say `--keep {}` if that's yours and should stay", e.name);
    }
    ask(&format!("{by} had added {what}. Is it yours, and should it stay?"))
}

fn ask(question: &str) -> Result<bool> {
    use std::io::Write;
    print!("{question} [y/N] ");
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
    let Some(target) = find_member(&m, who)?.cloned() else { return Ok(None) };
    if target.device == me.id() {
        bail!("that's this device. Remove it from another one of your devices");
    }
    if !m.is_trusted(&me.id()) {
        bail!("this device isn't a trusted member of {}", tilde(&f.path));
    }
    let list = m.list();
    let idx = open_index(f)?;
    // Its log up to what we hold stays valid; anything later is refused.
    let at = now_ns();
    let mut removals = vec![sign_removal(me, list, target.device, log_kept(&idx, &target.device)?, at)];
    let mut after = m.clone();
    after.add_removals(removals.clone());
    let mut entries = Vec::new();
    if !after.is_trusted(&me.id()) {
        // It was the root: we take its place.
        let mine = m.get(&me.id()).expect("trusted");
        let e = sign_member(me, list, &me.identity(), &mine.name, Role::Trusted, at);
        after.add([e.clone()]);
        entries.push(e);
        // It had itself taken the place of the first root.
        let root = m.root().device;
        if !after.is_trusted(&me.id()) && m.removed(&root).is_some() {
            let r = sign_removal(me, list, root, log_kept(&idx, &root)?, at);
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
    for k in keep.iter().filter(|k| *k != "all") {
        just_one(k, &others.iter().filter(|e| e.name == *k).copied().collect::<Vec<_>>())?;
    }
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
            let e = sign_member(me, list, &e.identity(), &e.name, e.role, at);
            after.add([e.clone()]);
            entries.push(e);
        } else {
            // What it wrote so far stays valid too.
            let r = sign_removal(me, list, e.device, log_kept(&idx, &e.device)?, at);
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
    let cfg = Config::load(&cfg_path)?;
    let me = device_key()?;
    let only = only.map(crate::canonical_dir).transpose()?;
    let mut removed_ids: Vec<DeviceId> = Vec::new();
    // Every question comes before the first change.
    let mut decided = Vec::new();
    let mut changes = Vec::new();
    for f in cfg.folders.iter().filter(|f| !f.blind && only.as_ref().is_none_or(|o| *o == f.path)) {
        changes.extend(plan(f, &me, who, keep, &mut decided)?);
    }
    same_device(who, &changes)?;
    if let Some(c) = changes.first().filter(|_| std::io::stdin().is_terminal()) {
        let from: Vec<String> = changes.iter().map(|c| tilde(&c.f.path)).collect();
        let what = format!("{} ({})", c.target.name, c.target.device.fmt_short());
        if !ask(&format!("Remove {what} from {}? This can't be undone.", from.join(", ")))? {
            bail!("nothing changed");
        }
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
            let e = keys.next_epoch();
            let (k, made) = new_key(&me, &c.after, e, now_ns())?;
            grants = made;
            granted.extend(c.after.entries().filter(|m| m.role == Role::Trusted).map(|m| m.name.clone()));
            keystore::save_folder_keys(&id, &keys.with_key(e, k).export())?;
            epoch = Some(e);
        }
        put_roster(&id, &c.entries, &c.removals)?;
        if !grants.is_empty() {
            let mut idx = open_index(c.f)?;
            idx.write(|w| grants.iter().try_for_each(|g| w.grant_put(g)))?;
        }
        println!("Removed {} ({}) from {}.", c.target.name, c.target.device.fmt_short(), tilde(&c.f.path));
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
    Config::update(&cfg_path, |cfg| {
        let members = cfg.folders.iter().filter_map(|f| membership(f).ok());
        let still: Vec<DeviceId> = members.flat_map(|m| m.entries().map(|e| e.device).collect::<Vec<_>>()).collect();
        cfg.peers.retain(|p| p.device_id().map(|d| !removed_ids.contains(&d) || still.contains(&d)).unwrap_or(true));
        anyhow::Ok(())
    })?;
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
    let mut left: Vec<String> = cfg.folders.iter().map(|f| f.id.clone()).collect();
    left.extend(keystore::folders_with_keys()?);
    left.extend(config::folders_with_state()?);
    left.sort();
    left.dedup();
    if !left.is_empty() {
        let ids: Vec<&str> = left.iter().map(|id| id.get(..8).unwrap_or(id)).collect();
        bail!(
            "this device still has folders, which belong to its old identity. Remove them first with \
             `worm folder remove --purge <folder>` (your files stay): {}",
            ids.join(", ")
        );
    }
    match std::fs::remove_file(data.join("device.key")) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    println!("This device is now {}. Run `worm restart`, then pair it.", device_key()?.id().to_hex());
    Ok(())
}

#[cfg(test)]
mod tests {
    use wormdrive_core::record::Record;
    use wormdrive_core::{FileKind, FolderId};

    use super::*;

    /// A device can number an entry as it likes. Those it could still put in between must
    /// not count as kept.
    #[test]
    fn a_log_is_kept_up_to_its_first_gap() {
        let (dev, log) = (DeviceKey::from_secret(&[1; 32]), ShortId(9));
        let keys = FolderKeys::generate(FolderId([7; 16]));
        let mut idx = wormdrive_index::Index::open_in_memory().unwrap();
        idx.write(|w| {
            w.upsert_device(log, &dev.id(), None)?;
            for seq in [1, 2, u64::MAX >> 1] {
                let r = Record {
                    path: format!("d{seq}"),
                    version: [(log, seq)].into_iter().collect(),
                    kind: FileKind::Dir,
                    exec: true,
                    mtime_ns: 0,
                    size: 0,
                    content_hash: None,
                    chunks: Vec::new(),
                    symlink_target: None,
                    author: log,
                    committed_ns: 0,
                    batch: None,
                    batch_end: None,
                    batch_logs: Vec::new(),
                };
                w.log_insert(log, seq, &keys.seal_record(&dev, log, seq, &r), &r)?;
            }
            w.set_frontier(log, 2)
        })
        .unwrap();
        assert_eq!(log_kept(&idx, &dev.id()).unwrap(), [(log, 2)]);
    }
}
