//! `worm status`.

use super::*;

pub(super) fn cmd_status(verbose: bool) -> Result<()> {
    let cfg = Config::load(&config::config_path()?)?;
    println!("device {} ({})", cfg.device.name, device_id()?);
    match wormdrive_core::control::status() {
        Some(s) => {
            println!(
                "running (pid {}); {} of {} other devices connected",
                s.pid,
                s.peers.iter().filter(|p| p.connected).count(),
                s.peers.len()
            );
            if let Some(p) = &s.other_port {
                println!("  {p}");
            }
            for a in s.alerts.iter().filter(|a| a.kind == "update") {
                println!("  {}: run `worm update`", a.title);
            }
            for f in s.folders.iter().filter(|f| f.error.is_some()) {
                println!("  {} isn't syncing: {}", f.path, f.error.as_deref().unwrap_or_default());
            }
            for f in s.folders.iter().filter(|f| !f.rescued.is_empty()) {
                let more = if f.rescued.len() > 4 { ", …" } else { "" };
                let names = f.rescued.iter().take(4).cloned().collect::<Vec<_>>().join(", ");
                println!("  {}: syncing files that git ignores: {names}{more} (`worm ls-rescued`)", f.path);
            }
            for f in s.folders.iter().filter(|f| !f.problems.is_empty()) {
                println!("  {}: {} path(s) can't be synced:", f.path, f.problems.len());
                for p in f.problems.iter().take(if verbose { usize::MAX } else { 10 }) {
                    println!("              {p}");
                }
            }
        }
        None => {
            println!("not running: start it with `worm start`");
            if let Some(e) = wormdrive_core::control::offline().error {
                println!("  its last run ended with: {e}");
            }
        }
    }
    for f in &cfg.folders {
        let id = f.folder_id()?;
        let index_path = config::folder_dir(&id)?.join("index.db");
        if f.blind {
            println!("\n{}  blind peer (no keys; sealed data in {})", &f.id[..8], tilde(&f.path));
        } else {
            println!("\n{}  {}", &f.id[..8], tilde(&f.path));
        }
        if !index_path.exists() {
            println!("  not scanned yet (`worm start` does)");
            continue;
        }
        let idx = match Index::open_readonly(&index_path) {
            Ok(i) => i,
            Err(e) => {
                println!("  can't open its index: {e}");
                continue;
            }
        };
        if f.blind {
            let m = pair::membership(f)?;
            let mut names: Vec<String> = m.entries().map(|e| e.name.clone()).collect();
            names.sort();
            println!("  members   {}", names.join(", "));
            println!("  logs      {} sealed records", num(idx.log_len()?));
            if let Ok((n, b)) = idx.sealed_stats() {
                println!("  content   {} sealed chunks ({})", num(n), bytes(b));
            }
            match idx.liveset_at().ok().flatten() {
                Some(at) => println!(
                    "  live set  from {}, {} chunk(s) missing here",
                    wormdrive_core::record::utc_minute(at),
                    num(idx.liveset_missing().map(|m| m.len() as u64).unwrap_or(0))
                ),
                None => println!("  live set  none yet (a trusted device sends one when it connects)"),
            }
            continue;
        }
        let s = idx.stats()?;
        println!(
            "  tracked   {} files, {} dirs, {} symlinks ({})",
            num(s.files),
            num(s.dirs),
            num(s.symlinks),
            bytes(s.bytes)
        );
        if let Ok(root) = f.root_id() {
            let (entries, removals) = (idx.members().unwrap_or_default(), idx.removals().unwrap_or_default());
            let m = wormdrive_crypto::Membership::load(id, root, entries, removals);
            let me = device_id()?;
            let mut names: Vec<String> = m
                .entries()
                .map(|e| {
                    let what = match (e.device == me, e.role) {
                        (true, _) => " (this device)",
                        (false, wormdrive_core::wire::Role::Blind) => " (blind)",
                        _ => "",
                    };
                    format!("{}{what}", e.name)
                })
                .collect();
            names.sort();
            println!("  members   {}", names.join(", "));
            if !m.is_trusted(&me) {
                println!("  removed   this device was removed from the folder; it no longer syncs");
            }
            if let Ok(k) = keystore::load_folder_keys(&id)
                && let Some((e, _)) = k.last()
                && *e > 0
            {
                println!("  key       epoch {e} (rotated)");
            }
        }
        let names: std::collections::HashMap<_, _> =
            idx.devices()?.into_iter().map(|(s, _, n)| (s, n.unwrap_or_else(|| s.to_string()))).collect();
        let frontier = idx.frontier()?;
        let mut logs: Vec<String> = frontier
            .iter()
            .map(|(o, seq)| format!("{} {}", names.get(o).cloned().unwrap_or_else(|| o.to_string()), num(*seq)))
            .collect();
        logs.sort();
        println!("  logs      {} records: {}", num(idx.log_len()?), logs.join(", "));
        let pending = idx.pending_count()?;
        println!("  pending   {} paths waiting to be applied", num(pending));
        if verbose && pending > 0 {
            for p in idx.pending_paths(None, 50)? {
                println!("              {p}");
            }
        }
        let copies = idx.conflict_copies()?;
        if !copies.is_empty() {
            println!("  conflicts {} conflict copies (delete each once resolved):", copies.len());
            for c in copies.iter().take(if verbose { usize::MAX } else { 10 }) {
                println!("              {c}");
            }
        }
        // Repositories (docs/internals/git.md): what's waiting, and refs kept from diverged history.
        let mut repos = idx.git_dirs()?;
        repos.sort();
        if !repos.is_empty() {
            let waiting: std::collections::HashSet<String> = idx.git_dirs_pending()?.into_iter().collect();
            let unpublished: std::collections::HashSet<String> = idx.git_dirs_local_newer()?.into_iter().collect();
            let label = |gd: &str| gd.strip_suffix("/.git").unwrap_or(".").to_string();
            let states: Vec<String> = repos
                .iter()
                .map(|gd| {
                    let mut s = label(gd);
                    if waiting.contains(gd) {
                        s.push_str(" (changes waiting to be applied)");
                    } else if unpublished.contains(gd) {
                        s.push_str(" (local changes not published yet)");
                    }
                    s
                })
                .collect();
            println!("  repos     {}", states.join(", "));
            for (repo, kept) in wormdrive_sync::gitapply::kept_refs(&idx, &f.path) {
                println!(
                    "  diverged  {}: {} ref(s) kept from the other side of a conflict. Merge each when ready, then \
                     delete it (`git update-ref -d <ref>`):",
                    if repo.is_empty() { "." } else { &repo },
                    kept.len()
                );
                for r in &kept {
                    println!("              {r}");
                }
            }
        }
        if let Ok(held) = idx.held() {
            let holding: Vec<_> = held.iter().filter(|h| !h.allowed).collect();
            if !holding.is_empty() {
                println!(
                    "  held      {} director{} not syncing (big-directory guard):",
                    holding.len(),
                    if holding.len() == 1 { "y" } else { "ies" }
                );
                for h in holding {
                    println!(
                        "              {}/  gained {} files ({}): `worm ignore` or `worm allow` it",
                        h.path,
                        num(h.files),
                        bytes(h.bytes)
                    );
                }
            }
        }
        if let Ok(cols) = idx.collisions()
            && !cols.is_empty()
        {
            println!("  collide   {} path(s) not written: a name differing only in case is in the way:", cols.len());
            for c in &cols {
                println!("              {c}");
            }
        }
        if let Ok((n, b)) = idx.trash_bytes()
            && n > 0
        {
            println!("  trash     {} versions ({}); `worm restore <path>` brings one back", num(n), bytes(b));
        }
        if let Ok(t) = idx.transfer_stats()
            && t != Default::default()
        {
            println!(
                "  content   applied {} from local copies, {} cloned, {} inline, {} fetched; served {}",
                bytes(t.local),
                bytes(t.cloned),
                bytes(t.inline),
                bytes(t.fetched),
                bytes(t.served)
            );
        }
    }
    if cfg.folders.is_empty() {
        println!("\nNo folders. Add one with `worm folder create <dir>`.");
    }
    Ok(())
}
