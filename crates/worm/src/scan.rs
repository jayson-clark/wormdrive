//! `worm scan` and `worm watch`: the scanner on its own, for looking at.

use super::*;

/// An index for `worm scan` and `worm watch`, which have their own rules: never the one
/// the daemon syncs from.
pub(super) fn open_index(root: &Path, explicit: Option<PathBuf>) -> Result<(Index, PathBuf, ChunkKey)> {
    let path = match explicit {
        Some(p) => p,
        None => folder_state_dir(root)?.join("index.db"),
    };
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d).with_context(|| format!("creating {}", d.display()))?;
    }
    let index = Index::open(&path).with_context(|| format!("opening index {}", path.display()))?;
    let key = ChunkKey::derive(&index.dev_folder_key()?);
    Ok((index, path, key))
}

pub(super) fn cmd_watch(dir: &Path, index_path: Option<PathBuf>, verbose: bool, rules: &RuleArgs) -> Result<()> {
    let root = canonical_dir(rules.root.as_deref().unwrap_or(dir))?;
    let (index, index_path, key) = open_index(&root, index_path)?;
    let tree = Arc::new(IgnoreTree::new(Arc::new(IgnoreEngine::new(&root, rules.config(&root)?))));
    let start = Instant::now();
    let stamp = move |at: Instant| format!("[{:>9.3}s]", at.saturating_duration_since(start).as_secs_f64());

    let hook = move |batch: &Batch, res: &Result<ScanReport, wormdrive_scan::Error>, done: Instant| {
        let t = stamp(done);
        let r = match res {
            Ok(r) => r,
            Err(e) => return eprintln!("{t} error: {e}"),
        };
        let c = &r.counts;
        if batch.subtrees.iter().any(RelPath::is_root) {
            println!(
                "{t} scanned folder in {}: {} files, {} dirs tracked ({}); {} changes since last run",
                ms(r.timings.total),
                num(c.files),
                num(c.dirs),
                bytes(c.bytes),
                num(r.changes.len() as u64)
            );
        } else if r.changes.is_empty() {
            if verbose {
                println!("{t} no changes ({} events)", num(batch.events as u64));
            }
        } else if r.changes.len() <= 3 && !verbose {
            for ch in &r.changes {
                println!("{t} {:<13} {}", change_label(ch.kind), ch.path);
            }
        } else {
            let mut kinds: Vec<(ChangeKind, u64)> = Vec::new();
            for ch in &r.changes {
                match kinds.iter_mut().find(|(k, _)| *k == ch.kind) {
                    Some((_, n)) => *n += 1,
                    None => kinds.push((ch.kind, 1)),
                }
            }
            let parts: Vec<String> = kinds.iter().map(|(k, n)| format!("{} {}", num(*n), change_label(*k))).collect();
            let mode = if batch.burst { "burst, " } else { "" };
            println!(
                "{t} {} changes ({mode}{} events): {}",
                num(r.changes.len() as u64),
                num(batch.events as u64),
                parts.join(", ")
            );
            if verbose {
                for ch in &r.changes {
                    println!("{:>12} {:<13} {}", "", change_label(ch.kind), ch.path);
                }
            }
        }
        if !r.changes.is_empty() || verbose {
            println!(
                "{:>12} settle {} · scan {} · hash {} ({}) · commit {} · first event → commit {}",
                "",
                ms(batch.ready_at.saturating_duration_since(batch.last_event)),
                ms(r.timings.walk),
                ms(r.timings.hash),
                bytes(c.hashed_bytes),
                ms(r.timings.commit),
                ms(done.saturating_duration_since(batch.first_event)),
            );
        }
        if verbose {
            for p in &r.deferred {
                println!("{:>12} still changing, will retry: {p}", "");
            }
        }
        for (p, e) in &r.errors {
            eprintln!("{t} warning: could not hash {p}: {e}");
        }
        for w in &r.warnings {
            eprintln!("{t} warning: {}: {}", tilde(&w.file), w.message);
        }
    };
    let sink = LiveSink::new(LiveScanner::new(tree.clone(), index, key), Box::new(hook))
        .on_error(move |m| eprintln!("{} warning: {m}", stamp(Instant::now())));
    let _watcher = Watcher::start(tree, sink, WatchConfig::default()).context("starting the file watcher")?;
    println!("Watching {} (index {}). Ctrl-C to stop.", tilde(&root), tilde(&index_path));
    loop {
        std::thread::park();
    }
}

pub(super) fn change_label(k: ChangeKind) -> &'static str {
    match k {
        ChangeKind::Added => "added",
        ChangeKind::Modified => "modified",
        ChangeKind::MetaOnly => "metadata",
        ChangeKind::Deleted => "deleted",
        ChangeKind::NewlyIgnored => "now ignored",
    }
}

pub(super) fn cmd_scan(dir: &Path, index_path: Option<PathBuf>, verbose: bool, rules: &RuleArgs) -> Result<()> {
    let root = canonical_dir(rules.root.as_deref().unwrap_or(dir))?;
    let (mut index, index_path, key) = open_index(&root, index_path)?;
    let engine = IgnoreEngine::new(&root, rules.config(&root)?);
    let r = Scanner::new(&engine, key).scan(&mut index)?;
    let c = &r.counts;
    let t = &r.timings;

    println!("Scanned {} in {} ({})", tilde(&root), ms(t.total), if r.first_scan { "initial scan" } else { "rescan" });
    println!(
        "  tracked   {} files, {} dirs, {} symlinks ({})",
        num(c.files),
        num(c.dirs),
        num(c.symlinks),
        bytes(c.bytes)
    );
    println!("  ignored   {} entries pruned", num(c.ignored));
    println!(
        "  changes   {} added, {} modified, {} metadata-only, {} deleted, {} newly ignored, {} unchanged",
        num(c.added),
        num(c.modified),
        num(c.meta_only),
        num(c.deleted),
        num(c.newly_ignored),
        num(c.unchanged)
    );
    let rate = if t.hash.as_secs_f64() > 0.0 && c.hashed_bytes > 0 {
        format!(", {}/s", bytes((c.hashed_bytes as f64 / t.hash.as_secs_f64()) as u64))
    } else {
        String::new()
    };
    println!("  hashed    {} files, {}{rate}", num(c.hashed_files), bytes(c.hashed_bytes));
    println!(
        "  timing    load index {} · walk {} · hash {} · commit {}",
        ms(t.load_index),
        ms(t.walk),
        ms(t.hash),
        ms(t.commit)
    );
    println!("  index     {}", tilde(&index_path));

    if c.unstable > 0 {
        println!("  {} files changed while being hashed; they'll be re-checked next scan", num(c.unstable));
    }
    if !r.walk.non_utf8.is_empty() {
        println!("  {} names aren't valid UTF-8 and won't sync:", r.walk.non_utf8.len());
        for p in r.walk.non_utf8.iter().take(10) {
            println!("    {}", p.display());
        }
    }
    for (p, e) in r.walk.failed.iter().take(20) {
        println!("  warning: could not read {}: {e}", display_rel(p));
    }
    for (p, e) in r.errors.iter().take(20) {
        println!("  warning: could not hash {p}: {e}");
    }
    for w in &r.warnings {
        println!("  warning: {}: {}", tilde(&w.file), w.message);
    }
    if verbose {
        let mut ignored: Vec<_> = r.walk.ignored.iter().collect();
        ignored.sort_by(|a, b| a.rel.cmp(&b.rel));
        for i in ignored {
            println!(
                "  ignored  {}{}  ({})",
                i.rel,
                if i.is_dir { "/" } else { "" },
                describe_source(&root, &i.decision)
            );
        }
    }

    // One-time notice about rescued files (docs/guide/ignoring-files.md, "Rescue list").
    if !r.walk.rescued.is_empty() && index.meta("rescue_notice_shown")?.is_none() {
        let mut names: Vec<_> = r.walk.rescued.iter().map(|p| p.as_str()).collect();
        names.sort_unstable();
        let shown = names.iter().take(4).copied().collect::<Vec<_>>().join(", ");
        let more = if names.len() > 4 { ", …" } else { "" };
        println!(
            "\nSyncing {} file{} your .gitignore excludes: {shown}{more}. These stay end-to-end encrypted.\n\
             See them with `worm ls-rescued`; keep one out by adding it to .wormignore.",
            names.len(),
            if names.len() == 1 { "" } else { "s" }
        );
        index.set_meta("rescue_notice_shown", b"1")?;
    }
    Ok(())
}

/// State directory of `worm scan` and `worm watch` for a folder.
pub(super) fn folder_state_dir(root: &Path) -> Result<PathBuf> {
    let hash = blake3::hash(root.as_os_str().as_encoded_bytes()).to_hex();
    Ok(config::data_dir()?.join("folders").join(format!("path-{}", &hash[..16])))
}
