//! `worm`: the wormdrive command-line tool.

mod fmt;

use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use rayon::prelude::*;
use std::sync::Arc;
use std::time::Instant;
use wormdrive_chunk::ChunkKey;
use wormdrive_core::config::{self, Config, FolderConfig, PeerEntry};
use wormdrive_core::{DeviceId, FolderId, RelPath};

use wormdrive_ignore::{Check, Decision, GitMode, IgnoreConfig, IgnoreEngine, IgnoreTree};
use wormdrive_index::Index;
use wormdrive_scan::{ChangeKind, LiveScanner, LiveSink, ScanReport, Scanner};
use wormdrive_watch::{Batch, WatchConfig, Watcher};

use crate::fmt::{bytes, ms, num, tilde};

#[derive(Parser)]
#[command(name = "worm", version, about = "Fast, end-to-end encrypted, peer-to-peer file sync for developers")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Scan a folder and bring its local index up to date.
    Scan {
        /// Folder to scan.
        #[arg(default_value = ".")]
        dir: PathBuf,
        /// Index database to use (default: per-folder file in the wormdrive data dir).
        #[arg(long)]
        index: Option<PathBuf>,
        /// Also list every change.
        #[arg(short, long)]
        verbose: bool,
        #[command(flatten)]
        rules: RuleArgs,
    },
    /// Watch a folder and commit changes to its index as they happen, logging each
    /// committed batch with per-stage latency.
    Watch {
        /// Folder to watch.
        #[arg(default_value = ".")]
        dir: PathBuf,
        /// Index database to use (default: per-folder file in the wormdrive data dir).
        #[arg(long)]
        index: Option<PathBuf>,
        /// List every change, and batches that changed nothing.
        #[arg(short, long)]
        verbose: bool,
        #[command(flatten)]
        rules: RuleArgs,
    },
    /// Show whether paths sync, and the rule that decides it.
    CheckIgnore {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        #[command(flatten)]
        rules: RuleArgs,
    },
    /// List ignored entries (the topmost ignored path of each pruned tree) with sizes.
    LsIgnored {
        /// Only list entries under this directory.
        dir: Option<PathBuf>,
        #[command(flatten)]
        rules: RuleArgs,
    },
    /// List files that sync only because of the rescue list (`.env` and friends).
    LsRescued {
        #[command(flatten)]
        rules: RuleArgs,
    },
    /// Show this device's id (its iroh EndpointId), creating its key if needed.
    Id,
    /// Manage synced folders.
    #[command(subcommand)]
    Folder(FolderCmd),
    /// Manage peers (M2: configured by hand; pairing comes in M4).
    #[command(subcommand)]
    Peer(PeerCmd),
    /// Show sync state of each folder (reads the index; the daemon may be running).
    Status {
        /// List every pending path and conflict copy.
        #[arg(short, long)]
        verbose: bool,
    },
}

#[derive(Subcommand)]
enum FolderCmd {
    /// Start syncing a directory as a new folder. Prints the command that adds it on
    /// another device.
    Create { dir: PathBuf },
    /// Add a folder created on another device (`worm folder create` prints the token).
    Join { dir: PathBuf, token: String },
    /// List folders.
    List,
    /// Stop syncing a folder on this device (files are left alone).
    Remove { dir: PathBuf },
}

#[derive(Subcommand)]
enum PeerCmd {
    /// Add (or update) a peer by its device id.
    Add {
        name: String,
        id: String,
        /// Extra address to try, `host:port` (repeatable): LAN IP, tailnet name, ...
        #[arg(long = "addr")]
        addrs: Vec<String>,
    },
    /// List peers.
    List,
    /// Remove a peer.
    Remove { name: String },
}

#[derive(Args, Clone)]
struct RuleArgs {
    /// Folder root (default: nearest ancestor with a .wormignore or .git, else the current dir).
    #[arg(long, global = true)]
    root: Option<PathBuf>,
    /// Don't apply the rescue list.
    #[arg(long, global = true)]
    no_rescue: bool,
    /// Ignore .gitignore, .git/info/exclude and core.excludesFile.
    #[arg(long, global = true)]
    no_gitignore: bool,
    /// Don't sync .git directories.
    #[arg(long, global = true)]
    no_git: bool,
}

impl RuleArgs {
    fn config(&self) -> IgnoreConfig {
        IgnoreConfig {
            rescue: !self.no_rescue,
            use_gitignore: !self.no_gitignore,
            git_mode: if self.no_git { GitMode::Ignore } else { GitMode::Sync },
            ..IgnoreConfig::default()
        }
    }

    /// The folder root for commands that take paths inside a folder.
    fn root(&self, cwd: &Path) -> Result<PathBuf> {
        let root = match &self.root {
            Some(r) => r.clone(),
            None => cwd
                .ancestors()
                .find(|d| d.join(wormdrive_ignore::WORMIGNORE).is_file() || d.join(".git").is_dir())
                .unwrap_or(cwd)
                .to_path_buf(),
        };
        canonical_dir(&root)
    }
}

fn main() {
    let cli = Cli::parse();
    let res = match cli.cmd {
        Cmd::Scan { dir, index, verbose, rules } => cmd_scan(&dir, index, verbose, &rules),
        Cmd::Watch { dir, index, verbose, rules } => cmd_watch(&dir, index, verbose, &rules),
        Cmd::CheckIgnore { paths, rules } => cmd_check_ignore(&paths, &rules),
        Cmd::LsIgnored { dir, rules } => cmd_ls_ignored(dir.as_deref(), &rules),
        Cmd::LsRescued { rules } => cmd_ls_rescued(&rules),
        Cmd::Id => cmd_id(),
        Cmd::Folder(c) => cmd_folder(c),
        Cmd::Peer(c) => cmd_peer(c),
        Cmd::Status { verbose } => cmd_status(verbose),
    };
    if let Err(e) = res {
        eprintln!("worm: {e:#}");
        std::process::exit(1);
    }
}

/// The folder's index and chunk key: `explicit`, or the registered folder's, or a
/// per-path default for folders that aren't registered.
fn open_index(root: &Path, explicit: Option<PathBuf>) -> Result<(Index, PathBuf, ChunkKey)> {
    let cfg = Config::load(&config::config_path()?)?;
    let registered = cfg.folder_for(root);
    let index_path = match (&explicit, registered) {
        (Some(p), _) => p.clone(),
        (None, Some(f)) => config::folder_dir(&f.folder_id()?)?.join("index.db"),
        (None, None) => folder_state_dir(root)?.join("index.db"),
    };
    if let Some(d) = index_path.parent() {
        std::fs::create_dir_all(d).with_context(|| format!("creating {}", d.display()))?;
    }
    let index = Index::open(&index_path).with_context(|| format!("opening index {}", index_path.display()))?;
    let key = match registered.filter(|_| explicit.is_none()) {
        Some(f) => ChunkKey::derive(&f.folder_key()?),
        None => ChunkKey::derive(&index.dev_folder_key()?),
    };
    Ok((index, index_path, key))
}

fn cmd_watch(dir: &Path, index_path: Option<PathBuf>, verbose: bool, rules: &RuleArgs) -> Result<()> {
    let root = canonical_dir(rules.root.as_deref().unwrap_or(dir))?;
    let (index, index_path, key) = open_index(&root, index_path)?;
    let tree = Arc::new(IgnoreTree::new(Arc::new(IgnoreEngine::new(&root, rules.config()))));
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

fn change_label(k: ChangeKind) -> &'static str {
    match k {
        ChangeKind::Added => "added",
        ChangeKind::Modified => "modified",
        ChangeKind::MetaOnly => "metadata",
        ChangeKind::Deleted => "deleted",
        ChangeKind::NewlyIgnored => "now ignored",
    }
}

fn cmd_scan(dir: &Path, index_path: Option<PathBuf>, verbose: bool, rules: &RuleArgs) -> Result<()> {
    let root = canonical_dir(rules.root.as_deref().unwrap_or(dir))?;
    let (mut index, index_path, key) = open_index(&root, index_path)?;
    let engine = IgnoreEngine::new(&root, rules.config());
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

    // One-time notice about rescued files (docs/02-ignore-rules.md, "Rescue list").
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

fn cmd_check_ignore(paths: &[PathBuf], rules: &RuleArgs) -> Result<()> {
    let cwd = std::env::current_dir()?;
    let root = rules.root(&cwd)?;
    let engine = IgnoreEngine::new(&root, rules.config());
    let mut rows = Vec::new();
    for p in paths {
        let rel = rel_to_root(&root, &cwd, p)?;
        let trailing_slash = p.as_os_str().to_string_lossy().ends_with('/');
        let check = engine.check(&rel, trailing_slash);
        rows.push((p.display().to_string(), check));
    }
    let w_path = rows.iter().map(|(p, _)| p.len()).max().unwrap_or(0).max(4);
    let w_src = rows.iter().map(|(_, c)| source_label(&root, &c.decision).len()).max().unwrap_or(0).max(6);
    for (p, c) in &rows {
        println!(
            "{p:<w_path$}  {:<7}  {:<w_src$}  {}",
            if c.decision.ignored { "IGNORED" } else { "SYNCED" },
            source_label(&root, &c.decision),
            rule_label(&c.decision)
        );
        if let Some(h) = hint(c) {
            println!("{:<w_path$}  hint: {h}", "");
        }
    }
    for w in engine.take_warnings() {
        eprintln!("warning: {}: {}", tilde(&w.file), w.message);
    }
    Ok(())
}

fn hint(c: &Check) -> Option<String> {
    let parent = c.ignored_parent.as_ref()?;
    if c.reinclude_blocked() {
        return Some(format!(
            "parent directory is excluded; add `!{parent}/` to .wormignore first (then re-ignore what you don't want)"
        ));
    }
    let rule = c.decision.rule.as_ref().map(|r| r.pattern.as_str()).unwrap_or("");
    let name = parent.file_name();
    (!rule.contains(name)).then(|| format!("ignored because its parent `{parent}/` is"))
}

fn cmd_ls_ignored(dir: Option<&Path>, rules: &RuleArgs) -> Result<()> {
    let cwd = std::env::current_dir()?;
    let root = rules.root(&cwd)?;
    let under = dir.map(|d| rel_to_root(&root, &cwd, d)).transpose()?.unwrap_or_default();
    let engine = IgnoreEngine::new(&root, rules.config());
    let walk = wormdrive_scan::walk(&engine);
    let mut items: Vec<_> = walk.ignored.into_iter().filter(|i| i.rel.starts_with(&under)).collect();
    let sizes: Vec<(u64, u64)> = items.par_iter().map(|i| wormdrive_scan::disk_usage(&i.rel.to_path(&root))).collect();
    let mut rows: Vec<_> = items.drain(..).zip(sizes).collect();
    rows.sort_by(|a, b| b.1.1.cmp(&a.1.1).then_with(|| a.0.rel.cmp(&b.0.rel)));

    let (files, total) = rows.iter().fold((0, 0), |acc, (_, (f, b))| (acc.0 + f, acc.1 + b));
    println!("{:>10}  {:>9}  {:<40}  RULE", "SIZE", "FILES", "PATH");
    for (i, (f, b)) in &rows {
        let path = format!("{}{}", i.rel, if i.is_dir { "/" } else { "" });
        println!(
            "{:>10}  {:>9}  {:<40}  {} {}",
            bytes(*b),
            num(*f),
            path,
            source_label(&root, &i.decision),
            rule_label(&i.decision)
        );
    }
    println!("{:>10}  {:>9}  {} ignored entries", bytes(total), num(files), num(rows.len() as u64));
    Ok(())
}

fn cmd_ls_rescued(rules: &RuleArgs) -> Result<()> {
    let cwd = std::env::current_dir()?;
    let root = rules.root(&cwd)?;
    if rules.no_rescue {
        bail!("--no-rescue turns the rescue list off, so nothing is rescued");
    }
    let engine = IgnoreEngine::new(&root, rules.config());
    let mut walk = wormdrive_scan::walk(&engine);
    walk.rescued.sort();
    for p in &walk.rescued {
        let below = IgnoreEngine::new(&root, IgnoreConfig { rescue: false, ..rules.config() }).check(p, false);
        println!(
            "{p:<40}  would be ignored by {} {}",
            source_label(&root, &below.decision),
            rule_label(&below.decision)
        );
    }
    if walk.rescued.is_empty() {
        println!("No rescued files.");
    }
    Ok(())
}

/// "`.gitignore:4`", "`defaults`", ...
fn source_label(root: &Path, d: &Decision) -> String {
    let Some(rule) = &d.rule else { return d.source.to_string() };
    match &rule.file {
        Some(f) => {
            let shown = match f.strip_prefix(root) {
                Ok(rel) => rel.display().to_string(),
                Err(_) => tilde(f),
            };
            match rule.line() {
                Some(l) => format!("{shown}:{l}"),
                None => shown,
            }
        }
        None => d.source.to_string(),
    }
}

fn rule_label(d: &Decision) -> String {
    match &d.rule {
        None => String::new(),
        Some(r) => match &r.marker {
            Some(m) => format!("{} (marker: {m})", r.pattern),
            None => r.pattern.clone(),
        },
    }
}

fn describe_source(root: &Path, d: &Decision) -> String {
    format!("{} {}", source_label(root, d), rule_label(d)).trim_end().to_string()
}

fn display_rel(p: &RelPath) -> String {
    if p.is_root() { ".".into() } else { p.to_string() }
}

fn canonical_dir(p: &Path) -> Result<PathBuf> {
    let c = std::fs::canonicalize(p).with_context(|| format!("{}", p.display()))?;
    if !c.is_dir() {
        bail!("{} is not a directory", p.display());
    }
    Ok(c)
}

/// Resolve a user-supplied path (relative to `cwd`) to a path inside `root`.
fn rel_to_root(root: &Path, cwd: &Path, p: &Path) -> Result<RelPath> {
    let abs = lexical_normalize(&cwd.join(p));
    // Resolve symlinks in the existing part of the path (e.g. /var → /private/var on macOS).
    let mut existing = abs.as_path();
    let mut rest = Vec::new();
    let resolved = loop {
        if let Ok(c) = std::fs::canonicalize(existing) {
            break rest.iter().rev().fold(c, |acc: PathBuf, n| acc.join(n));
        }
        match (existing.parent(), existing.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_os_string());
                existing = parent;
            }
            _ => break abs.clone(),
        }
    };
    let rel = resolved
        .strip_prefix(root)
        .with_context(|| format!("{} is not inside the folder {}", p.display(), tilde(root)))?;
    Ok(RelPath::from_path(rel)?)
}

fn lexical_normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

/// State directory for a folder that isn't registered: keyed by its canonical path.
fn folder_state_dir(root: &Path) -> Result<PathBuf> {
    let hash = blake3::hash(root.as_os_str().as_encoded_bytes()).to_hex();
    Ok(config::data_dir()?.join("folders").join(format!("path-{}", &hash[..16])))
}

fn device_id() -> Result<DeviceId> {
    let secret = config::device_secret()?;
    let pk = wormdrive_net::iroh::SecretKey::from_bytes(&secret).public();
    Ok(DeviceId(*pk.as_bytes()))
}

fn cmd_id() -> Result<()> {
    let cfg = Config::load(&config::config_path()?)?;
    let id = device_id()?;
    println!("{id}");
    eprintln!(
        "\nThis is {}. On another device: worm peer add {} {id} [--addr <this host>:{}]",
        cfg.device.name, cfg.device.name, cfg.device.port
    );
    Ok(())
}

fn cmd_folder(c: FolderCmd) -> Result<()> {
    let path = config::config_path()?;
    let mut cfg = Config::load(&path)?;
    match c {
        FolderCmd::Create { dir } => {
            let root = canonical_dir(&dir)?;
            if cfg.folder_for(&root).is_some() {
                bail!("{} is already a folder", tilde(&root));
            }
            let id = FolderId::random();
            let mut key = [0u8; 32];
            wormdrive_core::ids::getrandom_fill(&mut key);
            let key = wormdrive_core::ids::hex(&key);
            cfg.folders.push(FolderConfig { id: id.to_hex(), key: key.clone(), path: root.clone() });
            cfg.save(&path)?;
            println!("Syncing {} as folder {}.", tilde(&root), &id.to_hex()[..8]);
            println!("\nTo add it on another device (the token holds the folder key: keep it private):");
            println!("  worm folder join <dir> {}:{key}", id.to_hex());
            println!("\nThen restart wormdrived on both.");
        }
        FolderCmd::Join { dir, token } => {
            let (id, key) = token.split_once(':').context("token should look like <folder id>:<key>")?;
            let fid: FolderId = id.parse().map_err(|_| anyhow::anyhow!("bad folder id in token"))?;
            wormdrive_core::ids::parse_hex::<32>(key).map_err(|_| anyhow::anyhow!("bad key in token"))?;
            std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
            let root = canonical_dir(&dir)?;
            if cfg.folders.iter().any(|f| f.id == fid.to_hex()) {
                bail!("folder {} is already set up here", &fid.to_hex()[..8]);
            }
            cfg.folders.push(FolderConfig { id: fid.to_hex(), key: key.to_string(), path: root.clone() });
            cfg.save(&path)?;
            println!("Syncing {} as folder {}. Restart wormdrived to start.", tilde(&root), &fid.to_hex()[..8]);
        }
        FolderCmd::List => {
            for f in &cfg.folders {
                println!("{}  {}", &f.id[..8], tilde(&f.path));
            }
            if cfg.folders.is_empty() {
                println!("No folders. Add one with `worm folder create <dir>`.");
            }
        }
        FolderCmd::Remove { dir } => {
            let root = canonical_dir(&dir)?;
            let before = cfg.folders.len();
            cfg.folders.retain(|f| f.path != root);
            if cfg.folders.len() == before {
                bail!("{} is not a folder", tilde(&root));
            }
            cfg.save(&path)?;
            println!("Stopped syncing {} (files untouched).", tilde(&root));
        }
    }
    Ok(())
}

fn cmd_peer(c: PeerCmd) -> Result<()> {
    let path = config::config_path()?;
    let mut cfg = Config::load(&path)?;
    match c {
        PeerCmd::Add { name, id, addrs } => {
            let pk: wormdrive_net::iroh::PublicKey =
                id.parse().map_err(|_| anyhow::anyhow!("not a device id: {id}"))?;
            let id = DeviceId(*pk.as_bytes());
            if id == device_id()? {
                bail!("that's this device");
            }
            cfg.peers.retain(|p| p.name != name && p.id != id.to_hex());
            cfg.peers.push(PeerEntry { name: name.clone(), id: id.to_hex(), addrs });
            cfg.save(&path)?;
            println!("Added peer {name}. Restart wormdrived to connect.");
        }
        PeerCmd::List => {
            for p in &cfg.peers {
                println!("{:<16} {}  {}", p.name, p.id, p.addrs.join(", "));
            }
            if cfg.peers.is_empty() {
                println!("No peers. Add one with `worm peer add <name> <id>`.");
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
        }
    }
    Ok(())
}

fn cmd_status(verbose: bool) -> Result<()> {
    let cfg = Config::load(&config::config_path()?)?;
    println!("device {} ({})", cfg.device.name, device_id()?);
    for f in &cfg.folders {
        let id = f.folder_id()?;
        let index_path = config::folder_dir(&id)?.join("index.db");
        println!("\n{}  {}", &f.id[..8], tilde(&f.path));
        if !index_path.exists() {
            println!("  not scanned yet (start wormdrived)");
            continue;
        }
        let idx = Index::open_readonly(&index_path)?;
        let s = idx.stats()?;
        println!(
            "  tracked   {} files, {} dirs, {} symlinks ({})",
            num(s.files),
            num(s.dirs),
            num(s.symlinks),
            bytes(s.bytes)
        );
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
        let files = idx.load_files()?;
        let mut copies: Vec<&String> = files
            .iter()
            .filter(|(p, r)| r.kind != wormdrive_core::FileKind::Tombstone && wormdrive_core::is_conflict_copy(p))
            .map(|(p, _)| p)
            .collect();
        copies.sort();
        if !copies.is_empty() {
            println!("  conflicts {} conflict copies (delete each once resolved):", copies.len());
            for c in copies.iter().take(if verbose { usize::MAX } else { 10 }) {
                println!("              {c}");
            }
        }
    }
    if cfg.folders.is_empty() {
        println!("\nNo folders. Add one with `worm folder create <dir>`.");
    }
    Ok(())
}
