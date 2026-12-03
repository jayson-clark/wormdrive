//! `worm`: the wormdrive command-line tool.

mod device;
mod fmt;
mod pair;
mod service;

use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use rayon::prelude::*;
use std::sync::Arc;
use std::time::Instant;
use wormdrive_chunk::ChunkKey;
use wormdrive_core::config::{self, Config, FolderConfig, PeerEntry};
use wormdrive_core::{DeviceId, RelPath};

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
    /// Let a new device join this device's folders: shows a one-time code to type
    /// into `worm join` on the other device.
    Pair {
        /// Only share these folders (default: all).
        #[arg(long = "folder")]
        folders: Vec<PathBuf>,
        /// Show a copy-paste token with a full-strength secret and this device's
        /// addresses, instead of a short code.
        #[arg(long)]
        token: bool,
        /// Like --token, also shown as a QR code.
        #[arg(long)]
        qr: bool,
        /// TCP port to wait on (default: the device's port, 7464).
        #[arg(long)]
        port: Option<u16>,
        /// Wait only on the tailnet address (the default in tailnet-only mode).
        /// `worm join <code>` on another tailnet machine finds this one by itself.
        #[arg(long)]
        tailnet: bool,
        /// Give up when the program that started this is gone (the menu bar app).
        #[arg(long, hide = true)]
        attached: bool,
    },
    /// Join the folders of another device, with the code `worm pair` shows there.
    Join {
        /// `7-word-word-word`, or a `wd1:` token.
        code: String,
        /// The other device: `host`, `host:port` or an IP (LAN, tailnet, …). Not
        /// needed with a token, or when both are on a tailnet.
        #[arg(long)]
        from: Option<String>,
        /// Where to put the folder (default: the same path as on the other device,
        /// relative to the home directory).
        #[arg(long)]
        to: Option<PathBuf>,
        /// Join as a blind peer: store and forward the folders' sealed data
        /// without their keys (a VPS, a NAS). Run `wormdrived --blind` after.
        #[arg(long)]
        blind: bool,
    },
    /// Devices in your folders: list them, or remove one (lost, sold, retired).
    #[command(subcommand)]
    Device(DeviceCmd),
    /// Write a recovery kit: every folder key, encrypted under a new 24-word phrase.
    RecoveryKit {
        /// Where to write the kit (default: `wormdrive-recovery-<date>.kit` here).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Restore folder keys from a recovery kit (asks for the phrase).
    Recover { kit: PathBuf },
    /// The address book: names and addresses of devices. Trust comes from pairing.
    #[command(subcommand)]
    Peer(PeerCmd),
    /// Show sync state of each folder (reads the index; the daemon may be running).
    Status {
        /// List every pending path and conflict copy.
        #[arg(short, long)]
        verbose: bool,
        /// The running daemon's status as one line of JSON.
        #[arg(long)]
        json: bool,
        /// With --json: another line whenever something changes.
        #[arg(long, requires = "json")]
        watch: bool,
    },
    /// Run wormdrive in the background, now and whenever you log in.
    Start,
    /// Stop syncing until `worm start` or the next login.
    Stop {
        /// Also remove the background service, so it doesn't start at login.
        #[arg(long)]
        uninstall: bool,
    },
    /// Restart the background daemon (after an update or a config change).
    Restart,
    /// Other devices: connected or not, over what path, and how fast.
    Peers,
    /// Bring back versions that sync replaced or deleted (kept in trash for
    /// `trash_days`, 30 by default).
    Restore {
        /// A file or directory in a synced folder (it may no longer exist).
        path: PathBuf,
        /// The newest version at or before this time: `2h`, `3d`, `45m` ago, or
        /// `2026-12-01 22:04` (UTC). Default: the newest.
        #[arg(long)]
        at: Option<String>,
        /// Only list what's in trash for the path.
        #[arg(long)]
        list: bool,
        /// Restore under this directory instead of in place.
        #[arg(long)]
        to: Option<PathBuf>,
    },
    /// Stop syncing a path: add it to the folder's .wormignore. Also releases a
    /// directory the big-directory guard is holding.
    Ignore { path: PathBuf },
    /// Sync a directory the big-directory guard is holding (and don't hold it again).
    Allow { path: PathBuf },
}

#[derive(Subcommand)]
enum FolderCmd {
    /// Start syncing a directory as a new folder. Prints the command that adds it on
    /// another device.
    Create {
        dir: PathBuf,
        /// Whether .git directories sync: `sync` (default) or `ignore`.
        #[arg(long)]
        git: Option<String>,
    },
    /// List folders.
    List,
    /// Stop syncing a folder on this device (files are left alone).
    Remove { dir: PathBuf },
}

#[derive(Subcommand)]
enum DeviceCmd {
    /// Each folder's members and removed devices.
    List,
    /// Remove a device from your folders and rotate the keys it held. Run it on
    /// any other trusted device.
    Remove {
        /// Its name (see `worm device list`) or id (at least 8 hex digits).
        device: String,
        /// Only from this folder.
        #[arg(long)]
        folder: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum PeerCmd {
    /// Add (or update) a device's addresses. It must still be paired to sync.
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
        Cmd::Pair { folders, token, qr, port, tailnet, attached } => {
            pair::pair(&folders, token, qr, port, tailnet, attached)
        }
        Cmd::Join { code, from, to, blind } => pair::join(&code, from.as_deref(), to.as_deref(), blind),
        Cmd::Device(DeviceCmd::List) => device::list(),
        Cmd::Device(DeviceCmd::Remove { device, folder }) => device::remove(&device, folder.as_deref()),
        Cmd::RecoveryKit { out } => pair::recovery_kit(out.as_deref()),
        Cmd::Recover { kit } => pair::recover(&kit),
        Cmd::Status { json: true, watch, .. } => service::status_json(watch),
        Cmd::Status { verbose, .. } => cmd_status(verbose),
        Cmd::Start => service::start(),
        Cmd::Stop { uninstall } => service::stop(uninstall),
        Cmd::Restart => service::restart(),
        Cmd::Peers => service::peers(),
        Cmd::Restore { path, at, list, to } => cmd_restore(&path, at.as_deref(), list, to.as_deref()),
        Cmd::Ignore { path } => cmd_ignore(&path),
        Cmd::Allow { path } => cmd_allow(&path),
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
        Some(f) => {
            let id = f.folder_id()?;
            wormdrive_crypto::FolderKeys::new(id, &config::load_folder_keys(&id)?)?.chunk_key()
        }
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

fn check_git_mode(git: Option<&str>) -> Result<()> {
    match git {
        None | Some("sync") | Some("ignore") => Ok(()),
        Some(other) => bail!("--git {other}: use `sync` or `ignore`"),
    }
}

/// The registered folder `p` is in (the innermost, if they nest), and its path there.
fn in_folder(cfg: &Config, p: &Path) -> Result<(FolderConfig, RelPath)> {
    let cwd = std::env::current_dir()?;
    cfg.folders
        .iter()
        .filter_map(|f| rel_to_root(&f.path, &cwd, p).ok().map(|r| (f.clone(), r)))
        .max_by_key(|(f, _)| f.path.as_os_str().len())
        .with_context(|| format!("{} is not in a synced folder (see `worm folder list`)", p.display()))
}

fn folder_index(f: &FolderConfig) -> Result<(Index, PathBuf)> {
    let dir = config::folder_dir(&f.folder_id()?)?;
    let path = dir.join("index.db");
    if !path.exists() {
        bail!("{} hasn't been scanned yet (start wormdrived)", tilde(&f.path));
    }
    Ok((Index::open(&path).with_context(|| format!("opening {}", path.display()))?, dir))
}

/// `2h` / `3d` / `45m` / `30s` ago, or `YYYY-MM-DD[ HH:MM]` UTC → ns since the epoch.
fn parse_when(s: &str) -> Result<i64> {
    let s = s.trim();
    let now = wormdrive_core::now_ns();
    if let Some(unit) = s.chars().last().filter(|c| c.is_ascii_alphabetic())
        && let Ok(n) = s[..s.len() - 1].trim().parse::<i64>()
    {
        let secs = match unit {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86_400,
            'w' => 7 * 86_400,
            _ => bail!("unknown unit in {s:?} (use s, m, h, d or w)"),
        };
        return Ok(now - n * secs * 1_000_000_000);
    }
    let (date, time) = s.split_once([' ', 'T']).unwrap_or((s, "23:59"));
    let d: Vec<i64> = date.split('-').map(|x| x.parse()).collect::<Result<_, _>>().context("date: YYYY-MM-DD")?;
    let t: Vec<i64> = time.split(':').map(|x| x.parse()).collect::<Result<_, _>>().context("time: HH:MM")?;
    let ([y, m, day], [hh, mm, ..]) = (d.as_slice(), t.as_slice()) else { bail!("expected YYYY-MM-DD HH:MM") };
    // Days from civil (Howard Hinnant).
    let (y, m) = if *m <= 2 { (y - 1, m + 9) } else { (*y, m - 3) };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Ok(((days * 86_400) + hh * 3600 + mm * 60 + 59) * 1_000_000_000)
}

fn cmd_restore(path: &Path, at: Option<&str>, list: bool, to: Option<&Path>) -> Result<()> {
    use wormdrive_sync::trash;
    let cfg = Config::load(&config::config_path()?)?;
    let (f, rel) = in_folder(&cfg, path)?;
    let (idx, dir) = folder_index(&f)?;
    let trash_dir = dir.join("trash");
    let at_ns = at.map(parse_when).transpose()?.unwrap_or(i64::MAX);
    let key = if rel.is_root() { String::new() } else { rel.to_string() };
    if list {
        let all = idx.trash_under(&key)?;
        if all.is_empty() {
            println!("Nothing in trash for {}.", display_rel(&rel));
        }
        for e in all.iter().filter(|e| e.at_ns <= at_ns) {
            println!(
                "{}  {:<7} {:>9}  {}",
                wormdrive_core::record::utc_minute(e.at_ns),
                trash::kind_label(e.kind),
                if e.kind == wormdrive_core::FileKind::File { bytes(e.size) } else { String::new() },
                e.path
            );
        }
        return Ok(());
    }
    let pick = trash::latest(&idx, &key, at_ns)?;
    if pick.is_empty() {
        bail!("nothing in trash for {}{}", display_rel(&rel), if at.is_some() { " at that time" } else { "" });
    }
    let dest_root = match to {
        Some(t) => {
            std::fs::create_dir_all(t)?;
            canonical_dir(t)?
        }
        None => f.path.clone(),
    };
    let (mut done, mut skipped) = (0, 0);
    for e in &pick {
        let Some(dest) = trash::original(&dest_root, e) else { continue };
        match trash::restore_entry(&trash_dir, e, &dest)? {
            trash::Restored::Done(p) => {
                done += 1;
                println!("restored {}  ({} version)", tilde(&p), wormdrive_core::record::utc_minute(e.at_ns));
            }
            trash::Restored::Exists(p) => {
                skipped += 1;
                println!("skipped  {}: something is already there (use --to <dir>)", tilde(&p));
            }
            trash::Restored::Missing => {
                skipped += 1;
                println!("skipped  {}: its trash copy is gone", e.path);
            }
        }
    }
    if done + skipped > 1 {
        println!("{done} restored, {skipped} skipped. Times are UTC.");
    }
    Ok(())
}

fn cmd_ignore(path: &Path) -> Result<()> {
    let cfg = Config::load(&config::config_path()?)?;
    let (f, rel) = in_folder(&cfg, path)?;
    if rel.is_root() {
        bail!("that's the whole folder; use `worm folder remove`");
    }
    let is_dir = rel.to_path(&f.path).is_dir();
    let pattern = format!("/{}{}", rel, if is_dir { "/" } else { "" });
    let file = f.path.join(wormdrive_ignore::WORMIGNORE);
    let existing = std::fs::read_to_string(&file).unwrap_or_default();
    if existing.lines().any(|l| l.trim() == pattern) {
        println!("{pattern} is already in {}", tilde(&file));
        return Ok(());
    }
    let mut text = existing;
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(&pattern);
    text.push('\n');
    std::fs::write(&file, text).with_context(|| format!("writing {}", tilde(&file)))?;
    println!("Added {pattern} to {}. Files already synced stay on other devices.", tilde(&file));
    Ok(())
}

fn cmd_allow(path: &Path) -> Result<()> {
    let cfg = Config::load(&config::config_path()?)?;
    let (f, rel) = in_folder(&cfg, path)?;
    if rel.is_root() {
        bail!("the folder root is never held");
    }
    let (mut idx, _) = folder_index(&f)?;
    let key = rel.to_string();
    let existing = idx.held()?.into_iter().find(|h| h.path == key);
    let h = wormdrive_index::Held {
        path: key.clone(),
        files: existing.as_ref().map(|h| h.files).unwrap_or(0),
        bytes: existing.as_ref().map(|h| h.bytes).unwrap_or(0),
        since_ns: existing.as_ref().map(|h| h.since_ns).unwrap_or_else(wormdrive_core::now_ns),
        allowed: true,
    };
    idx.write(|w| w.held_upsert(&h))?;
    if existing.is_some_and(|h| !h.allowed) {
        println!("Syncing {key}/ now (wormdrived picks this up within a few seconds).");
    } else {
        println!("The big-directory guard will leave {key}/ alone.");
    }
    Ok(())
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
    eprintln!("\nThis is {}. To sync with another device: `worm pair` here, `worm join` there.", cfg.device.name);
    Ok(())
}

fn cmd_folder(c: FolderCmd) -> Result<()> {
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
        FolderCmd::Remove { dir } => {
            // A blind folder by its id (it has no directory of its own).
            let s = dir.to_string_lossy().to_lowercase();
            if !dir.exists() && s.len() >= 8 && cfg.folders.iter().any(|f| f.blind && f.id.starts_with(&s)) {
                cfg.folders.retain(|f| !(f.blind && f.id.starts_with(&s)));
                cfg.save(&path)?;
                println!("Stopped being a blind peer for {s} (its sealed data stays in the data dir).");
                service::config_changed();
                return Ok(());
            }
            let root = canonical_dir(&dir)?;
            let before = cfg.folders.len();
            cfg.folders.retain(|f| f.path != root);
            if cfg.folders.len() == before {
                bail!("{} is not a folder", tilde(&root));
            }
            cfg.save(&path)?;
            println!("Stopped syncing {} (files untouched).", tilde(&root));
            service::config_changed();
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
            println!("Saved addresses for {name}. (It syncs only once paired: `worm pair` / `worm join`.)");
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
        }
    }
    Ok(())
}

fn cmd_status(verbose: bool) -> Result<()> {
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
            for f in s.folders.iter().filter(|f| f.error.is_some()) {
                println!("  {} isn't syncing: {}", f.path, f.error.as_deref().unwrap_or_default());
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
            println!("  not scanned yet (start wormdrived)");
            continue;
        }
        let idx = Index::open_readonly(&index_path)?;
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
        if let Ok(root) = f.root_device() {
            let mut m = wormdrive_crypto::Membership::new(id, root);
            m.add(idx.members().unwrap_or_default());
            m.add_removals(idx.removals().unwrap_or_default());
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
            if let Ok(k) = config::load_folder_keys(&id)
                && let Some((e, _)) = k.last()
                && *e > 0
            {
                println!("  key       epoch {e} (rotated)");
            }
        } else {
            println!("  set up before pairing existed (M4): `worm folder remove` it and set it up again");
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
        // Repositories (docs/07): what's waiting, and refs kept from diverged history.
        let mut repos: Vec<&String> = files
            .iter()
            .filter(|(p, r)| {
                r.kind == wormdrive_core::FileKind::Dir
                    && r.local_state != wormdrive_index::LocalState::Ignored
                    && (p.as_str() == ".git" || p.ends_with("/.git"))
            })
            .map(|(p, _)| p)
            .collect();
        repos.sort();
        if !repos.is_empty() {
            let waiting: std::collections::HashSet<String> = idx.git_dirs_pending()?.into_iter().collect();
            let unpublished: std::collections::HashSet<String> = idx.git_dirs_local_newer()?.into_iter().collect();
            let label = |gd: &str| gd.strip_suffix("/.git").unwrap_or(".").to_string();
            let states: Vec<String> = repos
                .iter()
                .map(|gd| {
                    let mut s = label(gd);
                    if waiting.contains(gd.as_str()) {
                        s.push_str(" (changes waiting to be applied)");
                    } else if unpublished.contains(gd.as_str()) {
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
        // Tables from schema 3; an index a pre-M3 daemon still has open lacks them.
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
