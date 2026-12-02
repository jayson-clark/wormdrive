//! `worm`: the wormdrive command-line tool.

mod fmt;

use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use rayon::prelude::*;
use std::sync::Arc;
use std::time::Instant;
use wormdrive_chunk::ChunkKey;
use wormdrive_core::RelPath;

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
    };
    if let Err(e) = res {
        eprintln!("worm: {e:#}");
        std::process::exit(1);
    }
}

/// The folder's index: `explicit`, or the per-folder default.
fn open_index(root: &Path, explicit: Option<PathBuf>) -> Result<(Index, PathBuf)> {
    let index_path = match explicit {
        Some(p) => p,
        None => {
            let d = folder_state_dir(root)?;
            std::fs::create_dir_all(&d).with_context(|| format!("creating {}", d.display()))?;
            d.join("index.db")
        }
    };
    let index = Index::open(&index_path).with_context(|| format!("opening index {}", index_path.display()))?;
    Ok((index, index_path))
}

fn cmd_watch(dir: &Path, index_path: Option<PathBuf>, verbose: bool, rules: &RuleArgs) -> Result<()> {
    let root = canonical_dir(rules.root.as_deref().unwrap_or(dir))?;
    let (index, index_path) = open_index(&root, index_path)?;
    let key = ChunkKey::derive(&index.dev_folder_key()?);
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
    let (mut index, index_path) = open_index(&root, index_path)?;
    let engine = IgnoreEngine::new(&root, rules.config());
    let key = ChunkKey::derive(&index.dev_folder_key()?);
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

/// Per-folder state directory. Until folders are registered by id (M2/M4), it's
/// keyed by the folder's canonical path.
fn folder_state_dir(root: &Path) -> Result<PathBuf> {
    let hash = blake3::hash(root.as_os_str().as_encoded_bytes()).to_hex();
    Ok(data_dir()?.join("folders").join(format!("path-{}", &hash[..16])))
}

/// `$WORMDRIVE_DATA_DIR`, else the platform data dir (docs/01-architecture.md, "Where state lives").
fn data_dir() -> Result<PathBuf> {
    if let Some(d) = std::env::var_os("WORMDRIVE_DATA_DIR").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(d));
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).context("HOME is not set")?;
    if cfg!(target_os = "macos") {
        return Ok(home.join("Library/Application Support/wormdrive"));
    }
    let base = std::env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".local/share"));
    Ok(base.join("wormdrive"))
}
