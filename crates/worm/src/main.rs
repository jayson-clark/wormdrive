//! `worm`: the wormdrive command-line tool.

use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use rayon::prelude::*;
use std::sync::Arc;
use std::time::Instant;
use wormdrive_chunk::ChunkKey;
use wormdrive_core::config::{self, Config, FolderConfig, PeerEntry};
use wormdrive_core::{DeviceId, RelPath};
use wormdrive_crypto::keystore;

use wormdrive_ignore::{Check, Decision, GitMode, IgnoreConfig, IgnoreEngine, IgnoreTree};
use wormdrive_index::Index;
use wormdrive_scan::{ChangeKind, LiveScanner, LiveSink, ScanReport, Scanner};
use wormdrive_watch::{Batch, WatchConfig, Watcher};

use crate::fmt::{bytes, ms, num, tilde};

mod device;
mod fmt;
mod folder;
mod ignore;
mod pair;
mod restore;
mod scan;
mod service;
mod status;
mod update;

use folder::{cmd_folder, cmd_peer};
use ignore::{cmd_allow, cmd_check_ignore, cmd_ignore, cmd_ls_ignored, cmd_ls_rescued, describe_source, display_rel};
use restore::cmd_restore;
use scan::{cmd_scan, cmd_watch};
use status::cmd_status;

#[derive(Parser)]
#[command(name = "worm", version, about = "Fast, end-to-end encrypted, peer-to-peer file sync for developers")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Scan a folder into an index of its own, to see what would sync and how fast.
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
    /// Watch a folder, logging each batch of changes with per-stage latency. Like `scan`,
    /// it syncs nothing.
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
    /// Let a new device join this device's folders: shows a one-time code to paste
    /// into `worm join` on the other device.
    Pair {
        /// Only share these folders (default: all).
        #[arg(long = "folder")]
        folders: Vec<PathBuf>,
        /// Also show the code as a QR code.
        #[arg(long)]
        qr: bool,
        /// TCP port to wait on (default: the device's port, 7464).
        #[arg(long)]
        port: Option<u16>,
        /// Wait only on the tailnet address (the default in tailnet-only mode).
        #[arg(long)]
        tailnet: bool,
        /// For the menu bar app: say what happens as lines of JSON, and give up when the
        /// program that started this is gone.
        #[arg(long, hide = true)]
        json: bool,
    },
    /// Join the folders of another device, with the code `worm pair` shows there.
    Join {
        /// The whole code.
        code: String,
        /// Where the other device is, if not at the code's addresses: `host`,
        /// `host:port` or an IP.
        #[arg(long)]
        from: Option<String>,
        /// Where to put the folder (default: the same path as on the other device,
        /// relative to the home directory).
        #[arg(long)]
        to: Option<PathBuf>,
        /// Join as a blind peer: store and forward the folders' sealed data
        /// without their keys (a VPS, a NAS). Then `worm start`.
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
    /// Install the newest release, if this isn't it.
    Update,
    /// Other devices: connected or not, over what path, and how fast.
    Peers,
    /// Bring back versions that sync replaced or deleted (kept in trash for
    /// `trash_days`, 30 by default).
    Restore {
        /// A file or directory in a synced folder (it may no longer exist).
        path: PathBuf,
        /// The version that was in place at this time: `2h`, `3d`, `45m` ago, or
        /// `2026-12-01 22:04` (UTC). Default: the newest one in trash.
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
    Remove {
        /// The folder, or the start of its id.
        dir: PathBuf,
        /// Also delete what wormdrive keeps for it here: its keys, index and trash.
        #[arg(long)]
        purge: bool,
    },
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
        /// Keep this device, which the removed one had added, without asking
        /// (repeatable; `all` for all of them).
        #[arg(long = "keep")]
        keep: Vec<String>,
    },
    /// Give this device a new identity, to pair it again after it was removed.
    Reset,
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
    /// Folder root (default: the synced folder around it, else the nearest ancestor with a
    /// .wormignore or .git, else the current dir).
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
    /// The rules for `root`: a synced folder's own, with these flags on top.
    fn config(&self, root: &Path) -> Result<IgnoreConfig> {
        let cfg = Config::load(&config::config_path()?)?;
        let mut c = match cfg.folders.iter().find(|f| !f.blind && is_at(&f.path, root)) {
            Some(f) => wormdrive_ignore::folder_config(&cfg, f, root)?,
            None => IgnoreConfig::default(),
        };
        c.rescue &= !self.no_rescue;
        c.use_gitignore &= !self.no_gitignore;
        if self.no_git {
            c.git_mode = GitMode::Ignore;
        }
        Ok(c)
    }

    /// The folder root for commands that take paths inside a folder.
    fn root(&self, cwd: &Path) -> Result<PathBuf> {
        if let Some(r) = &self.root {
            return canonical_dir(r);
        }
        let cfg = Config::load(&config::config_path()?)?;
        if let Some(f) = cfg.folder_around(&canonical_dir(cwd)?) {
            return canonical_dir(&f.path);
        }
        let near = cwd.ancestors().find(|d| d.join(wormdrive_ignore::WORMIGNORE).is_file() || d.join(".git").is_dir());
        canonical_dir(near.unwrap_or(cwd))
    }
}

fn is_at(folder: &Path, root: &Path) -> bool {
    std::fs::canonicalize(folder).is_ok_and(|p| p == root)
}

/// `worm … | head -1`: no one reads the rest, which is no reason for a stack trace. (Not by
/// SIGPIPE, which would also end us when the daemon or another device closes a connection.)
fn end_with_the_reader() {
    let usual = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |p| {
        let why = p.payload_as_str().unwrap_or_default();
        if why.starts_with("failed printing to std") && why.contains("Broken pipe") {
            std::process::exit(141); // as if by SIGPIPE
        }
        usual(p);
    }));
}

fn main() {
    end_with_the_reader();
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
        Cmd::Pair { folders, qr, port, tailnet, json } => {
            let res = pair::pair(&folders, qr, port, tailnet, json);
            if let (true, Err(e)) = (json, &res) {
                pair::event("error", &format!("{e:#}"));
            }
            res
        }
        Cmd::Join { code, from, to, blind } => pair::join(&code, from.as_deref(), to.as_deref(), blind),
        Cmd::Device(DeviceCmd::List) => device::list(),
        Cmd::Device(DeviceCmd::Reset) => device::reset(),
        Cmd::Device(DeviceCmd::Remove { device, folder, keep }) => device::remove(&device, folder.as_deref(), &keep),
        Cmd::RecoveryKit { out } => pair::recovery_kit(out.as_deref()),
        Cmd::Recover { kit } => pair::recover(&kit),
        Cmd::Status { json: true, watch, .. } => service::status_json(watch),
        Cmd::Status { verbose, .. } => cmd_status(verbose),
        Cmd::Start => service::start(),
        Cmd::Stop { uninstall } => service::stop(uninstall),
        Cmd::Restart => service::restart(),
        Cmd::Update => update::cmd_update(),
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
        bail!("{} hasn't been scanned yet (`worm start` does)", tilde(&f.path));
    }
    Ok((Index::open(&path).with_context(|| format!("opening {}", path.display()))?, dir))
}

fn device_id() -> Result<DeviceId> {
    Ok(pair::device_key()?.id())
}

fn cmd_id() -> Result<()> {
    let cfg = Config::load(&config::config_path()?)?;
    let id = device_id()?;
    println!("{id}");
    eprintln!("\nThis is {}. To sync with another device: `worm pair` here, `worm join` there.", cfg.device.name);
    Ok(())
}
