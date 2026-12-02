//! Parallel, ignore-pruned directory walk.

use std::ffi::OsString;
use std::fs::{self, DirEntry, FileType};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc;

use wormdrive_core::{FileKind, RelPath, RelPathError};
use wormdrive_ignore::{DirCtx, DirListing, IgnoreEngine, marker_matches};

/// Stat fields the index compares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stat {
    pub size: u64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub inode: u64,
    pub mode: u32,
}

impl Stat {
    pub fn of(md: &fs::Metadata) -> Stat {
        Stat {
            size: md.size(),
            mtime_ns: md.mtime().saturating_mul(1_000_000_000).saturating_add(md.mtime_nsec()),
            ctime_ns: md.ctime().saturating_mul(1_000_000_000).saturating_add(md.ctime_nsec()),
            inode: md.ino(),
            mode: md.mode(),
        }
    }

    pub fn lstat(path: &Path) -> std::io::Result<Stat> {
        fs::symlink_metadata(path).map(|m| Stat::of(&m))
    }

    /// Content is unchanged as far as stat can tell (mode is compared separately).
    pub fn same_content_stat(&self, other: &Stat) -> bool {
        self.size == other.size
            && self.mtime_ns == other.mtime_ns
            && self.ctime_ns == other.ctime_ns
            && self.inode == other.inode
    }
}

/// A tracked (not ignored) entry found on disk.
#[derive(Debug, Clone)]
pub struct Entry {
    pub rel: RelPath,
    pub abs: PathBuf,
    /// The on-disk relative path bytes, when they differ from `rel` (e.g. NFD names).
    pub disk_name: Option<Vec<u8>>,
    pub kind: FileKind,
    pub stat: Stat,
    pub symlink_target: Option<Vec<u8>>,
}

/// An ignored entry. Directories are pruned: nothing below them is visited.
#[derive(Debug, Clone)]
pub struct IgnoredEntry {
    pub rel: RelPath,
    pub is_dir: bool,
    pub decision: wormdrive_ignore::Decision,
}

#[derive(Debug, Default)]
pub struct Walk {
    pub entries: Vec<Entry>,
    pub ignored: Vec<IgnoredEntry>,
    /// Synced only thanks to the rescue list.
    pub rescued: Vec<RelPath>,
    /// Names that aren't valid UTF-8 (not synced in v1).
    pub non_utf8: Vec<PathBuf>,
    /// Paths whose state is unknown because reading them failed. Anything at or
    /// below them must be left alone, not treated as deleted.
    pub failed: Vec<(RelPath, String)>,
}

impl Walk {
    pub fn is_failed(&self, rel: &RelPath) -> bool {
        self.failed.iter().any(|(f, _)| rel.starts_with(f))
    }
}

/// A directory's entries, sorted by name.
struct Listing {
    names: Vec<(String, bool)>,
}

impl Listing {
    fn new(entries: &[(DirEntry, OsString, Option<FileType>)]) -> Listing {
        let mut names: Vec<(String, bool)> = entries
            .iter()
            .filter_map(|(_, n, ft)| Some((n.to_str()?.to_string(), ft.is_some_and(|t| t.is_dir()))))
            .collect();
        names.sort_unstable();
        Listing { names }
    }
}

impl DirListing for Listing {
    fn entry(&self, name: &str) -> Option<bool> {
        self.names.binary_search_by(|(n, _)| n.as_str().cmp(name)).ok().map(|i| self.names[i].1)
    }

    fn any_matches(&self, pattern: &str) -> bool {
        self.names.iter().any(|(n, _)| marker_matches(pattern, n))
    }
}

/// Walk the engine's root, pruning ignored directories.
pub fn walk(engine: &IgnoreEngine) -> Walk {
    walk_from(engine, Start::Root, RelPath::root())
}

/// Walk below directory `rel`, whose context is `ctx` (from an `IgnoreTree`). The
/// directory itself is not included.
pub fn walk_entered(engine: &IgnoreEngine, ctx: Arc<DirCtx>, rel: RelPath) -> Walk {
    walk_from(engine, Start::Entered(ctx), rel)
}

enum Start {
    Root,
    /// Enter the directory as a child of this context.
    Child(Arc<DirCtx>),
    /// Already entered.
    Entered(Arc<DirCtx>),
}

fn walk_from(engine: &IgnoreEngine, start: Start, rel: RelPath) -> Walk {
    let (tx, rx) = mpsc::channel::<Walk>();
    let abs = rel.to_path(engine.root());
    rayon::scope(|s| visit(s, engine, start, rel, abs, tx));
    let mut out = Walk::default();
    for part in rx {
        out.entries.extend(part.entries);
        out.ignored.extend(part.ignored);
        out.rescued.extend(part.rescued);
        out.non_utf8.extend(part.non_utf8);
        out.failed.extend(part.failed);
    }
    out
}

fn visit<'s>(
    scope: &rayon::Scope<'s>,
    engine: &'s IgnoreEngine,
    start: Start,
    rel: RelPath,
    abs: PathBuf,
    tx: mpsc::Sender<Walk>,
) {
    let mut out = Walk::default();
    let entries = match read_dir(&abs) {
        Ok(e) => e,
        Err(e) => {
            out.failed.push((rel, e.to_string()));
            let _ = tx.send(out);
            return;
        }
    };
    let listing = Listing::new(&entries);
    let ctx = match start {
        Start::Root => engine.root_ctx(&listing),
        Start::Child(p) => engine.enter(&p, rel.clone(), &listing),
        Start::Entered(ctx) => ctx,
    };
    let root = engine.root();

    for (entry, name, ft) in entries {
        let child_abs = abs.join(&name);
        let child_rel = match rel.join_os(&name) {
            Ok(r) => r,
            Err(RelPathError::NotUtf8) => {
                out.non_utf8.push(child_abs);
                continue;
            }
            Err(e) => {
                out.failed.push((rel.clone(), format!("{}: {e}", child_abs.display())));
                continue;
            }
        };
        let Some(ft) = ft else {
            out.failed.push((child_rel, "could not read file type".into()));
            continue;
        };
        let is_dir = ft.is_dir();
        let decision = engine.decide(&ctx, &child_rel, is_dir, &listing);
        if decision.ignored {
            out.ignored.push(IgnoredEntry { rel: child_rel, is_dir, decision });
            continue;
        }
        if decision.rescued {
            out.rescued.push(child_rel.clone());
        }
        let md = match entry.metadata() {
            Ok(m) => m,
            Err(e) => {
                // Vanished between readdir and stat: let the next event or scan sort it out.
                out.failed.push((child_rel, e.to_string()));
                continue;
            }
        };
        let e = match entry_for(root, child_rel.clone(), child_abs.clone(), &md) {
            Ok(Some(e)) => e,
            Ok(None) => continue, // sockets, fifos, devices: not synced
            Err(e) => {
                out.failed.push((child_rel, e.to_string()));
                continue;
            }
        };
        if is_dir {
            let (ctx, rel, abs, tx) = (ctx.clone(), child_rel, child_abs, tx.clone());
            scope.spawn(move |s| visit(s, engine, Start::Child(ctx), rel, abs, tx));
        }
        out.entries.push(e);
    }
    let _ = tx.send(out);
}

/// Build an entry from `lstat` metadata. `None` for things that don't sync (sockets,
/// fifos, devices).
pub fn entry_for(root: &Path, rel: RelPath, abs: PathBuf, md: &fs::Metadata) -> std::io::Result<Option<Entry>> {
    let ft = md.file_type();
    let kind = if ft.is_dir() {
        FileKind::Dir
    } else if ft.is_symlink() {
        FileKind::Symlink
    } else if ft.is_file() {
        FileKind::File
    } else {
        return Ok(None);
    };
    let symlink_target =
        if kind == FileKind::Symlink { Some(fs::read_link(&abs)?.as_os_str().as_bytes().to_vec()) } else { None };
    let disk_rel = abs.strip_prefix(root).unwrap_or(&abs).as_os_str().as_bytes();
    let disk_name = (disk_rel != rel.as_str().as_bytes()).then(|| disk_rel.to_vec());
    Ok(Some(Entry { rel, abs, disk_name, kind, stat: Stat::of(md), symlink_target }))
}

fn read_dir(dir: &Path) -> std::io::Result<Vec<(DirEntry, OsString, Option<FileType>)>> {
    let mut out = Vec::new();
    for e in fs::read_dir(dir)? {
        let e = e?;
        let name = e.file_name();
        let ft = e.file_type().ok();
        out.push((e, name, ft));
    }
    Ok(out)
}

/// Files and bytes under `path` (not following symlinks), counted in parallel.
pub fn disk_usage(path: &Path) -> (u64, u64) {
    use rayon::prelude::*;
    let Ok(md) = fs::symlink_metadata(path) else { return (0, 0) };
    if !md.is_dir() {
        return (1, md.size());
    }
    let Ok(rd) = fs::read_dir(path) else { return (0, 0) };
    let children: Vec<PathBuf> = rd.filter_map(|e| Some(e.ok()?.path())).collect();
    children.par_iter().map(|c| disk_usage(c)).reduce(|| (0, 0), |a, b| (a.0 + b.0, a.1 + b.1))
}
