//! macOS: one recursive FSEvents stream per folder root, with file-level events and
//! a ~5 ms latency (not the common 1 s default). Ignored paths still produce events;
//! the pipeline filters them in user space.

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc::Sender;
use std::time::Instant;

use notify::event::{AccessKind, AccessMode, EventKind, ModifyKind};
use notify::{Config, FsEventWatcher, RecursiveMode, Watcher};
use wormdrive_ignore::IgnoreTree;

use crate::WatchConfig;
use crate::event::{Msg, RawKind};

pub struct Guard {
    _watcher: FsEventWatcher,
}

pub fn start(root: &Path, _tree: Arc<IgnoreTree>, tx: Sender<Msg>, cfg: &WatchConfig) -> io::Result<Guard> {
    let handler = move |res: notify::Result<notify::Event>| {
        let at = Instant::now();
        let ev = match res {
            Ok(ev) => ev,
            Err(e) => {
                let _ = tx.send(Msg::Error(e.to_string()));
                return;
            }
        };
        if ev.need_rescan() {
            let reason = ev.info().unwrap_or("rescan").to_string();
            let _ = tx.send(Msg::Rescan { path: ev.paths.first().cloned(), reason, at });
            return;
        }
        let kind = match ev.kind {
            EventKind::Create(_) => RawKind::Created,
            EventKind::Modify(ModifyKind::Name(_)) => RawKind::Renamed,
            EventKind::Modify(ModifyKind::Metadata(_)) => RawKind::Meta,
            EventKind::Modify(_) => RawKind::Modified,
            EventKind::Remove(_) => RawKind::Removed,
            EventKind::Access(AccessKind::Close(AccessMode::Write)) => RawKind::Closed,
            EventKind::Access(_) => return,
            EventKind::Any | EventKind::Other => RawKind::Other,
        };
        for path in ev.paths {
            let _ = tx.send(Msg::Event { path, kind, at });
        }
    };
    let mut watcher = FsEventWatcher::new(handler, Config::default().with_fsevent_latency(cfg.fsevent_latency))
        .map_err(|e| io::Error::other(e.to_string()))?;
    watcher.watch(root, RecursiveMode::Recursive).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(Guard { _watcher: watcher })
}
