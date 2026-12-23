//! Linux: a custom inotify backend. inotify isn't recursive, so we add one watch per
//! directory, and only for directories that aren't ignored. That keeps us far below
//! `max_user_watches` even in monorepos (no watches inside `node_modules`), which is
//! why we don't use `notify`'s recursive mode.

use std::collections::{BTreeSet, HashMap};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Seek};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::Sender;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use inotify::{EventMask, Inotify, WatchDescriptor, WatchMask};
use wormdrive_core::RelPath;
use wormdrive_ignore::{IgnoreTree, RuleImpact, conditional_children, rule_impact};

use crate::WatchConfig;
use crate::event::{Msg, RawKind};

const MASK: WatchMask = WatchMask::CREATE
    .union(WatchMask::DELETE)
    .union(WatchMask::MODIFY)
    .union(WatchMask::CLOSE_WRITE)
    .union(WatchMask::MOVED_FROM)
    .union(WatchMask::MOVED_TO)
    .union(WatchMask::ATTRIB)
    .union(WatchMask::DONT_FOLLOW)
    .union(WatchMask::ONLYDIR)
    .union(WatchMask::EXCL_UNLINK);

pub struct Guard {
    stop: OwnedFd,
    thread: Option<JoinHandle<()>>,
}

impl Drop for Guard {
    fn drop(&mut self) {
        let one: u64 = 1;
        // SAFETY: writing 8 bytes from a valid u64 to an eventfd we own.
        unsafe { libc::write(self.stop.as_raw_fd(), (&one as *const u64).cast(), 8) };
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

struct State {
    inotify: Inotify,
    root: PathBuf,
    tree: Arc<IgnoreTree>,
    tx: Sender<Msg>,
    dirs: HashMap<WatchDescriptor, RelPath>,
    watches: HashMap<RelPath, WatchDescriptor>,
    /// Directories to try again: unreadable, or over the limit.
    lost: BTreeSet<RelPath>,
    every: Duration,
    /// The limit on watches is reached, and whether the sink knows.
    limit: bool,
    told: bool,
    /// The kernel's list of mounts, and those that concern the folder: a directory where a
    /// disk is mounted or not is another one, without an event.
    mountinfo: Option<File>,
    mounts: BTreeSet<Mount>,
}

/// A mount's id, and where it is.
type Mount = (Vec<u8>, PathBuf);

pub fn start(root: &Path, tree: Arc<IgnoreTree>, tx: Sender<Msg>, cfg: &WatchConfig) -> io::Result<Guard> {
    // SAFETY: plain syscall; the result is checked before use.
    let efd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
    if efd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `efd` is a fresh descriptor that nothing else owns.
    let stop = unsafe { OwnedFd::from_raw_fd(efd) };
    let mut st = State {
        inotify: Inotify::init()?,
        root: root.to_path_buf(),
        tree,
        tx,
        dirs: HashMap::new(),
        watches: HashMap::new(),
        lost: BTreeSet::new(),
        every: cfg.rewatch,
        limit: false,
        told: false,
        mountinfo: File::open("/proc/self/mountinfo").ok(),
        mounts: BTreeSet::new(),
    };
    st.mounts = st.read_mounts();
    // Watch everything before returning, so no event after `start` is missed.
    st.add_tree(&RelPath::root());
    st.tell();
    let thread = std::thread::Builder::new().name("wormdrive-inotify".into()).spawn(move || st.run(efd))?;
    Ok(Guard { stop, thread: Some(thread) })
}

impl State {
    fn run(mut self, stop_fd: i32) {
        let mut buf = vec![0u8; 256 * 1024];
        let mut next = Instant::now() + self.every;
        loop {
            let mounts = self.mountinfo.as_ref().map_or(-1, |f| f.as_raw_fd()); // (-1 is skipped)
            let mut fds = [
                libc::pollfd { fd: self.inotify.as_raw_fd(), events: libc::POLLIN, revents: 0 },
                libc::pollfd { fd: stop_fd, events: libc::POLLIN, revents: 0 },
                libc::pollfd { fd: mounts, events: libc::POLLPRI, revents: 0 },
            ];
            let wait = if self.lost.is_empty() {
                -1
            } else {
                next.saturating_duration_since(Instant::now()).as_millis().min(3_600_000) as i32 + 1
            };
            // SAFETY: `fds` is a valid array of three pollfds.
            let n = unsafe { libc::poll(fds.as_mut_ptr(), 3, wait) };
            if n < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                let _ = self.tx.send(Msg::Error(format!("inotify poll: {}", io::Error::last_os_error())));
                return;
            }
            if fds[1].revents != 0 {
                return;
            }
            if fds[2].revents != 0 {
                self.mounts_changed();
            }
            if !self.lost.is_empty() && Instant::now() >= next {
                self.find_lost();
                next = Instant::now() + self.every;
            }
            if fds[0].revents == 0 {
                self.tell();
                continue;
            }
            let at = Instant::now();
            let events: Vec<(WatchDescriptor, EventMask, Option<OsString>)> = match self.inotify.read_events(&mut buf) {
                Ok(evs) => evs.map(|e| (e.wd, e.mask, e.name.map(|n| n.to_os_string()))).collect(),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => {
                    let _ = self.tx.send(Msg::Error(format!("inotify read: {e}")));
                    return;
                }
            };
            for (wd, mask, name) in events {
                self.handle(wd, mask, name, at);
            }
            self.tell();
        }
    }

    fn handle(&mut self, wd: WatchDescriptor, mask: EventMask, name: Option<OsString>, at: Instant) {
        if mask.contains(EventMask::Q_OVERFLOW) {
            let _ = self.tx.send(Msg::Rescan { path: None, reason: "inotify queue overflow".into(), at });
            return;
        }
        let Some(dir) = self.dirs.get(&wd).cloned() else { return };
        if mask.contains(EventMask::IGNORED) {
            // The kernel dropped the watch (directory deleted or unmounted).
            self.dirs.remove(&wd);
            if self.watches.get(&dir) == Some(&wd) {
                self.watches.remove(&dir);
            }
            return;
        }
        let Some(name) = name else { return };
        let Ok(rel) = dir.join_os(&name) else { return }; // non-UTF-8: not synced in v1
        let is_dir = mask.contains(EventMask::ISDIR);

        if is_dir && mask.intersects(EventMask::MOVED_FROM | EventMask::DELETE) {
            // A moved directory keeps its watches under the old path: drop them.
            self.remove_tree(&rel);
        }
        if is_dir && mask.intersects(EventMask::CREATE | EventMask::MOVED_TO) && !self.tree.dir(&rel).is_ignored() {
            // Files created before the watch existed are found by the pipeline's
            // subtree scan of the new directory.
            self.add_tree(&rel);
        }
        if mask.intersects(
            EventMask::CREATE
                | EventMask::DELETE
                | EventMask::MOVED_FROM
                | EventMask::MOVED_TO
                | EventMask::MODIFY
                | EventMask::CLOSE_WRITE,
        ) {
            match rule_impact(&rel) {
                Some(RuleImpact::Subtree(d)) => self.resync(&d),
                Some(RuleImpact::Index) => {
                    for p in self.tree.index_changed(&rel) {
                        // Its directory may have been ignored until now.
                        let parent = p.parent().unwrap_or_default();
                        if !self.watches.contains_key(&parent) && !self.tree.dir(&parent).is_ignored() {
                            self.watch_parents(&parent);
                        }
                        let path = p.to_path(&self.root);
                        let _ = self.tx.send(Msg::Event { path, kind: RawKind::Modified, at });
                    }
                }
                Some(RuleImpact::Children(d)) => {
                    for c in conditional_children(&self.root, &d) {
                        self.resync(&c);
                    }
                }
                None => {}
            }
        }

        let kind = if mask.contains(EventMask::CLOSE_WRITE) {
            RawKind::Closed
        } else if mask.contains(EventMask::MOVED_TO) {
            RawKind::Renamed
        } else if mask.intersects(EventMask::DELETE | EventMask::MOVED_FROM) {
            RawKind::Removed
        } else if mask.contains(EventMask::CREATE) {
            RawKind::Created
        } else if mask.contains(EventMask::MODIFY) {
            RawKind::Modified
        } else if mask.contains(EventMask::ATTRIB) {
            RawKind::Meta
        } else {
            return;
        };
        let _ = self.tx.send(Msg::Event { path: rel.to_path(&self.root), kind, at });
    }

    /// Watch `rel` and every non-ignored directory below it.
    fn add_tree(&mut self, rel: &RelPath) {
        let mut stack = vec![rel.clone()];
        while let Some(d) = stack.pop() {
            if self.watches.contains_key(&d) {
                // Already watched; children may still be missing (after a resync).
            } else {
                match self.inotify.watches().add(d.to_path(&self.root), MASK) {
                    Ok(wd) => {
                        self.dirs.insert(wd.clone(), d.clone());
                        self.watches.insert(d.clone(), wd);
                    }
                    Err(e) if e.raw_os_error() == Some(libc::ENOSPC) => {
                        self.limit = true;
                        self.lost.insert(d);
                        self.lost.extend(stack);
                        return;
                    }
                    Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                        self.lost.insert(d);
                        continue;
                    }
                    Err(_) => continue, // vanished
                }
            }
            let Ok(rd) = std::fs::read_dir(d.to_path(&self.root)) else { continue };
            for e in rd.flatten() {
                if !e.file_type().is_ok_and(|t| t.is_dir()) {
                    continue;
                }
                let Ok(child) = d.join_os(&e.file_name()) else { continue };
                if !self.tree.dir(&child).is_ignored() {
                    stack.push(child);
                }
            }
        }
    }

    /// Tell the sink if directories aren't watched, once, and when they are again.
    fn tell(&mut self) {
        // (Unreadable ones are reported by the scan.)
        if self.limit == self.told {
            return;
        }
        self.told = self.limit;
        let why = self.limit.then(|| {
            format!(
                "not all directories are watched, so changes in some are only found by the hourly scan: inotify's \
                 limit is reached ({} watches). Raise fs.inotify.max_user_watches, or ignore more directories",
                self.watches.len()
            )
        });
        let _ = self.tx.send(Msg::Unwatched(why));
    }

    /// Try the directories again that couldn't be watched. What changed in them meanwhile
    /// has to be looked for.
    fn find_lost(&mut self) {
        self.limit = false;
        for d in std::mem::take(&mut self.lost) {
            if self.tree.dir(&d).is_ignored() || self.watches.contains_key(&d) {
                continue;
            }
            self.add_tree(&d);
            if self.watches.contains_key(&d) {
                self.rescan(&d, "it can be watched again");
            }
        }
    }

    fn rescan(&self, d: &RelPath, reason: &str) {
        let path = Some(d.to_path(&self.root)).filter(|_| !d.is_root());
        let _ = self.tx.send(Msg::Rescan { path, reason: reason.into(), at: Instant::now() });
    }

    fn mounts_changed(&mut self) {
        let now = self.read_mounts();
        let changed: BTreeSet<PathBuf> = now.symmetric_difference(&self.mounts).map(|(_, p)| p.clone()).collect();
        self.mounts = now;
        for p in changed {
            // At or above the root, it's another folder now: the scan sees that.
            let rel = p.strip_prefix(&self.root).ok().and_then(|p| RelPath::from_path(p).ok()).unwrap_or_default();
            if self.tree.dir(&rel).is_ignored() {
                continue;
            }
            self.remove_tree(&rel);
            self.add_tree(&rel);
            self.rescan(&rel, "a disk was mounted or unmounted");
        }
    }

    /// The mounts at, above and below the root.
    fn read_mounts(&mut self) -> BTreeSet<Mount> {
        let mut text = Vec::new();
        let read = self.mountinfo.as_mut().map(|f| f.rewind().and_then(|()| f.read_to_end(&mut text)));
        if !matches!(read, Some(Ok(_))) {
            return BTreeSet::new();
        }
        let ours = |p: &Path| p.starts_with(&self.root) || self.root.starts_with(p);
        text.split(|b| *b == b'\n').filter_map(mount).filter(|(_, p)| ours(p)).collect()
    }

    /// Watch the highest unwatched directory above `dir` (or `dir`), and what's below it.
    fn watch_parents(&mut self, dir: &RelPath) {
        let mut top = dir.clone();
        while let Some(p) = top.parent().filter(|p| !self.watches.contains_key(p)) {
            top = p;
        }
        self.add_tree(&top);
    }

    /// Stop watching `rel` and everything below it.
    fn remove_tree(&mut self, rel: &RelPath) {
        let gone: Vec<RelPath> = self.watches.keys().filter(|p| p.starts_with(rel)).cloned().collect();
        for p in gone {
            if let Some(wd) = self.watches.remove(&p) {
                self.dirs.remove(&wd);
                let _ = self.inotify.watches().remove(wd);
            }
        }
    }

    /// Rules for `rel`'s subtree changed: watch newly un-ignored dirs, drop newly ignored ones.
    fn resync(&mut self, rel: &RelPath) {
        self.tree.invalidate_subtree(rel);
        let now_ignored: Vec<RelPath> =
            self.watches.keys().filter(|p| p.starts_with(rel) && self.tree.dir(p).is_ignored()).cloned().collect();
        for p in now_ignored {
            self.remove_tree(&p);
        }
        if !self.tree.dir(rel).is_ignored() {
            self.add_tree(rel);
        }
    }
}

/// A line of `/proc/self/mountinfo`: the first field is the id, the fifth the path, with
/// spaces and the like as `\\040`.
fn mount(line: &[u8]) -> Option<Mount> {
    let mut fields = line.split(|b| *b == b' ');
    let id = fields.next()?.to_vec();
    let escaped = fields.nth(3)?;
    let mut path = Vec::with_capacity(escaped.len());
    let mut rest = escaped;
    while let Some((&b, tail)) = rest.split_first() {
        let octal = tail.get(..3).and_then(|t| std::str::from_utf8(t).ok()).and_then(|t| u8::from_str_radix(t, 8).ok());
        match octal.filter(|_| b == b'\\') {
            Some(c) => {
                path.push(c);
                rest = &tail[3..];
            }
            None => {
                path.push(b);
                rest = tail;
            }
        }
    }
    Some((id, PathBuf::from(OsStr::from_bytes(&path))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_lines() {
        let line = br"36 35 98:0 /mnt1 /my\040disk/a rw,noatime master:1 - ext3 /dev/root rw";
        assert_eq!(mount(line), Some((b"36".to_vec(), PathBuf::from("/my disk/a"))));
        assert_eq!(mount(b""), None);
    }
}
