//! The big-directory guard (docs/guide/ignoring-files.md, "Big-directory guard").
//!
//! The most common way to sync something you didn't mean to is a new tool that
//! writes a huge build or cache directory no rule covers. The guard watches how fast
//! new files appear and, when one directory gains more than a threshold within a
//! window, holds it back: it's still indexed, but not published, until the user
//! either ignores it or says to sync it (`worm ignore` / `worm allow`).
//!
//! New files are attributed to the topmost directory that was itself created within
//! the window (so `android/app/.cxx/` gets the 12,000 files created deep inside it),
//! or else to their parent directory. Files directly in the folder root are never
//! held.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy)]
pub struct GuardConfig {
    pub window: Duration,
    pub max_files: u64,
    pub max_bytes: u64,
}

impl Default for GuardConfig {
    fn default() -> Self {
        GuardConfig { window: Duration::from_secs(60), max_files: 5_000, max_bytes: 500 * 1024 * 1024 }
    }
}

/// A directory that crossed a threshold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tripped {
    pub path: String,
    pub files: u64,
    pub bytes: u64,
}

pub struct Guard {
    cfg: GuardConfig,
    /// Directories created recently: roots of new subtrees.
    new_dirs: HashMap<String, Instant>,
    /// Per directory: new files in the window (when, size).
    events: HashMap<String, VecDeque<(Instant, u64)>>,
}

impl Guard {
    pub fn new(cfg: GuardConfig) -> Guard {
        Guard { cfg, new_dirs: HashMap::new(), events: HashMap::new() }
    }

    /// Feed newly added paths: `(path, is_dir, size)`. `exempt(dir)` says a
    /// directory is already held or allowed (including by an ancestor). Returns the
    /// directories that crossed a threshold with this batch.
    pub fn observe(
        &mut self,
        now: Instant,
        added: &[(String, bool, u64)],
        exempt: &dyn Fn(&str) -> bool,
    ) -> Vec<Tripped> {
        let window = self.cfg.window;
        self.new_dirs.retain(|_, t| now.duration_since(*t) < window);
        for q in self.events.values_mut() {
            while q.front().is_some_and(|(t, _)| now.duration_since(*t) >= window) {
                q.pop_front();
            }
        }
        self.events.retain(|_, q| !q.is_empty());

        // Directories first, so files in the same batch find their new subtree.
        let mut sorted: Vec<&(String, bool, u64)> = added.iter().collect();
        sorted.sort_by(|a, b| (!a.1, &a.0).cmp(&(!b.1, &b.0)));
        let mut touched: Vec<String> = Vec::new();
        for (path, is_dir, size) in sorted {
            let top_new = ancestors(path).into_iter().rev().find(|a| self.new_dirs.contains_key(*a));
            if *is_dir {
                if top_new.is_none() {
                    self.new_dirs.insert(path.clone(), now);
                }
                continue;
            }
            let dir = match top_new {
                Some(d) => d.to_string(),
                None => match path.rsplit_once('/') {
                    Some((parent, _)) => parent.to_string(),
                    None => continue, // the folder root is never held
                },
            };
            if exempt(&dir) {
                continue;
            }
            self.events.entry(dir.clone()).or_default().push_back((now, *size));
            if !touched.contains(&dir) {
                touched.push(dir);
            }
        }
        let mut out = Vec::new();
        for dir in touched {
            let Some(q) = self.events.get(&dir) else { continue };
            let files = q.len() as u64;
            let bytes: u64 = q.iter().map(|(_, s)| s).sum();
            if files > self.cfg.max_files || bytes > self.cfg.max_bytes {
                self.events.remove(&dir);
                out.push(Tripped { path: dir, files, bytes });
            }
        }
        out
    }
}

/// Proper ancestors of a relative path, nearest first (`a/b/c` → `a/b`, `a`).
fn ancestors(path: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut cur = path;
    while let Some((p, _)) = cur.rsplit_once('/') {
        out.push(p);
        cur = p;
    }
    out
}

/// Is `path` `dir` or below it?
pub fn under(path: &str, dir: &str) -> bool {
    path == dir || (path.len() > dir.len() && path.starts_with(dir) && path.as_bytes()[dir.len()] == b'/')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> GuardConfig {
        GuardConfig { window: Duration::from_secs(60), max_files: 10, max_bytes: 1000 }
    }

    #[test]
    fn new_subtree_is_attributed_to_its_root() {
        let mut g = Guard::new(cfg());
        let t = Instant::now();
        let mut batch = vec![("app/.cxx".to_string(), true, 0)];
        batch.push(("app/.cxx/a".into(), true, 0));
        for i in 0..11 {
            batch.push((format!("app/.cxx/a/f{i}.o"), false, 1));
        }
        let tripped = g.observe(t, &batch, &|_| false);
        assert_eq!(tripped, vec![Tripped { path: "app/.cxx".into(), files: 11, bytes: 11 }]);
    }

    #[test]
    fn rate_over_window_and_exemptions() {
        let mut g = Guard::new(cfg());
        let t = Instant::now();
        // 6 files now, 6 more 61 s later: never more than 10 within the window.
        let six: Vec<_> = (0..6).map(|i| (format!("photos/{i}.jpg"), false, 10)).collect();
        assert!(g.observe(t, &six, &|_| false).is_empty());
        let six2: Vec<_> = (6..12).map(|i| (format!("photos/{i}.jpg"), false, 10)).collect();
        assert!(g.observe(t + Duration::from_secs(61), &six2, &|_| false).is_empty());
        // Bytes threshold.
        let big = vec![("photos/x.raw".to_string(), false, 2000)];
        assert_eq!(g.observe(t + Duration::from_secs(62), &big, &|_| false).len(), 1);
        // Exempt directories never trip.
        let many: Vec<_> = (0..50).map(|i| (format!("ok/{i}"), false, 1)).collect();
        assert!(g.observe(t, &many, &|d| under(d, "ok")).is_empty());
        // The root is never held.
        let root: Vec<_> = (0..50).map(|i| (format!("{i}"), false, 1)).collect();
        assert!(g.observe(t, &root, &|_| false).is_empty());
    }

    #[test]
    fn under_is_component_aware() {
        assert!(under("a/b", "a"));
        assert!(under("a", "a"));
        assert!(!under("ab", "a"));
        assert!(!under("a", "a/b"));
    }
}
