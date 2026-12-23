//! A cached view of which directories are ignored, for evaluating paths one at a
//! time (filesystem events) instead of in a top-down walk.
//!
//! Each directory's evaluation context is computed once and kept until a change
//! that could affect it invalidates it: a rule file (`.wormignore`, `.gitignore`,
//! `.git/info/exclude`), a `.git` directory appearing or disappearing, or a
//! marker file (`Cargo.toml`, `package.json`, …) next to it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use wormdrive_core::RelPath;

use crate::{Decision, DirCtx, FsListing, IgnoreEngine, builtin};

#[derive(Clone)]
enum DirState {
    Tracked(Arc<DirCtx>),
    /// The directory itself is ignored (not an ancestor).
    Ignored(Decision),
}

/// Result of looking up a directory or a path.
#[derive(Clone)]
pub enum Lookup {
    /// Not ignored. For directories, carries their context.
    Tracked { ctx: Option<Arc<DirCtx>>, rescued: bool },
    /// Ignored, because of the rule at `at` (the path itself or an ancestor).
    Ignored { at: RelPath, decision: Decision },
}

impl Lookup {
    pub fn is_ignored(&self) -> bool {
        matches!(self, Lookup::Ignored { .. })
    }
}

pub struct IgnoreTree {
    engine: Arc<IgnoreEngine>,
    dirs: Mutex<HashMap<RelPath, DirState>>,
}

impl IgnoreTree {
    pub fn new(engine: Arc<IgnoreEngine>) -> Self {
        IgnoreTree { engine, dirs: Mutex::new(HashMap::new()) }
    }

    pub fn engine(&self) -> &Arc<IgnoreEngine> {
        &self.engine
    }

    /// Context of directory `rel`, or why it's ignored.
    pub fn dir(&self, rel: &RelPath) -> Lookup {
        let mut dirs = self.dirs.lock().unwrap();
        self.dir_locked(&mut dirs, rel)
    }

    fn dir_locked(&self, dirs: &mut HashMap<RelPath, DirState>, rel: &RelPath) -> Lookup {
        if let Some(state) = dirs.get(rel) {
            return match state {
                DirState::Tracked(ctx) => Lookup::Tracked { ctx: Some(ctx.clone()), rescued: false },
                DirState::Ignored(d) => Lookup::Ignored { at: rel.clone(), decision: d.clone() },
            };
        }
        let root = self.engine.root();
        let Some(parent) = rel.parent() else {
            let ctx = self.engine.root_ctx(&FsListing::new(root));
            dirs.insert(rel.clone(), DirState::Tracked(ctx.clone()));
            return Lookup::Tracked { ctx: Some(ctx), rescued: false };
        };
        let pctx = match self.dir_locked(dirs, &parent) {
            Lookup::Tracked { ctx, .. } => ctx.expect("directories carry a context"),
            ignored => return ignored,
        };
        let d = self.engine.decide(&pctx, rel, true, &FsListing::new(parent.to_path(root)));
        if d.ignored {
            dirs.insert(rel.clone(), DirState::Ignored(d.clone()));
            return Lookup::Ignored { at: rel.clone(), decision: d };
        }
        let ctx = self.engine.enter(&pctx, rel.clone(), &FsListing::new(rel.to_path(root)), &d);
        dirs.insert(rel.clone(), DirState::Tracked(ctx.clone()));
        Lookup::Tracked { ctx: Some(ctx), rescued: d.rescued }
    }

    /// Is `rel` (or one of its ancestors) ignored? Directories are cached; files are
    /// decided on every call.
    pub fn lookup(&self, rel: &RelPath, is_dir: bool) -> Lookup {
        if is_dir || rel.is_root() {
            return self.dir(rel);
        }
        let mut dirs = self.dirs.lock().unwrap();
        let parent = rel.parent().unwrap_or_default();
        let pctx = match self.dir_locked(&mut dirs, &parent) {
            Lookup::Tracked { ctx, .. } => ctx.expect("directories carry a context"),
            ignored => return ignored,
        };
        drop(dirs);
        let d = self.engine.decide(&pctx, rel, false, &FsListing::new(parent.to_path(self.engine.root())));
        if d.ignored {
            Lookup::Ignored { at: rel.clone(), decision: d }
        } else {
            Lookup::Tracked { ctx: None, rescued: d.rescued }
        }
    }

    /// Why rules that apply to `rel`, an entry of a directory, couldn't be read, if so
    /// ([`DirCtx::unreadable`]).
    pub fn unreadable(&self, rel: &RelPath) -> Option<String> {
        let parent = rel.parent()?;
        let why = |l: Lookup| match l {
            Lookup::Tracked { ctx: Some(ctx), .. } => ctx.unreadable().map(String::from),
            _ => None,
        };
        why(self.dir(&parent))?;
        // It may have changed since.
        self.invalidate_subtree(&RelPath::root());
        why(self.dir(&parent))
    }

    /// Forget `rel` and everything cached below it.
    pub fn invalidate_subtree(&self, rel: &RelPath) {
        self.dirs.lock().unwrap().retain(|k, _| !k.starts_with(rel));
    }

    /// The git index at `rel` changed: what git tracks now and didn't before. Rules don't
    /// apply to those paths any more.
    pub fn index_changed(&self, rel: &RelPath) -> Vec<RelPath> {
        let root = self.engine.root();
        let changed = self.engine.tracked.changed(root, &rel.to_path(root));
        let mut dirs = self.dirs.lock().unwrap();
        for p in &changed {
            let mut cur = p.parent();
            while let Some(d) = cur {
                if matches!(dirs.get(&d), Some(DirState::Ignored(_))) {
                    dirs.remove(&d);
                }
                cur = d.parent();
            }
        }
        changed
    }
}

/// What a change to `rel` invalidates, if anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleImpact {
    /// Rules for this directory's subtree may have changed.
    Subtree(RelPath),
    /// Verdicts of this directory's children may have changed (a marker file).
    Children(RelPath),
    /// A git index: see [`IgnoreTree::index_changed`].
    Index,
}

/// Does a change at `rel` affect ignore verdicts? Rule files, `.git` directories
/// (repo boundaries and `info/exclude`) and marker files do.
pub fn rule_impact(rel: &RelPath) -> Option<RuleImpact> {
    let name = rel.file_name();
    let parent = rel.parent()?;
    if name == "index" && (parent.file_name() == ".git" || rel.as_str().contains(".git/")) {
        return Some(RuleImpact::Index);
    }
    if name == crate::WORMIGNORE || name == crate::GITIGNORE || name == ".git" {
        return Some(RuleImpact::Subtree(parent));
    }
    // <repo>/.git/info/exclude
    if name == "exclude" && parent.file_name() == "info" {
        let git = parent.parent()?;
        if git.file_name() == ".git" {
            return Some(RuleImpact::Subtree(git.parent()?));
        }
    }
    if builtin::CONDITIONAL_DEFAULTS.iter().any(|c| c.markers.iter().any(|m| builtin::marker_matches(m, name))) {
        return Some(RuleImpact::Children(parent));
    }
    None
}

/// Existing directories under `dir` whose verdict depends on a marker file in `dir`
/// (`target/` next to `Cargo.toml`, …). Only these need re-checking when a marker
/// appears or disappears.
pub fn conditional_children(root: &std::path::Path, dir: &RelPath) -> Vec<RelPath> {
    let abs = dir.to_path(root);
    builtin::CONDITIONAL_DEFAULTS
        .iter()
        .filter(|c| abs.join(c.dir).is_dir())
        .filter_map(|c| dir.join(c.dir).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::IgnoreConfig;
    use std::fs;

    fn rel(s: &str) -> RelPath {
        RelPath::new(s).unwrap()
    }

    #[test]
    fn caches_and_invalidates() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        fs::create_dir_all(r.join("a/data/x")).unwrap();
        fs::create_dir_all(r.join("rs/target")).unwrap();
        let tree = IgnoreTree::new(Arc::new(IgnoreEngine::new(r, IgnoreConfig::hermetic())));

        assert!(!tree.lookup(&rel("a/data/x/f.txt"), false).is_ignored());
        assert!(!tree.dir(&rel("rs/target")).is_ignored());

        // A new rule file only takes effect once its directory is invalidated.
        fs::write(r.join("a/.wormignore"), "data/\n").unwrap();
        assert!(!tree.lookup(&rel("a/data/x/f.txt"), false).is_ignored());
        assert_eq!(rule_impact(&rel("a/.wormignore")), Some(RuleImpact::Subtree(rel("a"))));
        tree.invalidate_subtree(&rel("a"));
        match tree.lookup(&rel("a/data/x/f.txt"), false) {
            Lookup::Ignored { at, .. } => assert_eq!(at, rel("a/data")),
            _ => panic!("should be ignored"),
        }

        // A marker next to a conditional default.
        fs::write(r.join("rs/Cargo.toml"), "").unwrap();
        assert_eq!(rule_impact(&rel("rs/Cargo.toml")), Some(RuleImpact::Children(rel("rs"))));
        tree.invalidate_subtree(&rel("rs/target"));
        assert!(tree.dir(&rel("rs/target")).is_ignored());

        assert_eq!(rule_impact(&rel("r/.git/info/exclude")), Some(RuleImpact::Subtree(rel("r"))));
        assert_eq!(rule_impact(&rel("src/main.rs")), None);
    }
}
