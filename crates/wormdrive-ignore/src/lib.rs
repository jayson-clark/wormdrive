//! The layered ignore engine (docs/internals/ignore-engine.md).
//!
//! For each path, sources are consulted from highest to lowest precedence, and the
//! first source with *any* matching rule (ignore or `!negate`) decides. Within a
//! hierarchical source, deeper rule files win over shallower ones, and the last
//! matching line in a file wins (normal gitignore semantics).
//!
//! The engine evaluates one directory level at a time: callers walk top-down,
//! [`IgnoreEngine::enter`] each directory that is not ignored, and
//! [`IgnoreEngine::decide`] its entries. Ignored directories are never entered,
//! which is what makes ignored trees free. [`IgnoreEngine::check`] does the same
//! walk for a single arbitrary path and explains the verdict.

pub mod builtin;
mod tracked;
pub mod tree;

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ignore::Match;
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use wormdrive_core::RelPath;
use wormdrive_core::config::{Config, ConfigError, FolderConfig};

pub use builtin::marker_matches;
pub use tree::{IgnoreTree, Lookup, RuleImpact, conditional_children, rule_impact};

pub const WORMIGNORE: &str = ".wormignore";
pub const GITIGNORE: &str = ".gitignore";

/// What to do with `.git` directories (docs/internals/git.md).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GitMode {
    /// Sync `.git` (minus machine-local files).
    #[default]
    Sync,
    /// Don't sync `.git` at all.
    Ignore,
}

/// The rules that apply in a folder (at `root`, its resolved path), as the daemon and
/// `worm` both use them. Other folders below it are synced separately.
pub fn folder_config(cfg: &Config, f: &FolderConfig, root: &Path) -> Result<IgnoreConfig, ConfigError> {
    let others = cfg.folders.iter().filter(|o| !o.blind).filter_map(|o| std::fs::canonicalize(&o.path).ok());
    let nested_roots =
        others.filter(|o| *o != root).filter_map(|o| RelPath::from_path(o.strip_prefix(root).ok()?).ok()).collect();
    let own = wormdrive_core::config::own_dirs();
    if let Some(d) = own.iter().find(|d| root.starts_with(d)) {
        return Err(ConfigError::Invalid(format!("folder {}: {} is wormdrive's own", root.display(), d.display())));
    }
    let own_dirs = own.iter().filter_map(|d| RelPath::from_path(d.strip_prefix(root).ok()?).ok()).collect();
    let d = IgnoreConfig::default();
    Ok(IgnoreConfig {
        git_mode: if f.git_sync()? { GitMode::Sync } else { GitMode::Ignore },
        nested_roots,
        own_dirs,
        rescue: f.ignore.as_ref().is_none_or(|i| i.rescue),
        use_gitignore: f.ignore.as_ref().is_none_or(|i| i.use_gitignore),
        folder_rules: f.ignore.as_ref().map(|i| i.rules.clone()).unwrap_or_default(),
        ..d
    })
}

/// Device-local ignore settings for one folder.
#[derive(Debug, Clone)]
pub struct IgnoreConfig {
    /// Apply the built-in rescue list (source 5).
    pub rescue: bool,
    /// Read `.gitignore`, `.git/info/exclude` and `core.excludesFile` (source 6).
    pub use_gitignore: bool,
    pub git_mode: GitMode,
    /// `config.toml` → `[folder.ignore]` rules, gitignore syntax (source 3).
    pub folder_rules: Vec<String>,
    /// The global user rules file (source 4), usually `$XDG_CONFIG_HOME/wormdrive/ignore`.
    pub global_rules_file: Option<PathBuf>,
    /// git's `core.excludesFile`. [`IgnoreConfig::default`] resolves it from git config.
    pub git_excludes_file: Option<PathBuf>,
    /// Subdirectories that are roots of other wormdrive folders.
    pub nested_roots: Vec<RelPath>,
    /// Where wormdrive's own data and config are, if that's in the folder.
    pub own_dirs: Vec<RelPath>,
}

impl IgnoreConfig {
    /// Is another folder, or wormdrive's own data, somewhere in directory `rel`? Then it has
    /// to stay, even if it's deleted elsewhere.
    pub fn holds_others(&self, rel: &RelPath) -> bool {
        self.nested_roots.iter().chain(&self.own_dirs).any(|n| n.starts_with(rel))
    }
}

impl Default for IgnoreConfig {
    fn default() -> Self {
        IgnoreConfig {
            rescue: true,
            use_gitignore: true,
            git_mode: GitMode::Sync,
            folder_rules: Vec::new(),
            global_rules_file: default_global_rules_file(),
            git_excludes_file: ignore::gitignore::gitconfig_excludes_path(),
            nested_roots: Vec::new(),
            own_dirs: Vec::new(),
        }
    }
}

impl IgnoreConfig {
    /// Built-in rules only: no device-local files, no global git excludes. For tests
    /// and reproducible runs.
    pub fn hermetic() -> Self {
        IgnoreConfig { global_rules_file: None, git_excludes_file: None, ..Default::default() }
    }
}

/// `$XDG_CONFIG_HOME/wormdrive/ignore`, falling back to `~/.config/wormdrive/ignore`.
pub fn default_global_rules_file() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(base.join("wormdrive").join("ignore"))
}

/// Which source decided a verdict, in precedence order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Source {
    /// Built-in hard excludes (OS junk, wormdrive temp files).
    Hard,
    /// The directory is the root of another wormdrive folder.
    NestedFolder,
    /// wormdrive's own data and config.
    Own,
    /// A `.git` directory, governed by the folder's git mode.
    GitMode,
    /// Inside a synced `.git` directory: the git-internal exclusion list.
    GitInternal,
    WormIgnore,
    FolderConfig,
    GlobalUser,
    Rescue,
    GitIgnore,
    GitExclude,
    GitGlobal,
    Defaults,
    /// In the repository's index: git rules and defaults don't apply.
    GitTracked,
    /// No rule matched.
    None,
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Source::Hard => "built-in",
            Source::NestedFolder => "nested folder",
            Source::Own => "wormdrive's own files",
            Source::GitMode => "git mode",
            Source::GitInternal => "git internals",
            Source::WormIgnore => ".wormignore",
            Source::FolderConfig => "folder config",
            Source::GlobalUser => "global rules",
            Source::Rescue => "rescue list",
            Source::GitIgnore => ".gitignore",
            Source::GitExclude => ".git/info/exclude",
            Source::GitGlobal => "core.excludesFile",
            Source::Defaults => "defaults",
            Source::GitTracked => "tracked by git",
            Source::None => "no rule",
        })
    }
}

/// The rule behind a verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// The pattern as written (with `!` for negations).
    pub pattern: String,
    /// The rule file it came from, if any.
    pub file: Option<PathBuf>,
    /// For marker-conditioned defaults, the sibling that enabled the rule.
    pub marker: Option<String>,
}

impl Rule {
    fn from_glob(g: &ignore::gitignore::Glob) -> Rule {
        Rule { pattern: g.original().to_string(), file: g.from().map(Path::to_path_buf), marker: None }
    }

    fn builtin(pattern: &str) -> Rule {
        Rule { pattern: pattern.to_string(), file: None, marker: None }
    }

    /// 1-based line number in `file`. Reads the file, so only for display.
    pub fn line(&self) -> Option<usize> {
        let text = std::fs::read_to_string(self.file.as_ref()?).ok()?;
        // Last occurrence: the last matching line is the one that wins.
        text.lines().enumerate().filter(|(_, l)| l.trim_end() == self.pattern).map(|(i, _)| i + 1).last()
    }

    pub fn is_negation(&self) -> bool {
        self.pattern.starts_with('!')
    }
}

/// The verdict for one path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub ignored: bool,
    pub source: Source,
    pub rule: Option<Rule>,
    /// Synced only because of the rescue list: git rules or defaults would ignore it.
    pub rescued: bool,
}

impl Decision {
    fn synced(source: Source, rule: Option<Rule>) -> Self {
        Decision { ignored: false, source, rule, rescued: false }
    }

    fn ignored(source: Source, rule: Option<Rule>) -> Self {
        Decision { ignored: true, source, rule, rescued: false }
    }

    fn from_match(m: Match<&ignore::gitignore::Glob>, source: Source) -> Option<Self> {
        match m {
            Match::None => None,
            Match::Ignore(g) => Some(Decision::ignored(source, Some(Rule::from_glob(g)))),
            Match::Whitelist(g) => Some(Decision::synced(source, Some(Rule::from_glob(g)))),
        }
    }
}

/// The entries of a directory, used to find rule files and marker siblings.
pub trait DirListing {
    /// `Some(is_dir)` if an entry with exactly this name exists.
    fn entry(&self, name: &str) -> Option<bool>;
    /// Does any entry match a marker pattern (`*` wildcard)?
    fn any_matches(&self, pattern: &str) -> bool;
}

/// A listing read lazily from disk. For one-off checks; walkers should pass the
/// listing they already read.
pub struct FsListing {
    dir: PathBuf,
    names: std::sync::OnceLock<Vec<String>>,
}

impl FsListing {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        FsListing { dir: dir.into(), names: std::sync::OnceLock::new() }
    }
}

impl DirListing for FsListing {
    fn entry(&self, name: &str) -> Option<bool> {
        std::fs::symlink_metadata(self.dir.join(name)).ok().map(|m| m.is_dir())
    }

    fn any_matches(&self, pattern: &str) -> bool {
        let names = self.names.get_or_init(|| {
            std::fs::read_dir(&self.dir)
                .map(|rd| rd.filter_map(|e| e.ok()?.file_name().into_string().ok()).collect())
                .unwrap_or_default()
        });
        names.iter().any(|n| marker_matches(pattern, n))
    }
}

/// Rule files found in one directory.
struct DirRules {
    rel: RelPath,
    wormignore: Option<Gitignore>,
    gitignore: Option<Gitignore>,
    /// Set if this directory is a git repo root (contains a `.git` directory, or the
    /// `.git` file of a submodule or worktree).
    repo: Option<RepoRules>,
    /// Why one of its rule files couldn't be read.
    unreadable: Option<String>,
}

struct RepoRules {
    exclude: Option<Gitignore>,
}

/// Evaluation context for one directory: its rules and its ancestors' rules.
/// Cheap to clone and share between threads.
pub struct DirCtx {
    rules: DirRules,
    parent: Option<Arc<DirCtx>>,
    /// If this directory is inside (or is) a synced `.git` directory: that `.git` dir.
    git_dir: Option<RelPath>,
    /// A rule ignores this directory, but git tracks something in it: the rest of it is
    /// ignored by that rule.
    only_tracked: Option<Decision>,
}

impl DirCtx {
    pub fn rel(&self) -> &RelPath {
        &self.rules.rel
    }

    fn chain(&self) -> impl Iterator<Item = &DirCtx> {
        std::iter::successors(Some(self), |c| c.parent.as_deref())
    }

    /// Why a rule file that applies here couldn't be read, if so. What it excludes isn't
    /// known then, so nothing here may be published.
    pub fn unreadable(&self) -> Option<&str> {
        self.chain().find_map(|c| c.rules.unreadable.as_deref())
    }
}

/// A rule file that failed to load or parse.
#[derive(Debug, Clone)]
pub struct Warning {
    pub file: PathBuf,
    pub message: String,
}

/// Add a rule for exactly `rel` to the folder's [`WORMIGNORE`]. Returns the rule, and
/// whether it's new.
pub fn add_rule(root: &Path, rel: &RelPath) -> std::io::Result<(String, bool)> {
    use std::io::{Error, ErrorKind, Write};
    let mut rule = String::from("/");
    for c in rel.as_str().chars() {
        match c {
            '\n' | '\r' => {
                return Err(Error::new(ErrorKind::InvalidInput, "a rule can't name a path with a line break"));
            }
            '*' | '?' | '[' | ']' | '{' | '}' | '\\' => rule.extend(['\\', c]),
            c => rule.push(c),
        }
    }
    if rule.ends_with(' ') {
        rule.insert(rule.len() - 1, '\\');
    }
    if rel.to_path(root).symlink_metadata().is_ok_and(|m| m.is_dir()) {
        rule.push('/');
    }
    let file = root.join(WORMIGNORE);
    let old = match std::fs::read(&file) {
        Err(e) if e.kind() == ErrorKind::NotFound => Vec::new(),
        r => r?,
    };
    if old.split(|b| *b == b'\n').any(|l| l.strip_suffix(b"\r").unwrap_or(l) == rule.as_bytes()) {
        return Ok((rule, false));
    }
    let newline = if old.is_empty() || old.ends_with(b"\n") { "" } else { "\n" };
    let mut f = std::fs::File::options().create(true).append(true).open(&file)?;
    f.write_all(format!("{newline}{rule}\n").as_bytes())?;
    Ok((rule, true))
}

pub struct IgnoreEngine {
    root: PathBuf,
    config: IgnoreConfig,
    hard: Gitignore,
    git_internal: Gitignore,
    folder_rules: Gitignore,
    global_user: Gitignore,
    rescue: Gitignore,
    git_global: Gitignore,
    defaults: Gitignore,
    conditional: Vec<(Gitignore, &'static builtin::Conditional)>,
    tracked: tracked::Tracked,
    warnings: Mutex<Vec<Warning>>,
    /// Why rules for the whole folder couldn't be read.
    unreadable: Option<String>,
}

impl IgnoreEngine {
    pub fn new(root: impl Into<PathBuf>, config: IgnoreConfig) -> Self {
        let warnings = Mutex::new(Vec::new());
        let builtin = |lines: &[&str]| build_lines(lines.iter().copied(), None, &warnings);
        let hard = builtin(builtin::HARD_EXCLUDES);
        let git_internal = builtin(builtin::GIT_INTERNAL);
        let rescue = if config.rescue { builtin(builtin::RESCUE) } else { Gitignore::empty() };
        let defaults = builtin(builtin::DEFAULTS);
        let conditional = builtin::CONDITIONAL_DEFAULTS
            .iter()
            .map(|c| (build_lines([format!("{}/", c.dir).as_str()].into_iter(), None, &warnings), c))
            .collect();
        let folder_rules = build_lines(config.folder_rules.iter().map(String::as_str), None, &warnings);
        let mut unreadable = None;
        let mut read = |file: Option<&Path>| {
            let rules = file.map_or(Ok(None), |f| load_file(f, Path::new("."), &warnings));
            let rules = rules.unwrap_or_else(|why| {
                unreadable = Some(format!("{why} (then restart the daemon)"));
                None
            });
            rules.unwrap_or_else(Gitignore::empty)
        };
        let global_user = read(config.global_rules_file.as_deref());
        let git_global = read(config.git_excludes_file.as_deref().filter(|_| config.use_gitignore));
        IgnoreEngine {
            root: root.into(),
            config,
            hard,
            git_internal,
            folder_rules,
            global_user,
            rescue,
            git_global,
            defaults,
            conditional,
            tracked: tracked::Tracked::default(),
            warnings,
            unreadable,
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn config(&self) -> &IgnoreConfig {
        &self.config
    }

    /// Rule files that failed to read or parse since the last call.
    pub fn take_warnings(&self) -> Vec<Warning> {
        std::mem::take(&mut self.warnings.lock().unwrap())
    }

    /// Context for the folder root.
    pub fn root_ctx(&self, listing: &dyn DirListing) -> Arc<DirCtx> {
        Arc::new(DirCtx {
            rules: self.load_dir(RelPath::root(), listing, false),
            parent: None,
            git_dir: None,
            only_tracked: None,
        })
    }

    /// Context for directory `rel`, a child of `parent`, whose entries are `listing`.
    /// `decision` is what [`decide`](Self::decide) said about it: not ignored (or it's
    /// only entered to explain the verdict for something in it).
    pub fn enter(
        &self,
        parent: &Arc<DirCtx>,
        rel: RelPath,
        listing: &dyn DirListing,
        decision: &Decision,
    ) -> Arc<DirCtx> {
        let git_dir = match &parent.git_dir {
            Some(g) => Some(g.clone()),
            None if rel.file_name() == ".git" => Some(rel.clone()),
            None => None,
        };
        let rules = self.load_dir(rel, listing, git_dir.is_some());
        let only_tracked = match (&rules.repo, decision.source) {
            (Some(_), _) => None,
            (None, Source::GitTracked) => {
                let from_git = decision.rule.as_ref().is_some_and(|r| r.file.is_some());
                let source = if from_git { Source::GitIgnore } else { Source::Defaults };
                Some(Decision::ignored(source, decision.rule.clone()))
            }
            _ => parent.only_tracked.clone(),
        };
        Arc::new(DirCtx { rules, parent: Some(parent.clone()), git_dir, only_tracked })
    }

    fn load_dir(&self, rel: RelPath, listing: &dyn DirListing, in_git_dir: bool) -> DirRules {
        if in_git_dir {
            return DirRules { rel, wormignore: None, gitignore: None, repo: None, unreadable: None };
        }
        let abs = rel.to_path(&self.root);
        let matcher_root = rel_matcher_root(&rel);
        let mut unreadable = if rel.is_root() { self.unreadable.clone() } else { None };
        let mut read = |file: &Path| {
            load_file(file, &matcher_root, &self.warnings).unwrap_or_else(|why| {
                unreadable.get_or_insert(why);
                None
            })
        };
        let mut load = |name: &str| if listing.entry(name) == Some(false) { read(&abs.join(name)) } else { None };
        let wormignore = load(WORMIGNORE);
        let use_git = self.config.use_gitignore;
        let gitignore = if use_git { load(GITIGNORE) } else { None };
        let repo = listing.entry(".git").is_some().then(|| RepoRules {
            exclude: if use_git { read(&abs.join(".git").join("info").join("exclude")) } else { None },
        });
        if repo.is_some() {
            self.tracked.entering(&self.root, &rel);
        }
        DirRules { rel, wormignore, gitignore, repo, unreadable }
    }

    /// Decide whether `rel`, an entry of the directory `parent`, is ignored.
    /// `siblings` is the listing of `parent` (used for marker conditions).
    pub fn decide(&self, parent: &DirCtx, rel: &RelPath, is_dir: bool, siblings: &dyn DirListing) -> Decision {
        let path = Path::new(rel.as_str());

        // 1. Hard excludes and nested folders.
        if let Some(d) = Decision::from_match(self.hard.matched(path, is_dir), Source::Hard) {
            return d;
        }
        if wormdrive_git::poses_as_git_dir(rel.file_name()) {
            return Decision::ignored(Source::Hard, Some(Rule::builtin("a name that some disks take for .git")));
        }
        if is_dir && self.config.nested_roots.iter().any(|n| n == rel) {
            return Decision::ignored(Source::NestedFolder, None);
        }
        if is_dir && self.config.own_dirs.iter().any(|n| n == rel) {
            return Decision::ignored(Source::Own, None);
        }

        // `.git` follows its own rules, not the user's.
        if let Some(git_dir) = &parent.git_dir {
            let inner = &rel.as_str()[git_dir.as_str().len() + 1..];
            return Decision::from_match(self.git_internal.matched(Path::new(inner), is_dir), Source::GitInternal)
                .unwrap_or(Decision::synced(Source::GitInternal, None));
        }
        if is_dir && rel.file_name() == ".git" {
            return match self.config.git_mode {
                GitMode::Sync => Decision::synced(Source::GitMode, Some(Rule::builtin("git = \"sync\""))),
                GitMode::Ignore => Decision::ignored(Source::GitMode, Some(Rule::builtin("git = \"ignore\""))),
            };
        }

        // 2. `.wormignore`, deepest first.
        for ctx in parent.chain() {
            if let Some(gi) = &ctx.rules.wormignore
                && let Some(d) = Decision::from_match(gi.matched(path, is_dir), Source::WormIgnore)
            {
                return d;
            }
        }
        // 3, 4. Device-local rules.
        if let Some(d) = Decision::from_match(self.folder_rules.matched(path, is_dir), Source::FolderConfig) {
            return d;
        }
        if let Some(d) = Decision::from_match(self.global_user.matched(path, is_dir), Source::GlobalUser) {
            return d;
        }
        // 5. Rescue list.
        let rescue = match self.rescue.matched(path, is_dir) {
            // `.env` is a file; a directory of that name is a virtualenv.
            Match::Whitelist(g) if is_dir && !g.original().ends_with('/') => Match::None,
            _ if parent.only_tracked.is_some() => Match::None,
            m => m,
        };
        if let Some(mut d) = Decision::from_match(rescue, Source::Rescue) {
            d.rescued = !d.ignored && self.decide_low(parent, rel, path, is_dir, siblings).ignored;
            return d;
        }
        // 6, 7.
        self.decide_low(parent, rel, path, is_dir, siblings)
    }

    /// Git rules and built-in defaults (sources 6 and 7), which don't apply to what git
    /// tracks.
    fn decide_low(
        &self,
        parent: &DirCtx,
        rel: &RelPath,
        path: &Path,
        is_dir: bool,
        siblings: &dyn DirListing,
    ) -> Decision {
        let d = match &parent.only_tracked {
            Some(d) => d.clone(),
            None => self.decide_by_rules(parent, rel, path, is_dir, siblings),
        };
        if d.ignored
            && let Some(repo) = parent.chain().find(|c| c.rules.repo.is_some())
            && self.tracked.contains(&self.root, repo.rel(), rel)
        {
            return Decision::synced(Source::GitTracked, d.rule);
        }
        d
    }

    fn decide_by_rules(
        &self,
        parent: &DirCtx,
        rel: &RelPath,
        path: &Path,
        is_dir: bool,
        siblings: &dyn DirListing,
    ) -> Decision {
        if self.config.use_gitignore {
            // `.gitignore` files apply from the enclosing repo root down (or from the
            // folder root outside a repo). A nested repo doesn't see its parent's rules.
            let mut repo: Option<&DirCtx> = None;
            for ctx in parent.chain() {
                if let Some(gi) = &ctx.rules.gitignore
                    && let Some(d) = Decision::from_match(gi.matched(path, is_dir), Source::GitIgnore)
                {
                    return d;
                }
                if ctx.rules.repo.is_some() {
                    repo = Some(ctx);
                    break;
                }
            }
            if let Some(repo) = repo
                && let Some(gi) = &repo.rules.repo.as_ref().unwrap().exclude
                && let Some(d) = Decision::from_match(gi.matched(path, is_dir), Source::GitExclude)
            {
                return d;
            }
            if !self.git_global.is_empty() {
                let repo_rel = repo.map(|r| r.rules.rel.as_str()).unwrap_or("");
                let in_repo = if repo_rel.is_empty() { rel.as_str() } else { &rel.as_str()[repo_rel.len() + 1..] };
                if let Some(d) =
                    Decision::from_match(self.git_global.matched(Path::new(in_repo), is_dir), Source::GitGlobal)
                {
                    return d;
                }
            }
        }

        if let Some(d) = Decision::from_match(self.defaults.matched(path, is_dir), Source::Defaults) {
            return d;
        }
        if is_dir {
            for (gi, cond) in &self.conditional {
                if let Match::Ignore(g) = gi.matched(path, true)
                    && let Some(marker) = cond.markers.iter().find(|m| siblings.any_matches(m))
                {
                    let mut rule = Rule::from_glob(g);
                    rule.marker = Some(marker.to_string());
                    return Decision::ignored(Source::Defaults, Some(rule));
                }
            }
        }
        Decision::synced(Source::None, None)
    }

    /// Explain the verdict for any path under the root, reading the disk as needed.
    /// `is_dir` is taken from disk when the path exists.
    pub fn check(&self, rel: &RelPath, is_dir_hint: bool) -> Check {
        let abs = rel.to_path(&self.root);
        let is_dir = std::fs::symlink_metadata(&abs).map(|m| m.is_dir()).unwrap_or(is_dir_hint);

        let mut ctx = self.root_ctx(&FsListing::new(&self.root));
        let mut blocked_by: Option<(RelPath, Decision)> = None;
        let comps: Vec<&str> = rel.components().collect();
        let mut cur = RelPath::root();
        for (i, comp) in comps.iter().enumerate() {
            let parent_abs = cur.to_path(&self.root);
            let next = cur.join(comp).expect("components of a RelPath are valid");
            let last = i + 1 == comps.len();
            let d = self.decide(&ctx, &next, if last { is_dir } else { true }, &FsListing::new(&parent_abs));
            if last {
                return match blocked_by {
                    Some((dir, parent_decision)) => {
                        Check { decision: parent_decision, ignored_parent: Some(dir), own: Some(d), is_dir }
                    }
                    None => Check { decision: d, ignored_parent: None, own: None, is_dir },
                };
            }
            if d.ignored && blocked_by.is_none() {
                blocked_by = Some((next.clone(), d.clone()));
            }
            // Keep descending even past an ignored parent, to explain the path's own rules.
            ctx = self.enter(&ctx, next.clone(), &FsListing::new(next.to_path(&self.root)), &d);
            cur = next;
        }
        // The root itself is never ignored.
        Check { decision: Decision::synced(Source::None, None), ignored_parent: None, own: None, is_dir: true }
    }
}

/// Result of [`IgnoreEngine::check`].
#[derive(Debug, Clone)]
pub struct Check {
    /// The effective verdict.
    pub decision: Decision,
    /// If an ancestor directory is ignored (so the walker never reaches the path), that
    /// directory; `decision` is then the ancestor's verdict.
    pub ignored_parent: Option<RelPath>,
    /// When `ignored_parent` is set: what the path's own rules say.
    pub own: Option<Decision>,
    pub is_dir: bool,
}

impl Check {
    /// The path's own rules re-include it, but that has no effect because a parent
    /// directory is excluded (doc 02, "re-including inside an ignored directory").
    pub fn reinclude_blocked(&self) -> bool {
        self.own.as_ref().is_some_and(|o| !o.ignored && o.rule.as_ref().is_some_and(Rule::is_negation))
    }
}

/// Root to give a matcher for rule files in directory `rel`. Matchers see
/// folder-relative paths, and strip this prefix before matching.
fn rel_matcher_root(rel: &RelPath) -> PathBuf {
    if rel.is_root() { PathBuf::from(".") } else { PathBuf::from(rel.as_str()) }
}

fn build_lines<'a>(
    lines: impl Iterator<Item = &'a str>,
    from: Option<&Path>,
    warnings: &Mutex<Vec<Warning>>,
) -> Gitignore {
    build_lines_at(Path::new("."), lines, from, warnings)
}

fn build_lines_at<'a>(
    root: &Path,
    lines: impl Iterator<Item = &'a str>,
    from: Option<&Path>,
    warnings: &Mutex<Vec<Warning>>,
) -> Gitignore {
    let mut b = GitignoreBuilder::new(root);
    for line in lines {
        if let Err(e) = b.add_line(from.map(Path::to_path_buf), line) {
            warnings.lock().unwrap().push(Warning {
                file: from.map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("<built-in>")),
                message: e.to_string(),
            });
        }
    }
    b.build().unwrap_or_else(|e| {
        warnings
            .lock()
            .unwrap()
            .push(Warning { file: from.map(Path::to_path_buf).unwrap_or_default(), message: e.to_string() });
        Gitignore::empty()
    })
}

/// Load a rule file. `None` if it doesn't exist or has no rules, an error if it can't be read:
/// then there's no telling what it excludes.
fn load_file(file: &Path, matcher_root: &Path, warnings: &Mutex<Vec<Warning>>) -> Result<Option<Gitignore>, String> {
    use std::io::ErrorKind::{IsADirectory, NotADirectory, NotFound};
    let bytes = match std::fs::read(file) {
        Ok(b) => b,
        Err(e) if matches!(e.kind(), NotFound | NotADirectory | IsADirectory) => return Ok(None),
        Err(e) => {
            warnings.lock().unwrap().push(Warning { file: file.to_path_buf(), message: e.to_string() });
            return Err(format!("can't read the rules in {}: {e}", file.display()));
        }
    };
    let text = String::from_utf8_lossy(&bytes);
    let gi = build_lines_at(matcher_root, text.lines(), Some(file), warnings);
    Ok((!gi.is_empty()).then_some(gi))
}
