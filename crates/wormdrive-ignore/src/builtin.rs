//! Built-in rule lists. Versioned: changing these changes what syncs.

/// Never synced, whatever the rules say (doc 02, source 1).
pub const HARD_EXCLUDES: &[&str] = &[
    ".~wd-*.tmp", // wormdrive's own temp files
    ".DS_Store",
    "Thumbs.db",
    "desktop.ini",
    "._*", // AppleDouble
];

/// Re-includes of files `.gitignore` commonly excludes but you can't get back
/// from a remote (doc 02, source 5).
pub const RESCUE: &[&str] = &["!.env", "!.env.*", "!*.local", "!.envrc", "!.tool-versions", "!.vscode/", "!.idea/"];

/// Exclusions inside a synced `.git` directory, relative to it (doc 07).
pub const GIT_INTERNAL: &[&str] = &[
    "*.lock",
    "/gc.pid",
    "/gc.log",
    // Git's own temp files: written without a lock, renamed into place when done.
    "/objects/pack/tmp_*",
    "/objects/pack/.tmp-*",
    "/objects/*/tmp_obj_*",
    "/objects/info/commit-graphs/tmp_*",
    "/objects/incoming-*",
    "/objects/pack/*.keep",
    "/fsmonitor--daemon/",
    "/fsmonitor--daemon.ipc",
];

/// Unconditional defaults: names that are never source (doc 02, source 7).
pub const DEFAULTS: &[&str] = &[
    // JS/TS
    "node_modules/",
    ".next/",
    ".nuxt/",
    ".turbo/",
    ".parcel-cache/",
    // Python
    "__pycache__/",
    "*.pyc",
    ".venv/",
    "venv/",
    ".mypy_cache/",
    ".pytest_cache/",
    ".ruff_cache/",
    ".tox/",
    // JVM
    ".gradle/",
    // Apple
    "DerivedData/",
    "*.xcuserstate",
    // Misc
    ".cache/",
    "coverage/",
    ".terraform/",
    "**/.idea/caches/",
    "**/.idea/shelf/",
    "*.swp",
    "*~",
];

/// A default that applies only when a marker file sits next to the matched directory.
pub struct Conditional {
    /// Directory name (matched as `<name>/` at any depth).
    pub dir: &'static str,
    /// Sibling names that enable the rule. `*` is a wildcard.
    pub markers: &'static [&'static str],
}

/// Generic names that can be real source dirs, so they need a marker (doc 02, "marker conditions").
pub const CONDITIONAL_DEFAULTS: &[Conditional] = &[
    Conditional { dir: "target", markers: &["Cargo.toml", "pom.xml"] },
    Conditional {
        dir: "build",
        markers: &["build.gradle*", "settings.gradle*", "CMakeLists.txt", "package.json", "setup.py", "pyproject.toml"],
    },
    Conditional { dir: "out", markers: &["build.gradle*", "settings.gradle*", "pom.xml", "package.json", "*.iml"] },
    Conditional { dir: "bin", markers: &["*.csproj", "*.fsproj", "*.vbproj"] },
    Conditional { dir: "obj", markers: &["*.csproj", "*.fsproj", "*.vbproj"] },
    Conditional { dir: ".build", markers: &["Package.swift"] },
];

/// Match a name against a marker pattern with at most one `*`.
pub fn marker_matches(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == name,
        Some((pre, suf)) => name.len() >= pre.len() + suf.len() && name.starts_with(pre) && name.ends_with(suf),
    }
}

#[cfg(test)]
mod tests {
    use super::marker_matches;

    #[test]
    fn markers() {
        assert!(marker_matches("Cargo.toml", "Cargo.toml"));
        assert!(!marker_matches("Cargo.toml", "Cargo.lock"));
        assert!(marker_matches("build.gradle*", "build.gradle.kts"));
        assert!(marker_matches("build.gradle*", "build.gradle"));
        assert!(marker_matches("*.csproj", "App.csproj"));
        assert!(!marker_matches("*.csproj", ".csproj.bak"));
        assert!(!marker_matches("a*a", "a"));
    }
}
