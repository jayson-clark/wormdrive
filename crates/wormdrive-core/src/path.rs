//! Relative paths as wormdrive stores and sends them: `/`-separated,
//! NFC-normalized UTF-8, relative to the folder root.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use unicode_normalization::{IsNormalized, UnicodeNormalization, is_nfc_quick};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RelPathError {
    #[error("path is not valid UTF-8")]
    NotUtf8,
    #[error("path is not inside the folder root")]
    OutsideRoot,
    #[error("path contains an invalid component: {0:?}")]
    InvalidComponent(String),
}

/// A normalized path relative to a folder root. The root itself is the empty path.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelPath(String);

impl RelPath {
    pub fn root() -> Self {
        RelPath(String::new())
    }

    /// Build from an already `/`-separated string, normalizing to NFC.
    pub fn new(s: &str) -> Result<Self, RelPathError> {
        let mut out = String::with_capacity(s.len());
        for comp in s.split('/') {
            if comp.is_empty() {
                continue;
            }
            Self::check_component(comp)?;
            if !out.is_empty() {
                out.push('/');
            }
            out.push_str(comp);
        }
        Ok(RelPath(nfc(&out)))
    }

    /// Build from a path relative to the root (platform separators).
    pub fn from_path(p: &Path) -> Result<Self, RelPathError> {
        let mut out = RelPath::root();
        for comp in p.components() {
            match comp {
                Component::Normal(name) => out = out.join_os(name)?,
                Component::CurDir => {}
                Component::ParentDir => {
                    if out.is_root() {
                        return Err(RelPathError::OutsideRoot);
                    }
                    out = out.parent().unwrap_or_default();
                }
                _ => return Err(RelPathError::OutsideRoot),
            }
        }
        Ok(out)
    }

    /// Append one on-disk name component.
    pub fn join_os(&self, name: &OsStr) -> Result<Self, RelPathError> {
        let name = name.to_str().ok_or(RelPathError::NotUtf8)?;
        self.join(name)
    }

    /// Append one name component.
    pub fn join(&self, name: &str) -> Result<Self, RelPathError> {
        Self::check_component(name)?;
        let name = nfc(name);
        if self.0.is_empty() { Ok(RelPath(name)) } else { Ok(RelPath(format!("{}/{}", self.0, name))) }
    }

    fn check_component(c: &str) -> Result<(), RelPathError> {
        if c == "." || c == ".." || c.contains('/') || c.contains('\0') || c.is_empty() {
            return Err(RelPathError::InvalidComponent(c.to_string()));
        }
        Ok(())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    /// The parent path, or `None` for the root.
    pub fn parent(&self) -> Option<RelPath> {
        if self.0.is_empty() {
            return None;
        }
        Some(match self.0.rfind('/') {
            Some(i) => RelPath(self.0[..i].to_string()),
            None => RelPath::root(),
        })
    }

    /// The last component, or `""` for the root.
    pub fn file_name(&self) -> &str {
        match self.0.rfind('/') {
            Some(i) => &self.0[i + 1..],
            None => &self.0,
        }
    }

    pub fn components(&self) -> impl Iterator<Item = &str> {
        self.0.split('/').filter(|c| !c.is_empty())
    }

    /// Is `self` equal to or below `ancestor`?
    pub fn starts_with(&self, ancestor: &RelPath) -> bool {
        ancestor.0.is_empty()
            || self.0 == ancestor.0
            || (self.0.len() > ancestor.0.len()
                && self.0.starts_with(&ancestor.0)
                && self.0.as_bytes()[ancestor.0.len()] == b'/')
    }

    /// The absolute path under `root`. On Linux, a name can be stored in another form than
    /// NFC (decomposed, from an archive made on a Mac; with the ohm sign for an omega): then
    /// the name returned is the one it has.
    pub fn to_path(&self, root: &Path) -> PathBuf {
        let mut p = root.to_path_buf();
        for c in self.components() {
            p.push(c);
        }
        if cfg!(target_os = "macos") || self.0.is_ascii() || p.symlink_metadata().is_ok() {
            return p;
        }
        let mut p = root.to_path_buf();
        for c in self.components() {
            p.push(c);
            if !c.is_ascii() && p.symlink_metadata().is_err() {
                let decomposed = p.with_file_name(c.nfd().collect::<String>());
                if decomposed.symlink_metadata().is_ok() {
                    p = decomposed;
                } else if let Some(name) = p.parent().and_then(|d| stored_as(d, c)) {
                    p.set_file_name(name);
                }
            }
        }
        p
    }
}

impl Default for RelPath {
    fn default() -> Self {
        RelPath::root()
    }
}

impl fmt::Display for RelPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for RelPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RelPath({:?})", self.0)
    }
}

/// The names in a directory (as of its mtime) that aren't NFC, by what they are in NFC.
type Names = (PathBuf, std::time::SystemTime, HashMap<String, String>);

/// The name in `dir` that `name` is the NFC form of, if it isn't `name` itself. The last
/// directory looked at is remembered: many of its names can be looked for in a row.
fn stored_as(dir: &Path, name: &str) -> Option<String> {
    static LAST: Mutex<Option<Names>> = Mutex::new(None);
    let changed = dir.metadata().ok()?.modified().ok()?;
    let mut last = LAST.lock().ok()?;
    if let Some((d, at, names)) = &*last
        && d == dir
        && *at == changed
    {
        return names.get(name).cloned();
    }
    let all = std::fs::read_dir(dir).ok()?.flatten().filter_map(|e| e.file_name().into_string().ok());
    let names: HashMap<String, String> = all.map(|n| (nfc(&n), n)).filter(|(c, n)| c != n).collect();
    let found = names.get(name).cloned();
    // Right after a change, another one could leave the same mtime.
    if changed.elapsed().is_ok_and(|t| t > Duration::from_millis(100)) {
        *last = Some((dir.to_path_buf(), changed, names));
    }
    found
}

/// NFC-normalize, skipping the allocation-heavy path for strings that already are.
pub fn nfc(s: &str) -> String {
    match is_nfc_quick(s.chars()) {
        IsNormalized::Yes => s.to_string(),
        _ => s.nfc().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_joins() {
        let p = RelPath::new("a//b/").unwrap();
        assert_eq!(p.as_str(), "a/b");
        assert_eq!(p.join("c").unwrap().as_str(), "a/b/c");
        assert_eq!(p.parent().unwrap().as_str(), "a");
        assert_eq!(p.file_name(), "b");
        assert!(RelPath::new("a/../b").is_err());
    }

    #[test]
    fn nfd_becomes_nfc() {
        let nfd = "cafe\u{301}";
        let p = RelPath::new(nfd).unwrap();
        assert_eq!(p.as_str(), "caf\u{e9}");
    }

    /// Names an archive made on a Mac stored decomposed.
    #[test]
    #[cfg(not(target_os = "macos"))]
    fn finds_names_stored_decomposed() {
        let t = std::env::temp_dir().join(format!("wd-nfd-{}", std::process::id()));
        std::fs::create_dir_all(t.join("e\u{301}")).unwrap();
        std::fs::write(t.join("e\u{301}/u\u{308}.txt"), "").unwrap();
        let at = |p: &str| RelPath::new(p).unwrap().to_path(&t);
        assert_eq!(at("\u{e9}/\u{fc}.txt"), t.join("e\u{301}/u\u{308}.txt"));
        assert_eq!(at("\u{e9}/new-\u{e9}"), t.join("e\u{301}/new-\u{e9}"));
        // The ohm sign and a Hindi letter: NFC has others for them, and there's no way back.
        for name in ["10 \u{2126}", "\u{958}.txt"] {
            std::fs::write(t.join(name), "").unwrap();
            let p = RelPath::root().join(name).unwrap();
            assert_ne!(p.as_str(), name);
            assert_eq!(p.to_path(&t), t.join(name));
        }
        // Remembered, and looked at again after a change.
        std::thread::sleep(Duration::from_millis(150));
        assert_eq!(at("10 \u{3a9}"), t.join("10 \u{2126}"));
        std::fs::rename(t.join("10 \u{2126}"), t.join("5 \u{2126}")).unwrap();
        assert_eq!(at("5 \u{3a9}"), t.join("5 \u{2126}"));
        assert_eq!(at("10 \u{3a9}"), t.join("10 \u{3a9}"));
        std::fs::remove_dir_all(&t).unwrap();
    }

    #[test]
    fn starts_with_respects_components() {
        let a = RelPath::new("src/foo").unwrap();
        assert!(a.starts_with(&RelPath::new("src").unwrap()));
        assert!(a.starts_with(&RelPath::root()));
        assert!(!a.starts_with(&RelPath::new("sr").unwrap()));
        assert!(!RelPath::new("srcx").unwrap().starts_with(&RelPath::new("src").unwrap()));
    }

    #[test]
    fn from_path() {
        assert_eq!(RelPath::from_path(Path::new("./a/b/../c")).unwrap().as_str(), "a/c");
        assert_eq!(RelPath::from_path(Path::new("..")), Err(RelPathError::OutsideRoot));
    }
}
