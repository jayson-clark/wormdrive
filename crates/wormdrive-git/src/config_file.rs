//! `.git/config`: the settings that belong to one filesystem stay there.

use super::*;

/// Settings in `.git/config` that describe the filesystem the repository is on.
pub(super) const FILESYSTEM_SETTINGS: &[&str] = &["filemode", "ignorecase", "precomposeunicode", "symlinks"];

/// The `[core]` section's filesystem settings (the last value of each), and the config
/// without them.
pub(super) fn split_filesystem_settings(config: &str) -> (BTreeMap<String, String>, Vec<&str>) {
    let (mut found, mut rest, mut core) = (BTreeMap::new(), Vec::new(), false);
    for line in config.split_inclusive('\n') {
        let t = line.trim();
        if t.starts_with('[') {
            core = t.to_ascii_lowercase().starts_with("[core]");
        } else if core && !t.starts_with(['#', ';']) {
            let (k, v) = t.split_once('=').unwrap_or((t, "true"));
            let k = k.trim().to_ascii_lowercase();
            if FILESYSTEM_SETTINGS.contains(&k.as_str()) {
                found.insert(k, v.trim().to_ascii_lowercase());
                continue;
            }
        }
        rest.push(line);
    }
    (found, rest)
}

/// A `.git/config` from another device, with this device's filesystem settings: those of
/// `local` (the config it replaces), or what `git init` would choose. `None` if it has
/// them already.
pub fn localize_config(remote: &[u8], local: Option<&[u8]>, case_insensitive: bool) -> Option<Vec<u8>> {
    let (theirs, rest) = split_filesystem_settings(std::str::from_utf8(remote).ok()?);
    let ours = match local.and_then(|l| std::str::from_utf8(l).ok()) {
        Some(l) => split_filesystem_settings(l).0,
        None => {
            let t = || "true".to_string();
            let mut d = BTreeMap::from([("filemode".to_string(), t())]);
            if case_insensitive {
                d.insert("ignorecase".into(), t());
            }
            if cfg!(target_os = "macos") {
                d.insert("precomposeunicode".into(), t());
            }
            d
        }
    };
    if theirs == ours {
        return None;
    }
    let lines: String = ours.iter().map(|(k, v)| format!("\t{k} = {v}\n")).collect();
    let mut out = String::new();
    let mut placed = false;
    for line in rest {
        out.push_str(line);
        if !placed && line.trim().eq_ignore_ascii_case("[core]") && line.ends_with('\n') {
            out.push_str(&lines);
            placed = true;
        }
    }
    if !placed {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&format!("[core]\n{lines}"));
    }
    Some(out.into_bytes())
}
