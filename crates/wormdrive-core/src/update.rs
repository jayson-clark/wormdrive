//! Is there a newer release (docs/internals/service.md, "Updates")?

use std::process::{Command, Stdio};

const RELEASES: &str = "https://github.com/jayson-clark/wormdrive/releases";

/// This program's version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Fetch `url` with curl, which the installer needs anyway.
fn curl(args: &[&str], url: &str) -> Option<String> {
    let out = Command::new("curl")
        .args(["-fsSL", "--max-time", "30"])
        .args(args)
        .arg(url)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    out.status.success().then(|| String::from_utf8(out.stdout).ok())?
}

/// The newest release, `0.2.0`. None if it can't be found out, or there's none yet.
/// Prereleases don't count.
pub fn latest() -> Option<String> {
    // It redirects to the release's page, whose address ends in the tag.
    let url = curl(&["-I", "-o", "/dev/null", "-w", "%{url_effective}"], &format!("{RELEASES}/latest"))?;
    tag_version(&url)
}

fn tag_version(url: &str) -> Option<String> {
    let v = url.trim().strip_prefix(RELEASES)?.strip_prefix("/tag/v")?;
    parse(v).map(|_| v.to_string())
}

/// The script that installs release `version`.
pub fn installer(version: &str) -> Option<String> {
    curl(&[], &format!("{RELEASES}/download/v{version}/install.sh"))
}

/// `0.2.0-rc.1` as its numbers, and whether it's a full release: those come after
/// their prereleases.
fn parse(v: &str) -> Option<([u32; 3], bool)> {
    let (nums, pre) = v.split_once('-').map_or((v, None), |(n, p)| (n, Some(p)));
    let nums: Vec<u32> = nums.split('.').map(|n| n.parse().ok()).collect::<Option<_>>()?;
    Some((nums.try_into().ok()?, pre.is_none()))
}

/// Is release `latest` newer than `current`?
pub fn newer(latest: &str, current: &str) -> bool {
    matches!((parse(latest), parse(current)), (Some(l), Some(c)) if l > c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert!(newer("0.2.0", "0.1.9"));
        assert!(newer("0.10.0", "0.9.0"));
        assert!(newer("0.1.0", "0.1.0-rc.1"));
        assert!(!newer("0.1.0", "0.1.0"));
        assert!(!newer("0.1.0", "0.2.0-rc.1"));
        assert!(!newer("junk", "0.1.0"));
        assert!(parse(VERSION).is_some());
    }

    #[test]
    fn release_page_address() {
        assert_eq!(tag_version(&format!("{RELEASES}/tag/v0.2.0\n")).as_deref(), Some("0.2.0"));
        // No release yet: it redirects to the list.
        assert_eq!(tag_version(RELEASES), None);
        assert_eq!(tag_version("https://example.com/releases/tag/v9.0.0"), None);
        assert_eq!(tag_version(&format!("{RELEASES}/tag/v1.0.0/../x")), None);
    }
}
