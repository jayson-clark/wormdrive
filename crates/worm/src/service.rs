//! Running `wormdrived` in the background (docs/internals/service.md): a launchd agent
//! on macOS, a systemd user service on Linux. It starts at login and comes back when it
//! crashes or is killed; after `worm stop` it stays stopped until `worm start` or the
//! next login.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use wormdrive_core::config;
use wormdrive_core::control::{self, Client, Request, Status};
use wormdrive_core::update::VERSION;

/// Bundle id of the menu bar app: macOS shows the service under its name.
#[cfg(any(test, target_os = "macos"))]
const APP_ID: &str = "dev.wormdrive.app";

/// Where the service looks for `git` and `tailscale`: it doesn't get a login shell's PATH.
const PATH_DIRS: [&str; 8] = [
    "/opt/homebrew/bin",
    "/usr/local/bin",
    "/run/current-system/sw/bin",
    "/nix/var/nix/profiles/default/bin",
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
];

/// Settings that point wormdrive somewhere else (a second, separate instance, as in
/// tests) go with the service.
const ENV: [&str; 3] = ["WORMDRIVE_DATA_DIR", "WORMDRIVE_CONFIG_DIR", "WORMDRIVE_TAILSCALE"];

fn env() -> Vec<(&'static str, String)> {
    let mut v = vec![("PATH", PATH_DIRS.join(":"))];
    if cfg!(target_os = "macos") {
        // Otherwise a big scan's memory (100 MB and more) is never given back: malloc keeps
        // large blocks for later. Not documented by Apple, only seen to work.
        v.push(("MallocLargeCache", "0".into()));
    }
    v.extend(ENV.iter().filter_map(|k| Some((*k, std::env::var(k).ok().filter(|v| !v.is_empty())?))));
    v
}

/// The service's name; a separate instance gets its own.
fn label() -> Result<String> {
    let base = if cfg!(target_os = "macos") { "dev.wormdrive.daemon" } else { "wormdrive" };
    if std::env::var_os("WORMDRIVE_DATA_DIR").is_none_or(|v| v.is_empty()) {
        return Ok(base.into());
    }
    let hash = blake3::hash(config::data_dir()?.as_os_str().as_encoded_bytes()).to_hex();
    Ok(format!("{base}-{}", &hash[..8]))
}

/// `wormdrived`, next to this binary.
fn daemon() -> Result<PathBuf> {
    let me = std::env::current_exe().and_then(std::fs::canonicalize).context("finding this program")?;
    let d = me.with_file_name("wormdrived");
    if !d.is_file() {
        bail!("wormdrived isn't next to {}", me.display());
    }
    Ok(d)
}

/// The service's log file (macOS; systemd keeps its own).
#[cfg(target_os = "macos")]
fn log_path() -> Result<PathBuf> {
    if std::env::var_os("WORMDRIVE_DATA_DIR").is_some_and(|v| !v.is_empty()) {
        return Ok(config::data_dir()?.join("wormdrive.log"));
    }
    let home = std::env::var_os("HOME").context("HOME isn't set")?;
    Ok(PathBuf::from(home).join("Library/Logs/wormdrive.log"))
}

fn run(program: &str, args: &[&str]) -> Result<bool> {
    let st = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .with_context(|| format!("running {program}"))?;
    Ok(st.success())
}

/// Write `text` to `path`; false if it already said that.
fn write_if_changed(path: &Path, text: &str) -> Result<bool> {
    if std::fs::read_to_string(path).is_ok_and(|old| old == text) {
        return Ok(false);
    }
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d).with_context(|| format!("creating {}", d.display()))?;
    }
    std::fs::write(path, text).with_context(|| format!("writing {}", path.display()))?;
    Ok(true)
}

#[cfg(any(test, target_os = "macos"))]
fn xml(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

#[cfg(any(test, target_os = "macos"))]
fn plist(label: &str, daemon: &Path, log: &Path, env: &[(&str, String)]) -> String {
    let env: String = env.iter().map(|(k, v)| format!("    <key>{k}</key><string>{}</string>\n", xml(v))).collect();
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{}</string>
    <string>--service</string>
    <string>--log</string>
    <string>{}</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
{env}  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key><false/>
  </dict>
  <key>ProcessType</key><string>Interactive</string>
  <key>AssociatedBundleIdentifiers</key><string>{APP_ID}</string>
</dict>
</plist>
"#,
        xml(&daemon.display().to_string()),
        xml(&log.display().to_string()),
    )
}

#[cfg(any(test, not(target_os = "macos")))]
fn unit(daemon: &Path, env: &[(&str, String)]) -> String {
    // `%` starts a specifier in unit files; quotes and backslashes are escapes.
    let q = |s: &str| format!("\"{}\"", s.replace('%', "%%").replace('\\', "\\\\").replace('"', "\\\""));
    let env: String = env.iter().map(|(k, v)| format!("Environment={}\n", q(&format!("{k}={v}")))).collect();
    format!(
        "[Unit]\nDescription=wormdrive file sync\n\n[Service]\nExecStart={} --service\n{env}Restart=on-failure\n\
         RestartSec=2\nSuccessExitStatus=143\nRestartForceExitStatus=143 SIGTERM\n\n[Install]\n\
         WantedBy=default.target\n",
        q(&daemon.display().to_string())
    )
}

#[cfg(target_os = "macos")]
mod os {
    use super::*;

    fn plist_path(label: &str) -> Result<PathBuf> {
        // launchd reads the real home's agents at login.
        let home = std::env::var_os("HOME").context("HOME isn't set")?;
        Ok(PathBuf::from(home).join("Library/LaunchAgents").join(format!("{label}.plist")))
    }

    /// The login session's domain, or the user's when there's none (ssh).
    fn domain() -> Result<String> {
        // SAFETY: getuid has no preconditions.
        let uid = unsafe { libc::getuid() };
        let gui = format!("gui/{uid}");
        Ok(if run("launchctl", &["print", &gui])? { gui } else { format!("user/{uid}") })
    }

    fn loaded(target: &str) -> Result<bool> {
        run("launchctl", &["print", target])
    }

    fn unload(target: &str) -> Result<()> {
        if loaded(target)? {
            run("launchctl", &["bootout", target])?;
            // bootout returns before the job is gone.
            let t = Instant::now();
            while loaded(target)? && t.elapsed() < Duration::from_secs(20) {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        Ok(())
    }

    fn file() -> Result<(PathBuf, String)> {
        let label = label()?;
        Ok((plist_path(&label)?, plist(&label, &daemon()?, &log_path()?, &env())))
    }

    /// Is the service installed, but not as [`start`] would now?
    pub fn outdated() -> Result<bool> {
        let (path, text) = file()?;
        Ok(std::fs::read_to_string(path).is_ok_and(|old| old != text))
    }

    pub fn start() -> Result<()> {
        let label = label()?;
        let (path, text) = file()?;
        let changed = write_if_changed(&path, &text)?;
        let domain = domain()?;
        let target = format!("{domain}/{label}");
        if changed {
            unload(&target)?;
        }
        // Turned off in an earlier life, or in System Settings: the user asked for it now.
        run("launchctl", &["enable", &target])?;
        let ok = if loaded(&target)? {
            run("launchctl", &["kickstart", &target])?
        } else {
            run("launchctl", &["bootstrap", &domain, &path.to_string_lossy()])?
        };
        if !ok {
            bail!("launchd didn't start it: try `launchctl bootstrap {domain} '{}'`", path.display());
        }
        Ok(())
    }

    /// Stop it even if it's crashing over and over.
    pub fn halt() -> Result<()> {
        unload(&format!("{}/{}", domain()?, label()?))
    }

    pub fn uninstall() -> Result<()> {
        let label = label()?;
        match std::fs::remove_file(plist_path(&label)?) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    pub fn log_hint() -> String {
        log_path().map(|p| format!("the log is {}", crate::fmt::tilde(&p))).unwrap_or_default()
    }
}

#[cfg(not(target_os = "macos"))]
mod os {
    use super::*;

    fn unit_path(label: &str) -> Result<PathBuf> {
        let base = match std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            Some(d) => PathBuf::from(d),
            None => PathBuf::from(std::env::var_os("HOME").context("HOME isn't set")?).join(".config"),
        };
        Ok(base.join("systemd/user").join(format!("{label}.service")))
    }

    fn systemctl(args: &[&str]) -> Result<()> {
        let mut all = vec!["--user"];
        all.extend(args);
        if !run("systemctl", &all)? {
            bail!("`systemctl {}` failed. Without systemd, run `wormdrived` some other way", all.join(" "));
        }
        Ok(())
    }

    fn file() -> Result<(PathBuf, String)> {
        Ok((unit_path(&label()?)?, unit(&daemon()?, &env())))
    }

    /// Is the service installed, but not as [`start`] would now?
    pub fn outdated() -> Result<bool> {
        let (path, text) = file()?;
        Ok(std::fs::read_to_string(path).is_ok_and(|old| old != text))
    }

    pub fn start() -> Result<()> {
        let label = label()?;
        let (path, text) = file()?;
        if write_if_changed(&path, &text)? {
            systemctl(&["daemon-reload"])?;
        }
        let _ = run("systemctl", &["--user", "reset-failed", &label]);
        systemctl(&["enable", &label])?;
        systemctl(&["start", &label])
    }

    /// Stop it even if it's crashing over and over.
    pub fn halt() -> Result<()> {
        let label = label()?;
        if unit_path(&label)?.exists() { systemctl(&["stop", &label]) } else { Ok(()) }
    }

    pub fn uninstall() -> Result<()> {
        let label = label()?;
        let path = unit_path(&label)?;
        if path.exists() {
            systemctl(&["disable", "--now", &label])?;
            std::fs::remove_file(&path)?;
            systemctl(&["daemon-reload"])?;
        }
        Ok(())
    }

    pub fn log_hint() -> String {
        format!("see `journalctl --user -u {}`", label().unwrap_or_default())
    }
}

fn wait_until(timeout: Duration, mut f: impl FnMut() -> bool) -> bool {
    let t = Instant::now();
    while t.elapsed() < timeout {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

/// `worm start`: install the service if needed, and run it.
pub fn start() -> Result<()> {
    if let Some(s) = control::status() {
        println!("wormdrive is already running (pid {}).", s.pid);
        return Ok(());
    }
    os::start()?;
    if !wait_until(Duration::from_secs(15), || control::status().is_some()) {
        let why = control::offline().error.map(|e| format!(": {e}")).unwrap_or_default();
        bail!("wormdrive was started but isn't answering{why} ({})", os::log_hint());
    }
    println!("wormdrive is running. It starts by itself when you log in.");
    if cfg!(target_os = "linux") {
        println!("To keep it running while you're logged out: loginctl enable-linger");
    }
    Ok(())
}

/// Was it running?
fn stop_running() -> Result<bool> {
    let was = Client::send(Request::Stop).and_then(|mut c| c.next_status()).is_some();
    if was && !wait_until(Duration::from_secs(20), || control::status().is_none()) {
        bail!("wormdrive is still finishing something ({})", os::log_hint());
    }
    os::halt()?;
    Ok(was)
}

/// `worm stop`.
pub fn stop(uninstall: bool) -> Result<()> {
    let was = stop_running()?;
    if uninstall {
        os::uninstall()?;
        println!("Stopped, and removed the background service. Your folders and keys are untouched.");
    } else if was {
        println!("Stopped. `worm start` runs it again, and so does logging in.");
    } else {
        println!("wormdrive isn't running.");
    }
    Ok(())
}

/// `worm restart`.
pub fn restart() -> Result<()> {
    // An update can move the programs, or change how the service runs them.
    if os::outdated().unwrap_or(false) {
        println!("Restarting wormdrive.");
        stop_running()?;
        return start();
    }
    let Some(before) = control::status().filter(|_| reload()) else {
        return start();
    };
    println!("Restarting wormdrive.");
    let (mut now, mut failing) = (None, None);
    wait_until(Duration::from_secs(45), || {
        let s = control::status();
        // One that ended with an error may be started again by the system. If it isn't soon:
        let failed = s.is_none() && control::offline().error.is_some();
        failing = failed.then(|| failing.unwrap_or_else(Instant::now));
        now = s.filter(|s| s.started_ns != before.started_ns);
        now.is_some() || failing.is_some_and(|t: Instant| t.elapsed() > Duration::from_secs(8))
    });
    let Some(now) = now else {
        let why = control::offline().error.map(|e| format!(": {e}")).unwrap_or_default();
        bail!("wormdrive didn't come back{why} ({})", os::log_hint());
    };
    if now.version != VERSION {
        bail!("wormdrive {} is running, and this is {VERSION}: is there another copy?", now.version);
    }
    Ok(())
}

fn reload() -> bool {
    Client::send(Request::Reload).and_then(|mut c| c.next_status()).is_some()
}

/// The daemon's view of a folder's members or held directories is out of date.
pub fn index_changed() {
    let _ = Client::send(Request::Refresh).and_then(|mut c| c.next_status());
}

/// The config changed: have a running daemon pick it up, or say how to start one.
pub fn config_changed() {
    if reload() {
        println!("\nwormdrive is running and picks this up now.");
    } else {
        println!("\nRun `worm start` to begin syncing in the background.");
    }
}

/// `worm status --json [--watch]`.
pub fn status_json(watch: bool) -> Result<()> {
    use std::io::Write;
    let print = |s: &Status| -> Result<()> {
        let mut out = std::io::stdout().lock();
        serde_json::to_writer(&mut out, s)?;
        out.write_all(b"\n")?;
        Ok(out.flush()?)
    };
    if !watch {
        return print(&control::status().unwrap_or_else(control::offline));
    }
    let mut last: Option<Status> = None;
    loop {
        if let Some(mut c) = Client::send(Request::Watch) {
            while let Some(s) = c.next_status() {
                print(&s)?;
                last = Some(s);
            }
        }
        // A reload takes a moment; don't call that stopped.
        if last.as_ref().is_some_and(|s| s.running) {
            std::thread::sleep(Duration::from_millis(1500));
            if control::status().is_some() {
                continue;
            }
        }
        let off = control::offline();
        if last.as_ref() != Some(&off) {
            print(&off)?;
            last = Some(off);
        }
        // Nothing is printed while nothing changes, so a reader that died (the menu bar
        // app) wouldn't be noticed by writing to it.
        // SAFETY: getppid has no preconditions.
        if unsafe { libc::getppid() } == 1 {
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// `worm peers`.
pub fn peers() -> Result<()> {
    let Some(s) = control::status() else {
        bail!("wormdrive isn't running; start it with `worm start`");
    };
    if s.peers.is_empty() {
        println!("No other devices yet. Run `worm pair` here and `worm join` on the other one.");
    }
    for p in &s.peers {
        let name = format!("{}{}", p.name, if p.blind { " (blind)" } else { "" });
        if !p.connected {
            println!("{name:<24} offline");
            continue;
        }
        let rtt = p.rtt_ms.map(|r| format!("{r:.1} ms")).unwrap_or_else(|| "-".into());
        println!(
            "{name:<24} {:<8} {rtt:>9}  {}  in {}, out {}",
            p.route.as_deref().unwrap_or("?"),
            p.addr.as_deref().unwrap_or("?"),
            crate::fmt::bytes(p.bytes_in),
            crate::fmt::bytes(p.bytes_out)
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Memory a big scan took is given back on macOS.
    #[test]
    fn the_mac_service_keeps_no_large_blocks() {
        assert_eq!(env().iter().any(|(k, v)| *k == "MallocLargeCache" && v == "0"), cfg!(target_os = "macos"));
    }

    #[test]
    fn service_files_escape_paths() {
        let env = [("PATH", "/bin".to_string())];
        let p = plist("x", Path::new("/A & B/wormdrived"), Path::new("/l"), &env);
        assert!(p.contains("<string>/A &amp; B/wormdrived</string>"), "{p}");
        let u = unit(Path::new("/a b/100%/wormdrived"), &env);
        assert!(u.contains("ExecStart=\"/a b/100%%/wormdrived\" --service\n"), "{u}");
        assert!(u.contains("Environment=\"PATH=/bin\"\n"), "{u}");
    }
}
