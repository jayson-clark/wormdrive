//! Helpers for tests that run the real `worm` and `wormdrived` binaries.
#![allow(dead_code)]

pub mod git;

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// The `worm` binary next to `wormdrived`, built if it isn't there yet.
pub fn worm_bin() -> PathBuf {
    // Built once per test program: not by several tests at a time, while others run it.
    static BUILT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    let build = || {
        let daemon = PathBuf::from(env!("CARGO_BIN_EXE_wormdrived"));
        let worm = daemon.with_file_name("worm");
        // cargo puts it in place anew each time: many runs side by side (torture, with
        // other seeds) share the one that's there.
        if std::env::var_os("WD_PREBUILT").is_some() {
            return worm;
        }
        let release = daemon.parent().is_some_and(|d| d.ends_with("release"));
        let mut cmd = Command::new(env!("CARGO"));
        cmd.args(["build", "-q", "-p", "worm"]);
        if release {
            cmd.arg("--release");
        }
        assert!(cmd.status().unwrap().success(), "building worm");
        assert!(worm.exists(), "{} missing", worm.display());
        worm
    };
    BUILT.get_or_init(build).clone()
}

pub struct Dev {
    pub name: &'static str,
    pub home: PathBuf,
    pub folder: PathBuf,
    pub port: u16,
    pub daemon: Option<Child>,
}

impl Drop for Dev {
    fn drop(&mut self) {
        if let Some(mut c) = self.daemon.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Dev {
    pub fn new(base: &Path, name: &'static str) -> Dev {
        let home = base.join(name);
        fs::create_dir_all(home.join("config")).unwrap();
        fs::create_dir_all(home.join("data")).unwrap();
        let port = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        fs::write(
            home.join("config/config.toml"),
            format!("[device]\nname = \"{name}\"\nport = {port}\nmdns = false\n[network]\nmode = \"lan-only\"\n"),
        )
        .unwrap();
        let folder = home.join("folder");
        Dev { name, home, folder, port, daemon: None }
    }

    pub fn cmd(&self, bin: &Path) -> Command {
        let mut c = Command::new(bin);
        c.env("WORMDRIVE_DATA_DIR", self.home.join("data"))
            .env("WORMDRIVE_CONFIG_DIR", self.home.join("config"))
            .env("HOME", &self.home);
        c
    }

    pub fn worm(&self, args: &[&str]) -> std::process::Output {
        let out = self.cmd(&worm_bin()).args(args).output().unwrap();
        if !out.status.success() {
            eprintln!(
                "{}: worm {args:?} failed ({}):\n{}{}",
                self.name,
                out.status,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        out
    }

    pub fn start(&mut self) {
        self.start_with(&[]);
    }

    /// Start the daemon with extra arguments. Each start appends to the log.
    pub fn start_with(&mut self, args: &[&str]) {
        self.start_limited(args, None);
    }

    /// The same, with limits on open files: what it starts with, and what it may raise
    /// that to.
    pub fn start_limited(&mut self, args: &[&str], files: Option<(u64, u64)>) {
        let log = OpenOptions::new().create(true).append(true).open(self.home.join("daemon.log")).unwrap();
        let mut cmd = self.cmd(Path::new(env!("CARGO_BIN_EXE_wormdrived")));
        if let Some((soft, hard)) = files {
            use std::os::unix::process::CommandExt;
            let l = libc::rlimit { rlim_cur: soft, rlim_max: hard };
            // SAFETY: setrlimit is async-signal-safe and only reads `l`.
            unsafe {
                cmd.pre_exec(move || match libc::setrlimit(libc::RLIMIT_NOFILE, &l) {
                    0 => Ok(()),
                    _ => Err(std::io::Error::last_os_error()),
                })
            };
        }
        let child =
            cmd.args(args).stdout(Stdio::from(log.try_clone().unwrap())).stderr(Stdio::from(log)).spawn().unwrap();
        self.daemon = Some(child);
    }

    pub fn log(&self) -> String {
        fs::read_to_string(self.home.join("daemon.log")).unwrap_or_default()
    }

    /// The device's id, as `worm peer add` takes it.
    pub fn id(&self) -> String {
        self.worm_ok(&["id"]).lines().next().unwrap().trim().to_string()
    }

    /// Tell this device where `other` is (static address, localhost).
    pub fn knows(&self, other: &Dev) {
        let addr = format!("127.0.0.1:{}", other.port);
        self.worm_ok(&["peer", "add", other.name, &other.id(), "--addr", &addr]);
    }

    /// Log text written since `from` (a length of the log).
    pub fn log_since(&self, from: usize) -> String {
        self.log().get(from..).unwrap_or_default().to_string()
    }

    pub fn stop(&mut self) {
        if let Some(mut c) = self.daemon.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    /// `worm` output as text, asserting it succeeded.
    pub fn worm_ok(&self, args: &[&str]) -> String {
        let out = self.worm(args);
        assert!(out.status.success(), "{}: worm {args:?} failed", self.name);
        String::from_utf8_lossy(&out.stdout).to_string()
    }
}

/// Start `worm pair` on `d`; returns the process and the code it shows. The
/// caller waits for it ([`wait_exit`]).
#[allow(clippy::zombie_processes)]
pub fn start_pair(d: &Dev, tcp_port: u16) -> (Child, String) {
    let mut child = d
        .cmd(&worm_bin())
        .args(["pair", "--port", &tcp_port.to_string()])
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Ok(line) = rx.recv_timeout(Duration::from_millis(200))
            && let Some(rest) = line.trim().strip_prefix("worm join ")
        {
            let code = rest.split_whitespace().next().unwrap().to_string();
            // Keep draining so the process never blocks on a full pipe.
            std::thread::spawn(move || while rx.recv().is_ok() {});
            return (child, code);
        }
    }
    panic!("worm pair printed no code");
}

pub fn wait_for(what: &str, timeout: Duration, devs: &[&Dev], mut f: impl FnMut() -> bool) -> Duration {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if f() {
            return start.elapsed();
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    for d in devs {
        eprintln!("---- {} log ----\n{}", d.name, d.log());
    }
    panic!("timed out waiting for {what}");
}

pub fn wait_exit(c: &mut Child, timeout: Duration) -> std::process::ExitStatus {
    let start = Instant::now();
    loop {
        if let Some(s) = c.try_wait().unwrap() {
            return s;
        }
        assert!(start.elapsed() < timeout, "process didn't exit");
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub fn free_tcp_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// Join `joiner` to `inviter`'s folders with a code; `extra` goes to `worm join`.
pub fn pair(inviter: &Dev, joiner: &Dev, extra: &[&str]) {
    let tcp = free_tcp_port();
    let (mut child, code) = start_pair(inviter, tcp);
    let from = format!("127.0.0.1:{tcp}");
    let mut args = vec!["join", &code, "--from", &from];
    args.extend_from_slice(extra);
    assert!(joiner.worm(&args).status.success(), "join failed");
    assert!(wait_exit(&mut child, Duration::from_secs(10)).success(), "worm pair failed");
}

/// Two paired devices, syncing the folder `setup` fills on the first.
pub fn paired(tmp: &Path, setup: impl FnOnce(&Path)) -> (Dev, Dev) {
    let mut a = Dev::new(tmp, "laptop");
    let mut b = Dev::new(tmp, "desktop");
    fs::create_dir_all(&a.folder).unwrap();
    setup(&a.folder);
    a.worm_ok(&["folder", "create", &a.folder.to_string_lossy()]);
    pair(&a, &b, &["--to", &b.folder.to_string_lossy()]);
    a.start_with(&["-v"]);
    b.start_with(&["-v"]);
    (a, b)
}
