//! The M4 exit criterion (docs/08-roadmap.md): pair a fresh device with a code and
//! it syncs. Runs the real `worm` and `wormdrived` binaries on localhost: `worm
//! folder create` and `worm pair` on one device (its daemon already running), `worm
//! join` on a fresh one, then files go both ways. Also: a wrong code fails on both
//! sides and uses the code up.

use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// The `worm` binary next to `wormdrived`, built if it isn't there yet.
fn worm_bin() -> PathBuf {
    let daemon = PathBuf::from(env!("CARGO_BIN_EXE_wormdrived"));
    let worm = daemon.with_file_name("worm");
    let release = daemon.parent().is_some_and(|d| d.ends_with("release"));
    let mut cmd = Command::new(env!("CARGO"));
    cmd.args(["build", "-q", "-p", "worm"]);
    if release {
        cmd.arg("--release");
    }
    assert!(cmd.status().unwrap().success(), "building worm");
    assert!(worm.exists(), "{} missing", worm.display());
    worm
}

struct Dev {
    name: &'static str,
    home: PathBuf,
    folder: PathBuf,
    daemon: Option<Child>,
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
    fn new(base: &Path, name: &'static str) -> Dev {
        let home = base.join(name);
        fs::create_dir_all(home.join("config")).unwrap();
        fs::create_dir_all(home.join("data")).unwrap();
        let port = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        fs::write(
            home.join("config/config.toml"),
            format!("[device]\nname = \"{name}\"\nport = {port}\ninternet = false\nmdns = false\n"),
        )
        .unwrap();
        let folder = home.join("folder");
        Dev { name, home, folder, daemon: None }
    }

    fn cmd(&self, bin: &Path) -> Command {
        let mut c = Command::new(bin);
        c.env("WORMDRIVE_DATA_DIR", self.home.join("data"))
            .env("WORMDRIVE_CONFIG_DIR", self.home.join("config"))
            .env("HOME", &self.home);
        c
    }

    fn worm(&self, args: &[&str]) -> std::process::Output {
        let out = self.cmd(&worm_bin()).args(args).output().unwrap();
        if !out.status.success() {
            eprintln!(
                "{}: worm {args:?} failed:\n{}{}",
                self.name,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        out
    }

    fn start(&mut self) {
        let log = File::create(self.home.join("daemon.log")).unwrap();
        let child = self
            .cmd(Path::new(env!("CARGO_BIN_EXE_wormdrived")))
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap();
        self.daemon = Some(child);
    }

    fn log(&self) -> String {
        fs::read_to_string(self.home.join("daemon.log")).unwrap_or_default()
    }
}

/// Start `worm pair` on `d`; returns the process and the code it shows. The
/// caller waits for it ([`wait_exit`]).
#[allow(clippy::zombie_processes)]
fn start_pair(d: &Dev, tcp_port: u16) -> (Child, String) {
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

fn wait_for(what: &str, timeout: Duration, devs: &[&Dev], mut f: impl FnMut() -> bool) -> Duration {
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

fn wait_exit(c: &mut Child, timeout: Duration) -> std::process::ExitStatus {
    let start = Instant::now();
    loop {
        if let Some(s) = c.try_wait().unwrap() {
            return s;
        }
        assert!(start.elapsed() < timeout, "process didn't exit");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn free_tcp_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

#[test]
fn pair_a_fresh_device_and_sync() {
    let tmp = tempfile::tempdir().unwrap();
    let mut a = Dev::new(tmp.path(), "alpha");
    let mut b = Dev::new(tmp.path(), "beta");
    fs::create_dir_all(&a.folder).unwrap();
    fs::write(a.folder.join("hello.txt"), b"hello from alpha").unwrap();
    fs::create_dir_all(a.folder.join("src")).unwrap();
    fs::write(a.folder.join("src/big.bin"), vec![7u8; 3 << 20]).unwrap();
    let folder = a.folder.to_string_lossy().to_string();
    assert!(a.worm(&["folder", "create", &folder]).status.success());
    // The folder's daemon runs while pairing: it must pick up the new member.
    a.start();
    wait_for("alpha's first scan", Duration::from_secs(20), &[&a], || a.log().contains("scanned in"));

    let tcp = free_tcp_port();
    let (mut pair, code) = start_pair(&a, tcp);
    assert_eq!(code.split('-').count(), 4, "short code: {code}");
    let b_folder = b.folder.to_string_lossy().to_string();
    let from = format!("127.0.0.1:{tcp}");
    let out = b.worm(&["join", &code, "--from", &from, "--to", &b_folder]);
    assert!(out.status.success());
    assert!(wait_exit(&mut pair, Duration::from_secs(10)).success(), "worm pair failed");
    // Keys never go into the config file.
    let cfg = fs::read_to_string(b.home.join("config/config.toml")).unwrap();
    assert!(cfg.contains("root = ") && !cfg.contains("key = "), "{cfg}");

    b.start();
    let t = wait_for("alpha's files on beta", Duration::from_secs(30), &[&a, &b], || {
        fs::read(b.folder.join("hello.txt")).ok().as_deref() == Some(b"hello from alpha")
            && fs::metadata(b.folder.join("src/big.bin")).map(|m| m.len()).ok() == Some(3 << 20)
    });
    eprintln!("beta has alpha's files {:.1} s after starting", t.as_secs_f64());
    // And back.
    fs::write(b.folder.join("from-beta.txt"), b"hi alpha").unwrap();
    wait_for("beta's file on alpha", Duration::from_secs(15), &[&a, &b], || {
        fs::read(a.folder.join("from-beta.txt")).ok().as_deref() == Some(b"hi alpha")
    });
    assert!(a.log().contains("beta") && a.log().contains("is now a member"), "{}", a.log());

    // `worm status` on beta lists both members.
    let st = b.worm(&["status"]);
    let st = String::from_utf8_lossy(&st.stdout);
    assert!(st.contains("members   alpha, beta (this device)"), "{st}");
}

#[test]
fn wrong_code_is_refused_and_used_up() {
    let tmp = tempfile::tempdir().unwrap();
    let a = Dev::new(tmp.path(), "alpha");
    let b = Dev::new(tmp.path(), "beta");
    let c = Dev::new(tmp.path(), "gamma");
    fs::create_dir_all(&a.folder).unwrap();
    assert!(a.worm(&["folder", "create", &a.folder.to_string_lossy()]).status.success());
    let tcp = free_tcp_port();
    let (mut pair, code) = start_pair(&a, tcp);
    let mut words: Vec<String> = code.split('-').map(String::from).collect();
    // Change the last word.
    words[3] = if words[3] == "abandon" { "ability".into() } else { "abandon".into() };
    let wrong = words.join("-");
    let from = format!("127.0.0.1:{tcp}");
    let out = b.worm(&["join", &wrong, "--from", &from, "--to", &b.folder.to_string_lossy()]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("didn't match"), "{}", String::from_utf8_lossy(&out.stderr));
    // One guess per code: the inviter gave up.
    assert!(!wait_exit(&mut pair, Duration::from_secs(10)).success());
    // The right code doesn't work any more either.
    let out = c.worm(&["join", &code, "--from", &from, "--to", &c.folder.to_string_lossy()]);
    assert!(!out.status.success());
    // Nothing was set up on the joiners.
    assert!(!fs::read_to_string(b.home.join("config/config.toml")).unwrap().contains("[[folder]]"));
    assert!(!b.home.join("data/keys").exists());
}

#[test]
fn recovery_kit_restores_keys_on_a_new_device() {
    let tmp = tempfile::tempdir().unwrap();
    let a = Dev::new(tmp.path(), "alpha");
    let n = Dev::new(tmp.path(), "newmac");
    fs::create_dir_all(&a.folder).unwrap();
    assert!(a.worm(&["folder", "create", &a.folder.to_string_lossy()]).status.success());
    let kit = tmp.path().join("kit.txt");
    let out = a.worm(&["recovery-kit", "--out", &kit.to_string_lossy()]);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    // The numbered words, in order.
    let words: Vec<&str> = text
        .lines()
        .filter(|l| l.trim_start().starts_with(|c: char| c.is_ascii_digit()))
        .flat_map(|l| l.split_whitespace().filter(|w| !w.ends_with('.')))
        .collect();
    assert_eq!(words.len(), 24, "{text}");
    assert!(!fs::read_to_string(&kit).unwrap().contains(words[0]) || words[0].len() < 4, "phrase isn't in the kit");

    // A wrong phrase doesn't open it.
    let mut wrong: Vec<&str> = words.clone();
    wrong.swap(0, 1);
    let run = |phrase: String| {
        let mut c = n
            .cmd(&worm_bin())
            .args(["recover", &kit.to_string_lossy()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        c.stdin.take().unwrap().write_all(format!("{phrase}\n").as_bytes()).unwrap();
        c.wait_with_output().unwrap()
    };
    assert!(!run(wrong.join(" ")).status.success());
    let out = run(words.join(" "));
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    // Same folder, same keys.
    let keys_a: Vec<_> = fs::read_dir(a.home.join("data/keys")).unwrap().map(|e| e.unwrap()).collect();
    assert_eq!(keys_a.len(), 1);
    let name = keys_a[0].file_name();
    assert_eq!(fs::read(keys_a[0].path()).unwrap(), fs::read(n.home.join("data/keys").join(&name)).unwrap());
    let cfg = fs::read_to_string(n.home.join("config/config.toml")).unwrap();
    assert!(cfg.contains(&name.to_string_lossy().to_string()), "{cfg}");
}
