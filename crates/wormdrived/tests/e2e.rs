//! Two real daemons on localhost, syncing one folder: the M3 exit criteria
//! (docs/development/milestones.md) measured by bytes fetched from the peer.
//!
//! Sizes scale with `WD_E2E_MB` (default 64). The roadmap numbers come from
//! `WD_E2E_MB=1024 cargo test --release -p wormdrived --test e2e -- --nocapture`.

use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use wormdrive_core::wire::Role;
use wormdrive_core::{FolderId, ListId};
use wormdrive_crypto::{DeviceKey, sign_member};
use wormdrive_index::{Held, Index, TransferStats};

struct Device {
    name: &'static str,
    secret: [u8; 32],
    home: PathBuf,
    folder: PathBuf,
    id: String,
    port: u16,
    child: Option<Child>,
}

impl Drop for Device {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Device {
    fn new(base: &Path, name: &'static str) -> Device {
        let home = base.join(name);
        let folder = home.join("folder");
        fs::create_dir_all(home.join("data")).unwrap();
        fs::create_dir_all(home.join("config")).unwrap();
        fs::create_dir_all(&folder).unwrap();
        let mut secret = [0u8; 32];
        getrandom(&mut secret);
        fs::write(home.join("data/device.key"), hex(&secret)).unwrap();
        let id = wormdrive_crypto::DeviceKey::from_secret(&secret).id().to_hex();
        let port = free_port();
        Device { name, secret, folder: fs::canonicalize(&folder).unwrap(), home, id, port, child: None }
    }

    /// Set the folder up as pairing would: keys in the keystore, `root` as the
    /// membership root, which added this device and `peers`.
    fn configure(&self, folder: &FolderId, key: &str, peers: &[&Device], root: &Device) {
        let keys_dir = self.home.join("data/keys");
        fs::create_dir_all(&keys_dir).unwrap();
        fs::write(keys_dir.join(folder.to_hex()), format!("0 {key}\n")).unwrap();
        let root_key = DeviceKey::from_secret(&root.secret);
        let mut idx = Index::open(&self.index_path(folder)).unwrap();
        idx.write(|w| {
            for d in std::iter::once(self).chain(peers.iter().copied()).chain(std::iter::once(root)) {
                let id = DeviceKey::from_secret(&d.secret).identity();
                w.member_put(&sign_member(
                    &root_key,
                    ListId { folder: *folder, root: root_key.root_id() },
                    &id,
                    d.name,
                    Role::Trusted,
                    1,
                ))?;
            }
            Ok(())
        })
        .unwrap();
        let mut cfg = format!(
            r#"[device]
name = "{name}"
port = {port}
mdns = false

[network]
mode = "lan-only"

[guard]
files = 100
mb = 100000
window_secs = 60

[[folder]]
id = "{fid}"
root = "{root}"
path = "{path}"
"#,
            name = self.name,
            port = self.port,
            fid = folder.to_hex(),
            root = root_key.root_id(),
            path = self.folder.display(),
        );
        for p in peers {
            cfg.push_str(&format!(
                "\n[[peer]]\nname = \"{}\"\nid = \"{}\"\naddrs = [\"127.0.0.1:{}\"]\n",
                p.name, p.id, p.port
            ));
        }
        fs::write(self.home.join("config/config.toml"), cfg).unwrap();
    }

    fn start(&mut self) {
        let log = File::create(self.home.join("daemon.log")).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_wormdrived"))
            .env("WORMDRIVE_DATA_DIR", self.home.join("data"))
            .env("WORMDRIVE_CONFIG_DIR", self.home.join("config"))
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap();
        self.child = Some(child);
    }

    fn index_path(&self, folder: &FolderId) -> PathBuf {
        let dir = self.home.join("data/folders").join(folder.to_hex());
        fs::create_dir_all(&dir).unwrap();
        dir.join("index.db")
    }

    fn stats(&self, folder: &FolderId) -> TransferStats {
        Index::open_readonly(&self.index_path(folder)).and_then(|i| i.transfer_stats()).unwrap_or_default()
    }

    fn log(&self) -> String {
        fs::read_to_string(self.home.join("daemon.log")).unwrap_or_default()
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn getrandom(buf: &mut [u8]) {
    // Fast, non-crypto fill for test data; seeded from the clock and the buffer address.
    let mut x = (Instant::now().elapsed().as_nanos() as u64)
        ^ (buf.as_ptr() as u64).rotate_left(17)
        ^ std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64;
    for chunk in buf.chunks_mut(8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let b = x.to_le_bytes();
        chunk.copy_from_slice(&b[..chunk.len()]);
    }
}

fn free_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn random_file(path: &Path, size: usize) {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).unwrap();
    }
    let mut f = File::create(path).unwrap();
    let mut buf = vec![0u8; 1 << 20];
    let mut left = size;
    while left > 0 {
        let n = left.min(buf.len());
        getrandom(&mut buf[..n]);
        f.write_all(&buf[..n]).unwrap();
        left -= n;
    }
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (fs::read(a), fs::read(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

fn wait_for(what: &str, timeout: Duration, devs: &[&Device], mut f: impl FnMut() -> bool) -> Duration {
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

/// The counters are saved every 2 s: wait until they've settled.
fn settled_stats(d: &Device, folder: &FolderId) -> TransferStats {
    let mut last = d.stats(folder);
    loop {
        std::thread::sleep(Duration::from_millis(2500));
        let now = d.stats(folder);
        if now == last {
            return now;
        }
        last = now;
    }
}

fn delta(a: &TransferStats, b: &TransferStats) -> TransferStats {
    TransferStats {
        local: b.local - a.local,
        cloned: b.cloned - a.cloned,
        inline: b.inline - a.inline,
        fetched: b.fetched - a.fetched,
        served: b.served - a.served,
    }
}

fn mib(n: u64) -> String {
    format!("{:.2} MiB", n as f64 / 1048576.0)
}

#[test]
fn efficient_transfer() {
    let mb: usize = std::env::var("WD_E2E_MB").ok().and_then(|v| v.parse().ok()).unwrap_or(64);
    let size = mb << 20;
    let tmp = tempfile::tempdir().unwrap();
    let mut a = Device::new(tmp.path(), "alpha");
    let mut b = Device::new(tmp.path(), "beta");
    let folder = FolderId::random();
    let mut key = [0u8; 32];
    getrandom(&mut key);
    let key = hex(&key);
    a.configure(&folder, &key, &[&b], &a);
    b.configure(&folder, &key, &[&a], &a);
    a.start();
    b.start();
    let long = Duration::from_secs(60 + mb as u64 / 4);
    wait_for("connection", Duration::from_secs(30), &[&a, &b], || {
        a.log().contains("connected to beta") && b.log().contains("connected to alpha")
    });

    // 1. A directory of 16 files: everything is fetched.
    let files = 16;
    for i in 0..files {
        random_file(&a.folder.join(format!("big/f{i:02}.bin")), size / files);
    }
    let t = wait_for("initial sync", long, &[&a, &b], || {
        (0..files).all(|i| {
            let p = format!("big/f{i:02}.bin");
            fs::metadata(b.folder.join(&p)).is_ok_and(|m| m.len() as usize == size / files)
        })
    });
    assert!(
        (0..files)
            .all(|i| same_file(&a.folder.join(format!("big/f{i:02}.bin")), &b.folder.join(format!("big/f{i:02}.bin"))))
    );
    let s0 = settled_stats(&b, &folder);
    println!("initial: {} in {:.1?}, fetched {}", mib(size as u64), t, mib(s0.fetched));
    assert!(s0.fetched >= size as u64, "{s0:?}");

    // 2. Rename the directory: ~0 bytes cross the network.
    fs::rename(a.folder.join("big"), a.folder.join("moved")).unwrap();
    let t = wait_for("rename", long, &[&a, &b], || {
        !b.folder.join("big").exists()
            && (0..files).all(|i| {
                fs::metadata(b.folder.join(format!("moved/f{i:02}.bin")))
                    .is_ok_and(|m| m.len() as usize == size / files)
            })
    });
    let s1 = settled_stats(&b, &folder);
    let d = delta(&s0, &s1);
    println!(
        "rename of a {} directory: applied in {:.1?}; fetched {}, cloned {}, local {}",
        mib(size as u64),
        t,
        mib(d.fetched),
        mib(d.cloned),
        mib(d.local)
    );
    assert!(d.fetched < (size as u64) / 100, "rename fetched {}", d.fetched);
    assert!(same_file(&a.folder.join("moved/f00.bin"), &b.folder.join("moved/f00.bin")));

    // 3. A 1-byte edit in the middle of a big file: about one chunk crosses.
    let one = a.folder.join("one.bin");
    random_file(&one, size);
    wait_for("big file", long, &[&a, &b], || same_file(&one, &b.folder.join("one.bin")));
    let s2 = settled_stats(&b, &folder);
    {
        let f = OpenOptions::new().read(true).write(true).open(&one).unwrap();
        let mut byte = [0u8; 1];
        f.read_exact_at(&mut byte, size as u64 / 2).unwrap();
        byte[0] ^= 0xff;
        let mut f = f;
        f.seek(SeekFrom::Start(size as u64 / 2)).unwrap();
        f.write_all(&byte).unwrap();
    }
    let t = wait_for("1-byte edit", long, &[&a, &b], || same_file(&one, &b.folder.join("one.bin")));
    let s3 = settled_stats(&b, &folder);
    let d = delta(&s2, &s3);
    println!(
        "1-byte edit to a {} file: applied in {:.1?}; fetched {} ({} KiB), local {}",
        mib(size as u64),
        t,
        mib(d.fetched),
        d.fetched / 1024,
        mib(d.local)
    );
    assert!(d.fetched > 0 && d.fetched <= 2 * 256 * 1024, "edit fetched {}", d.fetched);

    // 4. A small save travels inline: nothing is fetched.
    fs::write(a.folder.join("note.txt"), b"hello from alpha\n").unwrap();
    wait_for("small file", long, &[&a, &b], || {
        fs::read(b.folder.join("note.txt")).is_ok_and(|c| c == b"hello from alpha\n")
    });
    let s4 = settled_stats(&b, &folder);
    let d = delta(&s3, &s4);
    println!("small file: inline {} B, fetched {} B", d.inline, d.fetched);
    assert_eq!((d.inline, d.fetched), (17, 0));

    // 5. The big-directory guard (threshold 100 files in this test) holds a burst of
    //    300 new files, and releases it when allowed.
    for i in 0..300 {
        let p = a.folder.join(format!("gen/sub/{i:03}.o"));
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, format!("object {i}")).unwrap();
    }
    let idx_a = a.index_path(&folder);
    wait_for("hold", Duration::from_secs(30), &[&a, &b], || {
        Index::open_readonly(&idx_a)
            .and_then(|i| i.held())
            .is_ok_and(|h| h.iter().any(|h| h.path == "gen" && !h.allowed))
    });
    std::thread::sleep(Duration::from_secs(3));
    let leaked = fs::read_dir(b.folder.join("gen/sub")).map(|r| r.count()).unwrap_or(0);
    println!("guard: held gen/ with {leaked} of 300 files already on the peer");
    assert!(leaked <= 100, "{leaked} files got through");
    {
        let mut idx = Index::open(&idx_a).unwrap();
        let h = idx.held().unwrap().into_iter().find(|h| h.path == "gen").unwrap();
        idx.write(|w| w.held_upsert(&Held { allowed: true, ..h })).unwrap();
    }
    wait_for("release", Duration::from_secs(60), &[&a, &b], || {
        fs::read_dir(b.folder.join("gen/sub")).map(|r| r.count()).unwrap_or(0) == 300
    });

    // 6. The rename's old side is in B's trash, restorable.
    let idx_b = Index::open_readonly(&b.index_path(&folder)).unwrap();
    let trashed = wormdrive_sync::trash::versions(&idx_b, "big", None).unwrap();
    assert_eq!(trashed.len(), files, "{trashed:?}");
}

/// A third device joining later fetches from both peers at once. It gets the records
/// from whichever peer it reaches first and the second connection follows within
/// ~1 s, so the transfer has to outlast that: 512 MiB here (64 MiB in debug builds,
/// where only the content is checked).
#[test]
fn fetches_from_several_peers() {
    let mb: usize = std::env::var("WD_E2E_MB").ok().and_then(|v| v.parse().ok()).unwrap_or(if cfg!(debug_assertions) {
        64
    } else {
        512
    });
    let size = mb << 20;
    let tmp = tempfile::tempdir().unwrap();
    let mut a = Device::new(tmp.path(), "alpha");
    let mut b = Device::new(tmp.path(), "beta");
    let mut c = Device::new(tmp.path(), "gamma");
    let folder = FolderId::random();
    let mut key = [0u8; 32];
    getrandom(&mut key);
    let key = hex(&key);
    a.configure(&folder, &key, &[&b, &c], &a);
    b.configure(&folder, &key, &[&a, &c], &a);
    c.configure(&folder, &key, &[&a, &b], &a);
    for i in 0..8 {
        random_file(&a.folder.join(format!("data/{i}.bin")), size / 8);
    }
    a.start();
    b.start();
    let long = Duration::from_secs(60 + mb as u64 / 4);
    let synced = |d: &Device| {
        (0..8).all(|i| fs::metadata(d.folder.join(format!("data/{i}.bin"))).is_ok_and(|m| m.len() as usize == size / 8))
    };
    wait_for("beta's copy", long, &[&a, &b], || synced(&b));
    let (a0, b0) = (settled_stats(&a, &folder), settled_stats(&b, &folder));
    c.start();
    let t = wait_for("gamma's copy", long, &[&a, &b, &c], || synced(&c));
    let (a1, b1, c1) = (settled_stats(&a, &folder), settled_stats(&b, &folder), settled_stats(&c, &folder));
    let (from_a, from_b) = (a1.served - a0.served, b1.served - b0.served);
    println!("gamma got {} in {:.1?}: {} from alpha, {} from beta", mib(size as u64), t, mib(from_a), mib(from_b));
    if c1.fetched != size as u64 {
        eprintln!("---- gamma log ----\n{}", c.log());
    }
    assert_eq!(c1.fetched, size as u64);
    if t > Duration::from_secs(2) {
        assert!(from_a > 0 && from_b > 0, "alpha {from_a}, beta {from_b}");
    }
    assert!(
        (0..8).all(|i| same_file(&a.folder.join(format!("data/{i}.bin")), &c.folder.join(format!("data/{i}.bin"))))
    );
}
