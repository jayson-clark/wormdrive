//! Log lines: with the time since start in a terminal, with the date and time as a
//! service.

use std::os::fd::AsRawFd;
use std::path::Path;
use std::time::{Duration, Instant};

/// The log file starts over at this size; one old file is kept.
const MAX_LOG: u64 = 10 * 1024 * 1024;

#[derive(Clone)]
pub struct Log {
    start: Instant,
    service: bool,
}

impl Log {
    pub fn new(service: bool) -> Log {
        Log { start: Instant::now(), service }
    }

    pub fn line(&self, s: &str) {
        if self.service {
            println!("{} {s}", local_time());
        } else {
            println!("[{:>9.3}s] {s}", self.start.elapsed().as_secs_f64());
        }
    }
}

/// Send stdout and stderr to `path`, moving a file that got too big out of the way.
/// Call it again now and then: it only does something when the file is too big.
pub fn to_file(path: &Path, first: bool) -> std::io::Result<()> {
    let big = std::fs::metadata(path).is_ok_and(|m| m.len() > MAX_LOG);
    if !first && !big {
        return Ok(());
    }
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    if big {
        std::fs::rename(path, path.with_extension("old.log"))?;
    }
    let f = std::fs::OpenOptions::new().create(true).append(true).open(path)?;
    for fd in [1, 2] {
        // SAFETY: both are valid descriptors; dup2 replaces the old one atomically.
        if unsafe { libc::dup2(f.as_raw_fd(), fd) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// `2026-12-03 14:05:09.123`, local time.
fn local_time() -> String {
    let now = wormdrive_core::now_ns();
    let secs = now.div_euclid(1_000_000_000) as libc::time_t;
    // SAFETY: an all-zero tm is valid, and localtime_r fills it in.
    let mut t: libc::tm = unsafe { std::mem::zeroed() };
    unsafe { libc::localtime_r(&secs, &mut t) };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03}",
        t.tm_year + 1900,
        t.tm_mon + 1,
        t.tm_mday,
        t.tm_hour,
        t.tm_min,
        t.tm_sec,
        now.rem_euclid(1_000_000_000) / 1_000_000
    )
}

pub fn ms(d: Duration) -> String {
    let ms = d.as_secs_f64() * 1000.0;
    if ms < 10.0 { format!("{ms:.1} ms") } else { format!("{ms:.0} ms") }
}

pub fn bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if v < 10.0 { format!("{v:.1} {}", UNITS[u]) } else { format!("{v:.0} {}", UNITS[u]) }
}
