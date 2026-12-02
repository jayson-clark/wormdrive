//! Log lines with a timestamp since start.

use std::time::{Duration, Instant};

#[derive(Clone)]
pub struct Log {
    start: Instant,
}

impl Log {
    pub fn new() -> Log {
        Log { start: Instant::now() }
    }

    pub fn line(&self, s: &str) {
        println!("[{:>9.3}s] {s}", self.start.elapsed().as_secs_f64());
    }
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
