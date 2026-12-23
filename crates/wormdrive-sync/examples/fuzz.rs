//! Convergence fuzzing: run simulations with random seeds and sizes on every core
//! until stopped (or for `--seconds N`). Prints each failing seed with a command to
//! replay it, and a progress line every 10 s.
//!
//!     cargo run --release -p wormdrive-sync --example fuzz -- --seconds 28800

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use wormdrive_sync::sim::{Rng, Sim, SimConfig};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let arg = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    let seconds: Option<u64> = arg("--seconds").and_then(|s| s.parse().ok());
    let threads: usize = arg("--threads")
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4));
    let base: u64 = arg("--seed").and_then(|s| s.parse().ok()).unwrap_or_else(|| {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos() as u64
    });

    let only_removals = args.iter().any(|a| a == "--removals");
    let only_rollbacks = args.iter().any(|a| a == "--rollbacks");

    let start = Instant::now();
    let deadline = seconds.map(|s| start + Duration::from_secs(s));
    let runs = Arc::new(AtomicU64::new(0));
    let failures = Arc::new(AtomicU64::new(0));
    let steps = Arc::new(AtomicU64::new(0));
    let conflicts = Arc::new(AtomicU64::new(0));
    let lost = Arc::new(AtomicU64::new(0));
    let dropped = Arc::new(AtomicU64::new(0));
    let forgotten = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    println!("fuzzing on {threads} threads, base seed {base}");

    let mut handles = Vec::new();
    for t in 0..threads {
        let (runs, failures, steps, conflicts, lost, stop) =
            (runs.clone(), failures.clone(), steps.clone(), conflicts.clone(), lost.clone(), stop.clone());
        let (dropped, forgotten) = (dropped.clone(), forgotten.clone());
        handles.push(std::thread::spawn(move || {
            let mut rng = Rng::new(base ^ ((t as u64) << 48));
            while !stop.load(Ordering::Relaxed) && deadline.is_none_or(|d| Instant::now() < d) {
                let seed = rng.next();
                let cfg = SimConfig {
                    devices: 2 + rng.below(4),
                    steps: 100 + rng.below(1500),
                    big_files: rng.chance(20),
                    resets: rng.chance(30),
                    rollbacks: only_rollbacks || rng.chance(25),
                    git: rng.chance(40),
                    like_git: false,
                    failures: rng.chance(40),
                    removals: only_removals || rng.chance(30),
                };
                let mut sim = Sim::new(seed, cfg.clone());
                let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sim.run()));
                runs.fetch_add(1, Ordering::Relaxed);
                steps.fetch_add(cfg.steps as u64, Ordering::Relaxed);
                conflicts.fetch_add(sim.stats.conflict_copies, Ordering::Relaxed);
                lost.fetch_add(sim.stats.lost_paths, Ordering::Relaxed);
                dropped.fetch_add(sim.stats.dropped, Ordering::Relaxed);
                forgotten.fetch_add(sim.stats.forgotten, Ordering::Relaxed);
                if sim.stats.circles > 0 {
                    println!("CIRCLES {} in seed {seed} {cfg:?}", sim.stats.circles);
                }
                let err = match res {
                    Ok(Ok(())) => continue,
                    Ok(Err(e)) => e,
                    Err(p) => p
                        .downcast_ref::<String>()
                        .cloned()
                        .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
                        .unwrap_or_else(|| "panic".into()),
                };
                failures.fetch_add(1, Ordering::Relaxed);
                let head: String = err.lines().next().unwrap_or("").to_string();
                println!(
                    "FAIL seed {seed} {cfg:?}: {head}\n  replay: WD_SIM_SEED={seed} WD_SIM_DEVICES={} WD_SIM_STEPS={}{}{}{}{}{}{} \
                     cargo test --release -p wormdrive-sync --test sim one_seed -- --nocapture",
                    cfg.devices,
                    cfg.steps,
                    if cfg.big_files { " WD_SIM_BIG=1" } else { "" },
                    if cfg.resets { " WD_SIM_RESETS=1" } else { "" },
                    if cfg.rollbacks { " WD_SIM_ROLLBACKS=1" } else { "" },
                    if cfg.git { " WD_SIM_GIT=1" } else { "" },
                    if cfg.failures { " WD_SIM_FAILURES=1" } else { "" },
                    if cfg.removals { " WD_SIM_REMOVALS=1" } else { "" }
                );
            }
        }));
    }
    let mut last = Instant::now();
    while handles.iter().any(|h| !h.is_finished()) {
        std::thread::sleep(Duration::from_millis(200));
        if last.elapsed() >= Duration::from_secs(10) {
            last = Instant::now();
            println!(
                "[{:>6.0}s] {} runs, {} steps, {} conflict copies, {} paths lost to resets, {} entries compacted, {} objects forgotten, {} failures",
                start.elapsed().as_secs_f64(),
                runs.load(Ordering::Relaxed),
                steps.load(Ordering::Relaxed),
                conflicts.load(Ordering::Relaxed),
                lost.load(Ordering::Relaxed),
                dropped.load(Ordering::Relaxed),
                forgotten.load(Ordering::Relaxed),
                failures.load(Ordering::Relaxed)
            );
        }
    }
    stop.store(true, Ordering::Relaxed);
    for h in handles {
        let _ = h.join();
    }
    let f = failures.load(Ordering::Relaxed);
    println!("done: {} runs in {:.0}s, {} failures", runs.load(Ordering::Relaxed), start.elapsed().as_secs_f64(), f);
    std::process::exit(if f > 0 { 1 } else { 0 });
}
