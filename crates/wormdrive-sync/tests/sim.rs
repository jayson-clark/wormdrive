//! Convergence under random edits, partitions and reorderings (simulation).
//! `WD_SIM_SEEDS=n` runs more seeds; the `fuzz` example runs until stopped.

use wormdrive_sync::sim::{Sim, SimConfig};

fn run(seed: u64, cfg: SimConfig) {
    let mut sim = Sim::new(seed, cfg.clone());
    if let Err(e) = sim.run() {
        panic!("seed {seed} ({cfg:?}) failed: {e}");
    }
}

fn seeds(default: u64) -> u64 {
    std::env::var("WD_SIM_SEEDS").ok().and_then(|s| s.parse().ok()).unwrap_or(default)
}

#[test]
fn two_devices_converge() {
    for seed in 0..seeds(150) {
        run(seed, SimConfig { devices: 2, steps: 300, big_files: false, resets: false, git: false });
    }
}

#[test]
fn three_devices_converge() {
    for seed in 0..seeds(100) {
        run(1_000_000 + seed, SimConfig { devices: 3, steps: 500, big_files: false, resets: false, git: false });
    }
}

#[test]
fn five_devices_converge_with_big_files() {
    for seed in 0..seeds(20) {
        run(2_000_000 + seed, SimConfig { devices: 5, steps: 800, big_files: true, resets: false, git: false });
    }
}

/// `WD_SIM_SEED=<seed> WD_SIM_DEVICES=<n> WD_SIM_PATH=<path> cargo test -p wormdrive-sync --test sim one_seed -- --nocapture`
#[test]
fn one_seed() {
    let Some(seed) = std::env::var("WD_SIM_SEED").ok().and_then(|s| s.parse().ok()) else { return };
    let devices = std::env::var("WD_SIM_DEVICES").ok().and_then(|s| s.parse().ok()).unwrap_or(3);
    let steps = std::env::var("WD_SIM_STEPS").ok().and_then(|s| s.parse().ok()).unwrap_or(800);
    let big_files = std::env::var("WD_SIM_BIG").is_ok();
    let resets = std::env::var("WD_SIM_RESETS").is_ok();
    let git = std::env::var("WD_SIM_GIT").is_ok();
    let mut sim = Sim::new(seed, SimConfig { devices, steps, big_files, resets, git });
    let res = sim.run();
    if let Ok(path) = std::env::var("WD_SIM_PATH") {
        println!("{}", sim.explain(&path));
    }
    if let Err(e) = res {
        panic!("seed {seed} failed: {e}");
    }
}

/// Directories named `.git`: published a batch at a time, applied a repository
/// at a time, with conflict refs instead of conflict copies (docs/07).
#[test]
fn repositories_converge() {
    for seed in 0..seeds(80) {
        let resets = seed % 3 == 0;
        run(
            4_000_000 + seed,
            SimConfig { devices: 2 + (seed % 3) as usize, steps: 600, big_files: false, resets, git: true },
        );
    }
}

#[test]
fn devices_survive_index_resets() {
    for seed in 0..seeds(60) {
        run(3_000_000 + seed, SimConfig { devices: 3, steps: 600, big_files: false, resets: true, git: false });
    }
}

/// Seeds the fuzzer found, replayed with their exact configs.
#[test]
fn fuzz_regressions() {
    // (seed, devices, steps, big_files, resets)
    let cases: &[(u64, usize, usize, bool, bool)] = &[
        // Two concurrent deletions of a directory that still had a child here:
        // the "versions agree" path skipped the live-children check and looped.
        (17954558936881914084, 3, 958, false, true),
        (13236830990552114155, 5, 1470, false, true),
        (13856946440495140560, 5, 450, false, true),
        // Didn't settle in an early Linux fuzz run (before the fixes above landed).
        (6556533482602007445, 5, 898, true, true),
        // A relay answered a frontier past a gap in its own log, then never sent
        // the gap's entry.
        (1366538893414389652, 4, 1013, true, true),
        // An edit kept size and mtime (clocks lined up): caught only by ctime.
        (8922852491553524559, 4, 1478, false, false),
    ];
    for &(seed, devices, steps, big_files, resets) in cases {
        run(seed, SimConfig { devices, steps, big_files, resets, git: false });
    }
}
