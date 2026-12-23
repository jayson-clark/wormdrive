//! Convergence under random edits, partitions and reorderings (simulation).
//! `WD_SIM_SEEDS=n` runs more seeds; the `fuzz` example runs until stopped.

use wormdrive_sync::sim::{Sim, SimConfig, SimStats};

fn run(seed: u64, cfg: SimConfig) -> SimStats {
    let mut sim = Sim::new(seed, cfg.clone());
    if let Err(e) = sim.run() {
        panic!("seed {seed} ({cfg:?}) failed: {e}");
    }
    sim.stats
}

fn seeds(default: u64) -> u64 {
    std::env::var("WD_SIM_SEEDS").ok().and_then(|s| s.parse().ok()).unwrap_or(default)
}

#[test]
fn two_devices_converge() {
    for seed in 0..seeds(150) {
        run(seed, SimConfig { devices: 2, steps: 300, ..SimConfig::default() });
    }
}

#[test]
fn three_devices_converge() {
    for seed in 0..seeds(100) {
        run(1_000_000 + seed, SimConfig { devices: 3, steps: 500, ..SimConfig::default() });
    }
}

#[test]
fn five_devices_converge_with_big_files() {
    for seed in 0..seeds(20) {
        run(2_000_000 + seed, SimConfig { devices: 5, steps: 800, big_files: true, ..SimConfig::default() });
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
    let failures = std::env::var("WD_SIM_FAILURES").is_ok();
    let removals = std::env::var("WD_SIM_REMOVALS").is_ok();
    let mut sim = Sim::new(seed, SimConfig { devices, steps, big_files, resets, git, failures, removals });
    let res = sim.run();
    if let Ok(path) = std::env::var("WD_SIM_PATH") {
        println!("{}", sim.explain(&path));
    }
    if let Err(e) = res {
        panic!("seed {seed} failed: {e}");
    }
}

/// Two losing values of a ref by one device went to the same conflict ref.
#[test]
fn losing_refs_by_one_device_are_kept_apart() {
    run(770429476979511746, SimConfig { devices: 4, steps: 1400, git: true, failures: true, ..SimConfig::default() });
}

/// Directories named `.git`: published a batch at a time, applied a repository
/// at a time, with conflict refs instead of conflict copies (docs/internals/git.md).
#[test]
fn repositories_converge() {
    let (mut dropped, mut forgotten) = (0, 0);
    for seed in 0..seeds(80) {
        let resets = seed % 3 == 0;
        let s = run(
            4_000_000 + seed,
            SimConfig { devices: 2 + (seed % 3) as usize, steps: 600, resets, git: true, ..SimConfig::default() },
        );
        dropped += s.dropped;
        forgotten += s.forgotten;
    }
    assert!(dropped > 0 && forgotten > 0, "compaction did nothing: {dropped} entries, {forgotten} objects");
}

/// Transactions that don't commit (a full disk): nothing is lost, and the periodic
/// consistency check repairs it without reconnecting.
#[test]
fn failed_writes_are_repaired() {
    for seed in 0..seeds(150) {
        let cfg =
            SimConfig { failures: true, git: seed % 3 == 0, devices: 2 + (seed % 3) as usize, ..Default::default() };
        run(5_000_000 + seed, cfg);
    }
}

/// Devices are removed, also several at the same time: what reached one of the others
/// reaches all of them, and no removed device has the key that's used afterwards.
#[test]
fn devices_can_be_removed() {
    let (mut removed, mut new_keys) = (0, 0);
    for seed in 0..seeds(120) {
        let devices = 3 + (seed % 3) as usize;
        let git = seed % 2 == 0;
        let s = run(
            6_000_000 + seed,
            SimConfig { devices, git, resets: seed % 4 == 1, removals: true, ..SimConfig::default() },
        );
        removed += s.removed;
        new_keys += s.new_keys;
    }
    assert!(removed > 0 && new_keys > 0, "{removed} removed, {new_keys} new keys");
}

#[test]
fn devices_survive_index_resets() {
    for seed in 0..seeds(60) {
        run(3_000_000 + seed, SimConfig { devices: 3, steps: 600, resets: true, ..SimConfig::default() });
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
        run(seed, SimConfig { devices, steps, big_files, resets, ..SimConfig::default() });
    }
}
