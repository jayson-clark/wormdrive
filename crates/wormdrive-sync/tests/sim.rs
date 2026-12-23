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
    let rollbacks = std::env::var("WD_SIM_ROLLBACKS").is_ok();
    let git = std::env::var("WD_SIM_GIT").is_ok();
    let like_git = std::env::var("WD_SIM_LIKE_GIT").is_ok();
    let failures = std::env::var("WD_SIM_FAILURES").is_ok();
    let removals = std::env::var("WD_SIM_REMOVALS").is_ok();
    let cfg = SimConfig { devices, steps, big_files, resets, rollbacks, git, like_git, failures, removals };
    let mut sim = Sim::new(seed, cfg);
    let res = sim.run();
    if let Ok(path) = std::env::var("WD_SIM_PATH") {
        println!("{}", sim.explain(&path));
    }
    if std::env::var_os("WD_SIM_TRACE").is_some() {
        println!("{}", sim.trace());
    }
    if let Err(e) = res {
        panic!("seed {seed} failed: {e}");
    }
    if let Some(m) = sim.stats.mixed.first().filter(|_| like_git) {
        panic!("seed {seed} failed: {m}{}", sim.describe());
    }
}

/// Indexes that go back to an earlier state (a restored backup or snapshot), after entries
/// of their log went out. Their numbers aren't used again, or if they were, that's noticed.
#[test]
fn rolled_back_indexes_converge() {
    let (mut rollbacks, mut new_logs) = (0, 0);
    for seed in 0..seeds(120) {
        let cfg = SimConfig {
            devices: 2 + (seed % 3) as usize,
            steps: 400,
            rollbacks: true,
            git: seed % 4 == 0,
            failures: seed % 5 == 0,
            ..SimConfig::default()
        };
        let s = run(9_000_000 + seed, cfg);
        rollbacks += s.rollbacks;
        new_logs += s.new_logs;
    }
    assert!(rollbacks > 100 && new_logs > 5, "{rollbacks} rollbacks, {new_logs} new logs");
}

/// What a peer has is compared before it gets anything that would hide it; one that gets both
/// versions of an entry says so; what comes back of the lost ones is published again, and
/// isn't dropped while it waits. And that is still known after a restart. Each of these seeds needs one of those.
#[test]
fn rollback_regressions() {
    for (seed, devices, steps) in [
        (167, 2, 400),
        (175, 2, 400),
        (57, 3, 300),
        (100, 3, 300),
        (231, 3, 300),
        (38, 4, 400),
        (121, 4, 400),
        (5102054687061482085, 2, 480),
    ] {
        run(seed, SimConfig { devices, steps, rollbacks: true, ..SimConfig::default() });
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

/// `HEAD`, the index and a merge or rebase going on end up as one device had them
/// (docs/internals/git.md, "One checkout"). Not always: see its limitations.
#[test]
fn checkouts_arent_mixed() {
    for (devices, steps, one_in) in [(2, 300, 60), (2, 900, 40), (3, 500, 12)] {
        let (mut all, mut mixed) = (0, 0);
        for seed in 0..seeds(120) {
            let cfg = SimConfig { devices, steps, git: true, like_git: true, ..SimConfig::default() };
            let s = run(9_000_000 + seed, cfg);
            all += s.checkouts;
            mixed += s.mixed.len() as u64;
        }
        assert!(mixed * one_in <= all, "{devices} devices, {steps} steps: {mixed} of {all}");
    }
}

/// Repositories that end up mixed without one of the rules for a checkout.
#[test]
fn checkout_regressions() {
    let cases: &[(u64, usize, usize)] = &[
        // A winner that's published again isn't a newer change (`settle_repeats`).
        (9000171, 2, 300),
        (9000242, 2, 900),
        (9000069, 3, 500),
        // What's left of a deleted repository has no `HEAD` to go back to.
        (9000001, 4, 900),
        (9000158, 4, 900),
        (9000107, 4, 900),
        // A change that both sides have doesn't decide which side wins.
        (9000000, 2, 900),
        (9000189, 4, 900),
    ];
    for &(seed, devices, steps) in cases {
        let s = run(seed, SimConfig { devices, steps, git: true, like_git: true, ..SimConfig::default() });
        assert!(s.mixed.is_empty(), "seed {seed}: {:?}", s.mixed);
    }
}

/// Devices that kept undoing each other's decisions about a repository, found by the fuzzer.
#[test]
fn git_regressions() {
    // (seed, devices, steps, removals, resets, failures)
    let cases: &[(u64, usize, usize, bool, bool, bool)] = &[
        // An entry past the gap in a removed device's log held a repository.
        (6451322465292470024, 5, 944, true, false, false),
        // One kept a deletion that the other took for older than an edit.
        (1747836846355159919, 4, 1553, true, false, true),
        // What was left of a deleted repository won, and it has no `HEAD`.
        (17364273945383654164, 5, 796, true, true, true),
        (15672331533522738465, 3, 1427, false, true, true),
        // A version that another one was made after competed for the newest.
        (2194166315366094983, 5, 1577, false, true, true),
        // A directory that had to stay for what's in it was to be deleted.
        (16827808301126763557, 5, 1394, true, false, true),
        // The winner, published again, looked like the change it won over.
        (15923910668619255357, 4, 1220, false, true, false),
        // A directory that one kept for what's in it went to the others as the old change.
        (18264337842417924545, 3, 908, false, false, false),
        (8353874490104349858, 4, 1060, false, false, false),
        (88415883878833386, 4, 1096, false, false, true),
    ];
    for &(seed, devices, steps, removals, resets, failures) in cases {
        let cfg = SimConfig { devices, steps, removals, resets, failures, git: true, ..SimConfig::default() };
        // On their own, not because one of them gives in (`Replica::goes_in_circles`).
        let circles = run(seed, cfg).circles;
        assert_eq!(circles, 0, "seed {seed}");
    }
    // These never settle by themselves: one has to give in.
    let cfg = SimConfig { devices: 2, steps: 1188, git: true, rollbacks: true, ..SimConfig::default() };
    assert!(run(4899606254371611987, cfg).circles > 0);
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
