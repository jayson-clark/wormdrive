//! Settling (docs/internals/change-detection.md, "Settling"): turn a stream of event hints
//! into batches of paths that are done changing.
//!
//! - **Normal:** a path is ready after a short per-path quiet window (15 ms), or at
//!   once when the event says the write is complete (a rename onto the path, or the
//!   writer closing it).
//! - **Busy:** when events arrive faster than a person types (≥ 20 in 50 ms), hold
//!   everything until the folder is quiet for 50 ms, so the start of a burst isn't
//!   committed piecemeal before it's recognized as a burst.
//! - **Batch:** past 200 events in 50 ms, or 100 distinct paths while busy (a `git
//!   checkout`, a codegen run), wait for
//!   folder-wide quiet (50–300 ms, longer for longer bursts) and emit one batch.
//!
//! Time is passed in, so the state machine is deterministic and testable.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use wormdrive_core::RelPath;

#[derive(Debug, Clone)]
pub struct SettleConfig {
    /// Per-path quiet window.
    pub quiet: Duration,
    /// Window for measuring the event rate.
    pub rate_window: Duration,
    /// Events per `rate_window` that make the folder "busy".
    pub busy_events: usize,
    /// Events per `rate_window` that start batch mode.
    pub burst_events: usize,
    /// Busy mode with this many distinct dirty paths is a burst, whatever the rate
    /// (a checkout that writes slightly slower than `burst_events`).
    pub burst_paths: usize,
    /// In busy mode, the folder-wide quiet that releases held paths. Longer than
    /// `quiet`: OS event delivery is clumpy under load, and a gap between clumps
    /// mustn't split a burst.
    pub busy_quiet: Duration,
    /// In busy mode, flush anyway once held this long (a steady writer mustn't starve
    /// everything else).
    pub busy_max_hold: Duration,
    /// Folder-wide quiet that ends a batch: a quarter of the burst's length, clamped.
    pub batch_quiet_min: Duration,
    pub batch_quiet_max: Duration,
    /// Emit a batch even if events never stop.
    pub batch_max_age: Duration,
}

impl Default for SettleConfig {
    fn default() -> Self {
        SettleConfig {
            quiet: Duration::from_millis(15),
            rate_window: Duration::from_millis(50),
            busy_events: 20,
            burst_events: 200,
            busy_quiet: Duration::from_millis(50),
            burst_paths: 100,
            busy_max_hold: Duration::from_millis(300),
            batch_quiet_min: Duration::from_millis(50),
            batch_quiet_max: Duration::from_millis(300),
            batch_max_age: Duration::from_secs(5),
        }
    }
}

/// What an event says about a path. Only a hint: the scanner reads the truth from disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hint {
    /// Something changed.
    Changed,
    /// The write is complete (renamed into place, or closed after writing).
    Complete,
}

#[derive(Debug, Clone)]
pub struct DirtyPath {
    pub path: RelPath,
    /// First event since the path was last committed (kept across retries).
    pub first_event: Instant,
    pub last_event: Instant,
    /// How many times the scanner sent it back because it was still changing.
    pub retries: u32,
}

#[derive(Debug, Clone)]
pub struct Batch {
    pub paths: Vec<DirtyPath>,
    /// Subtrees to rescan (overflow, rule changes).
    pub subtrees: Vec<RelPath>,
    pub first_event: Instant,
    pub last_event: Instant,
    pub ready_at: Instant,
    /// Raw events folded into this batch.
    pub events: usize,
    /// Emitted by batch mode.
    pub burst: bool,
    /// Emitted by busy mode.
    pub busy: bool,
}

#[derive(Debug)]
struct Dirty {
    first: Instant,
    last: Instant,
    /// Start of the per-path quiet window: the last write, when known (from the
    /// file's mtime), else the last event. Events arrive some milliseconds after the
    /// write, and that time counts as quiet already.
    quiet_from: Instant,
    complete: bool,
    /// Retry: not before this time.
    not_before: Option<Instant>,
    retries: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Normal,
    Busy { since: Instant },
    Batch { since: Instant },
}

pub struct Settler {
    cfg: SettleConfig,
    dirty: HashMap<RelPath, Dirty>,
    subtrees: Vec<(RelPath, Instant)>,
    recent: VecDeque<Instant>,
    last_event: Option<Instant>,
    events: usize,
    mode: Mode,
}

impl Settler {
    pub fn new(cfg: SettleConfig) -> Self {
        Settler {
            cfg,
            dirty: HashMap::new(),
            subtrees: Vec::new(),
            recent: VecDeque::new(),
            last_event: None,
            events: 0,
            mode: Mode::Normal,
        }
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn is_idle(&self) -> bool {
        self.dirty.is_empty() && self.subtrees.is_empty()
    }

    /// Record an event for `path` observed at `at`.
    pub fn push(&mut self, path: RelPath, hint: Hint, at: Instant) {
        self.push_written(path, hint, at, None);
    }

    /// Like [`push`](Self::push), when the time of the last write to the path is
    /// known (`written` ≤ `at`).
    pub fn push_written(&mut self, path: RelPath, hint: Hint, at: Instant, written: Option<Instant>) {
        self.note_event(at);
        let quiet_from = written.map_or(at, |w| w.min(at));
        let d = self.dirty.entry(path).or_insert(Dirty {
            first: at,
            last: at,
            quiet_from,
            complete: false,
            not_before: None,
            retries: 0,
        });
        d.last = d.last.max(at);
        d.quiet_from = d.quiet_from.max(quiet_from);
        // A later plain change means the write isn't complete after all.
        d.complete = hint == Hint::Complete;
    }

    /// Schedule a rescan of a subtree (overflow, rule change).
    pub fn push_subtree(&mut self, path: RelPath, at: Instant) {
        self.note_event(at);
        self.push_subtree_quiet(path, at);
    }

    pub fn config(&self) -> &SettleConfig {
        &self.cfg
    }

    /// Put back a path the scanner found still changing, to retry after `delay`.
    pub fn retry(&mut self, p: DirtyPath, now: Instant, delay: Duration) {
        let d = self.dirty.entry(p.path).or_insert(Dirty {
            first: p.first_event,
            last: p.last_event,
            quiet_from: p.last_event,
            complete: false,
            not_before: None,
            retries: p.retries,
        });
        d.first = d.first.min(p.first_event);
        d.retries = d.retries.max(p.retries + 1);
        d.not_before = Some(now + delay);
    }

    fn note_event(&mut self, at: Instant) {
        self.events += 1;
        self.last_event = Some(self.last_event.map_or(at, |l| l.max(at)));
        self.recent.push_back(at);
        while self.recent.front().is_some_and(|&t| at.saturating_duration_since(t) > self.cfg.rate_window) {
            self.recent.pop_front();
        }
        let rate = self.recent.len();
        self.mode = match self.mode {
            Mode::Batch { since } => Mode::Batch { since },
            _ if rate >= self.cfg.burst_events => {
                Mode::Batch { since: self.dirty.values().map(|d| d.first).min().unwrap_or(at).min(at) }
            }
            Mode::Busy { since } if self.dirty.len() >= self.cfg.burst_paths => Mode::Batch { since },
            Mode::Busy { since } => Mode::Busy { since },
            Mode::Normal if rate >= self.cfg.busy_events => Mode::Busy { since: *self.recent.front().unwrap() },
            m => m,
        };
    }

    fn batch_quiet(&self, since: Instant, last: Instant) -> Duration {
        (last.saturating_duration_since(since) / 4).clamp(self.cfg.batch_quiet_min, self.cfg.batch_quiet_max)
    }

    /// When `poll` should next be called, if anything is pending.
    pub fn next_deadline(&self) -> Option<Instant> {
        if self.is_idle() {
            return None;
        }
        let last = self.last_event?;
        match self.mode {
            Mode::Batch { since } => Some((last + self.batch_quiet(since, last)).min(since + self.cfg.batch_max_age)),
            Mode::Busy { since } => Some((last + self.cfg.busy_quiet).min(since + self.cfg.busy_max_hold)),
            Mode::Normal => {
                let paths = self.dirty.values().map(|d| self.ready_time(d));
                let subtrees = self.subtrees.iter().map(|(_, at)| *at + self.cfg.quiet);
                paths.chain(subtrees).min()
            }
        }
    }

    fn ready_time(&self, d: &Dirty) -> Instant {
        let t = if d.complete { d.last } else { d.quiet_from + self.cfg.quiet };
        d.not_before.map_or(t, |nb| t.max(nb))
    }

    /// Emit what's ready at `now`.
    pub fn poll(&mut self, now: Instant) -> Option<Batch> {
        let b = self.poll_inner(now)?;
        (!b.paths.is_empty() || !b.subtrees.is_empty()).then_some(b)
    }

    fn poll_inner(&mut self, now: Instant) -> Option<Batch> {
        if self.is_idle() {
            self.mode = Mode::Normal;
            return None;
        }
        let last = self.last_event.unwrap_or(now);
        match self.mode {
            Mode::Batch { since } => {
                let quiet = now.saturating_duration_since(last) >= self.batch_quiet(since, last);
                let too_old = now.saturating_duration_since(since) >= self.cfg.batch_max_age;
                if !(quiet || too_old) {
                    return None;
                }
                Some(self.take(now, |_, _| true, Mode::Batch { since }))
            }
            Mode::Busy { since } => {
                let quiet = now.saturating_duration_since(last) >= self.cfg.busy_quiet;
                let held = now.saturating_duration_since(since) >= self.cfg.busy_max_hold;
                if !(quiet || held) {
                    return None;
                }
                Some(self.take(now, |_, _| true, Mode::Busy { since }))
            }
            Mode::Normal => {
                let ready: Vec<RelPath> =
                    self.dirty.iter().filter(|(_, d)| self.ready_time(d) <= now).map(|(p, _)| p.clone()).collect();
                let subtrees_ready = self.subtrees.iter().any(|(_, at)| *at + self.cfg.quiet <= now);
                if ready.is_empty() && !subtrees_ready {
                    return None;
                }
                let ready: std::collections::HashSet<RelPath> = ready.into_iter().collect();
                Some(self.take(now, |p, _| ready.contains(p), Mode::Normal))
            }
        }
    }

    /// Put back a batch that turned out not to be finished (the pipeline saw fresh
    /// writes on disk that events hadn't reported yet), and wait for batch-mode quiet.
    pub fn hold(&mut self, batch: Batch, now: Instant) {
        for p in batch.paths {
            let d = self.dirty.entry(p.path).or_insert(Dirty {
                first: p.first_event,
                last: p.last_event,
                quiet_from: p.last_event,
                complete: false,
                not_before: None,
                retries: p.retries,
            });
            d.first = d.first.min(p.first_event);
        }
        for s in batch.subtrees {
            self.push_subtree_quiet(s, batch.first_event);
        }
        self.events += batch.events;
        self.last_event = Some(self.last_event.map_or(now, |l| l.max(now)));
        let since = match self.mode {
            Mode::Batch { since } => since.min(batch.first_event),
            _ => batch.first_event,
        };
        self.mode = Mode::Batch { since };
    }

    fn push_subtree_quiet(&mut self, path: RelPath, at: Instant) {
        if !self.subtrees.iter().any(|(s, _)| path.starts_with(s)) {
            self.subtrees.retain(|(s, _)| !s.starts_with(&path));
            self.subtrees.push((path, at));
        }
    }

    fn take(&mut self, now: Instant, pick: impl Fn(&RelPath, &Dirty) -> bool, from: Mode) -> Batch {
        let burst = matches!(from, Mode::Batch { .. });
        let mut paths = Vec::new();
        let picked: Vec<RelPath> = self
            .dirty
            .iter()
            .filter(|(p, d)| pick(p, d) && d.not_before.is_none_or(|nb| nb <= now || burst))
            .map(|(p, _)| p.clone())
            .collect();
        for p in picked {
            let d = self.dirty.remove(&p).unwrap();
            paths.push(DirtyPath { path: p, first_event: d.first, last_event: d.last, retries: d.retries });
        }
        let subtrees: Vec<(RelPath, Instant)> = std::mem::take(&mut self.subtrees);
        let first_event =
            paths.iter().map(|p| p.first_event).chain(subtrees.iter().map(|(_, at)| *at)).min().unwrap_or(now);
        let last_event =
            paths.iter().map(|p| p.last_event).chain(subtrees.iter().map(|(_, at)| *at)).max().unwrap_or(now);
        // Paths inside a subtree being rescanned are covered by it.
        paths.retain(|p| !subtrees.iter().any(|(s, _)| p.path.starts_with(s)));
        paths.sort_by(|a, b| a.path.cmp(&b.path));
        let events = std::mem::take(&mut self.events);
        if self.dirty.is_empty() || self.mode != Mode::Normal {
            // Anything left is waiting on a retry delay, which normal mode handles.
            self.mode = Mode::Normal;
            self.recent.clear();
        }
        Batch {
            paths,
            subtrees: subtrees.into_iter().map(|(s, _)| s).collect(),
            first_event,
            last_event,
            ready_at: now,
            events,
            burst,
            busy: matches!(from, Mode::Busy { .. }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> RelPath {
        RelPath::new(s).unwrap()
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn single_save_waits_for_quiet_window() {
        let t0 = Instant::now();
        let mut s = Settler::new(SettleConfig::default());
        s.push(p("a.rs"), Hint::Changed, t0);
        s.push(p("a.rs"), Hint::Changed, t0 + ms(3));
        assert_eq!(s.next_deadline(), Some(t0 + ms(18)));
        assert!(s.poll(t0 + ms(17)).is_none());
        let b = s.poll(t0 + ms(18)).unwrap();
        assert_eq!(b.paths.len(), 1);
        assert_eq!(b.paths[0].first_event, t0);
        assert_eq!(b.events, 2);
        assert!(!b.burst);
        assert!(s.is_idle());
    }

    #[test]
    fn quiet_window_counts_from_the_write() {
        let t0 = Instant::now();
        let mut s = Settler::new(SettleConfig::default());
        // Written at t0, event delivered 10 ms later: only 5 ms of quiet left.
        s.push_written(p("a.rs"), Hint::Changed, t0 + ms(10), Some(t0));
        assert_eq!(s.next_deadline(), Some(t0 + ms(15)));
        // A later write moves it out again.
        s.push_written(p("a.rs"), Hint::Changed, t0 + ms(14), Some(t0 + ms(12)));
        assert_eq!(s.next_deadline(), Some(t0 + ms(27)));
        // A write time after the event is clamped to the event.
        s.push_written(p("b.rs"), Hint::Changed, t0 + ms(20), Some(t0 + ms(25)));
        assert!(s.poll(t0 + ms(27)).is_some());
        assert_eq!(s.next_deadline(), Some(t0 + ms(35)));
    }

    #[test]
    fn atomic_rename_skips_the_window() {
        let t0 = Instant::now();
        let mut s = Settler::new(SettleConfig::default());
        s.push(p("a.rs"), Hint::Complete, t0);
        assert_eq!(s.next_deadline(), Some(t0));
        assert_eq!(s.poll(t0).unwrap().paths.len(), 1);
    }

    #[test]
    fn later_change_cancels_complete() {
        let t0 = Instant::now();
        let mut s = Settler::new(SettleConfig::default());
        s.push(p("a.rs"), Hint::Complete, t0);
        s.push(p("a.rs"), Hint::Changed, t0 + ms(1));
        assert!(s.poll(t0 + ms(1)).is_none());
    }

    #[test]
    fn paths_settle_independently() {
        let t0 = Instant::now();
        let mut s = Settler::new(SettleConfig::default());
        s.push(p("a"), Hint::Changed, t0);
        s.push(p("b"), Hint::Changed, t0 + ms(10));
        let b = s.poll(t0 + ms(15)).unwrap();
        assert_eq!(b.paths.iter().map(|d| d.path.as_str()).collect::<Vec<_>>(), vec!["a"]);
        assert_eq!(s.next_deadline(), Some(t0 + ms(25)));
    }

    #[test]
    fn checkout_burst_is_one_batch() {
        let t0 = Instant::now();
        let mut s = Settler::new(SettleConfig::default());
        let mut batches = Vec::new();
        // 2,000 files over ~400 ms (5/ms), polled whenever a deadline passes.
        for i in 0..2000u64 {
            let at = t0 + Duration::from_micros(i * 200);
            while let Some(d) = s.next_deadline() {
                if d > at {
                    break;
                }
                if let Some(b) = s.poll(d) {
                    batches.push(b);
                }
            }
            s.push(p(&format!("src/f{i}.rs")), Hint::Changed, at);
        }
        let end = t0 + ms(400);
        assert!(matches!(s.mode(), Mode::Batch { .. }));
        // Not yet: the burst lasted ~400 ms, so it waits ~100 ms of quiet.
        assert!(s.poll(end + ms(60)).is_none());
        batches.push(s.poll(end + ms(101)).unwrap());
        assert_eq!(batches.len(), 1, "{:?}", batches.iter().map(|b| b.paths.len()).collect::<Vec<_>>());
        assert_eq!(batches[0].paths.len(), 2000);
        assert!(batches[0].burst);
        assert_eq!(s.mode(), Mode::Normal);
    }

    #[test]
    fn busy_holds_then_flushes_together() {
        let t0 = Instant::now();
        let mut s = Settler::new(SettleConfig::default());
        for i in 0..30u64 {
            s.push(p(&format!("gen/{i}")), Hint::Complete, t0 + ms(i));
        }
        assert!(matches!(s.mode(), Mode::Busy { .. }));
        assert!(s.poll(t0 + ms(35)).is_none(), "held while events keep coming");
        assert!(s.poll(t0 + ms(29 + 49)).is_none());
        let b = s.poll(t0 + ms(29 + 50)).unwrap();
        assert_eq!(b.paths.len(), 30);
    }

    #[test]
    fn slower_burst_of_many_paths_is_still_one_batch() {
        let t0 = Instant::now();
        let mut s = Settler::new(SettleConfig::default());
        let mut batches = Vec::new();
        // 1,500 files at 3 per ms: 150 per 50 ms, under `burst_events`.
        for i in 0..1500u64 {
            let at = t0 + Duration::from_micros(i * 333);
            while let Some(d) = s.next_deadline().filter(|d| *d <= at) {
                batches.extend(s.poll(d));
            }
            s.push(p(&format!("f{i}")), Hint::Changed, at);
        }
        batches.extend(s.poll(t0 + ms(2000)));
        assert_eq!(batches.iter().map(|b| b.paths.len()).collect::<Vec<_>>(), vec![1500]);
        assert!(batches[0].burst);
    }

    #[test]
    fn held_batch_waits_for_batch_quiet() {
        let t0 = Instant::now();
        let mut s = Settler::new(SettleConfig::default());
        for i in 0..30u64 {
            s.push(p(&format!("f{i}")), Hint::Changed, t0);
        }
        s.push_subtree(p("gen"), t0);
        let b = s.poll(t0 + ms(50)).unwrap();
        assert!(b.busy);
        s.hold(b, t0 + ms(50));
        assert!(matches!(s.mode(), Mode::Batch { .. }));
        assert!(s.poll(t0 + ms(60)).is_none());
        let b = s.poll(t0 + ms(100)).unwrap();
        assert!(b.burst);
        assert_eq!((b.paths.len(), b.subtrees.len(), b.events), (30, 1, 31));
    }

    #[test]
    fn steady_writer_does_not_starve() {
        let t0 = Instant::now();
        let mut s = Settler::new(SettleConfig::default());
        s.push(p("src/main.rs"), Hint::Complete, t0);
        let mut got = None;
        for i in 0..1000u64 {
            let at = t0 + ms(i);
            s.push(p("app.log"), Hint::Changed, at);
            if let Some(b) = s.poll(at) {
                got = Some((i, b));
                break;
            }
        }
        let (i, b) = got.expect("must flush eventually");
        assert!(i <= 300, "flushed after {i} ms");
        assert!(b.paths.iter().any(|d| d.path.as_str() == "src/main.rs"));
    }

    #[test]
    fn retry_respects_delay_and_keeps_first_event() {
        let t0 = Instant::now();
        let mut s = Settler::new(SettleConfig::default());
        s.push(p("big.bin"), Hint::Complete, t0);
        let d = s.poll(t0).unwrap().paths.remove(0);
        s.retry(d, t0 + ms(5), ms(20));
        assert!(s.poll(t0 + ms(20)).is_none());
        let b = s.poll(t0 + ms(25)).unwrap();
        assert_eq!(b.paths[0].first_event, t0);
        assert_eq!(b.paths[0].retries, 1);
    }

    #[test]
    fn subtrees_absorb_paths_and_nested_subtrees() {
        let t0 = Instant::now();
        let mut s = Settler::new(SettleConfig::default());
        s.push_subtree(p("a/b"), t0);
        s.push_subtree(p("a"), t0);
        s.push_subtree(p("a/c"), t0);
        s.push(p("a/x.txt"), Hint::Complete, t0);
        s.push(p("z.txt"), Hint::Complete, t0);
        let b = s.poll(t0 + ms(15)).unwrap();
        assert_eq!(b.subtrees, vec![p("a")]);
        assert_eq!(b.paths.iter().map(|d| d.path.as_str()).collect::<Vec<_>>(), vec!["z.txt"]);
    }
}
