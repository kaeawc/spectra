//! One process's resident memory sampled over time, with the trend classified (steady, growing,
//! shrinking, sawtooth) so a slow leak shows up without a heap dump (Go's `internal/memtrace`).
//! The poll loop runs on the caller's clock and sleep, so a recorded run replays from a sequence
//! of process tables.

mod verdict;

use std::collections::HashMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use spectra_base::clock::Clock;
use spectra_base::gojson::{self, GoDuration};

use crate::lineage::{self, Node};
use crate::process::Info;

pub use verdict::{PATTERN_SAWTOOTH, summarize};

/// The pid disappeared or its start time changed.
pub const EXIT_GONE: &str = "gone";
/// The target exited but its parent has not reaped it.
pub const EXIT_ZOMBIE: &str = "zombie";

pub const VERDICT_STEADY: &str = "steady";
pub const VERDICT_GROWING: &str = "growing";
pub const VERDICT_SHRINKING: &str = "shrinking";
pub const VERDICT_SAWTOOTH: &str = "sawtooth";
pub const VERDICT_INSUFFICIENT: &str = "insufficient";
pub const VERDICT_UNREADABLE: &str = "unreadable";

/// The fewest samples a verdict is given for.
pub const MIN_SAMPLES: i64 = 5;
/// The longest descendant growth list.
pub const MAX_GROWERS: usize = 5;

/// One poll of the target.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Sample {
    pub elapsed_ms: i64,
    pub rss_kib: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub subtree_rss_kib: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub processes: i64,
}

/// The trend over every sample.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Summary {
    pub samples: i64,
    pub min_kib: i64,
    pub max_kib: i64,
    pub first_kib: i64,
    pub last_kib: i64,
    pub net_change_kib: i64,
    pub growth_kib_per_min: f64,
    pub verdict: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub pattern: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub exited: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub exit_reason: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub subtree_first_kib: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub subtree_last_kib: i64,
    #[serde(rename = "subtree_growth_kib_per_min", skip_serializing_if = "gojson::is_empty")]
    pub subtree_growth_min: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub subtree_verdict: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub subtree_pattern: String,
}

/// A descendant whose RSS grew over the trace.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Grower {
    pub pid: i64,
    pub command: String,
    pub first_kib: i64,
    pub last_kib: i64,
    #[serde(rename = "growth_kib")]
    pub grow_kib: i64,
}

/// What [`run`] returns.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TraceResult {
    pub pid: i64,
    pub command: String,
    pub tree: bool,
    pub duration_ms: i64,
    pub interval_ms: i64,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub samples: Vec<Sample>,
    /// Collections that returned no process table.
    pub polls_failed: i64,
    /// Deadlines missed because a collection overran them.
    pub polls_skipped: i64,
    pub summary: Summary,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub growers: Vec<Grower>,
}

/// Why there is no trace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A non-positive interval or duration (Go's `ErrBadConfig`).
    BadConfig,
    /// The pid was not in the first process table (Go's `ErrNotFound`).
    NotFound(i64),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::BadConfig => f.write_str("memtrace: interval and duration must be positive"),
            Error::NotFound(pid) => write!(f, "pid {pid}: no such process"),
        }
    }
}

impl std::error::Error for Error {}

/// What [`run`] polls with (Go's `Config`).
pub struct Config<'a> {
    /// The current process table; empty means a failed poll.
    pub collect: &'a dyn Fn() -> Vec<Info>,
    /// Waits `d`; `Err` when Ctrl-C ended the wait (Go's `Sleep` returning the context error).
    pub sleep: &'a dyn Fn(GoDuration) -> Result<(), ()>,
    /// Whether Ctrl-C has been pressed (Go's `ctx.Err() != nil`).
    pub cancelled: &'a dyn Fn() -> bool,
    pub clock: &'a dyn Clock,
    pub pid: i64,
    pub tree: bool,
    pub interval: GoDuration,
    pub duration: GoDuration,
}

/// Go's `MaxSamples`: the most samples a trace of `duration` at `interval` can take, the first
/// poll plus one per deadline, the last clamped to `duration`.
pub fn max_samples(duration: GoDuration, interval: GoDuration) -> i64 {
    if duration.0 <= 0 || interval.0 <= 0 {
        return 1;
    }
    let mut n = duration.0 / interval.0;
    if duration.0 % interval.0 != 0 {
        n += 1;
    }
    n + 1
}

/// A pid plus its start time (Unix seconds, 0 when unknown), so a recycled pid is another
/// process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Identity {
    pid: i64,
    start: i64,
}

fn id_of(pid: i64, start: &spectra_base::gojson::GoTime) -> Identity {
    Identity { pid, start: if start.is_zero() { 0 } else { start.instant.as_second() } }
}

impl Identity {
    /// Go's `same`: 1s of start-time drift is tolerated, since Linux derives start time from
    /// `/proc/stat` btime, which shifts by a second after a clock step.
    fn same(self, b: Identity) -> bool {
        if self.pid != b.pid || (self.start == 0) != (b.start == 0) {
            return false;
        }
        (-1..=1).contains(&(self.start - b.start))
    }
}

struct Growth {
    command: String,
    first: i64,
    last: i64,
    seq: usize,
}

struct Tracer<'a, 'e> {
    cfg: &'a Config<'a>,
    target: Identity,
    began: jiff::Timestamp,
    res: TraceResult,
    desc: HashMap<Identity, Growth>,
    exited: bool,
    reason: &'static str,
    next_seq: usize,
    emit: Option<&'e mut dyn FnMut(&Sample)>,
}

/// Go's `Run`: samples the target until `cfg.duration` elapses on `cfg.clock`, the target
/// exits, or Ctrl-C.
pub fn run(cfg: &Config<'_>, emit: Option<&mut dyn FnMut(&Sample)>) -> Result<TraceResult, Error> {
    if cfg.interval.0 <= 0 || cfg.duration.0 <= 0 {
        return Err(Error::BadConfig);
    }
    let mut t = Tracer {
        cfg,
        target: Identity { pid: 0, start: 0 },
        began: cfg.clock.now(),
        res: TraceResult { pid: cfg.pid, tree: cfg.tree, interval_ms: cfg.interval.0 / 1_000_000, ..TraceResult::default() },
        desc: HashMap::new(),
        exited: false,
        reason: "",
        next_seq: 0,
        emit,
    };
    t.start()?;
    t.poll_loop();
    t.finish();
    Ok(t.res)
}

impl Tracer<'_, '_> {
    fn elapsed(&self) -> i64 {
        i64::try_from(self.cfg.clock.now().as_nanosecond() - self.began.as_nanosecond()).unwrap_or(i64::MAX)
    }

    /// Go's `loop`: polls at fixed deadlines (start + k×interval, the last clamped to the
    /// duration), sleeping only the remainder so a slow collection does not stretch the cadence.
    /// Deadlines a collection overran are skipped and counted; Ctrl-C during a wait ends the
    /// trace normally so the summary still prints.
    fn poll_loop(&mut self) {
        let (interval, duration) = (self.cfg.interval.0, self.cfg.duration.0);
        let mut k: i64 = 1;
        while !self.exited {
            let due = k.saturating_mul(interval).min(duration);
            let wait = due - self.elapsed();
            if wait < 0 {
                self.res.polls_skipped += 1;
            } else {
                if wait > 0 && ((self.cfg.sleep)(GoDuration(wait)).is_err() || (self.cfg.cancelled)()) {
                    return;
                }
                self.poll();
            }
            if due >= duration {
                return;
            }
            k += 1;
        }
    }

    fn start(&mut self) -> Result<(), Error> {
        let procs = (self.cfg.collect)();
        let mut found = false;
        for p in &procs {
            if p.pid == self.cfg.pid {
                self.target = id_of(p.pid, &p.start_time);
                self.res.command.clone_from(&p.command);
                found = true;
            }
        }
        if !found {
            return Err(Error::NotFound(self.cfg.pid));
        }
        let at = self.elapsed();
        self.observe(&procs, at);
        Ok(())
    }

    /// The sample is stamped with the time the collection finished.
    fn poll(&mut self) {
        let procs = (self.cfg.collect)();
        if procs.is_empty() {
            self.res.polls_failed += 1; // a failed collection, not an exit
            return;
        }
        let at = self.elapsed();
        self.observe(&procs, at);
    }

    fn observe(&mut self, procs: &[Info], at: i64) {
        let target = procs.iter().rev().find(|p| p.pid == self.cfg.pid);
        let Some(target) = target.filter(|p| id_of(p.pid, &p.start_time).same(self.target)) else {
            (self.exited, self.reason) = (true, EXIT_GONE);
            return;
        };
        if lineage::is_zombie(target) {
            (self.exited, self.reason) = (true, EXIT_ZOMBIE);
            return;
        }
        let mut s = Sample { elapsed_ms: at / 1_000_000, rss_kib: target.rss_kib, ..Sample::default() };
        if self.cfg.tree {
            let live: Vec<Info> = procs.iter().filter(|p| !lineage::is_zombie(p)).cloned().collect();
            if let Ok(res) = lineage::build(&live, self.cfg.pid) {
                (s.subtree_rss_kib, s.processes) = (res.tree.subtree_rss_kib, res.tree.count);
                self.note_descendants(&res.tree);
            }
            self.forget_zombies(procs);
        }
        self.res.samples.push(s);
        if let Some(emit) = self.emit.as_mut() {
            emit(&s);
        }
    }

    /// Go's `forgetZombies`: descendants tracked while alive that have since become zombies, so
    /// their last live RSS is not reported as growth.
    fn forget_zombies(&mut self, procs: &[Info]) {
        for p in procs.iter().filter(|p| lineage::is_zombie(p)) {
            let id = id_of(p.pid, &p.start_time);
            for d in [0, -1, 1] {
                let k = Identity { pid: id.pid, start: id.start + d };
                if self.desc.contains_key(&k) && k.same(id) {
                    self.desc.remove(&k);
                }
            }
        }
    }

    fn note_descendants(&mut self, n: &Node) {
        for c in &n.children {
            let id = id_of(c.pid, &c.start_time);
            let key = self.lookup(id).unwrap_or_else(|| {
                self.desc.insert(id, Growth { command: c.command.clone(), first: c.rss_kib, last: 0, seq: self.next_seq });
                self.next_seq += 1;
                id
            });
            if let Some(g) = self.desc.get_mut(&key) {
                g.last = c.rss_kib;
            }
            self.note_descendants(c);
        }
    }

    /// A tracked descendant whose start time is within the target's 1s drift tolerance.
    fn lookup(&self, id: Identity) -> Option<Identity> {
        [0, -1, 1].into_iter().map(|d| Identity { pid: id.pid, start: id.start + d }).find(|k| self.desc.contains_key(k) && k.same(id))
    }

    fn finish(&mut self) {
        self.res.duration_ms = self.elapsed() / 1_000_000;
        self.res.summary = summarize(&self.res.samples);
        self.res.summary.exited = self.exited;
        if self.exited {
            self.res.summary.exit_reason = self.reason.to_string();
        }
        if self.cfg.tree {
            self.res.growers = self.growers();
        }
    }

    fn growers(&self) -> Vec<Grower> {
        let mut all: Vec<(i64, &Growth)> = self.desc.iter().filter(|(_, g)| g.last > g.first).map(|(id, g)| (id.pid, g)).collect();
        all.sort_by(|a, b| (b.1.last - b.1.first).cmp(&(a.1.last - a.1.first)).then(a.1.seq.cmp(&b.1.seq)));
        all.into_iter()
            .take(MAX_GROWERS)
            .map(|(pid, g)| Grower { pid, command: g.command.clone(), first_kib: g.first, last_kib: g.last, grow_kib: g.last - g.first })
            .collect()
    }
}

#[cfg(test)]
mod tests;
