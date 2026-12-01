//! Process starts and exits as they happen (Go's `internal/spawntrace`): watches the process
//! table and reports each start and exit, to catch short-lived children a one-shot process
//! listing misses. It polls, so a process that starts and exits between two collections is never
//! seen.
//!
//! - [`Tracker`]: diffs successive process tables into [`Event`]s.
//! - [`run`]: polls on an interval, clock- and sleeper-driven, and returns the [`Summary`].
//! - [`summary`]: the tallies, respawn loops and shortest lifetimes of a trace.
//! - [`report`]: a whole bounded trace in one document, and its options.

pub mod report;
pub mod summary;

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use serde::Serialize;
use spectra_base::clock::{Clock, Sleeper};
use spectra_base::gojson::GoTime;

use crate::process::{Info, in_zone};

pub use report::{Deps, ERR_INTERVAL_TOO_LONG, ERR_INVALID_OPTIONS, Options, OptionsError, TraceError, TraceReport, trace, validate};
pub use summary::{Count, LOOP_THRESHOLD, Lived, Loop, Summary, TOP_KEPT};

/// Event kinds.
pub const KIND_START: &str = "start";
pub const KIND_EXIT: &str = "exit";

/// Shown in help text and the summary.
pub const POLLING_NOTE: &str = "polling misses processes that live for less than the interval";

/// Bounds parent-chain walks against pid cycles in a torn table.
const MAX_CHAIN: usize = 64;

const SECOND_NS: i64 = 1_000_000_000;

/// One process start or exit (Go's `Event`). Durations are nanoseconds, as Go's are.
#[derive(Clone, Debug, PartialEq)]
pub struct Event {
    pub kind: &'static str,
    pub time: GoTime,
    pub pid: i64,
    pub ppid: i64,
    pub command: String,
    pub chain: Vec<String>,
    pub lifetime: i64,
    /// How far `lifetime` can be off: the start is known only to one-second resolution or to the
    /// poll window it appeared in, and the exit only to the window between the last poll that
    /// saw the process and the one that did not.
    pub lifetime_err: i64,
}

/// Go's `Event.MarshalJSON`: lifetime in milliseconds, with its error bound, on exit events only.
#[derive(Serialize)]
struct EventWire<'a> {
    event: &'static str,
    time: &'a GoTime,
    pid: i64,
    ppid: i64,
    command: &'a str,
    parent_chain: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    lifetime_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lifetime_max_error_ms: Option<i64>,
}

impl Serialize for Event {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let exit = self.kind == KIND_EXIT;
        EventWire {
            event: self.kind,
            time: &self.time,
            pid: self.pid,
            ppid: self.ppid,
            command: &self.command,
            parent_chain: &self.chain,
            lifetime_ms: exit.then_some(self.lifetime / 1_000_000),
            lifetime_max_error_ms: exit.then_some(self.lifetime_err / 1_000_000),
        }
        .serialize(serializer)
    }
}

/// Pid plus start time, so a recycled pid is a new process. ps reports start time at one-second
/// resolution, so a pid reused within the same second as its predecessor is not detected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Identity {
    pid: i64,
    start: i64,
}

struct Tracked {
    /// The start-shaped record: pid, ppid, command, chain.
    ev: Event,
    since: GoTime,
    /// Uncertainty of `since`; the exit side is added on exit.
    start_err: i64,
}

/// Diffs successive process tables into start and exit events (Go's `Tracker`).
pub struct Tracker {
    root: i64,
    /// The root's pid and start time from the baseline.
    root_id: Identity,
    root_seen: bool,
    baseline: bool,
    prev: GoTime,
    ignore_parent: i64,
    interval: i64,
    known: BTreeMap<Identity, Tracked>,
}

fn id_of(p: &Info) -> Identity {
    let start = if p.start_time.is_zero() { 0 } else { p.start_time.instant.as_second() };
    Identity { pid: p.pid, start }
}

fn sub(a: &GoTime, b: &GoTime) -> i64 {
    crate::process::sub_nanos(a.instant.as_nanosecond(), b.instant.as_nanosecond())
}

impl Tracker {
    /// Go's `NewTracker`: `root > 0` limits it to that process and its descendants; 0 traces
    /// everything.
    pub fn new(root: i64) -> Tracker {
        Tracker {
            root,
            root_id: Identity { pid: 0, start: 0 },
            root_seen: false,
            baseline: false,
            prev: GoTime::zero(),
            ignore_parent: 0,
            interval: 0,
            known: BTreeMap::new(),
        }
    }

    /// Sets the interval a start time of unknown precision is bounded by (Go's `tracker.interval`).
    pub fn with_interval(mut self, interval: Duration) -> Tracker {
        self.interval = i64::try_from(interval.as_nanos()).unwrap_or(i64::MAX);
        self
    }

    /// Hides direct children of this pid, so the tracer's own `ps` collections do not show up as
    /// spawns (Go's `IgnoreChildrenOf`); 0 disables.
    pub fn ignoring_children_of(mut self, pid: i64) -> Tracker {
        self.ignore_parent = pid;
        self
    }

    /// Whether the baseline has been taken.
    pub fn has_baseline(&self) -> bool {
        self.baseline
    }

    /// Whether a live process with this pid is being followed.
    pub fn tracking(&self, pid: i64) -> bool {
        self.known.keys().any(|id| id.pid == pid)
    }

    /// Whether `p` is the scoped root. Once the baseline has captured the root's identity, a later
    /// process that reuses its pid does not match.
    fn is_root(&self, p: &Info) -> bool {
        if self.baseline {
            return self.root_seen && id_of(p) == self.root_id;
        }
        p.pid == self.root
    }

    /// Go's `Observe`: records `procs` as seen at `now` and returns the starts and exits since the
    /// previous call. The first non-empty table is the baseline and yields no events. An empty
    /// table is treated as a failed collection and ignored.
    pub fn observe(&mut self, procs: &[Info], now: GoTime) -> Vec<Event> {
        if procs.is_empty() {
            return Vec::new();
        }
        let by_pid: HashMap<i64, &Info> = procs.iter().map(|p| (p.pid, p)).collect();
        if !self.baseline
            && self.root > 0
            && let Some(rp) = by_pid.get(&self.root)
        {
            self.root_id = id_of(rp);
            self.root_seen = true;
        }
        let current = self.current_set(procs, &by_pid);
        let mut events = self.exits(&current, &now);
        events.extend(self.starts(&current, &by_pid, &now));
        self.baseline = true;
        self.prev = now;
        // Exits first, then by pid.
        events.sort_by(|a, b| (a.kind != KIND_EXIT).cmp(&(b.kind != KIND_EXIT)).then(a.pid.cmp(&b.pid)));
        events
    }

    /// Keeps in-scope processes plus any already-tracked one, so a descendant orphaned to pid 1
    /// is still followed until it exits.
    fn current_set<'a>(&self, procs: &'a [Info], by_pid: &HashMap<i64, &Info>) -> BTreeMap<Identity, &'a Info> {
        let mut current = BTreeMap::new();
        for p in procs {
            if self.ignore_parent > 0 && p.ppid == self.ignore_parent {
                continue;
            }
            let id = id_of(p);
            if self.known.contains_key(&id) || self.in_scope(p, by_pid) {
                current.insert(id, p);
            }
        }
        current
    }

    fn exits(&mut self, current: &BTreeMap<Identity, &Info>, now: &GoTime) -> Vec<Event> {
        let gone: Vec<Identity> = self.known.keys().filter(|id| !current.contains_key(id)).copied().collect();
        let mut events = Vec::new();
        for id in gone {
            let Some(k) = self.known.remove(&id) else { continue };
            let mut ev = k.ev;
            ev.kind = KIND_EXIT;
            ev.time = *now;
            // The exit happened somewhere between the last poll that saw the process (`prev`) and
            // this one.
            ev.lifetime = sub(now, &k.since);
            ev.lifetime_err = k.start_err.saturating_add(sub(now, &self.prev));
            if ev.lifetime < 0 {
                ev.lifetime = 0;
            }
            events.push(ev);
        }
        events
    }

    /// Registers new processes; during the baseline pass they are recorded but not reported.
    fn starts(&mut self, current: &BTreeMap<Identity, &Info>, by_pid: &HashMap<i64, &Info>, now: &GoTime) -> Vec<Event> {
        let mut events = Vec::new();
        for (id, p) in current {
            if self.known.contains_key(id) {
                continue;
            }
            let (since, start_err) = self.start_estimate(p, now);
            let ev = Event {
                kind: KIND_START,
                time: *now,
                pid: p.pid,
                ppid: p.ppid,
                command: name(p),
                chain: self.chain(p, by_pid),
                lifetime: 0,
                lifetime_err: 0,
            };
            self.known.insert(*id, Tracked { ev: ev.clone(), since, start_err });
            if self.baseline {
                events.push(ev);
            }
        }
        events
    }

    /// The inferred start and how far it can be off. The process started after the previous poll
    /// missed it (when there was one) and no later than now.
    fn start_estimate(&self, p: &Info, now: &GoTime) -> (GoTime, i64) {
        let since = p.start_time;
        if since.is_zero() {
            if self.baseline {
                return (*now, sub(now, &self.prev));
            }
            return (*now, self.interval);
        }
        if self.baseline && since.instant < self.prev.instant {
            // lstart is truncated to the second; the process cannot have been seen before the
            // previous poll missed it.
            return (self.prev, sub(now, &self.prev));
        }
        // Start times carry one-second resolution, and the process cannot have started after it
        // was first seen.
        (since, SECOND_NS.min(sub(now, &since).max(0)))
    }

    fn in_scope(&self, p: &Info, by_pid: &HashMap<i64, &Info>) -> bool {
        if self.root == 0 {
            return true;
        }
        let mut cur = p;
        for _ in 0..MAX_CHAIN {
            // A tracked ancestor keeps its subtree in scope after the root has exited and its
            // children were reparented to pid 1.
            if self.known.contains_key(&id_of(cur)) || self.is_root(cur) {
                return true;
            }
            let Some(parent) = by_pid.get(&cur.ppid) else { return false };
            cur = parent;
        }
        false
    }

    /// Ancestor commands nearest first, ending at pid 1 or the scoped root.
    fn chain(&self, p: &Info, by_pid: &HashMap<i64, &Info>) -> Vec<String> {
        let mut out = Vec::new();
        let mut cur = p;
        for _ in 0..MAX_CHAIN {
            if cur.pid == 1 || cur.pid == self.root {
                break;
            }
            let Some(parent) = by_pid.get(&cur.ppid) else { break };
            out.push(name(parent));
            cur = parent;
        }
        out
    }
}

/// The display command. ps shows an exiting process as `(cmd)`; stripping one pair keeps `sh` and
/// `(sh)` together in counts and loop keys.
fn name(p: &Info) -> String {
    let mut n = if p.command.is_empty() { p.bsd_name.as_str() } else { p.command.as_str() };
    if n.len() > 2 && n.starts_with('(') && n.ends_with(')') {
        n = &n[1..n.len() - 1];
    }
    if n.is_empty() { format!("pid-{}", p.pid) } else { n.to_string() }
}

/// What [`run`] runs against (Go's `Config`).
pub struct Config<'a> {
    /// The current process table; empty means failure.
    pub collect: &'a dyn Fn() -> Vec<Info>,
    pub clock: &'a dyn Clock,
    /// Waits between polls.
    pub sleeper: &'a dyn Sleeper,
    /// Whether the trace was interrupted (Go's cancelled context); it ends at the next wait.
    pub interrupted: &'a dyn Fn() -> bool,
    /// The zone event times are shown in.
    pub tz: &'a jiff::tz::TimeZone,
    /// Go's `Duration.String`, for the summary's note.
    pub format_duration: &'a dyn Fn(i64) -> String,
    pub interval: Duration,
    pub duration: Duration,
    pub root: i64,
    /// Hides direct children of this pid, so the tracer's own `ps` collections do not show up as
    /// spawns; 0 disables.
    pub ignore_children_of: i64,
    /// Receives each event as it happens.
    pub emit: &'a mut dyn FnMut(Event),
    /// Receives one-off notices, such as the scoped root exiting.
    pub notify: Option<&'a mut dyn FnMut(&str)>,
    /// Runs after each collection with the time since the trace began and the number of events so
    /// far.
    pub progress: Option<&'a mut dyn FnMut(Duration, i64)>,
}

struct Runner<'a, 'b> {
    cfg: &'b mut Config<'a>,
    tracker: Tracker,
    sum: Summary,
    first: Option<GoTime>,
    last: GoTime,
    root_checked: bool,
    began: GoTime,
}

fn ns(d: Duration) -> i64 {
    i64::try_from(d.as_nanos()).unwrap_or(i64::MAX)
}

/// Go's `Run`: polls until `duration` elapses on the clock or the trace is interrupted, and
/// returns the summary. Collections run one at a time on the calling thread; polls that fall due
/// while a collection is running are dropped (and counted).
///
/// Go waits on a ticker and a deadline timer; this waits on the sleeper until the next tick
/// boundary or the end of the trace, whichever is sooner, and polls once more on waking, which is
/// what either channel firing does there.
pub fn run(cfg: &mut Config<'_>) -> Summary {
    let tracker = Tracker::new(cfg.root).ignoring_children_of(cfg.ignore_children_of).with_interval(cfg.interval);
    let mut sum = Summary::new();
    sum.duration = ns(cfg.duration);
    sum.interval = ns(cfg.interval);
    sum.note = POLLING_NOTE.to_string();
    let began = in_zone(cfg.tz, cfg.clock.now());
    let end = began.instant.as_nanosecond() + i128::from(ns(cfg.duration));
    let mut r = Runner { cfg, tracker, sum, first: None, last: began, root_checked: false, began };
    let interval = i128::from(ns(r.cfg.interval).max(1));
    let mut now_after = r.poll();
    while !r.sum.root_not_found && in_zone(r.cfg.tz, r.cfg.clock.now()).instant.as_nanosecond() < end {
        if (r.cfg.interrupted)() {
            return r.finish();
        }
        // The next tick boundary after the last poll, or the end of the trace.
        let origin = began.instant.as_nanosecond();
        let k = (now_after.instant.as_nanosecond() - origin).div_euclid(interval) + 1;
        let wake = (origin + k * interval).min(end);
        let wait = (wake - now_after.instant.as_nanosecond()).max(0);
        r.cfg.sleeper.sleep(Duration::from_nanos(u64::try_from(wait).unwrap_or(0)));
        if (r.cfg.interrupted)() {
            return r.finish();
        }
        now_after = r.poll();
    }
    r.finish()
}

impl Runner<'_, '_> {
    /// One collection; returns the time it finished.
    fn poll(&mut self) -> GoTime {
        let began = in_zone(self.cfg.tz, self.cfg.clock.now());
        if self.first.is_none() {
            self.first = Some(began);
        }
        self.last = began;
        self.sum.polls += 1;
        let procs = (self.cfg.collect)();
        let now = in_zone(self.cfg.tz, self.cfg.clock.now());
        for ev in self.tracker.observe(&procs, now) {
            self.sum.add(&ev);
            (self.cfg.emit)(ev.clone());
            self.note_root_exit(&ev);
        }
        if let Some(p) = self.cfg.progress.as_mut() {
            p(Duration::from_nanos(u64::try_from(sub(&now, &self.began)).unwrap_or(0)), self.sum.starts + self.sum.exits);
        }
        if !self.root_checked && self.tracker.has_baseline() {
            self.root_checked = true;
            self.sum.root_not_found = self.cfg.root > 0 && !self.tracker.tracking(self.cfg.root);
        }
        self.drop_overrun_ticks(sub(&now, &began));
        now
    }

    fn note_root_exit(&mut self, ev: &Event) {
        if ev.kind != KIND_EXIT || self.cfg.root == 0 || ev.pid != self.cfg.root || self.sum.root_exited {
            return;
        }
        self.sum.root_exited = true;
        let root = self.cfg.root;
        if let Some(n) = self.cfg.notify.as_mut() {
            n(&format!("pid {root} exited; still tracing its tracked descendants"));
        }
    }

    /// Counts the ticks that fell due while a slow collection ran, so collections never run back
    /// to back.
    fn drop_overrun_ticks(&mut self, elapsed: i64) {
        let interval = ns(self.cfg.interval);
        if elapsed <= interval {
            return;
        }
        self.sum.skipped_ticks += elapsed / interval;
    }

    fn finish(self) -> Summary {
        let Runner { cfg, mut sum, first, last, began, .. } = self;
        let now = in_zone(cfg.tz, cfg.clock.now());
        sum.duration = summary::round_ms(sub(&now, &began));
        let interval = ns(cfg.interval);
        sum.effective_interval = interval;
        if sum.polls > 1
            && let Some(first) = first
        {
            sum.effective_interval = sub(&last, &first) / (sum.polls - 1);
        }
        if sum.effective_interval > interval + interval / 10 {
            sum.note = format!(
                "the {} interval was shorter than one collection takes; effective interval {}; {POLLING_NOTE}",
                (cfg.format_duration)(interval),
                (cfg.format_duration)(summary::round_ms(sum.effective_interval)),
            );
        }
        sum.result()
    }
}

#[cfg(test)]
mod tests;
