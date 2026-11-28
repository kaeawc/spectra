//! "Who is using the network right now" (Go's `internal/nettop`): per-process bytes measured
//! over consecutive intervals, turned into deltas and rates, and ranked by the bytes moved over
//! the window.
//!
//! Two kinds of source feed it. A polled source (Linux `ss`) returns counters that grow from the
//! moment a socket opens, sampled on fixed deadlines and diffed. A measuring source (macOS
//! `nettop` in delta mode) runs for one interval itself and returns what each process moved in
//! it. Times are Go `time.Duration` nanoseconds on the injected [`Clock`]; waits go through the
//! [`Sleeper`], and `cancelled` (Ctrl-C) ends the window early.

mod source;

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use spectra_base::clock::{Clock, Sleeper};
use spectra_base::gojson;

pub use source::{MIN_SS_INTERVAL, Source, is_loopback, nettop_measure, socket_id, source_for, ss_sample, with_cancel};

/// The counter bases.
pub const BASIS_NETTOP: &str = "nettop";
pub const BASIS_SS_TCP: &str = "ss-tcp";

/// One connection listing taken at the end.
pub const REMOTES_END_SNAPSHOT: &str = "end-snapshot";
/// The remotes whose sockets moved the most bytes over the window.
pub const REMOTES_WINDOW_BYTES: &str = "window-bytes";

/// Go's `RemotesBasisFor`.
pub fn remotes_basis_for(basis: &str) -> &'static str {
    if basis == BASIS_NETTOP { REMOTES_END_SNAPSHOT } else { REMOTES_WINDOW_BYTES }
}

/// The remote endpoints reported per process.
pub const MAX_REMOTES: usize = 3;

const SECOND: i64 = 1_000_000_000;

/// Why [`run`] measured nothing. The display is Go's error text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// A non-positive interval or duration (Go's `ErrBadConfig`).
    BadConfig,
    /// The sampling tool is not installed (Go's `ErrToolMissing`): `<tool>: <last error>`.
    ToolMissing(String),
    /// No interval was measured (Go's `ErrNoData`), with Go's text.
    NoData(String),
    /// The window ended before its first interval completed and nothing had failed (Go's
    /// `ErrNoData` wrapping `ErrInterrupted`).
    Interrupted(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::BadConfig => f.write_str("nettop: interval and duration must be positive and exactly one source set"),
            Error::ToolMissing(m) | Error::NoData(m) | Error::Interrupted(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for Error {}

/// A sampler or measurer failure: Go's error text, and whether the tool is missing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SampleError {
    pub missing: bool,
    pub message: String,
}

impl SampleError {
    pub fn new(message: impl Into<String>) -> SampleError {
        SampleError { missing: false, message: message.into() }
    }

    /// Go's `toolErr`: a missing tool is `sampling tool not found: <err>`.
    pub fn from_tool(e: crate::netstate::ToolError) -> SampleError {
        if e.missing {
            return SampleError { missing: true, message: format!("sampling tool not found: {}", e.message) };
        }
        SampleError { missing: false, message: e.message }
    }
}

/// One counter pair. From a sampler it is cumulative; from a measurer it is the bytes moved
/// during the interval. `socket` names the connection when the source counts per socket (ss),
/// so a closed socket and a new one are never diffed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Counter {
    pub pid: i64,
    /// The process start time (unix seconds) when known; 0 means the pid alone identifies it.
    pub start: i64,
    pub command: String,
    pub socket: String,
    pub remote: String,
    pub r#in: i64,
    pub out: i64,
}

/// Returns the current cumulative counters.
pub type Sampler<'a> = Box<dyn FnMut() -> Result<Vec<Counter>, SampleError> + 'a>;
/// Runs for the interval (nanoseconds) and returns what each process moved in it.
pub type Measurer<'a> = Box<dyn FnMut(i64) -> Result<Vec<Counter>, SampleError> + 'a>;

/// Receives each interval's rate.
pub type Emit<'a> = Box<dyn FnMut(&Tick) + 'a>;
/// Limits which pids an [`Emit`] sums.
pub type Include<'a> = Box<dyn Fn(i64) -> bool + 'a>;

/// Where the counters come from.
pub enum Collect<'a> {
    Sample(Sampler<'a>),
    Measure(Measurer<'a>),
}

/// The host-wide rate over one interval, emitted as it is measured.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Tick {
    pub elapsed_ms: i64,
    pub span_ms: i64,
    #[serde(rename = "in_bytes_per_sec")]
    pub in_rate: f64,
    #[serde(rename = "out_bytes_per_sec")]
    pub out_rate: f64,
    #[serde(rename = "active_processes")]
    pub active: i64,
}

/// What drives [`run`].
pub struct Config<'a> {
    pub collect: Collect<'a>,
    /// Names the sampling tool in errors.
    pub tool: String,
    pub clock: &'a dyn Clock,
    pub sleeper: &'a dyn Sleeper,
    /// Whether the window was ended early (Ctrl-C).
    pub cancelled: &'a dyn Fn() -> bool,
    pub interval: i64,
    pub duration: i64,
    /// Receives each interval's rate.
    pub emit: Option<Emit<'a>>,
    /// Limits which pids [`Config::emit`] sums.
    pub emit_include: Option<Include<'a>>,
}

type ProcKey = (i64, i64);

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SockKey {
    proc: ProcKey,
    socket: String,
}

#[derive(Clone, Copy, Debug)]
struct Delta {
    span: usize,
    r#in: i64,
    out: i64,
}

#[derive(Debug, Default)]
struct ProcAcc {
    command: String,
    /// The bytes each remote endpoint moved in measured intervals.
    remotes: BTreeMap<String, i64>,
    deltas: Vec<Delta>,
}

/// The raw outcome of [`run`]; [`summarize`] turns it into a [`Report`].
#[derive(Debug, Default)]
pub struct Trace {
    stamps: Vec<i64>,
    /// Whether span i (stamps[i] to stamps[i+1]) holds a real observation.
    measured: Vec<bool>,
    procs: BTreeMap<ProcKey, ProcAcc>,
    interval: i64,
    /// Samples or measurements that errored.
    pub failed: i64,
    /// Deadlines missed because a sample overran them.
    pub skipped: i64,
}

struct Run<'a, 'c> {
    cfg: &'c mut Config<'a>,
    began: jiff::Timestamp,
    tr: Trace,
    last: BTreeMap<SockKey, Counter>,
    ok: i64,
    intervals: i64,
    last_err: Option<SampleError>,
}

/// Go's `Run`: measures until the duration elapses on the clock or the window is cancelled. A
/// cancelled window still returns what was measured; an empty sample is a valid observation of
/// an idle host. Fails when the tool is missing or no interval was measured.
pub fn run(mut cfg: Config<'_>) -> Result<Trace, Error> {
    if cfg.interval <= 0 || cfg.duration <= 0 {
        return Err(Error::BadConfig);
    }
    let began = cfg.clock.now();
    let interval = cfg.interval;
    let mut r = Run {
        cfg: &mut cfg,
        began,
        tr: Trace { interval, ..Trace::default() },
        last: BTreeMap::new(),
        ok: 0,
        intervals: 0,
        last_err: None,
    };
    if matches!(r.cfg.collect, Collect::Measure(_)) {
        r.measure_loop();
    } else {
        r.take();
        if !r.last_err.as_ref().is_some_and(|e| e.missing) {
            r.poll_loop();
        }
    }
    r.result()
}

/// `⌈a/b⌉` for `a ≥ 0`, `b > 0`.
fn ceil_div(a: i64, b: i64) -> i64 {
    a / b + i64::from(a % b != 0)
}

impl Run<'_, '_> {
    fn result(self) -> Result<Trace, Error> {
        let tool = &self.cfg.tool;
        if self.intervals > 0 {
            return Ok(self.tr);
        }
        match &self.last_err {
            Some(e) if e.missing => Err(Error::ToolMissing(format!("{tool}: {}", e.message))),
            Some(e) if self.ok > 0 => Err(Error::NoData(format!(
                "no usable sample from {tool}: only the baseline sample succeeded and {} attempts failed, so no interval was measured: {}",
                self.tr.failed, e.message
            ))),
            Some(e) => Err(Error::NoData(format!("no usable sample from {tool} in {} attempts: {}", self.tr.failed, e.message))),
            None => {
                Err(Error::Interrupted(format!("no usable sample from {tool}: stopped before the first interval completed (interrupted)")))
            }
        }
    }

    fn cancelled(&self) -> bool {
        (self.cfg.cancelled)()
    }

    fn elapsed(&self) -> i64 {
        let d = self.cfg.clock.now().as_nanosecond() - self.began.as_nanosecond();
        i64::try_from(d).unwrap_or(if d < 0 { i64::MIN } else { i64::MAX })
    }

    /// Sleeps `d` and reports whether the window goes on.
    fn sleep(&self, d: i64) -> bool {
        self.cfg.sleeper.sleep(std::time::Duration::from_nanos(u64::try_from(d).unwrap_or(0)));
        !self.cancelled()
    }

    /// Go's `loop`: samples at deadlines k×interval for k = 1..n, the last clamped to the
    /// duration, sleeping only the remainder; deadlines a sample overran are skipped in one step.
    fn poll_loop(&mut self) {
        let n = ceil_div(self.cfg.duration, self.cfg.interval);
        let mut k = 1;
        while k <= n && !self.cancelled() {
            let now = self.elapsed();
            let next = self.next_deadline(k, n, now);
            self.tr.skipped += next - k;
            if next > n {
                return;
            }
            k = next;
            let wait = self.deadline(k, n) - now;
            if wait > 0 && !self.sleep(wait) {
                return;
            }
            self.take();
            k += 1;
        }
    }

    fn deadline(&self, k: i64, n: i64) -> i64 {
        if k >= n { self.cfg.duration } else { k * self.cfg.interval }
    }

    fn next_deadline(&self, k: i64, n: i64, now: i64) -> i64 {
        if now > self.cfg.duration {
            return n + 1;
        }
        let k = if now > 0 { k.max(ceil_div(now, self.cfg.interval)) } else { k };
        k.min(n)
    }

    /// Go's `measureLoop`: the measurer back to back, each run one interval (the last clamped),
    /// so the spans tile the window. An interrupted run is dropped; a failed run still takes its
    /// interval and marks its span unmeasured.
    fn measure_loop(&mut self) {
        let first = self.elapsed();
        self.tr.stamps.push(first);
        let mut planned = 0;
        while planned < self.cfg.duration && !self.cancelled() {
            let d = self.cfg.interval.min(self.cfg.duration - planned);
            planned += d;
            let start = self.elapsed();
            let res = match &mut self.cfg.collect {
                Collect::Measure(m) => m(d),
                Collect::Sample(_) => return,
            };
            if self.cancelled() {
                return;
            }
            match res {
                Ok(cs) => {
                    self.ok += 1;
                    let at = self.elapsed();
                    self.record_span(&cs, at);
                }
                Err(e) => {
                    self.tr.failed += 1;
                    let missing = e.missing;
                    self.last_err = Some(e);
                    if missing {
                        return;
                    }
                    let wait = start + d - self.elapsed();
                    if wait > 0 && !self.sleep(wait) {
                        return;
                    }
                    let at = self.elapsed();
                    self.tr.stamps.push(at);
                    self.tr.measured.push(false);
                }
            }
        }
    }

    /// Go's `take`: one poll, stamped when it finished; a poll the window's end interrupted is
    /// discarded.
    fn take(&mut self) {
        let res = match &mut self.cfg.collect {
            Collect::Sample(s) => s(),
            Collect::Measure(_) => return,
        };
        let at = self.elapsed();
        if self.cancelled() {
            return;
        }
        match res {
            Ok(cs) => {
                self.ok += 1;
                self.record(&cs, at);
            }
            Err(e) => {
                self.tr.failed += 1;
                self.last_err = Some(e);
            }
        }
    }

    fn observe(&mut self, k: ProcKey, c: &Counter) -> &mut ProcAcc {
        let acc = self.tr.procs.entry(k).or_default();
        if !c.command.is_empty() {
            acc.command = c.command.clone();
        }
        acc
    }

    fn mark_measured(&mut self, idx: usize) {
        self.tr.measured.push(true);
        self.intervals += 1;
        if self.cfg.emit.is_some() {
            let t = self.tick(idx - 1);
            if let Some(emit) = &mut self.cfg.emit {
                emit(&t);
            }
        }
    }

    /// Go's `record`: diffs a cumulative sample against the previous one.
    fn record(&mut self, cs: &[Counter], at: i64) {
        let idx = self.tr.stamps.len();
        self.tr.stamps.push(at);
        let cur = aggregate(cs);
        let mut next = BTreeMap::new();
        for (k, c) in cur {
            let dk = diff_key(&k);
            let (din, dout) = if idx > 0 { self.delta_for(&dk, &c) } else { (0, 0) };
            let acc = self.observe(k.proc, &c);
            if idx > 0 {
                acc.add(idx - 1, &c.remote, din, dout);
            }
            next.insert(dk, c);
        }
        self.last = next;
        if idx > 0 {
            self.mark_measured(idx);
        }
    }

    /// Go's `recordSpan`: one measured interval ending at `at`.
    fn record_span(&mut self, cs: &[Counter], at: i64) {
        let idx = self.tr.stamps.len();
        self.tr.stamps.push(at);
        for (k, c) in aggregate(cs) {
            self.observe(k.proc, &c).add(idx - 1, &c.remote, c.r#in, c.out);
        }
        self.mark_measured(idx);
    }

    /// Go's `deltaFor`: a counter first seen counts in full; one that went backwards in either
    /// direction is a new socket reusing the key and counts in full too.
    fn delta_for(&self, k: &SockKey, c: &Counter) -> (i64, i64) {
        match self.last.get(k) {
            Some(prev) if c.r#in >= prev.r#in && c.out >= prev.out => (c.r#in - prev.r#in, c.out - prev.out),
            _ => (c.r#in, c.out),
        }
    }

    fn tick(&self, span: usize) -> Tick {
        let (mut r#in, mut out, mut active) = (0i64, 0i64, 0i64);
        for (k, acc) in &self.tr.procs {
            if self.cfg.emit_include.as_ref().is_some_and(|f| !f(k.0)) {
                continue;
            }
            let mut moved = false;
            for d in acc.deltas.iter().rev().take_while(|d| d.span == span) {
                r#in += d.r#in;
                out += d.out;
                moved = true;
            }
            active += i64::from(moved);
        }
        let d = self.tr.span_dur(span);
        let sec = seconds(d);
        Tick {
            elapsed_ms: self.tr.stamps[span + 1] / 1_000_000,
            span_ms: d / 1_000_000,
            in_rate: rate(r#in, sec),
            out_rate: rate(out, sec),
            active,
        }
    }
}

fn aggregate(cs: &[Counter]) -> BTreeMap<SockKey, Counter> {
    let mut cur: BTreeMap<SockKey, Counter> = BTreeMap::new();
    for c in cs {
        let k = SockKey { proc: (c.pid, c.start), socket: c.socket.clone() };
        let (pin, pout) = cur.get(&k).map_or((0, 0), |p| (p.r#in, p.out));
        let mut c = c.clone();
        c.r#in = pin + c.r#in.max(0);
        c.out = pout + c.out.max(0);
        cur.insert(k, c);
    }
    cur
}

/// Go's `diffKey`: the socket alone when the source names one, else the process.
fn diff_key(k: &SockKey) -> SockKey {
    if k.socket.is_empty() { k.clone() } else { SockKey { proc: (0, 0), socket: k.socket.clone() } }
}

impl ProcAcc {
    fn add(&mut self, span: usize, remote: &str, r#in: i64, out: i64) {
        if r#in <= 0 && out <= 0 {
            return;
        }
        self.deltas.push(Delta { span, r#in, out });
        if !remote.is_empty() {
            *self.remotes.entry(remote.to_string()).or_default() += r#in + out;
        }
    }

    /// Go's `topRemotes`: the remotes that moved the most bytes in the window.
    fn top_remotes(&self) -> Vec<String> {
        let mut out: Vec<(&String, i64)> = self.remotes.iter().filter(|(_, b)| **b > 0).map(|(r, b)| (r, *b)).collect();
        out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        out.into_iter().take(MAX_REMOTES).map(|(r, _)| r.clone()).collect()
    }

    /// The first and last spans in which the process moved bytes.
    fn active_range(&self) -> (usize, usize) {
        let first = self.deltas.iter().map(|d| d.span).min().unwrap_or(0);
        let last = self.deltas.iter().map(|d| d.span).max().unwrap_or(0);
        (first, last)
    }
}

/// Go's `Duration.Seconds()`.
pub fn seconds(d: i64) -> f64 {
    (d / SECOND) as f64 + (d % SECOND) as f64 / 1e9
}

/// Go's `Rate`: bytes per second, 0 for an empty or invalid span.
pub fn rate(b: i64, sec: f64) -> f64 {
    if sec <= 0.0 {
        return 0.0;
    }
    let r = b as f64 / sec;
    if r.is_finite() { r } else { 0.0 }
}

impl Trace {
    fn span_dur(&self, span: usize) -> i64 {
        self.stamps[span + 1] - self.stamps[span]
    }

    /// Go's `measuredRange`: the first and last spans holding a real observation.
    fn measured_range(&self) -> (i64, i64) {
        let first = self.measured.iter().position(|ok| *ok).map_or(-1, |i| i as i64);
        let last = self.measured.iter().rposition(|ok| *ok).map_or(-1, |i| i as i64);
        (first, last)
    }

    /// Every pid the trace saw, ascending.
    pub fn pids(&self) -> Vec<i64> {
        let mut out: Vec<i64> = self.procs.keys().map(|k| k.0).collect();
        out.dedup();
        out
    }

    fn process(&self, k: ProcKey, acc: &ProcAcc, window_sec: f64, span_in: &mut [i64], span_out: &mut [i64]) -> Process {
        let mut p = Process { pid: k.0, command: acc.command.clone(), remotes: acc.top_remotes(), ..Process::default() };
        let mut per: BTreeMap<usize, (i64, i64)> = BTreeMap::new();
        for d in &acc.deltas {
            p.bytes_in += d.r#in;
            p.bytes_out += d.out;
            let e = per.entry(d.span).or_default();
            e.0 += d.r#in;
            e.1 += d.out;
            span_in[d.span] += d.r#in;
            span_out[d.span] += d.out;
        }
        for (span, (r#in, out)) in per {
            let sec = seconds(self.span_dur(span));
            p.peak_in_rate = p.peak_in_rate.max(rate(r#in, sec));
            p.peak_out_rate = p.peak_out_rate.max(rate(out, sec));
        }
        p.avg_in_rate = rate(p.bytes_in, window_sec);
        p.avg_out_rate = rate(p.bytes_out, window_sec);
        p
    }

    fn totals(&self, ranked: &[Process], window_sec: f64, span_in: &[i64], span_out: &[i64]) -> Totals {
        let mut tot = Totals { active_processes: ranked.len() as i64, ..Totals::default() };
        for p in ranked {
            tot.bytes_in += p.bytes_in;
            tot.bytes_out += p.bytes_out;
        }
        tot.avg_in_rate = rate(tot.bytes_in, window_sec);
        tot.avg_out_rate = rate(tot.bytes_out, window_sec);
        for i in 0..span_in.len() {
            let sec = seconds(self.span_dur(i));
            tot.peak_in_rate = tot.peak_in_rate.max(rate(span_in[i], sec));
            tot.peak_out_rate = tot.peak_out_rate.max(rate(span_out[i], sec));
            tot.peak_total_rate = tot.peak_total_rate.max(rate(span_in[i] + span_out[i], sec));
        }
        tot
    }
}

/// The included processes over the window.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Totals {
    pub bytes_in: i64,
    pub bytes_out: i64,
    #[serde(rename = "avg_in_bytes_per_sec")]
    pub avg_in_rate: f64,
    #[serde(rename = "avg_out_bytes_per_sec")]
    pub avg_out_rate: f64,
    #[serde(rename = "peak_in_bytes_per_sec")]
    pub peak_in_rate: f64,
    #[serde(rename = "peak_out_bytes_per_sec")]
    pub peak_out_rate: f64,
    #[serde(rename = "peak_total_bytes_per_sec")]
    pub peak_total_rate: f64,
    pub active_processes: i64,
}

/// One process's traffic over the window.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Process {
    pub pid: i64,
    pub command: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub user: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub cwd: String,
    pub bytes_in: i64,
    pub bytes_out: i64,
    #[serde(rename = "avg_in_bytes_per_sec")]
    pub avg_in_rate: f64,
    #[serde(rename = "avg_out_bytes_per_sec")]
    pub avg_out_rate: f64,
    #[serde(rename = "peak_in_bytes_per_sec")]
    pub peak_in_rate: f64,
    #[serde(rename = "peak_out_bytes_per_sec")]
    pub peak_out_rate: f64,
    #[serde(skip_serializing_if = "gojson::is_empty", deserialize_with = "gojson::null_as_zero")]
    pub remotes: Vec<String>,
    /// The first interval that moved bytes came after the first measured interval.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub started: bool,
    /// The last came before the last measured interval.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub stopped: bool,
}

/// A process that started or stopped using the network during the window.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Ref {
    pub pid: i64,
    pub command: String,
}

/// The summary of a [`Trace`].
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    pub duration_ms: i64,
    pub interval_ms: i64,
    pub samples: i64,
    pub samples_failed: i64,
    pub samples_skipped: i64,
    pub basis: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub remotes_basis: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub pid: i64,
    pub totals: Totals,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub processes: Vec<Process>,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub started: Vec<Ref>,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub stopped: Vec<Ref>,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub limitations: Vec<String>,
}

/// Go's `Summarize`: ranks the processes `include` accepts (`None` accepts all) by total bytes,
/// keeping the top `top` (all when `top <= 0`) that moved any. The duration is the span between
/// the first and last samples.
pub fn summarize(t: &Trace, include: Option<&dyn Fn(i64) -> bool>, top: i64) -> Report {
    let mut rep = Report {
        interval_ms: t.interval / 1_000_000,
        samples: t.stamps.len() as i64,
        samples_failed: t.failed,
        samples_skipped: t.skipped,
        ..Report::default()
    };
    if t.stamps.is_empty() {
        return rep;
    }
    let window = t.stamps[t.stamps.len() - 1] - t.stamps[0];
    rep.duration_ms = window / 1_000_000;
    let spans = t.stamps.len() - 1;
    let (mut span_in, mut span_out) = (vec![0i64; spans], vec![0i64; spans]);
    let (first_m, last_m) = t.measured_range();
    let mut all = Vec::new();
    for (k, acc) in &t.procs {
        if include.is_some_and(|f| !f(k.0)) {
            continue;
        }
        let mut p = t.process(*k, acc, seconds(window), &mut span_in, &mut span_out);
        if p.bytes_in + p.bytes_out == 0 {
            continue;
        }
        let (first, last) = acc.active_range();
        (p.started, p.stopped) = (first as i64 > first_m, (last as i64) < last_m);
        if p.started {
            rep.started.push(Ref { pid: p.pid, command: p.command.clone() });
        }
        if p.stopped {
            rep.stopped.push(Ref { pid: p.pid, command: p.command.clone() });
        }
        all.push(p);
    }
    // Total bytes descending, then pid: a total order, so any sort gives Go's order.
    all.sort_by(|a, b| (b.bytes_in + b.bytes_out).cmp(&(a.bytes_in + a.bytes_out)).then(a.pid.cmp(&b.pid)));
    rep.totals = t.totals(&all, seconds(window), &span_in, &span_out);
    if top > 0 {
        all.truncate(usize::try_from(top).unwrap_or(usize::MAX));
    }
    rep.processes = all;
    rep.started.sort_by_key(|r| r.pid);
    rep.stopped.sort_by_key(|r| r.pid);
    rep
}

/// Go's `Limitations`: what a basis cannot see.
pub fn limitations(basis: &str) -> Vec<String> {
    let lines: &[&str] = match basis {
        BASIS_NETTOP => &[
            "nettop -t external: loopback traffic is not counted",
            "each interval is one `nettop -d -L 2` run, which counts flows that open and close inside it, but bytes moved in the few milliseconds between runs are missed (about 3% of a steady transfer at a 1s interval)",
            "nettop's delay is whole seconds, so --interval and --duration are rounded up to whole seconds",
            "nettop reports no start time, so a pid reused within the window is merged with its predecessor",
        ],
        BASIS_SS_TCP => &[
            "TCP only: UDP and QUIC traffic are not counted",
            "sockets of other users are invisible without root",
            "loopback sockets are not counted",
            "a socket first seen after the baseline sample counts its whole counter (ss counters start at 0 when the socket opens); a socket that opens and closes between samples is missed",
            "sockets are told apart by ss's sk: cookie, or by local and remote address when ss prints none (then a new connection reusing a closed one's addresses is diffed against it unless its counters fell)",
            "bytes out is bytes_acked, so unacknowledged in-flight data is not counted; a socket shared by several processes is attributed to the lowest pid",
        ],
        _ => &[],
    };
    lines.iter().map(|s| (*s).to_string()).collect()
}

#[cfg(test)]
mod tests;
