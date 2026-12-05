//! The service's half of the sustained-CPU detector (Go's `sustained_probe.go`): reads process
//! CPU through `ps` (macOS) or `/proc` (Linux), feeds the tracker, renders alerts with a one-shot
//! look at where the CPU goes, and keeps their stored rows fresh.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;
use spectra_base::fs::Fs;
use spectra_base::gojson::GoDuration;
use spectra_base::hostos::Kind;
use spectra_base::logger::Value;
use spectra_base::proc::{self, CancelToken, Cmd, Runner};
use spectra_host::pressure::gopath;
use spectra_host::process::{OsReportFiles, run_sample_report};

use super::config::SustainedConfig;
use super::model::{Alert, Condition, Event};
use super::proctable;
use super::service::{Host, Notification, Service, lock, to_row};
use super::spawn::{LINUX_CLOCK_TICKS, truncate_runes};
use super::sustained::{
    ChainLink, ProcObs, SUSTAINED_KEY_PREFIX, SustainedFinding, SustainedTracker, add, diff, parent_chain, parse_restored_ident,
    sustained_detail,
};

const CHAIN_DEPTH: usize = 8;
const SAMPLE_TIMEOUT: Duration = Duration::from_secs(3);
const PERSIST_REFRESH: i64 = 5 * 60_000_000_000;
/// How long a failed sample is remembered before another attempt, so a privilege failure is not
/// retried every tick.
const SAMPLE_RETRY: i64 = 30 * 60_000_000_000;
/// How many consecutive failed `ps` probes make the firing alerts carry a "probe unavailable" note.
const PROBE_FAIL_LIMIT: i64 = 5;

/// Marks firing alerts whose evidence has gone stale. It is constant so re-flagging is idempotent
/// and the stored detail only changes once.
pub(super) const PROBE_UNAVAILABLE_NOTE: &str =
    " [probe unavailable: ps has failed for several consecutive ticks; this alert is not being re-evaluated and may be stale]";

struct SampleSummary {
    text: String,
    failed: bool,
    at: Timestamp,
}

struct CpuSnap {
    started: Option<Timestamp>,
    cpu: i64,
    at: Timestamp,
}

/// The service-side state of the sustained-CPU probe.
pub(super) struct SustainedState {
    tracker: SustainedTracker,
    runner: Arc<dyn Runner>,
    fs: Arc<dyn Fs>,
    os: Kind,
    summaries: BTreeMap<String, SampleSummary>,
    persisted: BTreeMap<String, Timestamp>,
    prev: BTreeMap<i64, CpuSnap>,
    /// Cumulative CPU nanoseconds by pid from this tick's `/proc` walk (Linux).
    walk_cpu: BTreeMap<i64, i64>,
    /// The previous `/proc` walk's processes (Linux), so one whose `stat` read fails this tick
    /// stays listed with no reading instead of looking exited.
    last_seen: BTreeMap<i64, ProcObs>,
    /// Consecutive failed process probes.
    failures: i64,
}

impl SustainedState {
    fn new(cfg: SustainedConfig, host: &Host) -> SustainedState {
        SustainedState {
            tracker: SustainedTracker::new(cfg),
            runner: Arc::clone(&host.runner),
            fs: Arc::clone(&host.fs),
            os: host.os.resolve(),
            summaries: BTreeMap::new(),
            persisted: BTreeMap::new(),
            prev: BTreeMap::new(),
            walk_cpu: BTreeMap::new(),
            last_seen: BTreeMap::new(),
            failures: 0,
        }
    }

    /// Turns a process snapshot into tracker input. On Linux `%cpu` is the lifetime average, so
    /// usage is the delta of cumulative CPU time between successive samples of the same pid and
    /// start time; a first sighting yields no observation. On macOS `ps` `%cpu` is a decayed
    /// recent value and is used as is.
    pub(super) fn cpu_observations(&mut self, procs: Vec<ProcObs>, at: Timestamp) -> Vec<ProcObs> {
        if self.os != Kind::Linux {
            return procs;
        }
        let mut out = Vec::with_capacity(procs.len());
        let mut next = BTreeMap::new();
        let walked = std::mem::take(&mut self.walk_cpu);
        for mut p in procs {
            // A pid the walk did not read (a snapshot from elsewhere) is read on its own.
            let cpu = if p.skip { None } else { walked.get(&p.pid).copied().or_else(|| read_linux_cpu(self.fs.as_ref(), p.pid)) };
            let Some(cpu) = cpu else {
                // `/proc` still lists the process: keep its tracker state and its previous
                // snapshot so the next tick can still produce a delta.
                if let Some(prev) = self.prev.remove(&p.pid) {
                    next.insert(p.pid, prev);
                }
                p.skip = true;
                out.push(p);
                continue;
            };
            let prev = self.prev.get(&p.pid);
            next.insert(p.pid, CpuSnap { started: p.started, cpu, at });
            let Some(prev) = prev else { continue };
            if !same_start(prev.started, p.started) || at <= prev.at || cpu < prev.cpu {
                continue;
            }
            p.cpu_pct = 100.0 * (cpu - prev.cpu) as f64 / diff(at, prev.at) as f64;
            out.push(p);
        }
        self.prev = next;
        out
    }

    /// The cached one-shot summary for a finding. A missing or stale-failed entry is refreshed
    /// only while budget remains (one attempt per tick, so slow `sample` calls never stack up).
    fn sample_for(&mut self, cancel: &CancelToken, key: &str, pid: i64, at: Timestamp, budget: &mut i32) -> String {
        let retry = self.summaries.get(key).is_some_and(|c| c.failed && diff(at, c.at) >= SAMPLE_RETRY);
        if (!self.summaries.contains_key(key) || retry) && *budget > 0 {
            *budget -= 1;
            let (text, ok) = collect_sample_summary(self.runner.as_ref(), self.os, cancel, pid);
            self.summaries.insert(key.to_string(), SampleSummary { text, failed: !ok, at });
        }
        self.summaries.get(key).map(|c| c.text.clone()).unwrap_or_default()
    }
}

fn same_start(a: Option<Timestamp>, b: Option<Timestamp>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => diff(a, b).saturating_abs() <= 3_000_000_000,
        (None, None) => true,
        _ => false,
    }
}

/// Cumulative user plus system CPU time from `/proc/<pid>/stat`, in nanoseconds.
pub(super) fn read_linux_cpu(fs: &dyn Fs, pid: i64) -> Option<i64> {
    let b = fs.read(Path::new(&format!("/proc/{pid}/stat"))).ok()?;
    let text = String::from_utf8_lossy(&b);
    let right = text.rfind(')')?;
    let f: Vec<&str> = text[right + 1..].split_whitespace().collect();
    if f.len() < 13 {
        return None;
    }
    let (utime, stime) = (f[11].parse::<i64>().ok()?, f[12].parse::<i64>().ok()?);
    Some(ticks_to_nanos(utime + stime))
}

/// Scales by the exact per-tick duration (10ms): multiplying by a second before dividing
/// overflows after about a thousand CPU-days.
fn ticks_to_nanos(ticks: i64) -> i64 {
    ticks * (1_000_000_000 / LINUX_CLOCK_TICKS)
}

/// Go's `parseEtime`: `ps` etime (`[[dd-]hh:]mm:ss`) as nanoseconds.
pub(super) fn parse_etime(v: &str) -> Result<i64, String> {
    let (days, rest) = match v.split_once('-') {
        Some((d, rest)) => (d.parse::<i64>().map_err(|_| format!("etime days {v:?}"))?, rest),
        None => (0, v),
    };
    let parts: Vec<&str> = rest.split(':').collect();
    if parts.len() < 2 || parts.len() > 3 {
        return Err(format!("etime {v:?}: unexpected format"));
    }
    let mut secs = 0_i64;
    for p in parts {
        let n = p.parse::<i64>().ok().filter(|n| *n >= 0).ok_or_else(|| format!("etime {v:?}: bad field"))?;
        secs = secs * 60 + n;
    }
    Ok(days * 24 * 3600 * 1_000_000_000 + secs * 1_000_000_000)
}

/// Go's `parseProcObs` of `ps -o pid=,ppid=,%cpu=,etime=,comm=`.
pub(super) fn parse_proc_obs(out: &[u8], at: Timestamp) -> Vec<ProcObs> {
    let mut procs = Vec::new();
    for line in String::from_utf8_lossy(out).split('\n') {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 5 {
            continue;
        }
        let (Ok(pid), Ok(ppid), Ok(cpu), Ok(age)) =
            (f[0].parse::<i64>(), f[1].parse::<i64>(), f[2].replace(',', ".").parse::<f64>(), parse_etime(f[3]))
        else {
            continue;
        };
        if pid <= 0 {
            continue;
        }
        let started = add(at, age.saturating_neg());
        let floored = Timestamp::from_second(started.as_second()).unwrap_or(started);
        procs.push(ProcObs { pid, ppid, name: f[4..].join(" "), cpu_pct: cpu, started: Some(floored), skip: false });
    }
    procs
}

fn list_proc_obs(runner: &dyn Runner, cancel: &CancelToken, at: Timestamp) -> Result<Vec<ProcObs>, String> {
    let cmd = Cmd::new("ps", ["-Ao", "pid=,ppid=,%cpu=,etime=,comm="]).cancel(cancel.clone());
    let out = proc::output(runner, &cmd).map_err(|e| format!("sustained ps: {e}"))?;
    Ok(parse_proc_obs(&out, at))
}

impl SustainedState {
    /// The process snapshot at `at`: `ps` on macOS, one walk of `/proc` on Linux.
    fn list(&mut self, cancel: &CancelToken, at: Timestamp) -> Result<Vec<ProcObs>, String> {
        if self.os != Kind::Linux {
            return list_proc_obs(self.runner.as_ref(), cancel, at);
        }
        // The page size only scales rss, which this probe does not use.
        let walk = proctable::walk(self.fs.as_ref(), at, 4096).map_err(|e| format!("sustained proc: {e}"))?;
        self.walk_cpu = walk.rows.iter().map(|r| (r.pid, ticks_to_nanos(r.cpu_ticks))).collect();
        let mut procs: Vec<ProcObs> = walk
            .rows
            .into_iter()
            .map(|r| ProcObs { pid: r.pid, ppid: r.ppid, name: r.comm, cpu_pct: r.cpu_pct, started: r.started, skip: false })
            .collect();
        procs.extend(walk.unreadable.iter().filter_map(|pid| self.last_seen.get(pid)).map(|p| ProcObs { skip: true, ..p.clone() }));
        procs.sort_by_key(|p| p.pid);
        self.last_seen = procs.iter().map(|p| (p.pid, p.clone())).collect();
        Ok(procs)
    }
}

/// A one-shot, bounded look at where a process is spending CPU: `sample` on macOS, per-thread CPU
/// from `ps` on Linux. The flag is false, with an explanatory text, when the look could not be
/// taken (for example `sample` needs root for daemons owned by root).
pub(super) fn collect_sample_summary(runner: &dyn Runner, kind: Kind, cancel: &CancelToken, pid: i64) -> (String, bool) {
    if kind == Kind::Darwin {
        let run = |name: &str, args: &[String]| -> (Vec<u8>, Option<String>) {
            let cmd = Cmd::new(name, args.iter().cloned()).timeout(SAMPLE_TIMEOUT).cancel(cancel.clone());
            match proc::output(runner, &cmd) {
                Ok(out) => (out, None),
                Err(e) => (Vec::new(), Some(e.to_string())),
            }
        };
        let (report, _, err) = run_sample_report(&OsReportFiles::default(), &run, &[pid.to_string(), "1".to_string()]);
        if err.is_none() {
            let text = summarize_darwin_sample(&String::from_utf8_lossy(&report));
            if !text.is_empty() {
                return (text, true);
            }
        }
        return (format!("sample unavailable (needs root: run `sudo sample {pid} 10`)"), false);
    }
    let cmd = Cmd::new("ps", ["-L", "-o", "tid=,pcpu=,comm=", "-p", &pid.to_string()]).timeout(SAMPLE_TIMEOUT).cancel(cancel.clone());
    if let Ok(out) = proc::output(runner, &cmd) {
        let text = summarize_linux_threads(&String::from_utf8_lossy(&out));
        if !text.is_empty() {
            return (text, true);
        }
    }
    ("thread summary unavailable".to_string(), false)
}

pub(super) fn summarize_darwin_sample(out: &str) -> String {
    let mut picked: Vec<String> = Vec::new();
    let mut inside = false;
    for l in out.split('\n') {
        if l.starts_with("Sort by top of stack") {
            inside = true;
        } else if !inside {
        } else if l.trim().is_empty() {
            if !picked.is_empty() {
                return truncate_runes(&format!("sample top of stack: {}", picked.join(" | ")), 240);
            }
        } else {
            picked.push(l.split_whitespace().collect::<Vec<_>>().join(" "));
            if picked.len() == 3 {
                return truncate_runes(&format!("sample top of stack: {}", picked.join(" | ")), 240);
            }
        }
    }
    if picked.is_empty() { String::new() } else { truncate_runes(&format!("sample top of stack: {}", picked.join(" | ")), 240) }
}

pub(super) fn summarize_linux_threads(out: &str) -> String {
    struct Thread<'a> {
        tid: &'a str,
        name: String,
        cpu: f64,
    }
    let mut threads: Vec<Thread<'_>> = Vec::new();
    for l in out.split('\n') {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 3 {
            continue;
        }
        if let Ok(cpu) = f[1].parse::<f64>() {
            threads.push(Thread { tid: f[0], name: f[2..].join(" "), cpu });
        }
    }
    threads.sort_by(|a, b| b.cpu.partial_cmp(&a.cpu).unwrap_or(std::cmp::Ordering::Equal));
    let parts: Vec<String> = threads.iter().take(3).map(|t| format!("tid {} {} {:.0}%", t.tid, t.name, t.cpu)).collect();
    if parts.is_empty() { String::new() } else { format!("busiest threads: {}", parts.join(" | ")) }
}

fn sustained_key(f: &SustainedFinding) -> String {
    format!("{SUSTAINED_KEY_PREFIX}{}:{}", gopath::base(&f.name), f.pid)
}

impl Service {
    /// Enables the probe when the service has a host to read processes from (Go's `initSustained`).
    pub(super) fn init_sustained(&mut self, host: Option<&Host>) {
        let Some(host) = host else { return };
        if self.cfg.sustained.window.0 <= 0 {
            self.cfg.sustained = SustainedConfig::default();
        }
        if let Err(e) = self.cfg.validate_watch_interval(self.base_interval) {
            self.logger.warn("watch config", &[("error", Value::from(e))]);
        }
        let mut cfg = self.cfg.sustained.clone();
        // Self-guard backoff can stretch the tick to 4x the base interval, so the suspend gap is
        // sized for that worst case; coverage uses the base interval.
        cfg.interval = GoDuration::from_std(self.base_interval);
        cfg.max_gap = GoDuration(cfg.interval.0.saturating_mul(12));
        *lock(&self.sustained) = Some(SustainedState::new(cfg, host));
    }

    /// Observes one process snapshot and renders conditions; `None` when the probe failed. The
    /// sample summary is collected once per alert (failures are retried after a long backoff) and
    /// reused for the life of the alert.
    fn sustained_conditions(&self, st: &mut SustainedState, cancel: &CancelToken, at: Timestamp) -> Option<Vec<Condition>> {
        let procs = match st.list(cancel, at) {
            Ok(p) => p,
            Err(e) => {
                st.failures += 1;
                self.log_probe_failure(st.failures, e);
                return None;
            }
        };
        if st.failures >= PROBE_FAIL_LIMIT {
            self.logger.info("sustained cpu probe recovered", &[("consecutive_failures", Value::from(st.failures))]);
        }
        st.failures = 0;
        let table: BTreeMap<i64, ProcObs> = procs.iter().map(|p| (p.pid, p.clone())).collect();
        let obs = st.cpu_observations(procs, at);
        let findings = st.tracker.observe(at, &obs);
        let mut live = std::collections::BTreeSet::new();
        let mut conds = Vec::with_capacity(findings.len());
        let mut budget = 1;
        for f in &findings {
            let key = sustained_key(f);
            live.insert(key.clone());
            let summary = st.sample_for(cancel, &key, f.pid, at, &mut budget);
            let chain: Vec<ChainLink> = parent_chain(&table, f.pid, CHAIN_DEPTH);
            let detail = sustained_detail(f, at, &chain, st.os.as_str(), &summary);
            conds.push(Condition::new(key, "warn", format!("{} sustained high CPU", gopath::base(&f.name)), detail));
        }
        st.summaries.retain(|k, _| live.contains(k));
        Some(conds)
    }

    fn log_probe_failure(&self, failures: i64, err: String) {
        let err = Value::from(err);
        if failures == PROBE_FAIL_LIMIT {
            self.logger.warn(
                "sustained cpu probe unavailable; firing alerts are flagged and no longer refreshed",
                &[("error", err), ("consecutive_failures", Value::from(failures))],
            );
        } else if failures > PROBE_FAIL_LIMIT && failures % PROBE_FAIL_LIMIT == 0 {
            self.logger.warn("sustained cpu probe still unavailable", &[("error", err), ("consecutive_failures", Value::from(failures))]);
        } else {
            self.logger.debug("sustained cpu probe unavailable", &[("error", err)]);
        }
    }

    /// Registers restored sustained alerts with the tracker (Go's `seedSustained`).
    pub(super) fn seed_sustained(&self, at: Timestamp, alerts: &[Alert]) {
        let mut guard = lock(&self.sustained);
        let Some(st) = guard.as_mut() else { return };
        for a in alerts {
            if a.state != "firing" {
                continue;
            }
            let Some(rest) = a.key.strip_prefix(SUSTAINED_KEY_PREFIX) else { continue };
            let Some(i) = rest.rfind(':') else { continue };
            let Some(pid) = rest[i + 1..].parse::<i64>().ok().filter(|p| *p > 0) else { continue };
            let id = parse_restored_ident(&a.detail);
            // A legacy detail has no since-time, and a since-time after the firing is nonsense.
            let since = id.since.filter(|s| *s <= a.fired_at.instant).unwrap_or(a.fired_at.instant);
            st.tracker.seed(at, pid, &rest[..i], since, id.started);
        }
    }

    /// Runs one sustained-CPU probe cycle at `at` (Go's `TickSustained`).
    pub fn tick_sustained(&self, cancel: &CancelToken, at: Timestamp) {
        let (conds, failures) = {
            let mut guard = lock(&self.sustained);
            let Some(st) = guard.as_mut() else { return };
            let conds = self.sustained_conditions(st, cancel, at);
            (conds, st.failures)
        };
        let Some(conds) = conds else {
            // No evidence this tick: leave alerts and tracker untouched, but once the probe has
            // been down for a while say so on the alerts themselves.
            if failures >= PROBE_FAIL_LIMIT {
                self.flag_probe_unavailable(at);
            }
            return;
        };
        let at_go = spectra_base::gojson::GoTime::utc(at);
        let (events, refresh) = {
            let mut core = lock(&self.core);
            let stale = stale_keys(&core.engine.active());
            let mut events = core.engine.evaluate_sustained(&at_go, &conds);
            events.extend(cleared_note_events(&stale, &core.engine.active()));
            let refresh: Vec<Alert> = core.engine.active().into_iter().filter(|a| a.key.starts_with(SUSTAINED_KEY_PREFIX)).collect();
            for event in &events {
                self.fanout(&mut core, &Notification::Event(event.clone()), false);
            }
            (events, refresh)
        };
        self.persist_sustained(at, &events, &refresh);
        for event in events.iter().filter(|e| e.kind == "fired") {
            if let Err(e) = self.notifier.notify(cancel, &event.alert) {
                self.logger.warn("sustained desktop notification failed", &[("error", Value::from(e))]);
            }
        }
    }

    /// Keeps every firing sustained alert (resolving it as healthy, or holding it silently
    /// forever, are both wrong without evidence) but appends the stale note to its detail, tells
    /// subscribers, and persists the change. A write that fails is retried on later failed ticks.
    fn flag_probe_unavailable(&self, at: Timestamp) {
        let mut events = Vec::new();
        let mut noted = Vec::new();
        let mut fresh = Vec::new();
        {
            let mut core = lock(&self.core);
            for a in core.engine.active() {
                if !a.key.starts_with(SUSTAINED_KEY_PREFIX) {
                    continue;
                }
                let mut a = a;
                if !a.detail.ends_with(PROBE_UNAVAILABLE_NOTE) {
                    let detail = format!("{}{PROBE_UNAVAILABLE_NOTE}", a.detail);
                    if let Some(upd) = core.engine.set_detail(&a.key, &detail) {
                        a = upd;
                        fresh.push(a.key.clone());
                        events.push(Event::new("updated", a.clone()));
                        self.fanout(&mut core, &Notification::Event(Event::new("updated", a.clone())), false);
                    }
                }
                noted.push(a);
            }
        }
        if let Some(st) = lock(&self.sustained).as_mut() {
            for key in &fresh {
                st.persisted.remove(key); // force an immediate write
            }
        }
        self.persist_sustained(at, &events, &noted);
    }

    fn persist_sustained(&self, at: Timestamp, events: &[Event], active: &[Alert]) {
        let Some(store) = self.store.as_ref() else { return };
        let mut guard = lock(&self.sustained);
        let Some(st) = guard.as_mut() else { return };
        // Reports success; a failed write leaves the key out of `persisted` so the next tick
        // retries it.
        let write = |a: &Alert| match store.upsert_alert(&to_row(a)) {
            Ok(()) => true,
            Err(e) => {
                self.logger.error("sustained alert persistence failed", &[("error", Value::from(e.to_string()))]);
                false
            }
        };
        for event in events {
            if write(&event.alert) && event.kind != "resolved" {
                st.persisted.insert(event.alert.key.clone(), at);
            } else {
                st.persisted.remove(&event.alert.key);
            }
        }
        // The detail carries the running duration, so refresh the stored row periodically rather
        // than on every tick.
        for a in active {
            if st.persisted.get(&a.key).is_some_and(|last| diff(at, *last) < PERSIST_REFRESH) {
                continue;
            }
            if write(a) {
                st.persisted.insert(a.key.clone(), at);
            } else {
                st.persisted.remove(&a.key);
            }
        }
    }
}

fn stale_keys(active: &[Alert]) -> std::collections::BTreeSet<String> {
    active
        .iter()
        .filter(|a| a.key.starts_with(SUSTAINED_KEY_PREFIX) && a.detail.ends_with(PROBE_UNAVAILABLE_NOTE))
        .map(|a| a.key.clone())
        .collect()
}

/// An `updated` event for each alert that carried the stale note before the evaluation and no
/// longer does. Detail-only changes emit no engine event of their own, and the cleared detail
/// should reach subscribers and the store without waiting for the periodic refresh.
fn cleared_note_events(stale: &std::collections::BTreeSet<String>, active: &[Alert]) -> Vec<Event> {
    active
        .iter()
        .filter(|a| stale.contains(&a.key) && !a.detail.ends_with(PROBE_UNAVAILABLE_NOTE))
        .map(|a| Event::new("updated", a.clone()))
        .collect()
}

#[cfg(test)]
impl SustainedState {
    pub(super) fn new_for_test(host: &Host) -> SustainedState {
        SustainedState::new(SustainedConfig::default(), host)
    }
}

#[cfg(test)]
pub(super) fn read_linux_cpu_for_test(fs: &dyn Fs, pid: i64) -> Option<i64> {
    read_linux_cpu(fs, pid)
}
