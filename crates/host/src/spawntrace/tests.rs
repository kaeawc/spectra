//! Ports of Go's `spawntrace_test.go` and `report_test.go`.

use std::cell::{Cell, RefCell};
use std::sync::Arc;
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use spectra_base::clock::{Clock, FakeClock, FakeSleeper, Sleeper};
use spectra_base::gojson::GoDuration;

use super::summary::TOP_KEPT;
use super::*;

fn t0() -> GoTime {
    GoTime::utc("2026-01-01T12:00:00Z".parse::<Timestamp>().expect("ts"))
}

fn at(ms: i64) -> GoTime {
    GoTime::utc(t0().instant + SignedDuration::from_millis(ms))
}

fn p(pid: i64, ppid: i64, cmd: &str, start: GoTime) -> Info {
    Info { pid, ppid, command: cmd.into(), start_time: start, ..Info::default() }
}

fn base() -> Vec<Info> {
    vec![p(1, 0, "launchd", at(-3_600_000)), p(100, 1, "zsh", at(-60_000))]
}

fn with(mut procs: Vec<Info>, extra: Vec<Info>) -> Vec<Info> {
    procs.extend(extra);
    procs
}

const MS: i64 = 1_000_000;

// Go: TestBaselineProducesNoEvents.
#[test]
fn baseline_produces_no_events() {
    let mut tr = Tracker::new(0);
    assert!(tr.observe(&base(), at(0)).is_empty(), "baseline events");
    assert!(tr.observe(&base(), at(1000)).is_empty(), "unchanged table events");
}

// Go: TestStartExitAndLifetime.
#[test]
fn start_exit_and_lifetime() {
    let mut tr = Tracker::new(0);
    tr.observe(&base(), at(0));
    let with_make = with(base(), vec![p(200, 100, "make", at(1000))]);
    let ev = tr.observe(&with_make, at(1500));
    assert!(ev.len() == 1 && ev[0].kind == KIND_START && ev[0].pid == 200 && ev[0].ppid == 100 && ev[0].command == "make", "{ev:?}");
    assert_eq!(ev[0].chain.join(">"), "zsh>launchd");
    let ev = tr.observe(&base(), at(3000));
    assert!(ev.len() == 1 && ev[0].kind == KIND_EXIT && ev[0].pid == 200, "{ev:?}");
    assert_eq!(ev[0].lifetime, 2000 * MS, "lifetime = 2s");
    assert_eq!(ev[0].chain.join(">"), "zsh>launchd", "exit chain should survive parent state");
}

// Go: TestExitLifetimeFromFirstSightingWithoutStartTime.
#[test]
fn exit_lifetime_from_first_sighting_without_start_time() {
    let mut tr = Tracker::new(0);
    tr.observe(&base(), at(0));
    tr.observe(&with(base(), vec![p(200, 100, "x", GoTime::zero())]), at(1000));
    let ev = tr.observe(&base(), at(4000));
    assert!(ev.len() == 1 && ev[0].lifetime == 3000 * MS, "{ev:?}");
}

// Go: TestPIDReuseIsNewProcess.
#[test]
fn pid_reuse_is_new_process() {
    let mut tr = Tracker::new(0);
    tr.observe(&with(base(), vec![p(200, 100, "old", at(-60_000))]), at(0));
    let ev = tr.observe(&with(base(), vec![p(200, 100, "new", at(1000))]), at(2000));
    assert!(
        ev.len() == 2 && ev[0].kind == KIND_EXIT && ev[0].command == "old" && ev[1].kind == KIND_START && ev[1].command == "new",
        "{ev:?}"
    );
}

// Go: TestScopedToRootAndLateDescendants.
#[test]
fn scoped_to_root_and_late_descendants() {
    let mut tr = Tracker::new(100);
    let mut procs = with(base(), vec![p(300, 1, "unrelated", at(-60_000))]);
    tr.observe(&procs, at(0));

    procs.extend([p(400, 1, "other", at(1000)), p(200, 100, "child", at(1000))]);
    let ev = tr.observe(&procs, at(2000));
    assert!(ev.len() == 1 && ev[0].pid == 200, "scoped events = {ev:?}");
    assert_eq!(ev[0].chain.join(">"), "zsh", "scoped chain stops at root");
    procs.push(p(500, 200, "grandchild", at(3000)));
    let ev = tr.observe(&procs, at(4000));
    assert!(ev.len() == 1 && ev[0].pid == 500 && ev[0].chain.join(">") == "child>zsh", "late descendant = {ev:?}");
}

// Go: TestEmptyCollectionSkipped.
#[test]
fn empty_collection_skipped() {
    let mut tr = Tracker::new(0);
    tr.observe(&base(), at(0));
    assert!(tr.observe(&[], at(1000)).is_empty(), "empty collection events");
    assert!(tr.observe(&base(), at(2000)).is_empty(), "after empty, events");
}

fn ev(kind: &'static str, pid: i64, ppid: i64, command: &str, chain: &[&str], lifetime: i64) -> Event {
    Event {
        kind,
        time: t0(),
        pid,
        ppid,
        command: command.into(),
        chain: chain.iter().map(|s| s.to_string()).collect(),
        lifetime,
        lifetime_err: 0,
    }
}

// Go: TestSummaryCountsLoopsAndShortest.
#[test]
fn summary_counts_loops_and_shortest() {
    let mut s = Summary::new();
    let chain = ["zsh", "launchd"];
    for i in 0..3 {
        s.add(&ev(KIND_START, 200 + i, 100, "flaky", &chain, 0));
        s.add(&ev(KIND_EXIT, 200 + i, 100, "flaky", &chain, (i + 1) * 100 * MS));
    }
    s.add(&ev(KIND_START, 300, 100, "once", &chain, 0));
    s.add(&ev(KIND_START, 301, 101, "flaky", &["other"], 0));
    let out = s.result();
    assert_eq!((out.starts, out.exits), (5, 3));
    assert_eq!((out.by_command[0].name.as_str(), out.by_command[0].count), ("flaky", 4), "{:?}", out.by_command);
    assert_eq!((out.by_parent[0].name.as_str(), out.by_parent[0].count), ("zsh[100]", 4), "{:?}", out.by_parent);
    assert!(
        out.loops.len() == 1 && out.loops[0].command == "flaky" && out.loops[0].parent == "zsh[100]" && out.loops[0].count == 3,
        "{:?}",
        out.loops
    );
    assert!(out.shortest.len() == 3 && out.shortest[0].lifetime == 100 * MS, "{:?}", out.shortest);
}

// Go: TestEventJSONShape.
#[test]
fn event_json_shape() {
    let e = ev(KIND_EXIT, 2, 1, "c", &["p"], 1500 * MS);
    let v: serde_json::Value = serde_json::to_value(&e).expect("json");
    for k in ["event", "time", "pid", "ppid", "command", "parent_chain", "lifetime_ms", "lifetime_max_error_ms"] {
        assert!(v.get(k).is_some(), "missing key {k:?} in {v}");
    }
    assert!(v["event"] == "exit" && v["lifetime_ms"] == 1500, "{v}");
    let start = serde_json::to_value(ev(KIND_START, 2, 1, "c", &[], 0)).expect("json");
    assert!(start.get("lifetime_ms").is_none() && start["parent_chain"] == serde_json::json!([]), "{start}");
}

// Go: TestLifetimeClampedToPreviousPoll.
#[test]
fn lifetime_clamped_to_previous_poll() {
    let mut tr = Tracker::new(0).with_interval(Duration::from_millis(250));
    tr.observe(&base(), at(600));
    // lstart is truncated to the second: the process really started at ~:00.9.
    let short = p(200, 100, "blip", at(0));
    tr.observe(&with(base(), vec![short]), at(1100));
    let ev = tr.observe(&base(), at(1350));
    assert!(ev.len() == 1 && ev[0].lifetime == 750 * MS, "{ev:?}, want 750ms lifetime clamped to the previous poll");
    // start window 600ms..1100ms plus exit window 1100ms..1350ms
    assert_eq!(ev[0].lifetime_err, 750 * MS);
}

// Go: TestZombieNameStripped.
#[test]
fn zombie_name_stripped() {
    let mut tr = Tracker::new(0);
    tr.observe(&base(), at(0));
    let procs = with(base(), vec![p(200, 100, "(sh)", at(1000)), p(201, 100, "sh", at(1000))]);
    let ev = tr.observe(&procs, at(2000));
    assert!(ev.len() == 2 && ev[0].command == "sh" && ev[1].command == "sh", "{ev:?}");
}

// Go: TestOrphanedDescendantKeepsScope.
#[test]
fn orphaned_descendant_keeps_scope() {
    let mut tr = Tracker::new(100);
    tr.observe(&base(), at(0));
    let mut daemon = p(300, 100, "daemon", at(1000));
    tr.observe(&with(base(), vec![daemon.clone()]), at(2000));
    // Root exits; the daemon is reparented to pid 1 and then forks.
    daemon.ppid = 1;
    let child = p(400, 300, "worker", at(3000));
    let procs = vec![base()[0].clone(), daemon, child];
    let ev = tr.observe(&procs, at(4000));
    assert!(ev.iter().any(|e| e.kind == KIND_START && e.pid == 400), "worker under orphaned daemon not reported: {ev:?}");
}

// Go: TestSummaryBoundedAndTotals.
#[test]
fn summary_bounded_and_totals() {
    let mut s = Summary::new();
    for i in 0..200 {
        let cmd = format!("c{}{}", char::from(b'a' + (i % 26) as u8), char::from(b'a' + (i / 26) as u8));
        s.add(&ev(KIND_START, i, i, &cmd, &["p"], 0));
        s.add(&ev(KIND_EXIT, i, 0, "x", &[], (200 - i) * MS));
    }
    let out = s.result();
    assert_eq!(out.shortest.len(), 5, "retained lifetimes");
    assert!(out.shortest[0].lifetime == MS && out.shortest[4].lifetime == 5 * MS, "{:?}", out.shortest);
    assert!(out.by_command.len() == TOP_KEPT && out.by_command_total == 200 && out.by_parent_total == 200);
}

/// Drives [`run`] with scripted tables; the clock moves `step` per collection, as Go's harness.
struct Harness {
    clock: Arc<FakeClock>,
    tables: Vec<Vec<Info>>,
    calls: Cell<usize>,
    step: Duration,
    interrupted: Cell<bool>,
}

impl Harness {
    fn new(tables: Vec<Vec<Info>>, step: Duration) -> Harness {
        Harness { clock: Arc::new(FakeClock::new(t0().instant)), tables, calls: Cell::new(0), step, interrupted: Cell::new(false) }
    }

    fn collect(&self) -> Vec<Info> {
        let i = self.calls.get();
        self.calls.set(i + 1);
        self.clock.advance(self.step);
        self.tables[i.min(self.tables.len() - 1)].clone()
    }

    fn run(
        &self,
        interval: Duration,
        duration: Duration,
        root: i64,
        sleeper: &dyn Sleeper,
        emit: &mut dyn FnMut(Event),
        mut notify: Option<&mut dyn FnMut(&str)>,
    ) -> Summary {
        let collect = || self.collect();
        let interrupted = || self.interrupted.get();
        let tz = jiff::tz::TimeZone::UTC;
        let fmt = |d: i64| format!("{}ms", d / MS);
        let mut cfg = Config {
            collect: &collect,
            clock: self.clock.as_ref() as &dyn Clock,
            sleeper,
            interrupted: &interrupted,
            tz: &tz,
            format_duration: &fmt,
            interval,
            duration,
            root,
            ignore_children_of: 0,
            emit: &mut *emit,
            notify: notify.as_mut().map(|n| &mut **n as &mut dyn FnMut(&str)),
            progress: None,
        };
        super::run(&mut cfg)
    }
}

/// A sleeper that moves the clock, as the deadline timer's wait does.
struct Advance(Arc<FakeClock>);

impl Sleeper for Advance {
    fn sleep(&self, d: Duration) {
        self.0.advance(d);
    }
}

// Go: TestRunDeadlineFiresBeforeFirstTick.
#[test]
fn run_deadline_fires_before_first_tick() {
    // Baseline has the child; the final collection at the deadline lacks it.
    let h = Harness::new(vec![with(base(), vec![p(200, 100, "x", at(0))]), base()], Duration::ZERO);
    let got = RefCell::new(Vec::new());
    let sleeper = Advance(Arc::clone(&h.clock));
    let sum = h.run(Duration::from_secs(30), Duration::from_secs(5), 0, &sleeper, &mut |e| got.borrow_mut().push(e), None);
    let got = got.into_inner();
    assert!(
        h.calls.get() == 2 && got.len() == 1 && got[0].kind == KIND_EXIT,
        "calls={} events={got:?}, want a final collection reporting the exit",
        h.calls.get()
    );
    assert_eq!(sum.polls, 2);
}

// Go: TestRunScopedRootMissingAndExiting.
#[test]
fn run_scoped_root_missing_and_exiting() {
    let h = Harness::new(vec![base()], Duration::ZERO);
    let sum = h.run(Duration::from_secs(1), Duration::from_secs(3600), 999, &FakeSleeper::new(), &mut |_| {}, None);
    assert!(sum.root_not_found && h.calls.get() == 1, "root_not_found={} calls={}, want immediate stop", sum.root_not_found, h.calls.get());

    let h = Harness::new(vec![base(), vec![base()[0].clone()], vec![base()[0].clone()]], Duration::from_secs(1));
    let notes = RefCell::new(Vec::new());
    let sum = h.run(
        Duration::from_secs(1),
        Duration::from_secs(3),
        100,
        &FakeSleeper::new(),
        &mut |_| {},
        Some(&mut |s: &str| notes.borrow_mut().push(s.to_string())),
    );
    assert!(sum.root_exited && notes.borrow().len() == 1, "root_exited={} notes={:?}, want one notice", sum.root_exited, notes.borrow());
    assert_eq!(notes.borrow()[0], "pid 100 exited; still tracing its tracked descendants");
}

// Go: TestRunStopsAtDurationAndEmits.
#[test]
fn run_stops_at_duration_and_emits() {
    let h = Harness::new(vec![base(), with(base(), vec![p(200, 100, "x", at(1000))]), base(), base()], Duration::from_secs(1));
    let got = RefCell::new(Vec::new());
    let sum = h.run(Duration::from_secs(1), Duration::from_secs(3), 0, &FakeSleeper::new(), &mut |e| got.borrow_mut().push(e), None);
    let got = got.into_inner();
    assert!(got.len() == 2 && got[0].kind == KIND_START && got[1].kind == KIND_EXIT, "{got:?}");
    assert_eq!(h.calls.get(), 3, "baseline at 1s, polls at 2s and 3s");
    assert_eq!((sum.starts, sum.exits), (1, 1));
}

// Go: TestRunStopsOnCancel.
#[test]
fn run_stops_on_cancel() {
    let h = Harness::new(vec![base()], Duration::ZERO);
    h.interrupted.set(true);
    let sum = h.run(Duration::from_secs(1), Duration::from_secs(3600), 0, &FakeSleeper::new(), &mut |_| {}, None);
    assert_eq!(h.calls.get(), 1, "baseline only");
    assert_eq!(sum.polls, 1);
}

// Go: TestRunSlowCollectorSkipsTicks.
#[test]
fn run_slow_collector_skips_ticks() {
    let h = Harness::new(vec![base()], Duration::from_millis(600));
    let sum = h.run(Duration::from_millis(250), Duration::from_secs(2), 0, &FakeSleeper::new(), &mut |_| {}, None);
    assert!(sum.skipped_ticks > 0, "expected skipped ticks, summary = {sum:?}");
    assert!(sum.effective_interval >= 600 * MS, "effective interval = {}", sum.effective_interval);
    assert!(sum.note.contains("shorter than"), "note = {:?}", sum.note);
}

// Go: TestLifetimeErrorCoversBothObservationWindows.
#[test]
fn lifetime_error_covers_both_observation_windows() {
    let mut tr = Tracker::new(0).with_interval(Duration::from_millis(250));
    tr.observe(&base(), at(100));
    tr.observe(&with(base(), vec![p(200, 100, "blip", at(0))]), at(350));
    let ev = tr.observe(&base(), at(600));
    assert!(ev.len() == 1 && ev[0].lifetime == 500 * MS && ev[0].lifetime_err == 500 * MS, "{ev:?}, want 500ms lifetime with 500ms error");
}

// Go: TestLifetimeErrorWidensOnSkippedPolls.
#[test]
fn lifetime_error_widens_on_skipped_polls() {
    let mut tr = Tracker::new(0).with_interval(Duration::from_millis(250));
    tr.observe(&base(), at(0));
    tr.observe(&with(base(), vec![p(200, 100, "x", at(1000))]), at(1200));
    let ev = tr.observe(&base(), at(4200));
    assert!(ev.len() == 1 && ev[0].lifetime_err >= 3000 * MS, "{ev:?}, want error to include the 3s exit window");
}

// Go: TestScopedRootPIDReuseNotTraced.
#[test]
fn scoped_root_pid_reuse_not_traced() {
    let mut tr = Tracker::new(300);
    let root = p(300, 100, "root", at(-60_000));
    tr.observe(&with(base(), vec![root, p(301, 300, "child", at(-60_000))]), at(0));
    tr.observe(&base(), at(1000)); // root and child gone
    let reused = with(base(), vec![p(300, 100, "stranger", at(2000)), p(302, 300, "grandkid", at(2000))]);
    let ev = tr.observe(&reused, at(3000));
    assert!(ev.is_empty(), "unrelated process entered the trace: {ev:?}");
}

// Go: TestRunSummaryDurationIsElapsedOnEarlyStop.
#[test]
fn run_summary_duration_is_elapsed_on_early_stop() {
    let h = Harness::new(vec![base()], Duration::from_secs(2));
    h.interrupted.set(true);
    let sum = h.run(Duration::from_secs(1), Duration::from_secs(3600), 0, &FakeSleeper::new(), &mut |_| {}, None);
    assert_eq!(sum.duration, 2000 * MS, "elapsed 2s");
}

// ---- report_test.go -------------------------------------------------------------------------

/// Go's `traceDeps`: a table that gains two processes, one second per collection.
fn trace_harness() -> Harness {
    let one = vec![p(1, 0, "launchd", at(-3_600_000))];
    let two = with(one.clone(), vec![p(20, 1, "a", at(0)), p(21, 1, "b", at(0))]);
    Harness::new(vec![one, two.clone(), two], Duration::from_secs(1))
}

fn run_trace(
    h: &Harness,
    opts: &Options,
    max_events: usize,
    progress: Option<&mut dyn FnMut(Duration, i64)>,
) -> Result<TraceReport, TraceError> {
    let collect = || h.collect();
    let interrupted = || false;
    let tz = jiff::tz::TimeZone::UTC;
    let fmt = |d: i64| format!("{}ms", d / MS);
    let sleeper = FakeSleeper::new();
    let deps = Deps {
        collect: &collect,
        clock: h.clock.as_ref() as &dyn Clock,
        sleeper: &sleeper,
        interrupted: &interrupted,
        tz: &tz,
        format_duration: &fmt,
        self_pid: 0,
    };
    trace(opts, &deps, max_events, progress)
}

fn opts(interval_s: i64, duration_s: i64, pid: i64) -> Options {
    Options { interval: GoDuration(interval_s * 1_000_000_000), duration: GoDuration(duration_s * 1_000_000_000), pid }
}

// Go: TestTraceCapsEventsButSummaryCountsAll.
#[test]
fn trace_caps_events_but_summary_counts_all() {
    let rep = run_trace(&trace_harness(), &opts(1, 3, 0), 1, None).expect("trace");
    assert!(
        rep.events.len() == 1 && rep.events_dropped == 1 && rep.summary.starts == 2,
        "{} {} {}",
        rep.events.len(),
        rep.events_dropped,
        rep.summary.starts
    );
    let err = run_trace(&trace_harness(), &opts(1, 3, 4242), 0, None).expect_err("root missing");
    assert_eq!(err, TraceError::RootNotFound(4242));
    assert_eq!(err.to_string(), "pid 4242: pid not found in the process table");
}

// Go: TestOptionsValidate.
#[test]
fn options_validate() {
    assert_eq!(validate(&Options::default()), Ok(()));
    assert_eq!(validate(&Options { interval: GoDuration(0), ..opts(1, 1, 0) }), Err(OptionsError::Invalid));
    assert_eq!(validate(&opts(1, 1, -1)), Err(OptionsError::Invalid));
    assert_eq!(validate(&opts(2, 1, 0)), Err(OptionsError::IntervalTooLong));
}

// Go: TestTraceReportsProgressAfterEachPoll.
#[test]
fn trace_reports_progress_after_each_poll() {
    let mut elapsed = Vec::new();
    let mut events = Vec::new();
    let mut progress = |e: Duration, n: i64| {
        elapsed.push(e);
        events.push(n);
    };
    let rep = run_trace(&trace_harness(), &opts(1, 3, 0), 0, Some(&mut progress)).expect("trace");
    assert_eq!(elapsed.len() as i64, rep.summary.polls, "progress ran once per poll");
    for i in 1..elapsed.len() {
        assert!(
            elapsed[i] >= elapsed[i - 1] && events[i] >= events[i - 1],
            "progress went backwards: elapsed {elapsed:?} events {events:?}"
        );
    }
    assert_eq!(events[events.len() - 1], rep.summary.starts + rep.summary.exits);
}

#[test]
fn summary_json_matches_go_shape() {
    let mut s = Summary::new();
    s.duration = 3_000 * MS;
    s.interval = 1_000 * MS;
    s.effective_interval = 1_000 * MS;
    s.note = POLLING_NOTE.into();
    let none = serde_json::to_value(s.result()).expect("json");
    assert!(none["shortest_lived"].is_null() && none["respawn_loops"] == serde_json::json!([]) && none["type"] == "summary", "{none}");
    let raw = String::from_utf8(spectra_base::gojson::to_vec(&s.result()).expect("marshal")).expect("utf8");
    assert!(raw.starts_with("{\"type\":\"summary\",\"starts\":0,\"exits\":0,\"polls\":0,\"skipped_ticks\":0,\"note\":"), "{raw}");
    assert!(raw.ends_with(",\"shortest_lived\":null}"), "{raw}");
    s.add(&ev(KIND_EXIT, 2, 1, "c", &[], 1500 * MS));
    let some = serde_json::to_value(s.result()).expect("json");
    assert_eq!(some["shortest_lived"][0]["lifetime_seconds"], 1.5);
}

#[test]
fn round_ms_rounds_half_away_from_zero() {
    for (d, want) in [(1_499_999, 1_000_000), (1_500_000, 2_000_000), (-1_500_000, -2_000_000), (-1_499_999, -1_000_000), (0, 0)] {
        assert_eq!(summary::round_ms(d), want, "{d}");
    }
}
