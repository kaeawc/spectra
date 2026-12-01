//! Ported from `internal/nettop/{nettop,measure,review}_test.go`.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use spectra_base::clock::{FakeClock, Sleeper};
use spectra_base::hostos::Kind;
use spectra_base::proc::{CancelToken, FakeRunner, match_exact, match_prefix};

use super::*;

const MS: i64 = 1_000_000;
const S: i64 = 1_000 * MS;

/// Advances the shared fake clock on every sleep, optionally calling a hook first.
struct AdvanceSleeper {
    clock: Arc<FakeClock>,
    hook: Option<Box<dyn Fn(Duration) -> Duration + Send + Sync>>,
}

impl Sleeper for AdvanceSleeper {
    fn sleep(&self, d: Duration) {
        let d = self.hook.as_ref().map_or(d, |h| h(d));
        self.clock.advance(d);
    }
}

fn clock() -> Arc<FakeClock> {
    Arc::new(FakeClock::new(jiff::Timestamp::from_second(1_700_000_000).expect("ts")))
}

fn ns(d: i64) -> Duration {
    Duration::from_nanos(u64::try_from(d).expect("non-negative"))
}

/// One scripted poll: its counters (or error) and how long it takes on the fake clock.
#[derive(Clone)]
struct Step {
    cs: Vec<Counter>,
    err: Option<SampleError>,
    cost: i64,
}

fn at(cs: Vec<Counter>) -> Step {
    Step { cs, err: None, cost: 0 }
}

fn fail(msg: &str) -> Step {
    Step { cs: Vec::new(), err: Some(SampleError::new(msg)), cost: 0 }
}

fn c(pid: i64, r#in: i64, out: i64) -> Counter {
    Counter { pid, command: format!("p{pid}"), r#in, out, ..Counter::default() }
}

/// Runs `steps` as a polled source; `tweak` edits the config. Returns the result and how many
/// polls ran.
fn run_poll(steps: Vec<Step>, interval: i64, duration: i64, tweak: impl FnOnce(&mut Config<'_>)) -> (Result<Trace, Error>, usize) {
    let clk = clock();
    let calls = Rc::new(Cell::new(0usize));
    let sleeper = AdvanceSleeper { clock: Arc::clone(&clk), hook: None };
    let never = || false;
    let (c2, k2) = (Rc::clone(&calls), Arc::clone(&clk));
    let sample: Sampler<'_> = Box::new(move || {
        let st = steps[c2.get().min(steps.len() - 1)].clone();
        c2.set(c2.get() + 1);
        k2.advance(ns(st.cost));
        st.err.map_or(Ok(st.cs), Err)
    });
    let mut cfg = Config {
        collect: Collect::Sample(sample),
        tool: "nettop".into(),
        clock: clk.as_ref(),
        sleeper: &sleeper,
        cancelled: &never,
        interval,
        duration,
        emit: None,
        emit_include: None,
    };
    tweak(&mut cfg);
    (run(cfg), calls.get())
}

fn trace(steps: Vec<Step>, interval: i64, duration: i64) -> Trace {
    run_poll(steps, interval, duration, |_| {}).0.expect("trace")
}

fn find(rep: &Report, pid: i64) -> Option<&Process> {
    rep.processes.iter().find(|p| p.pid == pid)
}

#[test]
fn steady_sender() {
    let rep = summarize(
        &trace(vec![at(vec![c(10, 0, 0)]), at(vec![c(10, 100, 1000)]), at(vec![c(10, 200, 2000)]), at(vec![c(10, 300, 3000)])], S, 3 * S),
        None,
        0,
    );
    assert_eq!((rep.samples, rep.duration_ms, rep.interval_ms), (4, 3000, 1000));
    let p = find(&rep, 10).expect("p");
    assert_eq!(
        (p.bytes_out, p.bytes_in, p.avg_out_rate, p.peak_out_rate, p.avg_in_rate, p.peak_in_rate),
        (3000, 300, 1000.0, 1000.0, 100.0, 100.0)
    );
    assert_eq!((rep.totals.peak_total_rate, rep.totals.bytes_out, rep.totals.active_processes), (1100.0, 3000, 1));
    assert!(!p.started && !p.stopped && rep.started.is_empty() && rep.stopped.is_empty());
}

#[test]
fn starts_mid_window() {
    let steps = vec![
        at(vec![c(10, 0, 0)]),
        at(vec![c(10, 0, 10)]),
        at(vec![c(10, 0, 20), c(20, 500, 500)]),
        at(vec![c(10, 0, 30), c(20, 600, 600)]),
    ];
    let rep = summarize(&trace(steps, S, 3 * S), None, 0);
    let p = find(&rep, 20).expect("p");
    assert_eq!((p.bytes_in, p.bytes_out, p.peak_in_rate, p.started, p.stopped), (600, 600, 500.0, true, false));
    assert_eq!(rep.started, [Ref { pid: 20, command: "p20".into() }]);
}

fn sock(pid: i64, name: &str, r#in: i64) -> Counter {
    Counter { pid, command: format!("p{pid}"), socket: name.into(), r#in, ..Counter::default() }
}

#[test]
fn started_stopped_follow_activity() {
    let steps = vec![
        at(vec![sock(1, "a", 100), sock(3, "c", 0)]),
        at(vec![sock(1, "a", 100), sock(3, "c", 10)]),
        at(vec![sock(1, "a", 900), sock(3, "c", 20), sock(2, "syn", 0)]),
        at(vec![sock(1, "a", 900), sock(3, "c", 30), sock(2, "syn", 0)]),
    ];
    let rep = summarize(&trace(steps, S, 3 * S), None, 0);
    let p = find(&rep, 1).expect("p1");
    assert_eq!((p.bytes_in, p.started, p.stopped), (800, true, true));
    assert!(find(&rep, 2).is_none());
    assert_eq!((rep.started.len(), rep.started[0].pid, rep.stopped.len()), (1, 1, 1));
    let p3 = find(&rep, 3).expect("p3");
    assert!(!p3.started && !p3.stopped);
}

#[test]
fn linux_first_seen_socket_counts_fully() {
    let s = |name: &str, r#in: i64, out: i64| Counter {
        pid: 7,
        command: "git".into(),
        socket: name.into(),
        remote: name.into(),
        r#in,
        out,
        start: 0,
    };
    let steps = vec![
        at(vec![s("old", 10_000, 1_000)]),
        at(vec![s("old", 10_500, 1_100), s("new", 4_000, 40)]),
        at(vec![s("old", 10_700, 1_100), s("new", 4_500, 50)]),
    ];
    let rep = summarize(&trace(steps, S, 2 * S), None, 0);
    let p = find(&rep, 7).expect("p");
    assert_eq!((p.bytes_in, p.bytes_out, p.started), (700 + 4_500, 100 + 50, false));
}

#[test]
fn shared_socket_reattributed_is_not_double_counted() {
    let s = |pid, r#in| Counter { pid, socket: "s".into(), r#in, ..Counter::default() };
    let rep = summarize(&trace(vec![at(vec![s(5, 1000)]), at(vec![s(5, 1200)]), at(vec![s(9, 1500)])], S, 2 * S), None, 0);
    assert_eq!(rep.totals.bytes_in, 500);
    assert_eq!(find(&rep, 9).expect("p9").bytes_in, 300);
}

#[test]
fn stops_mid_window() {
    let rep = summarize(
        &trace(vec![at(vec![c(10, 0, 0), c(30, 0, 0)]), at(vec![c(10, 0, 5), c(30, 400, 0)]), at(vec![c(10, 0, 9)])], S, 2 * S),
        None,
        0,
    );
    let p = find(&rep, 30).expect("p");
    assert_eq!((p.bytes_in, p.stopped, p.avg_in_rate, p.peak_in_rate), (400, true, 200.0, 400.0));
    assert_eq!(rep.stopped, [Ref { pid: 30, command: "p30".into() }]);
}

#[test]
fn counter_reset_and_negative_counters() {
    let rep = summarize(
        &trace(vec![at(vec![c(10, 1000, 0)]), at(vec![c(10, 2000, 0)]), at(vec![c(10, 100, 0)]), at(vec![c(10, 300, 0)])], S, 3 * S),
        None,
        0,
    );
    assert_eq!(find(&rep, 10).expect("p").bytes_in, 1300);
    let rep = summarize(&trace(vec![at(vec![c(10, -5, 0)]), at(vec![c(10, 50, 0)])], S, S), None, 0);
    assert_eq!(find(&rep, 10).expect("p").bytes_in, 50);
    // A reused key whose in fell but whose out grew counts both in full.
    let rep = summarize(&trace(vec![at(vec![c(10, 10000, 1000)]), at(vec![c(10, 100, 2000)])], S, S), None, 0);
    let p = find(&rep, 10).expect("p");
    assert_eq!((p.bytes_in, p.bytes_out), (100, 2000));
}

#[test]
fn zero_elapsed() {
    let clk = clock();
    let frozen = AdvanceSleeper { clock: Arc::clone(&clk), hook: Some(Box::new(|_| Duration::ZERO)) };
    let steps = [vec![c(10, 0, 0)], vec![c(10, 100, 100)], vec![c(10, 200, 200)]];
    let calls = Cell::new(0);
    let never = || false;
    let cfg = Config {
        collect: Collect::Sample(Box::new(|| {
            let i = calls.get();
            calls.set(i + 1);
            Ok(steps[i.min(2)].clone())
        })),
        tool: "nettop".into(),
        clock: clk.as_ref(),
        sleeper: &frozen,
        cancelled: &never,
        interval: S,
        duration: 2 * S,
        emit: None,
        emit_include: None,
    };
    let rep = summarize(&run(cfg).expect("trace"), None, 0);
    assert_eq!((rep.duration_ms, rep.samples), (0, 3));
    let p = find(&rep, 10).expect("p");
    assert_eq!((p.bytes_in, p.avg_in_rate, p.peak_in_rate, rep.totals.peak_total_rate), (200, 0.0, 0.0, 0.0));
}

#[test]
fn uneven_spacing_uses_actual_elapsed() {
    let ticks = Rc::new(RefCell::new(Vec::new()));
    let t2 = Rc::clone(&ticks);
    let steps = vec![at(vec![c(10, 0, 0)]), Step { cs: vec![c(10, 3500, 0)], err: None, cost: 2500 * MS }, at(vec![c(10, 4000, 0)])];
    let (tr, _) = run_poll(steps, S, 4 * S, move |cfg| cfg.emit = Some(Box::new(move |t: &Tick| t2.borrow_mut().push(t.clone()))));
    let rep = summarize(&tr.expect("trace"), None, 0);
    assert_eq!((rep.samples, rep.samples_skipped, rep.duration_ms), (3, 2, 4000));
    let p = find(&rep, 10).expect("p");
    assert_eq!((p.peak_in_rate, p.avg_in_rate), (1000.0, 1000.0));
    let ticks = ticks.borrow();
    assert_eq!(ticks.len(), 2);
    assert_eq!((ticks[0].span_ms, ticks[1].span_ms, ticks[0].in_rate, ticks[1].elapsed_ms), (3500, 500, 1000.0, 4000));
}

#[test]
fn ranking_and_top() {
    let steps =
        vec![at(vec![c(1, 0, 0), c(2, 0, 0), c(3, 0, 0), c(4, 0, 0)]), at(vec![c(1, 10, 0), c(2, 500, 500), c(3, 300, 0), c(4, 0, 0)])];
    let rep = summarize(&trace(steps, S, S), None, 2);
    assert_eq!(rep.processes.iter().map(|p| p.pid).collect::<Vec<_>>(), [2, 3]);
    assert_eq!((rep.totals.active_processes, rep.totals.bytes_in), (3, 810));
}

#[test]
fn include_filter() {
    let ticks = Rc::new(RefCell::new(Vec::new()));
    let t2 = Rc::clone(&ticks);
    let (tr, _) = run_poll(vec![at(vec![c(1, 0, 0), c(2, 0, 0)]), at(vec![c(1, 10, 0), c(2, 500, 0)])], S, S, move |cfg| {
        cfg.emit = Some(Box::new(move |t: &Tick| t2.borrow_mut().push(t.clone())));
        cfg.emit_include = Some(Box::new(|pid| pid == 1));
    });
    let only1 = |pid: i64| pid == 1;
    let rep = summarize(&tr.expect("trace"), Some(&only1), 0);
    assert_eq!((rep.processes.len(), rep.processes[0].pid, rep.totals.bytes_in), (1, 1, 10));
    let ticks = ticks.borrow();
    assert_eq!((ticks.len(), ticks[0].in_rate, ticks[0].active), (1, 10.0, 1));
}

#[test]
fn socket_keys_not_diffed_across_sockets_and_start_time_separates_pids() {
    let s = |name: &str, r#in| Counter { pid: 5, command: "curl".into(), socket: name.into(), r#in, ..Counter::default() };
    let rep = summarize(
        &trace(vec![at(vec![s("a", 100)]), at(vec![s("a", 150)]), at(vec![s("b", 9000)]), at(vec![s("b", 9100)])], S, 3 * S),
        None,
        0,
    );
    assert_eq!(find(&rep, 5).expect("p").bytes_in, 9150);
    let st = |start, r#in| Counter { pid: 7, start, r#in, ..Counter::default() };
    let rep = summarize(&trace(vec![at(vec![st(100, 500)]), at(vec![st(200, 900)])], S, S), None, 0);
    assert_eq!(rep.totals.bytes_in, 900);
}

#[test]
fn cancel_ends_early() {
    let cancelled = Arc::new(AtomicBool::new(false));
    let clk = clock();
    let sleeps = Arc::new(AtomicUsize::new(0));
    let (cc, ss) = (Arc::clone(&cancelled), Arc::clone(&sleeps));
    let sleeper = AdvanceSleeper {
        clock: Arc::clone(&clk),
        hook: Some(Box::new(move |d| {
            if ss.fetch_add(1, Ordering::SeqCst) + 1 == 3 {
                cc.store(true, Ordering::SeqCst);
                return d / 2;
            }
            d
        })),
    };
    let steps = [vec![c(10, 0, 0)], vec![c(10, 100, 0)], vec![c(10, 200, 0)]];
    let calls = Cell::new(0);
    let is_cancelled = move || cancelled.load(Ordering::SeqCst);
    let cfg = Config {
        collect: Collect::Sample(Box::new(|| {
            let i = calls.get();
            calls.set(i + 1);
            Ok(steps[i.min(2)].clone())
        })),
        tool: "nettop".into(),
        clock: clk.as_ref(),
        sleeper: &sleeper,
        cancelled: &is_cancelled,
        interval: S,
        duration: 10 * S,
        emit: None,
        emit_include: None,
    };
    let rep = summarize(&run(cfg).expect("trace"), None, 0);
    assert_eq!((rep.samples, rep.duration_ms), (3, 2000));
}

#[test]
fn tool_missing_fails_fast() {
    let missing = SampleError {
        missing: true,
        message: "sampling tool not found: nettop: exec: \"nettop\": executable file not found in $PATH".into(),
    };
    let (res, calls) = run_poll(vec![Step { cs: vec![], err: Some(missing), cost: 0 }], S, 10 * S, |_| {});
    let e = res.expect_err("missing");
    assert!(matches!(e, Error::ToolMissing(_)));
    assert_eq!(e.to_string(), "nettop: sampling tool not found: nettop: exec: \"nettop\": executable file not found in $PATH");
    assert_eq!(calls, 1);
}

#[test]
fn idle_host_is_not_an_error() {
    let rep = summarize(&trace(vec![at(vec![])], S, 3 * S), None, 0);
    assert_eq!((rep.samples, rep.samples_failed, rep.processes.len(), rep.duration_ms), (4, 0, 0, 3000));
}

#[test]
fn every_sample_failed() {
    let e = run_poll(vec![fail("boom")], S, 2 * S, |_| {}).0.expect_err("no data");
    assert_eq!(e, Error::NoData("no usable sample from nettop in 3 attempts: boom".into()));
}

#[test]
fn failed_sample_is_skipped() {
    let rep = summarize(&trace(vec![at(vec![c(10, 0, 0)]), fail("flaky"), at(vec![c(10, 200, 0)])], S, 2 * S), None, 0);
    assert_eq!((rep.samples_failed, rep.samples), (1, 2));
    let p = find(&rep, 10).expect("p");
    assert_eq!((p.bytes_in, p.peak_in_rate), (200, 100.0));
}

#[test]
fn bad_config() {
    assert_eq!(run_poll(vec![at(vec![c(1, 0, 0)])], 0, S, |_| {}).0.expect_err("bad"), Error::BadConfig);
}

#[test]
fn remotes_ranked_by_window_bytes() {
    let r = |remote: &str, r#in| Counter { pid: 3, socket: remote.into(), remote: remote.into(), r#in, ..Counter::default() };
    let steps = vec![
        at(vec![r("idle:443", 10_000_000), r("bulk:443", 0), r("small:443", 0)]),
        at(vec![r("idle:443", 10_000_000), r("bulk:443", 8_000_000), r("small:443", 100)]),
        at(vec![r("idle:443", 10_000_000), r("small:443", 300), r("late:443", 50)]),
    ];
    let rep = summarize(&trace(steps, S, 2 * S), None, 0);
    assert_eq!(find(&rep, 3).expect("p").remotes, ["bulk:443", "small:443", "late:443"]);
}

#[test]
fn baseline_only_is_no_data() {
    let e = run_poll(vec![at(vec![c(10, 0, 0)]), fail("boom")], S, 3 * S, |_| {}).0.expect_err("no data");
    assert_eq!(
        e.to_string(),
        "no usable sample from nettop: only the baseline sample succeeded and 3 attempts failed, so no interval was measured: boom"
    );
    // Cancelled right after the baseline: interrupted, not a failure.
    let flag = Arc::new(AtomicBool::new(false));
    let f2 = Arc::clone(&flag);
    let clk = clock();
    let sleeper = AdvanceSleeper {
        clock: Arc::clone(&clk),
        hook: Some(Box::new(move |_| {
            f2.store(true, Ordering::SeqCst);
            Duration::ZERO
        })),
    };
    let is_cancelled = move || flag.load(Ordering::SeqCst);
    let cfg = Config {
        collect: Collect::Sample(Box::new(|| Ok(vec![c(10, 0, 0)]))),
        tool: "nettop".into(),
        clock: clk.as_ref(),
        sleeper: &sleeper,
        cancelled: &is_cancelled,
        interval: S,
        duration: 3 * S,
        emit: None,
        emit_include: None,
    };
    assert!(matches!(run(cfg), Err(Error::Interrupted(_))));
}

#[test]
fn tiny_interval_skips_overdue_deadlines_arithmetically() {
    let steps = vec![Step { cs: vec![c(1, 0, 0)], err: None, cost: 40 * MS }, Step { cs: vec![c(1, 100, 0)], err: None, cost: 40 * MS }];
    let (tr, calls) = run_poll(steps, 1, 10 * S, |_| {});
    let rep = summarize(&tr.expect("trace"), None, 0);
    assert_eq!((calls, rep.duration_ms), (251, 10000));
    assert_eq!(rep.samples_skipped, 10 * S - (calls as i64 - 1));
}

#[test]
fn next_deadline_clamps_to_duration() {
    let clk = clock();
    let sleeper = AdvanceSleeper { clock: Arc::clone(&clk), hook: None };
    let never = || false;
    let mut cfg = Config {
        collect: Collect::Sample(Box::new(|| Ok(vec![]))),
        tool: "x".into(),
        clock: clk.as_ref(),
        sleeper: &sleeper,
        cancelled: &never,
        interval: S,
        duration: 2500 * MS,
        emit: None,
        emit_include: None,
    };
    let r = Run { began: clk.now(), cfg: &mut cfg, tr: Trace::default(), last: BTreeMap::new(), ok: 0, intervals: 0, last_err: None };
    let n = ceil_div(r.cfg.duration, r.cfg.interval);
    assert_eq!((n, r.deadline(3, n), r.deadline(2, n)), (3, 2500 * MS, 2 * S));
    for (now, want) in [(0, 1), (S, 1), (1500 * MS, 2), (2400 * MS, 3), (2500 * MS, 3), (2600 * MS, 4)] {
        assert_eq!(r.next_deadline(1, n, now), want, "now={now}");
    }
}

// --- measuring sources --------------------------------------------------------

/// One scripted measuring run: the bytes moved (or an error) and how far past its interval it
/// runs on the fake clock.
#[derive(Clone)]
struct Measured {
    cs: Vec<Counter>,
    err: Option<SampleError>,
    over: i64,
}

fn moved(cs: Vec<Counter>) -> Measured {
    Measured { cs, err: None, over: 0 }
}

fn mfail(msg: &str) -> Measured {
    Measured { cs: vec![], err: Some(SampleError::new(msg)), over: 0 }
}

fn run_measure(
    runs: Vec<Measured>,
    interval: i64,
    duration: i64,
    emit: Option<Rc<RefCell<Vec<Tick>>>>,
) -> (Result<Trace, Error>, Vec<i64>) {
    let clk = clock();
    let sleeper = AdvanceSleeper { clock: Arc::clone(&clk), hook: None };
    let asked = Rc::new(RefCell::new(Vec::new()));
    let (a2, k2) = (Rc::clone(&asked), Arc::clone(&clk));
    let never = || false;
    let cfg = Config {
        collect: Collect::Measure(Box::new(move |d| {
            let r = runs[a2.borrow().len().min(runs.len() - 1)].clone();
            a2.borrow_mut().push(d);
            if r.err.is_none() {
                k2.advance(ns(d + r.over));
            }
            r.err.map_or(Ok(r.cs), Err)
        })),
        tool: "nettop".into(),
        clock: clk.as_ref(),
        sleeper: &sleeper,
        cancelled: &never,
        interval,
        duration,
        emit: emit.map(|t| Box::new(move |tk: &Tick| t.borrow_mut().push(tk.clone())) as Box<dyn FnMut(&Tick)>),
        emit_include: None,
    };
    let res = run(cfg);
    let asked = asked.borrow().clone();
    (res, asked)
}

#[test]
fn measure_flows_closing_mid_window_still_count() {
    let ticks = Rc::new(RefCell::new(Vec::new()));
    let runs = vec![moved(vec![c(10, 500, 50), c(11, 70, 0)]), moved(vec![c(10, 800, 80)]), moved(vec![c(10, 300, 30), c(20, 4000, 10)])];
    let rep = summarize(&run_measure(runs, S, 3 * S, Some(Rc::clone(&ticks))).0.expect("trace"), None, 0);
    let p = find(&rep, 10).expect("p");
    assert_eq!((p.bytes_in, p.bytes_out, p.peak_in_rate, p.started, p.stopped), (1600, 160, 800.0, false, false));
    let q = find(&rep, 20).expect("q");
    assert_eq!((q.bytes_in, q.started), (4000, true));
    let ticks = ticks.borrow();
    assert_eq!((rep.samples, rep.duration_ms, ticks.len(), ticks[1].in_rate, ticks[2].active), (4, 3000, 3, 800.0, 2));
    assert_eq!(rep.stopped.iter().map(|r| r.pid).collect::<Vec<_>>(), [11]);
}

#[test]
fn measure_failed_last_run_is_not_absence() {
    let rep = summarize(
        &run_measure(vec![moved(vec![c(1, 100, 0), c(2, 50, 0)]), moved(vec![c(1, 100, 0), c(2, 50, 0)]), mfail("flaky")], S, 3 * S, None)
            .0
            .expect("t"),
        None,
        0,
    );
    assert_eq!((rep.samples_failed, rep.duration_ms, rep.stopped.len(), rep.started.len()), (1, 3000, 0, 0));
    let rep = summarize(
        &run_measure(vec![moved(vec![c(1, 100, 0), c(2, 50, 0)]), moved(vec![c(1, 100, 0)]), moved(vec![])], S, 3 * S, None).0.expect("t"),
        None,
        0,
    );
    assert_eq!(rep.stopped.iter().map(|r| r.pid).collect::<Vec<_>>(), [1, 2]);
    let rep = summarize(
        &run_measure(vec![mfail("flaky"), moved(vec![c(1, 100, 0)]), moved(vec![c(1, 100, 0)])], S, 3 * S, None).0.expect("t"),
        None,
        0,
    );
    assert_eq!((rep.started.len(), rep.totals.bytes_in), (0, 200));
}

#[test]
fn measure_clamps_last_interval_and_uses_actual_elapsed() {
    let (_, asked) = run_measure(vec![moved(vec![c(1, 10, 0)])], S, 2500 * MS, None);
    assert_eq!(asked, [S, S, 500 * MS]);
    let (tr, asked) =
        run_measure(vec![Measured { cs: vec![c(1, 1100, 0)], err: None, over: 100 * MS }, moved(vec![c(1, 1000, 0)])], S, 2 * S, None);
    let rep = summarize(&tr.expect("t"), None, 0);
    assert_eq!((asked.len(), rep.duration_ms, find(&rep, 1).expect("p").peak_in_rate), (2, 2100, 1000.0));
}

#[test]
fn measure_idle_failures_and_missing_tool() {
    let rep = summarize(&run_measure(vec![moved(vec![])], S, 2 * S, None).0.expect("t"), None, 0);
    assert_eq!((rep.samples, rep.processes.len(), rep.samples_failed), (3, 0, 0));
    let rep = summarize(
        &run_measure(vec![moved(vec![c(1, 100, 0)]), mfail("flaky"), moved(vec![c(1, 300, 0)])], S, 3 * S, None).0.expect("t"),
        None,
        0,
    );
    assert_eq!((rep.samples_failed, rep.samples, rep.duration_ms), (1, 4, 3000));
    let p = find(&rep, 1).expect("p");
    assert_eq!((p.bytes_in, p.peak_in_rate), (400, 300.0));
    let (res, asked) = run_measure(vec![mfail("boom")], S, 3 * S, None);
    assert_eq!((res.expect_err("none").to_string(), asked.len()), ("no usable sample from nettop in 3 attempts: boom".to_string(), 3));
    let missing = Measured { cs: vec![], err: Some(SampleError { missing: true, message: "sampling tool not found: x".into() }), over: 0 };
    let (res, asked) = run_measure(vec![missing], S, 10 * S, None);
    assert!(matches!(res, Err(Error::ToolMissing(_))));
    assert_eq!(asked.len(), 1);
}

#[test]
fn measure_cancel_drops_the_interrupted_interval() {
    let clk = clock();
    let sleeper = AdvanceSleeper { clock: Arc::clone(&clk), hook: None };
    let flag = Rc::new(Cell::new(false));
    let (f2, k2) = (Rc::clone(&flag), Arc::clone(&clk));
    let runs = Cell::new(0);
    let is_cancelled = move || flag.get();
    let cfg = Config {
        collect: Collect::Measure(Box::new(move |d| {
            runs.set(runs.get() + 1);
            if runs.get() == 3 {
                k2.advance(ns(d / 2));
                f2.set(true);
                return Err(SampleError::new("context canceled"));
            }
            k2.advance(ns(d));
            Ok(vec![c(1, 100, 0)])
        })),
        tool: "nettop".into(),
        clock: clk.as_ref(),
        sleeper: &sleeper,
        cancelled: &is_cancelled,
        interval: S,
        duration: 10 * S,
        emit: None,
        emit_include: None,
    };
    let rep = summarize(&run(cfg).expect("t"), None, 0);
    assert_eq!((rep.samples, rep.duration_ms, rep.totals.bytes_in, rep.samples_failed), (3, 2000, 200, 0));
    let early = || true;
    let cfg = Config {
        collect: Collect::Measure(Box::new(|_| Ok(vec![]))),
        tool: "nettop".into(),
        clock: clk.as_ref(),
        sleeper: &sleeper,
        cancelled: &early,
        interval: S,
        duration: S,
        emit: None,
        emit_include: None,
    };
    let e = run(cfg).expect_err("interrupted");
    assert!(matches!(e, Error::Interrupted(_)));
    assert!(e.to_string().contains("before the first interval"), "{e}");
}

// --- sources -------------------------------------------------------------------

const NETTOP_RUN: &str = ",bytes_in,bytes_out,\napsd.376,5694,23492,\nmDNSResponder.519,52868346,11865217,\nssh.8112,10190,4406,\ncurl.8183,2776036,519,\n,bytes_in,bytes_out,\napsd.376,0,0,\nmDNSResponder.519,3023,576,\nssh.8112,124,96,\ncurl.8183,233783,0,\n";

#[test]
fn source_for_darwin_measures_with_nettop() {
    let src = source_for(Kind::Darwin).expect("darwin");
    assert_eq!((src.basis, src.tool, src.measures, src.step), (BASIS_NETTOP, "nettop", true, S));
    let f = FakeRunner::new();
    f.on_stdout(match_prefix("nettop", &["-P", "-x", "-d", "-L", "2", "-s", "2"]), NETTOP_RUN);
    let cs = nettop_measure(&f, 2 * S, CancelToken::new()).expect("counters");
    assert_eq!(cs.len(), 4);
    assert_eq!((cs[3].pid, cs[3].command.as_str(), cs[3].r#in, cs[3].socket.as_str()), (8183, "curl", 233783, ""));
    let missing = FakeRunner::new();
    missing.on_error(match_prefix("nettop", &[]), "exec: \"nettop\": executable file not found in $PATH");
    assert!(nettop_measure(&missing, S, CancelToken::new()).expect_err("missing").missing);
}

const SS_SAMPLE: &str = "ESTAB 0 0 192.168.1.10:51000 140.82.112.3:443 users:((\"git-remote-http\",pid=4242,fd=5)) uid:1000 ino:58925 sk:3c cgroup:/user.slice <->\n\t cubic bytes_acked:1200 bytes_received:98000\nESTAB 0 0 127.0.0.1:5432 127.0.0.1:41000 users:((\"psql\",pid=50,fd=3)) uid:1000 ino:58926 sk:3d <->\n\t cubic bytes_acked:10 bytes_received:20\nESTAB 0 0 [::1]:8080 [::1]:40000 users:((\"node\",pid=60,fd=3)) uid:1000 ino:58927 sk:3e <->\n\t cubic bytes_acked:10 bytes_received:20\nESTAB 0 0 [2001:db8::5]:40112 [2606:4700::1]:443 users:((\"curl\",pid=70,fd=3))\n\t cubic bytes_acked:5 bytes_received:7\n";

#[test]
fn sampler_for_linux() {
    let src = source_for(Kind::Linux).expect("linux");
    assert_eq!((src.basis, src.tool, src.measures, src.step, src.min_interval), (BASIS_SS_TCP, "ss", false, 0, MIN_SS_INTERVAL));
    let f = FakeRunner::new();
    f.on_stdout(match_exact("ss", &["-tinpeH"]), SS_SAMPLE);
    let cs = ss_sample(&f, CancelToken::new()).expect("counters");
    assert_eq!(cs.len(), 2, "loopback sockets dropped");
    assert_eq!(
        (cs[0].pid, cs[0].r#in, cs[0].out, cs[0].remote.as_str(), cs[0].socket.as_str()),
        (4242, 98000, 1200, "140.82.112.3:443", "sk:3c")
    );
    assert_eq!(
        (cs[1].pid, cs[1].remote.as_str(), cs[1].socket.as_str()),
        (70, "[2606:4700::1]:443", "[2001:db8::5]:40112->[2606:4700::1]:443")
    );
    let missing = FakeRunner::new();
    missing.on_error(match_prefix("ss", &[]), "exec: \"ss\": executable file not found in $PATH");
    let e = ss_sample(&missing, CancelToken::new()).expect_err("missing");
    assert!(e.missing && e.message.contains("ss"), "{e:?}");
}

#[test]
fn ss_cookie_identifies_socket() {
    let line = |pid: i64, sk: &str, r#in: i64| {
        format!(
            "ESTAB 0 0 10.0.0.5:51000 140.82.112.3:443 users:((\"git\",pid={pid},fd=5)) uid:1000 ino:1 sk:{sk} <->\n\t cubic bytes_acked:0 bytes_received:{in}\n",
            r#in = r#in
        )
    };
    let outputs = [line(5, "a1", 1000), line(5, "a2", 1500), line(9, "a2", 1700)];
    let steps: Vec<Step> = outputs
        .iter()
        .map(|o| {
            let f = FakeRunner::new();
            f.on_stdout(match_exact("ss", &["-tinpeH"]), o.clone());
            at(ss_sample(&f, CancelToken::new()).expect("ss"))
        })
        .collect();
    let rep = summarize(&trace(steps, S, 2 * S), None, 0);
    assert_eq!(find(&rep, 5).expect("p5").bytes_in, 1500);
    assert_eq!((find(&rep, 9).expect("p9").bytes_in, rep.totals.bytes_in), (200, 1700));
}

#[test]
fn loopback_addresses() {
    for (addr, want) in [
        ("127.0.0.1:80", true),
        ("[::1]:443", true),
        ("[::ffff:127.0.0.1]:22", true),
        ("10.0.0.1:443", false),
        ("[fe80::1]%eth0:22", false),
        ("*:*", false),
    ] {
        assert_eq!(is_loopback(addr), want, "{addr}");
    }
}

#[test]
fn limitations_and_remotes_basis() {
    let ss = limitations(BASIS_SS_TCP).join(" ");
    assert!(ss.contains("TCP only") && ss.contains("root") && ss.contains("first seen after the baseline sample counts its whole counter"));
    let nt = limitations(BASIS_NETTOP).join(" ");
    assert!(nt.contains("whole seconds") && nt.contains("between runs"));
    assert_eq!((remotes_basis_for(BASIS_NETTOP), remotes_basis_for(BASIS_SS_TCP)), (REMOTES_END_SNAPSHOT, REMOTES_WINDOW_BYTES));
}

#[test]
fn source_round() {
    let sec = Source { basis: "", tool: "", measures: true, step: S, min_interval: 0 };
    for (d, want) in [(500 * MS, S), (S, S), (1500 * MS, 2 * S), (0, 0)] {
        assert_eq!(sec.round(d), want, "{d}");
    }
    assert_eq!(Source { step: 0, ..sec }.round(1500 * MS), 1500 * MS);
}

#[test]
fn with_cancel_cancels_the_token_and_returns() {
    assert!(with_cancel(&|| true, |t| {
        while !t.is_cancelled() {
            std::thread::yield_now();
        }
        true
    }));
    assert!(!with_cancel(&|| false, |t| t.is_cancelled()));
}
