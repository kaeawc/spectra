//! Go's `internal/memtrace` tests (`memtrace_test.go` and `verdict_test.go`).

use std::cell::{Cell, RefCell};
use std::time::Duration;

use jiff::Timestamp;
use spectra_base::clock::FakeClock;
use spectra_base::gojson::{GoDuration, GoTime};

use super::verdict::{MAX_FIT, Point, downsample, points_of, snap, theil_sen, turning_points};
use super::*;

const SEC: i64 = 1_000_000_000;
const MIN: i64 = 60 * SEC;

fn t0() -> Timestamp {
    Timestamp::from_second(1_700_000_000).expect("t0")
}

fn at(offset_secs: i64) -> GoTime {
    GoTime::utc(t0() + jiff::SignedDuration::from_secs(offset_secs))
}

/// Go's `harness`: tables served in order (the last repeats), a fake clock that sleeps advance.
struct Harness {
    clk: FakeClock,
    tables: Vec<Vec<Info>>,
    calls: Cell<usize>,
    sleeps: RefCell<Vec<i64>>,
    cost: Duration,
}

impl Harness {
    fn new(tables: Vec<Vec<Info>>) -> Harness {
        Harness { clk: FakeClock::new(t0()), tables, calls: Cell::new(0), sleeps: RefCell::new(Vec::new()), cost: Duration::ZERO }
    }

    fn run(&self, pid: i64, tree: bool, interval: i64, duration: i64) -> Result<TraceResult, Error> {
        self.run_with(pid, tree, interval, duration, &|d| {
            self.sleeps.borrow_mut().push(d.0);
            self.clk.advance(Duration::from_nanos(u64::try_from(d.0).expect("positive")));
            Ok(())
        })
    }

    fn run_with(
        &self,
        pid: i64,
        tree: bool,
        interval: i64,
        duration: i64,
        sleep: &dyn Fn(GoDuration) -> Result<(), ()>,
    ) -> Result<TraceResult, Error> {
        let collect = || {
            let i = self.calls.get().min(self.tables.len() - 1);
            self.calls.set(self.calls.get() + 1);
            self.clk.advance(self.cost);
            self.tables[i].clone()
        };
        let cfg = Config {
            collect: &collect,
            sleep,
            cancelled: &|| false,
            clock: &self.clk,
            pid,
            tree,
            interval: GoDuration(interval),
            duration: GoDuration(duration),
        };
        run(&cfg, None)
    }
}

fn proc_info(pid: i64, ppid: i64, command: &str, rss: i64, start: GoTime) -> Info {
    Info {
        pid,
        ppid,
        command: command.into(),
        full_command_line: command.into(),
        rss_kib: rss,
        vsize_kib: 1,
        start_time: start,
        ..Info::default()
    }
}

fn target(rss: i64) -> Info {
    proc_info(100, 1, "app", rss, at(-3600))
}

fn series(rss: &[i64]) -> Vec<Vec<Info>> {
    rss.iter().map(|&r| vec![target(r)]).collect()
}

fn run_series(rss: &[i64]) -> TraceResult {
    Harness::new(series(rss)).run(100, false, MIN, (rss.len() as i64 - 1) * MIN).expect("run")
}

// Go: TestRunSummaryFacts.
#[test]
fn run_summary_facts() {
    let s = run_series(&[1000, 1100, 1200, 1300, 1400]).summary;
    assert!((s.growth_kib_per_min - 100.0).abs() < 1e-6 && s.net_change_kib == 400, "{s:?}");
    assert_eq!((s.min_kib, s.max_kib, s.samples), (1000, 1400, 5));
}

fn tree_table(a: i64, b: i64, c: i64) -> Vec<Info> {
    vec![
        proc_info(1, 0, "launchd", 0, GoTime::zero()),
        target(a),
        proc_info(101, 100, "child-a", b, at(0)),
        proc_info(102, 101, "grandchild", c, at(0)),
        proc_info(103, 1, "unrelated", 9999, at(0)),
    ]
}

// Go: TestTreeSumsAndGrowers.
#[test]
fn tree_sums_and_growers() {
    let res = Harness::new(vec![tree_table(100, 50, 10), tree_table(100, 80, 10), tree_table(100, 90, 40)])
        .run(100, true, MIN, 2 * MIN)
        .expect("run");
    assert_eq!((res.samples[0].subtree_rss_kib, res.samples[0].processes, res.samples[2].subtree_rss_kib), (160, 3, 230));
    let g: Vec<(i64, i64, i64)> = res.growers.iter().map(|g| (g.pid, g.grow_kib, g.last_kib)).collect();
    assert_eq!(g, [(101, 40, 90), (102, 30, 40)]);
    assert_eq!((res.summary.subtree_first_kib, res.summary.subtree_last_kib), (160, 230));
}

// Go: TestGrowersCappedAtFive.
#[test]
fn growers_capped_at_five() {
    let mk = |extra: i64| {
        let mut p = vec![target(10)];
        for i in 0..7 {
            p.push(proc_info(200 + i, 100, "c", 10 + extra * (i + 1), at(0)));
        }
        p
    };
    let res = Harness::new(vec![mk(0), mk(1)]).run(100, true, MIN, MIN).expect("run");
    assert_eq!(res.growers.len(), MAX_GROWERS);
    assert_eq!(res.growers[0].pid, 206);
}

// Go: TestTargetExitsMidTrace, TestGoneTargetExitReason.
#[test]
fn target_exits_mid_trace() {
    let mut tables = series(&[1000, 1100, 1200]);
    tables.push(vec![proc_info(1, 0, "launchd", 0, GoTime::zero())]);
    let res = Harness::new(tables).run(100, false, MIN, 10 * MIN).expect("run");
    assert!(res.summary.exited && res.samples.len() == 3 && res.duration_ms == 3 * 60000, "{res:?}");
    assert_eq!(res.summary.exit_reason, EXIT_GONE);
    assert_eq!(run_series(&[1, 2, 3]).summary.exit_reason, "");
}

// Go: TestPIDReuseIsExit.
#[test]
fn pid_reuse_is_exit() {
    let mut tables = series(&[1000, 1100]);
    tables.push(vec![proc_info(100, 1, "other", 5, at(30))]);
    let res = Harness::new(tables).run(100, false, MIN, 10 * MIN).expect("run");
    assert!(res.summary.exited && res.samples.len() == 2 && res.command == "app", "{res:?}");
}

fn zombie_target() -> Info {
    Info { vsize_kib: 0, ..proc_info(100, 1, "app <defunct>", 0, at(-3600)) }
}

// Go: TestZombieTargetIsExit.
#[test]
fn zombie_target_is_exit() {
    let mut tables = series(&[100000, 150000, 200000, 250000, 300000]);
    tables.push(vec![zombie_target()]);
    let s = Harness::new(tables).run(100, false, MIN, 10 * MIN).expect("run").summary;
    assert!(s.exited && s.exit_reason == EXIT_ZOMBIE && s.samples == 5 && s.last_kib == 300000 && s.verdict == VERDICT_GROWING, "{s:?}");
}

// Go: TestZeroRSSLiveProcessStillSampled.
#[test]
fn zero_rss_live_process_still_sampled() {
    let res = run_series(&[0, 0, 0, 0, 0]);
    assert!(!res.summary.exited && res.samples.len() == 5 && res.summary.verdict == VERDICT_UNREADABLE, "{res:?}");
}

fn zombie(pid: i64, ppid: i64, command: &str) -> Info {
    Info { vsize_kib: 0, ..proc_info(pid, ppid, command, 0, at(0)) }
}

// Go: TestDescendantThatBecomesZombieIsNotAGrower.
#[test]
fn descendant_that_becomes_zombie_is_not_a_grower() {
    let mut last = tree_table(100, 0, 10);
    last[2] = zombie(101, 100, "child-a <defunct>");
    let res = Harness::new(vec![tree_table(100, 50, 10), tree_table(100, 200, 10), last]).run(100, true, MIN, 2 * MIN).expect("run");
    assert!(res.growers.iter().all(|g| g.pid != 101), "{:?}", res.growers);
}

// Go: TestZombieDescendantExcludedFromTree.
#[test]
fn zombie_descendant_excluded_from_tree() {
    let mut table = tree_table(1000, 200, 50);
    table.push(zombie(104, 100, "dead <defunct>"));
    let res = Harness::new(vec![table]).run(100, true, MIN, MIN).expect("run");
    assert_eq!((res.samples[0].processes, res.samples[0].subtree_rss_kib), (3, 1250));
    assert!(res.growers.iter().all(|g| g.pid != 104));
}

// Go: TestEmptyCollectionIsNotExit.
#[test]
fn empty_collection_is_not_exit() {
    let res = Harness::new(vec![vec![target(10)], vec![], vec![target(20)]]).run(100, false, MIN, 2 * MIN).expect("run");
    assert!(!res.summary.exited && res.samples.len() == 2 && res.polls_failed == 1 && res.polls_skipped == 0, "{res:?}");
}

// Go: TestSlowCollectionSkipsDeadlines.
#[test]
fn slow_collection_skips_deadlines() {
    let mut h = Harness::new(series(&[1000]));
    h.cost = Duration::from_millis(2500);
    let res = h.run(100, false, SEC, 10 * SEC).expect("run");
    let elapsed: Vec<i64> = res.samples.iter().map(|s| s.elapsed_ms).collect();
    assert_eq!(elapsed, [2500, 5500, 8500, 11500]);
    assert_eq!((res.polls_skipped, res.polls_failed), (7, 0));
    assert!(h.sleeps.borrow().iter().all(|&d| d == 500_000_000), "{:?}", h.sleeps.borrow());
}

// Go: TestFixedDeadlinesWithFastCollection.
#[test]
fn fixed_deadlines_with_fast_collection() {
    let mut h = Harness::new(series(&[1000]));
    h.cost = Duration::from_millis(300);
    let res = h.run(100, false, SEC, 4 * SEC).expect("run");
    assert_eq!((res.samples.len(), res.samples[4].elapsed_ms, res.polls_skipped, h.sleeps.borrow()[0]), (5, 4300, 0, 700_000_000));
}

// Go: TestStartTimeJitter.
#[test]
fn start_time_jitter() {
    for (drift, exited) in [(1, false), (-1, false), (2, true)] {
        let mut moved = target(1000);
        moved.start_time = at(-3600 + drift);
        let res = Harness::new(vec![vec![target(1000)], vec![moved]]).run(100, false, MIN, 2 * MIN).expect("run");
        assert_eq!(res.summary.exited, exited, "drift {drift}");
    }
}

// Go: TestDescendantStartJitterIsSameProcess.
#[test]
fn descendant_start_jitter_is_same_process() {
    let kid = |rss: i64, drift: i64| vec![target(10), proc_info(101, 100, "kid", rss, at(drift))];
    let res = Harness::new(vec![kid(10, 0), kid(20, 1), kid(30, 0)]).run(100, true, MIN, 2 * MIN).expect("run");
    assert_eq!(res.growers.len(), 1);
    assert_eq!((res.growers[0].first_kib, res.growers[0].last_kib), (10, 30));
}

// Go: TestRunRejectsNonPositiveInterval, TestUnknownPID.
#[test]
fn rejects_bad_config_and_unknown_pid() {
    assert_eq!(Harness::new(series(&[1])).run(100, false, 0, MIN), Err(Error::BadConfig));
    let h = Harness::new(vec![vec![proc_info(1, 0, "launchd", 0, GoTime::zero())]]);
    assert_eq!(h.run(100, false, SEC, MIN), Err(Error::NotFound(100)));
    assert_eq!(Error::NotFound(100).to_string(), "pid 100: no such process");
}

// Go: TestMaxSamples.
#[test]
fn max_samples_counts_deadlines() {
    for (d, i, want) in [(4 * SEC, SEC, 5), (3 * SEC, SEC, 4), (4500 * 1_000_000, SEC, 6), (SEC, MIN, 2), (0, SEC, 1)] {
        assert_eq!(max_samples(GoDuration(d), GoDuration(i)), want, "{d} {i}");
    }
}

// Go: TestIntervalLargerThanDurationDoesNotOverrun.
#[test]
fn interval_larger_than_duration_does_not_overrun() {
    let h = Harness::new(series(&[1, 2]));
    let res = h.run(100, false, MIN, 10 * SEC).expect("run");
    assert_eq!(*h.sleeps.borrow(), [10 * SEC]);
    assert_eq!((res.duration_ms, res.samples.len(), res.interval_ms), (10000, 2, 60000));
}

// Go: TestCancelledContextStopsAndSummarizes.
#[test]
fn cancelled_sleep_stops_and_summarizes() {
    let h = Harness::new(series(&[1, 2, 3]));
    let res = h.run_with(100, false, MIN, 60 * MIN, &|_| Err(())).expect("run");
    assert_eq!((res.samples.len(), res.summary.verdict.as_str()), (1, VERDICT_INSUFFICIENT));
}

const MIB: i64 = 1024;

fn per_minute(rss: &[i64]) -> Vec<Sample> {
    rss.iter().enumerate().map(|(i, &r)| Sample { elapsed_ms: i as i64 * 60000, rss_kib: r, ..Sample::default() }).collect()
}

fn mibs(v: &[i64]) -> Vec<i64> {
    v.iter().map(|x| x * MIB).collect()
}

// Go: TestSummarizeVerdicts, TestSawtoothFewTroughs.
#[test]
fn summarize_verdicts() {
    let cases: Vec<(&str, Vec<i64>, &str, &str)> = vec![
        ("flat", vec![102400, 102401, 102400, 102402, 102400, 102401], VERDICT_STEADY, ""),
        ("linear growth", mibs(&[100, 105, 110, 115, 120, 125]), VERDICT_GROWING, ""),
        ("linear shrink", mibs(&[125, 120, 115, 110, 105, 100]), VERDICT_SHRINKING, ""),
        ("flat sawtooth ending on a peak", mibs(&[100, 150, 100, 150, 100, 150]), VERDICT_SAWTOOTH, ""),
        ("flat sawtooth ending on a trough", mibs(&[100, 150, 100, 150, 100, 150, 100]), VERDICT_SAWTOOTH, ""),
        ("leak under sawtooth, trough", mibs(&[100, 130, 104, 134, 108, 138, 112, 142, 116, 146, 120]), VERDICT_GROWING, PATTERN_SAWTOOTH),
        (
            "leak under sawtooth, peak",
            mibs(&[100, 130, 104, 134, 108, 138, 112, 142, 116, 146, 120, 150]),
            VERDICT_GROWING,
            PATTERN_SAWTOOTH,
        ),
        ("drain under sawtooth", mibs(&[146, 116, 142, 112, 138, 108, 134, 104, 130, 100, 126]), VERDICT_SHRINKING, PATTERN_SAWTOOTH),
        ("single spike", mibs(&[100, 100, 100, 100, 100, 200, 100, 100, 100, 100]), VERDICT_STEADY, ""),
        ("last-sample outlier", mibs(&[100, 100, 100, 100, 100, 100, 100, 100, 100, 150]), VERDICT_STEADY, ""),
        ("tiny process +48 KiB", vec![200, 212, 224, 236, 248], VERDICT_STEADY, ""),
        ("all zeros", vec![0; 6], VERDICT_UNREADABLE, ""),
        ("all zeros, few samples", vec![0, 0], VERDICT_UNREADABLE, ""),
        ("4 samples", mibs(&[100, 200, 300, 400]), VERDICT_INSUFFICIENT, ""),
        ("no samples", vec![], VERDICT_INSUFFICIENT, ""),
        ("growth then plateau", mibs(&[100, 110, 120, 130, 140, 150, 150, 150, 150, 150]), VERDICT_GROWING, ""),
        ("growing, two troughs", mibs(&[100, 130, 104, 134, 108, 138, 112]), VERDICT_GROWING, PATTERN_SAWTOOTH),
        ("flat, two troughs", mibs(&[100, 130, 100, 130, 100, 130, 100]), VERDICT_SAWTOOTH, ""),
        ("shrinking, two troughs", mibs(&[112, 138, 108, 134, 104, 130, 100]), VERDICT_SHRINKING, PATTERN_SAWTOOTH),
        ("growing, one more cycle", mibs(&[100, 130, 104, 134, 108, 138, 112, 142, 116]), VERDICT_GROWING, PATTERN_SAWTOOTH),
    ];
    for (name, rss, verdict, pattern) in cases {
        let s = summarize(&per_minute(&rss));
        assert_eq!((s.verdict.as_str(), s.pattern.as_str()), (verdict, pattern), "{name}: {s:?}");
    }
}

// Go: TestSummarizeKeepsEndpointFacts.
#[test]
fn summarize_keeps_endpoint_facts() {
    let s = summarize(&per_minute(&mibs(&[100, 150, 100, 150, 100, 150])));
    assert_eq!((s.first_kib, s.last_kib, s.net_change_kib, s.min_kib, s.max_kib), (100 * MIB, 150 * MIB, 50 * MIB, 100 * MIB, 150 * MIB));
}

// Go: TestUnevenlySpacedSamples.
#[test]
fn unevenly_spaced_samples() {
    let ss: Vec<Sample> = [0, 10000, 70000, 75000, 200000, 300000]
        .iter()
        .map(|&ms| Sample { elapsed_ms: ms, rss_kib: 100 * MIB + 6 * MIB * ms / 60000, ..Sample::default() })
        .collect();
    let s = summarize(&ss);
    assert!(s.verdict == VERDICT_GROWING && (s.growth_kib_per_min - 6.0 * MIB as f64).abs() <= 1.0, "{s:?}");
}

// Go: TestSubtreeVerdict.
#[test]
fn subtree_verdict() {
    let mut ss = per_minute(&mibs(&[100, 100, 100, 100, 100]));
    for (i, s) in ss.iter_mut().enumerate() {
        (s.processes, s.subtree_rss_kib) = (2, (200 + 10 * i as i64) * MIB);
    }
    let s = summarize(&ss);
    assert!(s.verdict == VERDICT_STEADY && s.subtree_verdict == VERDICT_GROWING, "{s:?}");
    assert!((s.subtree_growth_min - 10.0 * MIB as f64).abs() < 1e-6);
}

// Go: TestFlatSlopeIsExactZero.
#[test]
fn flat_slope_is_exact_zero() {
    let s = summarize(&per_minute(&mibs(&[100, 100, 100, 100, 100])));
    assert!(s.growth_kib_per_min == 0.0 && !s.growth_kib_per_min.is_sign_negative());
    for v in [-6.5e-12, 0.049, -0.049, -0.0, f64::NAN, f64::INFINITY] {
        let got = snap(v);
        assert!(got == 0.0 && !got.is_sign_negative(), "snap({v})");
    }
    assert_eq!(snap(-0.05), -0.05);
}

// Go: TestTurningPoints.
#[test]
fn turning_points_need_a_full_reversal() {
    let pts = |rss: &[i64]| points_of(&per_minute(rss), |s| s.rss_kib);
    let got = turning_points(&pts(&[100, 200, 100, 200, 100]), 10.0);
    assert!(got.len() == 3 && got[0].max && !got[1].max, "{got:?}");
    assert_eq!(turning_points(&pts(&[100, 100, 300, 100, 100]), 10.0).len(), 1);
    assert!(turning_points(&pts(&[100, 105, 100, 105, 100, 105]), 10.0).is_empty());
}

// Go: TestTheilSenDownsamples.
#[test]
fn theil_sen_downsamples() {
    let pts: Vec<Point> = (0..5000).map(|i| Point { x: f64::from(i), y: 3.0 * f64::from(i) }).collect();
    assert!((theil_sen(&pts) - 3.0).abs() < 1e-9);
    let d = downsample(&pts, MAX_FIT);
    assert_eq!((d.len(), d[MAX_FIT - 1]), (MAX_FIT, pts[pts.len() - 1]));
}
