//! Go's `metrics_test.go` and `ring_bound_test.go`.

use jiff::{SignedDuration, Timestamp, tz::TimeZone};
use spectra_base::clock::{FakeClock, Sleeper};
use spectra_base::env::MapEnv;
use spectra_base::fs::Fs;
use spectra_base::gojson::{GoDuration, GoTime};
use spectra_base::hostos::Kind;
use spectra_base::proc::{Cmd, Output, RunError, Runner};
use spectra_host::process::{FixedProcesses, Seams};

use super::*;
use crate::snapshot::testfs::MapFs;

fn t0() -> Timestamp {
    "2026-05-04T12:00:00Z".parse().expect("test value")
}

fn plus(base: Timestamp, secs: i64) -> GoTime {
    GoTime::utc(base + SignedDuration::from_secs(secs))
}

fn sample(at: GoTime, pid: i64, rss: i64) -> Sample {
    Sample { taken_at: at, pid, rss_kib: rss, ..Sample::default() }
}

const WINDOW: GoDuration = DEFAULT_RETAIN_WINDOW;

// --- RingBuffer ---

#[test]
fn ring_buffer_ordering() {
    let mut rb = RingBuffer::new();
    for i in 0..5 {
        rb.add(sample(plus(t0(), i), 1, i * 100));
    }
    let got = rb.samples();
    assert_eq!(got.iter().map(|s| s.rss_kib).collect::<Vec<_>>(), [0, 100, 200, 300, 400]);
}

#[test]
fn ring_buffer_wrap() {
    let mut rb = RingBuffer::new();
    let extra = 10;
    for i in 0..(MAX_SAMPLES + extra) {
        rb.add(sample(plus(t0(), i as i64), 1, i as i64));
    }
    let got = rb.samples();
    assert_eq!(got.len(), MAX_SAMPLES);
    assert_eq!(got[0].rss_kib, 10, "the oldest retained is the 11th");
    assert_eq!(got[MAX_SAMPLES - 1].rss_kib, (MAX_SAMPLES + 9) as i64);
}

#[test]
fn ring_buffer_aggregate() {
    let mut rb = RingBuffer::new();
    let m0 = Timestamp::from_second(t0().as_second()).expect("test value");
    let m1 = m0 + SignedDuration::from_mins(1);
    let rows = [(m0, 10, 1000, 1.0), (m0, 20, 2000, 2.0), (m0, 30, 3000, 3.0), (m1, 10, 4000, 4.0), (m1, 20, 5000, 5.0)];
    for (m, s, rss, cpu) in rows {
        rb.add(Sample { cpu_pct: cpu, ..sample(plus(m, s), 1, rss) });
    }
    let aggs = rb.aggregate();
    assert_eq!(aggs.len(), 2, "one per minute");
    let a0 = aggs.iter().find(|a| a.minute_at.instant == m0).expect("test value");
    assert_eq!((a0.sample_count, a0.avg_rss_kib, a0.max_rss_kib, a0.max_cpu_pct, a0.avg_cpu_pct), (3, 2000, 3000, 3.0, 2.0));
    assert_eq!(a0.pid, 1);
    let a1 = aggs.iter().find(|a| a.minute_at.instant == m1).expect("test value");
    assert_eq!((a1.sample_count, a1.avg_rss_kib), (2, 4500));
}

// A long-lived process sampled every 15 s keeps 30 minutes of samples, not MAX_SAMPLES (7.5 h at
// that cadence), and the backing array stays proportional to what is held.
#[test]
fn ring_buffer_bounded_by_retain_window() {
    let mut rb = RingBuffer::new();
    for i in 0..(4 * 60 * 4) {
        rb.add(sample(plus(t0(), i * 15), 1, i));
    }
    let want = 30 * 60 / 15 + 1;
    assert_eq!(rb.len(), want);
    assert!(rb.capacity() <= 2 * want, "backing capacity {} for {want} samples", rb.capacity());
    let got = rb.samples();
    let span = got[got.len() - 1].taken_at.instant.as_second() - got[0].taken_at.instant.as_second();
    assert_eq!(span, 30 * 60);
}

// The buffer grows for a dense cadence, shrinks when the cadence slows, and keeps chronological
// order across wraps and resizes.
#[test]
fn ring_buffer_resize_keeps_order() {
    let mut rb = RingBuffer::new();
    let mut at = t0();
    for _ in 0..(2 * MAX_SAMPLES) {
        at += SignedDuration::from_secs(1);
        rb.add(sample(GoTime::utc(at), 1, 0));
    }
    assert_eq!(rb.len(), MAX_SAMPLES);
    for _ in 0..120 {
        at += SignedDuration::from_mins(1);
        rb.add(sample(GoTime::utc(at), 1, 0));
    }
    assert_eq!(rb.len(), 31);
    assert!(rb.capacity() <= 4 * rb.len(), "buffer {} after the cadence slowed", rb.capacity());
    let got = rb.samples();
    assert!(got.windows(2).all(|w| w[1].taken_at.instant > w[0].taken_at.instant));
    assert_eq!(got[got.len() - 1].taken_at.instant, at);
}

// A sample after a gap longer than the window (sleep, suspend) empties a large buffer; it must
// shrink to a usable size, not to zero.
#[test]
fn ring_buffer_gap_after_dense_cadence() {
    let mut rb = RingBuffer::new();
    let mut at = t0();
    for _ in 0..600 {
        at += SignedDuration::from_secs(1);
        rb.add(sample(GoTime::utc(at), 1, 0));
    }
    at += SignedDuration::from_mins(60);
    rb.add(sample(GoTime::utc(at), 1, 9));
    rb.add(sample(GoTime::utc(at + SignedDuration::from_secs(1)), 1, 10));
    let got = rb.samples();
    assert_eq!(got.iter().map(|s| s.rss_kib).collect::<Vec<_>>(), [9, 10]);
    assert!(rb.capacity() <= 16);
}

// --- Collector ---

#[test]
fn collector_add_and_recent() {
    let c = Collector::new();
    for i in 0..10 {
        c.add(sample(plus(t0(), i), 42, i * 100));
    }
    let recent = c.recent(42, 5).expect("test value");
    assert_eq!(recent.len(), 5);
    assert_eq!(recent[0].rss_kib, 500, "the oldest of the newest five");
}

#[test]
fn collector_pids() {
    let c = Collector::new();
    for pid in [2, 1, 1] {
        c.add(sample(plus(t0(), 0), pid, 0));
    }
    assert_eq!(c.pids(), [1, 2]);
    assert_eq!(c.len(), 2);
}

#[test]
fn collector_missing_pid() {
    assert_eq!(Collector::new().recent(999, 10), None);
}

#[test]
fn collector_recent_limit_and_copy() {
    let c = Collector::new();
    for i in 0..10 {
        c.add(sample(plus(t0(), i), 3, i));
    }
    let mut got = c.recent(3, 3).expect("test value");
    assert_eq!(got.iter().map(|s| s.rss_kib).collect::<Vec<_>>(), [7, 8, 9]);
    got[0].rss_kib = -1; // callers own the copy
    assert_eq!(c.recent(3, 3).expect("test value")[0].rss_kib, 7);
    assert_eq!(c.recent(3, 0).expect("test value").len(), 10);
    assert_eq!(c.recent(3, -1).expect("test value").len(), 10);
}

// Churning pids (each seen for a few ticks, then gone) stay bounded: a pid is dropped once its
// newest sample is older than the retain window, so the map holds at most the pids seen in the
// last window.
#[test]
fn collector_churning_pids_stay_bounded() {
    let c = Collector::new();
    let (step, per_tick) = (15, 50);
    let ticks_per_window = 30 * 60 / step;
    let mut max_len = 0;
    for tick in 0..(6 * ticks_per_window) {
        let at = plus(t0(), tick * step);
        c.add(sample(at, 1, 0)); // a long-lived process
        for j in 0..per_tick {
            c.add(sample(at, 1000 + tick * per_tick + j, 0));
        }
        if tick % 4 == 0 {
            let (_, commit) = c.flush_aggregates(at.instant, WINDOW);
            commit.commit();
        }
        max_len = max_len.max(c.len());
    }
    // One window of churn plus a minute of flush lag, plus the long-lived pid.
    let bound = ((ticks_per_window + 5) * per_tick + 1) as usize;
    assert!(max_len <= bound, "collector held {max_len} pids, bound {bound}");
    assert!(c.recent(1, 0).expect("test value").len() as i64 <= ticks_per_window + 1);
}

// Each completed minute is flushed once; the newest (possibly partial) minute is flushed again so
// its final values replace the partial row.
#[test]
fn flush_aggregates_incremental() {
    let c = Collector::new();
    let m0 = t0();
    let add = |s: i64, rss: i64| c.add(sample(plus(m0, s), 7, rss));
    let flush = |s: i64| {
        let (aggs, commit) = c.flush_aggregates(plus(m0, s).instant, WINDOW);
        commit.commit();
        aggs
    };
    add(10, 100);
    add(40, 300);
    add(70, 500); // minute 1, partial
    assert_eq!(flush(75).len(), 2);
    add(100, 700); // completes minute 1
    add(130, 900); // minute 2
    let second = flush(135);
    assert_eq!(second.len(), 2, "minutes 1 and 2 only: {second:?}");
    let minute1 = second.iter().find(|a| a.minute_at.instant == m0 + SignedDuration::from_mins(1)).expect("test value");
    assert_eq!((minute1.sample_count, minute1.avg_rss_kib), (2, 600));
    assert_eq!(flush(140).len(), 1, "only the newest minute");
    // Exited for longer than the window: flushed out of RAM.
    flush(130 + 30 * 60 + 1);
    assert_eq!(c.len(), 0);
}

// Without a commit (the save failed) the next flush returns the same minutes.
#[test]
fn flush_aggregates_uncommitted_retries() {
    let c = Collector::new();
    c.add(sample(plus(t0(), 10), 7, 100));
    c.add(sample(plus(t0(), 70), 7, 200));
    let at = plus(t0(), 120).instant;
    let (failed, _dropped) = c.flush_aggregates(at, WINDOW); // the save failed: no commit
    assert_eq!(failed.len(), 2);
    let (retried, commit) = c.flush_aggregates(at, WINDOW);
    assert_eq!(retried.len(), 2, "both minutes again");
    commit.commit();
    assert_eq!(c.flush_aggregates(at, WINDOW).0.len(), 1, "only the newest minute after a commit");
}

// A commit for a ring a later flush already dropped does not mark the ring that took its pid.
#[test]
fn commit_ignores_a_replaced_ring() {
    let c = Collector::new();
    c.add(sample(plus(t0(), 10), 7, 100));
    let (_, stale) = c.flush_aggregates(plus(t0(), 20).instant, WINDOW);
    let (gone, _) = c.flush_aggregates(plus(t0(), 20 + 3600).instant, WINDOW);
    assert_eq!(gone.len(), 1);
    assert!(c.is_empty());
    c.add(sample(plus(t0(), 3 * 3600), 7, 5));
    stale.commit();
    assert_eq!(c.flush_aggregates(plus(t0(), 3 * 3600 + 5).instant, WINDOW).0.len(), 1);
}

// Saves that never succeed still drop pids gone for longer than the window, so churn cannot grow
// the map without bound.
#[test]
fn flush_aggregates_evicts_without_commit() {
    let c = Collector::new();
    let (step, per_tick) = (15, 50);
    let ticks_per_window = 30 * 60 / step;
    let mut max_len = 0;
    for tick in 0..(6 * ticks_per_window) {
        let at = plus(t0(), tick * step);
        for j in 0..per_tick {
            c.add(sample(at, 1000 + tick * per_tick + j, 0));
        }
        if tick % 4 == 0 {
            let _ = c.flush_aggregates(at.instant, WINDOW); // every save fails: never committed
        }
        max_len = max_len.max(c.len());
    }
    let bound = ((ticks_per_window + 5) * per_tick) as usize;
    assert!(max_len <= bound, "collector held {max_len} pids with failing saves, bound {bound}");
}

#[test]
fn aggregates_come_out_by_pid_then_minute() {
    let c = Collector::new();
    for (pid, s) in [(9, 70), (3, 10), (9, 10), (3, 70)] {
        c.add(sample(plus(t0(), s), pid, 1));
    }
    let (aggs, _) = c.flush_aggregates(plus(t0(), 100).instant, WINDOW);
    let order: Vec<_> = aggs.iter().map(|a| (a.pid, a.minute_at.instant.as_second() - t0().as_second())).collect();
    assert_eq!(order, [(3, 0), (3, 60), (9, 0), (9, 60)]);
}

#[test]
fn json_shape() {
    let s = Sample { taken_at: plus(t0(), 0), pid: 4, rss_kib: 5, cpu_pct: 1.5, vsize_kib: 6 };
    assert_eq!(
        String::from_utf8(spectra_base::gojson::to_vec(&s).expect("test value")).expect("test value"),
        r#"{"taken_at":"2026-05-04T12:00:00Z","pid":4,"rss_kib":5,"cpu_pct":1.5,"vsize_kib":6}"#
    );
    let mut rb = RingBuffer::new();
    rb.add(s);
    assert_eq!(
        String::from_utf8(spectra_base::gojson::to_vec(&rb.aggregate()).expect("test value")).expect("test value"),
        r#"[{"pid":4,"minute_at":"2026-05-04T12:00:00Z","avg_rss_kib":5,"max_rss_kib":5,"avg_cpu_pct":1.5,"max_cpu_pct":1.5,"sample_count":1}]"#
    );
}

// --- Sampler ---

#[test]
fn parse_sample_line_cases() {
    let at = plus(t0(), 0);
    let s = parse_sample_line("  412  12345  67890  1.2", at).expect("test value");
    assert_eq!((s.pid, s.rss_kib, s.vsize_kib, s.cpu_pct), (412, 12345, 67890, 1.2));
    let s = parse_sample_line("1 100 200 0.5", at).expect("test value");
    assert_eq!((s.pid, s.rss_kib, s.vsize_kib, s.cpu_pct), (1, 100, 200, 0.5));
    assert_eq!(parse_sample_line("", at), None);
    assert_eq!(parse_sample_line("abc 100 200 1.0", at), None);
    assert_eq!(parse_sample_line("0 100 200 1.0", at), None);
    assert_eq!(parse_sample_line("1 100 200", at), None);
    let s = parse_sample_line("5 x 99999999999999999999 y", at).expect("test value");
    assert_eq!((s.rss_kib, s.vsize_kib, s.cpu_pct), (0, i64::MAX, 0.0));
}

struct FakePs(&'static str);

impl Runner for FakePs {
    fn run(&self, cmd: &Cmd) -> Result<Output, RunError> {
        let stdout = if cmd.name == "ps" && cmd.args.join(" ").contains("pid=") { self.0.as_bytes().to_vec() } else { Vec::new() };
        Ok(Output { stdout, stderr: Vec::new(), exit_code: 0 })
    }
}

fn seams<'a>(
    os: Kind,
    runner: &'a dyn Runner,
    env: &'a MapEnv,
    fs: &'a dyn Fs,
    clock: &'a FakeClock,
    tz: &'a TimeZone,
    procs: &'a FixedProcesses,
) -> Seams<'a> {
    Seams { os, runner, env, fs, clock, source: procs, tz, proc_fs: "" }
}

#[test]
fn sampler_parses_ps() {
    let c = Collector::new();
    let (env, fs, clock, tz, procs) = (MapEnv::default(), MapFs::default(), FakeClock::new(t0()), TimeZone::UTC, FixedProcesses::default());
    let runner = FakePs("  100  1024  4096  0.5\n  200  2048  8192  1.0\n");
    let s = Sampler::new(&c, std::time::Duration::from_secs(3600), seams(Kind::Darwin, &runner, &env, &fs, &clock, &tz, &procs));
    s.sample(plus(t0(), 0));
    assert_eq!(c.recent(100, 10).expect("test value").len(), 1);
    let two = c.recent(200, 10).expect("test value");
    assert_eq!((two[0].rss_kib, two[0].vsize_kib, two[0].cpu_pct), (2048, 8192, 1.0));
}

struct FailingPs;

impl Runner for FailingPs {
    fn run(&self, _: &Cmd) -> Result<Output, RunError> {
        Ok(Output { stdout: b"1 100 200 0.1\n".to_vec(), stderr: Vec::new(), exit_code: 1 })
    }
}

#[test]
fn sampler_records_nothing_when_ps_fails() {
    let c = Collector::new();
    let (env, fs, clock, tz, procs) = (MapEnv::default(), MapFs::default(), FakeClock::new(t0()), TimeZone::UTC, FixedProcesses::default());
    let s = Sampler::new(&c, std::time::Duration::from_secs(1), seams(Kind::Darwin, &FailingPs, &env, &fs, &clock, &tz, &procs));
    s.sample(plus(t0(), 0));
    assert!(c.is_empty());
}

struct CountingSleeper(std::sync::atomic::AtomicUsize);

impl Sleeper for CountingSleeper {
    fn sleep(&self, _: std::time::Duration) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

#[test]
fn sampler_run_samples_until_stopped() {
    let c = Collector::new();
    let (env, fs, clock, tz, procs) = (MapEnv::default(), MapFs::default(), FakeClock::new(t0()), TimeZone::UTC, FixedProcesses::default());
    let runner = FakePs("1 100 200 0.1\n");
    let s = Sampler::new(&c, std::time::Duration::from_millis(50), seams(Kind::Darwin, &runner, &env, &fs, &clock, &tz, &procs));
    let sleeper = CountingSleeper(Default::default());
    // Stop once the sampler has waited out one interval and sampled once.
    s.run(&sleeper, &|| !c.is_empty());
    assert_eq!(c.pids(), [1]);
    assert!(sleeper.0.load(std::sync::atomic::Ordering::SeqCst) >= 3, "an interval is waited in slices");
}

/// Cancels its token on the `n`th sleep.
struct CancellingSleeper {
    slept: std::sync::atomic::AtomicUsize,
    n: usize,
    cancel: spectra_base::proc::CancelToken,
}

impl Sleeper for CancellingSleeper {
    fn sleep(&self, _: std::time::Duration) {
        if self.slept.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1 == self.n {
            self.cancel.cancel();
        }
    }
}

#[test]
fn sampler_run_until_stops_on_cancel() {
    let c = Collector::new();
    let (env, fs, clock, tz, procs) = (MapEnv::default(), MapFs::default(), FakeClock::new(t0()), TimeZone::UTC, FixedProcesses::default());
    let runner = FakePs("1 100 200 0.1\n");
    // 50ms waits in three 20ms slices, so a cancel on the fifth sleep lands mid-way through the
    // second interval: one sample, and none after it.
    let s = Sampler::new(&c, std::time::Duration::from_millis(50), seams(Kind::Darwin, &runner, &env, &fs, &clock, &tz, &procs));
    let cancel = spectra_base::proc::CancelToken::new();
    let sleeper = CancellingSleeper { slept: Default::default(), n: 5, cancel: cancel.clone() };
    s.run_until(&sleeper, &cancel);
    assert_eq!(c.recent(1, 10).expect("test value").len(), 1);
    assert_eq!(sleeper.slept.load(std::sync::atomic::Ordering::SeqCst), 5);

    // A token cancelled before the run samples nothing.
    let c = Collector::new();
    let s = Sampler::new(&c, std::time::Duration::from_millis(50), seams(Kind::Darwin, &runner, &env, &fs, &clock, &tz, &procs));
    s.run_until(&CountingSleeper(Default::default()), &cancel);
    assert!(c.is_empty());
}

#[test]
fn sampler_reads_procfs_on_linux() {
    let fs = MapFs::new([
        ("/proc/stat", "btime 1600000000\n"),
        ("/proc/321/stat", "321 (svc) S 1 321 321 0 -1 0 0 0 0 0 10 5 0 0 20 0 4 0 1000 500000 64 0 0 0 0 0 0 0 0\n"),
        ("/proc/321/status", "Uid:\t0\t0\t0\t0\n"),
        ("/proc/321/cmdline", "svc\0"),
    ]);
    let c = Collector::new();
    let (env, clock, tz) = (MapEnv::default(), FakeClock::new(t0()), TimeZone::UTC);
    let procs = FixedProcesses { page_size: 4096, ..Default::default() };
    // The sampler is told Linux, whatever the seams say.
    let s = Sampler::new(&c, std::time::Duration::from_secs(3600), seams(Kind::Linux, &FailingPs, &env, &fs, &clock, &tz, &procs));
    s.sample(plus(t0(), 0));
    let got = c.recent(321, 10).expect("test value");
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].rss_kib, 64 * 4096 / 1024);
}
