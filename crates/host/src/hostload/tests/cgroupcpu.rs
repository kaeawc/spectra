use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use spectra_base::clock::{FakeClock, Sleeper};
use spectra_base::fs::{DirEntry, FileInfo, Fs};
use spectra_base::gojson::GoDuration;
use spectra_base::hostos::Kind;
use spectra_base::proc::FakeRunner;

use super::super::cgroupcpu::*;
use super::super::collect::Host;
use super::super::report::{Report, ReportDeps, ReportOptions, build_report};
use super::super::sample::Baseline;
use super::super::spotlight::SpotlightProbe;
use super::super::verdict::{Reading, Thresholds, Verdict, decide};
use crate::process::Info;
use crate::testfs::MapFs;

const NOW: &str = "2026-12-01T10:00:00Z";

fn stat(usage_usec: u64, periods: u64, throttled: u64) -> CpuStat {
    CpuStat { usage_usec, nr_periods: Some(periods), nr_throttled: Some(throttled) }
}

/// A 500 ms window on a 2-CPU quota: 1,000,000 usec of CPU is the whole quota.
fn window(used_usec: u64, periods: u64, throttled: u64) -> Option<CpuWindow> {
    Some(CpuWindow { before: stat(1_000, 100, 10), after: stat(1_000 + used_usec, 100 + periods, 10 + throttled), nanos: 500_000_000 })
}

fn verdict(pressure: Option<f64>, quota: Option<f64>, w: Option<CpuWindow>) -> Verdict {
    measure(pressure, quota, w).expect("check present").verdict
}

#[test]
fn parse_cpu_stat_reads_the_counters() {
    let got = parse_cpu_stat(b"usage_usec 900\nuser_usec 600\nnr_periods 10\nnr_throttled 3\nthrottled_usec 50\n");
    assert_eq!(got, Some(stat(900, 10, 3)));
    let no_quota = parse_cpu_stat(b"usage_usec 900\nuser_usec 600\nsystem_usec 300\n");
    assert_eq!(no_quota, Some(CpuStat { usage_usec: 900, nr_periods: None, nr_throttled: None }));
    assert_eq!(parse_cpu_stat(b"nr_periods 10\n"), None);
}

#[test]
fn throttled_share_of_periods_holds_then_backs_off() {
    let c = measure(Some(1.0), Some(2.0), window(100_000, 10, 3)).expect("present");
    assert_eq!((c.verdict, c.report.throttled_ratio), (Verdict::Hold, Some(0.3)));
    assert_eq!(c.reason.as_deref(), Some("cgroup cpu throttled 30% of periods, at or above the hold threshold 25%"));
    assert_eq!(verdict(Some(1.0), Some(2.0), window(100_000, 10, 6)), Verdict::Backoff);
    assert_eq!(verdict(Some(1.0), Some(2.0), window(100_000, 10, 2)), Verdict::Admit);
}

#[test]
fn pressure_holds_then_backs_off() {
    let c = measure(Some(45.0), None, None).expect("present");
    assert_eq!(c.verdict, Verdict::Hold);
    assert_eq!(c.reason.as_deref(), Some("cgroup cpu pressure 45.00 is at or above the hold threshold 40.00"));
    assert_eq!(verdict(Some(85.0), None, None), Verdict::Backoff);
    assert_eq!(verdict(Some(39.99), None, None), Verdict::Admit);
}

#[test]
fn usage_near_the_quota_holds_but_never_backs_off() {
    let c = measure(Some(1.0), Some(2.0), window(950_000, 10, 0)).expect("present");
    assert_eq!((c.verdict, c.report.usage_ratio), (Verdict::Hold, Some(0.95)));
    assert_eq!(c.reason.as_deref(), Some("cgroup cpu usage is 95% of the 2.00-CPU quota, at or above the hold threshold 90%"));
    assert_eq!(verdict(Some(1.0), Some(2.0), window(3_000_000, 10, 0)), Verdict::Hold);
    assert_eq!(verdict(Some(1.0), Some(2.0), window(500_000, 10, 0)), Verdict::Admit);
}

#[test]
fn without_a_quota_only_pressure_applies() {
    let c = measure(Some(1.0), None, window(5_000_000, 10, 9)).expect("present");
    assert_eq!(c.verdict, Verdict::Admit);
    assert_eq!((c.report.throttled_ratio, c.report.usage_ratio, c.report.quota_cpus), (None, None, None));
    assert_eq!(verdict(Some(85.0), None, window(0, 10, 0)), Verdict::Backoff);
}

#[test]
fn nothing_readable_means_no_check() {
    assert_eq!(measure(None, Some(2.0), None), None);
    // No window: the quota is reported but only pressure is judged.
    let c = measure(Some(5.0), Some(2.0), None).expect("present");
    assert_eq!((c.verdict, c.report.throttled_ratio, c.report.usage_ratio), (Verdict::Admit, None, None));
}

#[test]
fn worst_part_wins_and_names_the_reason() {
    let c = measure(Some(45.0), Some(2.0), window(100_000, 10, 6)).expect("present");
    assert_eq!(c.verdict, Verdict::Backoff);
    assert!(c.reason.as_deref().is_some_and(|r| r.starts_with("cgroup cpu throttled 60%")), "{:?}", c.reason);
    assert_eq!(c.report.verdict, "backoff");
}

/// Serves `before` until the sleep, then `after`; the sleep moves the clock by its length.
struct WindowFs {
    before: MapFs,
    after: MapFs,
    slept: AtomicBool,
    /// How many times the sleeper ran.
    sleeps: AtomicUsize,
}

impl WindowFs {
    fn cur(&self) -> &MapFs {
        if self.slept.load(Ordering::SeqCst) { &self.after } else { &self.before }
    }
}

impl Fs for WindowFs {
    fn read(&self, p: &Path) -> std::io::Result<Vec<u8>> {
        self.cur().read(p)
    }
    fn read_dir(&self, p: &Path) -> std::io::Result<Vec<DirEntry>> {
        self.cur().read_dir(p)
    }
    fn metadata(&self, p: &Path) -> std::io::Result<FileInfo> {
        self.cur().metadata(p)
    }
    fn symlink_metadata(&self, p: &Path) -> std::io::Result<FileInfo> {
        self.cur().symlink_metadata(p)
    }
    fn read_link(&self, p: &Path) -> std::io::Result<PathBuf> {
        self.cur().read_link(p)
    }
}

struct WindowSleeper<'a> {
    fs: &'a WindowFs,
    clock: &'a FakeClock,
}

impl Sleeper for WindowSleeper<'_> {
    fn sleep(&self, d: Duration) {
        self.fs.slept.store(true, Ordering::SeqCst);
        self.fs.sleeps.fetch_add(1, Ordering::SeqCst);
        self.clock.advance(d);
    }
}

/// A Linux host with `cpus` CPUs at `load`, 32 GiB available, in a cgroup whose
/// files are `cgroup` before the window and `cgroup_after` after it.
fn report(cpus: usize, load: &str, cgroup: &[(&str, &str)], cgroup_after: &[(&str, &str)], sample_ms: i64) -> Report {
    report_with(cpus, load, cgroup, cgroup_after, sample_ms, None)
}

/// [`report`] with a tracker baseline, which replaces the sleep: only `cgroup_after` is served
/// unless the baseline is absent.
fn report_with(
    cpus: usize,
    load: &str,
    cgroup: &[(&str, &str)],
    cgroup_after: &[(&str, &str)],
    sample_ms: i64,
    baseline: Option<Baseline>,
) -> Report {
    report_counting_sleeps(cpus, load, cgroup, cgroup_after, sample_ms, baseline).0
}

/// [`report_with`], also returning how many times the report slept. A baseline holding an entry
/// for a directory of the cgroup replaces the sleep, so `after` is served from the start.
fn report_counting_sleeps(
    cpus: usize,
    load: &str,
    cgroup: &[(&str, &str)],
    cgroup_after: &[(&str, &str)],
    sample_ms: i64,
    baseline: Option<Baseline>,
) -> (Report, usize) {
    let fs_for = |files: &[(&str, &str)]| {
        let mut all: Vec<(String, String)> = vec![
            ("/proc/loadavg".into(), format!("{load} 1.00 1.00 1/100 1\n")),
            ("/proc/meminfo".into(), "MemAvailable: 33554432 kB\n".into()),
        ];
        all.extend(files.iter().map(|(p, c)| ((*p).to_string(), (*c).to_string())));
        MapFs::new(all.iter().map(|(p, c)| (p.as_str(), c.as_str())))
    };
    let fs = WindowFs { before: fs_for(cgroup), after: fs_for(cgroup_after), slept: AtomicBool::new(false), sleeps: AtomicUsize::new(0) };
    let usable = baseline.as_ref().is_some_and(|b| b.cgroup_cpu.keys().any(|d| cgroup.iter().any(|(p, _)| *p == format!("{d}/cpu.stat"))));
    fs.slept.store(usable, Ordering::SeqCst);
    let clock = FakeClock::new(NOW.parse().expect("ts"));
    let tracked = |_: Duration| baseline.clone();
    let sleeper = WindowSleeper { fs: &fs, clock: &clock };
    let runner = FakeRunner::new();
    let procs = Vec::<Info>::new;
    let tz = jiff::tz::TimeZone::UTC;
    let load = super::super::source::FixedLoad::default();
    let deps = ReportDeps {
        host: Host { os: Kind::Linux, runner: &runner, fs: &fs, cpus, cgroup_pid: 0 },
        load: &load,
        procs: &procs,
        exists: None,
        clock: &clock,
        tz: &tz,
        sleeper: Some(&sleeper),
        baseline: Some(&tracked),
        abs: None,
        eval_symlinks: None,
        spotlight: SpotlightProbe {
            os: Kind::Linux,
            clock: &clock,
            exists: None,
            read_file: None,
            volume: None,
            volume_key: None,
            size: None,
            timeout: None,
        },
    };
    let opts = ReportOptions { sample: GoDuration(sample_ms * 1_000_000), ..ReportOptions::default() };
    let r = build_report(&opts, &deps).expect("report");
    (r, fs.sleeps.load(Ordering::SeqCst))
}

fn v2(cpu_max: &'static str, pressure: &'static str, cpu_stat: &'static str) -> Vec<(&'static str, &'static str)> {
    vec![
        ("/proc/self/cgroup", "0::/job.scope\n"),
        ("/sys/fs/cgroup/job.scope/cgroup.controllers", "cpu memory\n"),
        ("/sys/fs/cgroup/job.scope/cpu.max", cpu_max),
        ("/sys/fs/cgroup/job.scope/cpu.pressure", pressure),
        ("/sys/fs/cgroup/job.scope/cpu.stat", cpu_stat),
    ]
}

const IDLE_PSI: &str = "some avg10=0.50 avg60=0.10 avg300=0.00 total=1\n";

// The #1032 bug: a 2-CPU quota on a 64-CPU host at host load 10 with an idle cgroup must admit.
#[test]
fn idle_container_on_a_busy_host_admits() {
    let before = v2("200000 100000\n", IDLE_PSI, "usage_usec 1000\nnr_periods 100\nnr_throttled 0\n");
    let after = v2("200000 100000\n", IDLE_PSI, "usage_usec 11000\nnr_periods 105\nnr_throttled 0\n");
    let r = report(64, "10.00", &before, &after, 500);
    assert_eq!((r.verdict.as_str(), r.exit_code, r.load_limit), ("admit", 0, 96.0), "{}", r.reason);
    let c = r.cgroup_cpu.expect("cgroup_cpu");
    assert_eq!((c.verdict.as_str(), c.quota_cpus, c.throttled_ratio, c.usage_ratio), ("admit", Some(2.0), Some(0.0), Some(0.01)));
}

#[test]
fn throttled_container_holds_through_the_report() {
    let before = v2("200000 100000\n", IDLE_PSI, "usage_usec 1000\nnr_periods 100\nnr_throttled 10\n");
    let after = v2("200000 100000\n", IDLE_PSI, "usage_usec 501000\nnr_periods 110\nnr_throttled 13\n");
    let r = report(64, "10.00", &before, &after, 500);
    assert_eq!((r.verdict.as_str(), r.exit_code), ("hold", 3));
    assert_eq!(r.reason, "cgroup cpu throttled 30% of periods, at or above the hold threshold 25%");
}

#[test]
fn without_a_window_only_pressure_is_read() {
    let files =
        v2("200000 100000\n", "some avg10=85.00 avg60=1.00 avg300=0.00 total=1\n", "usage_usec 1000\nnr_periods 100\nnr_throttled 99\n");
    let r = report(64, "10.00", &files, &files, 0);
    assert_eq!((r.verdict.as_str(), r.exit_code), ("backoff", 4));
    let c = r.cgroup_cpu.expect("cgroup_cpu");
    assert_eq!((c.pressure_some_avg10, c.throttled_ratio, c.usage_ratio), (Some(85.0), None, None));
}

#[test]
fn no_quota_judges_pressure_only() {
    let before = v2("max 100000\n", "some avg10=45.00 avg60=1.00 avg300=0.00 total=1\n", "usage_usec 1000\n");
    let after = v2("max 100000\n", "some avg10=45.00 avg60=1.00 avg300=0.00 total=1\n", "usage_usec 9001000\n");
    let r = report(64, "10.00", &before, &after, 500);
    assert_eq!(r.verdict, "hold");
    let c = r.cgroup_cpu.expect("cgroup_cpu");
    assert_eq!((c.quota_cpus, c.throttled_ratio, c.usage_ratio), (None, None, None));
    // No limit applies, so the cgroup object itself is absent.
    assert_eq!(r.cgroup, None);
}

#[test]
fn cgroup_v1_or_missing_files_change_nothing() {
    let v1 = vec![
        ("/proc/self/cgroup", "4:cpu,cpuacct:/ci/job\n"),
        ("/sys/fs/cgroup/cpu,cpuacct/ci/job/cpu.cfs_quota_us", "200000\n"),
        ("/sys/fs/cgroup/cpu,cpuacct/ci/job/cpu.cfs_period_us", "100000\n"),
    ];
    let missing = vec![("/proc/self/cgroup", "0::/job.scope\n"), ("/sys/fs/cgroup/job.scope/cgroup.controllers", "cpu\n")];
    let none: Vec<(&str, &str)> = Vec::new();
    let th = Thresholds { max_load_per_cpu: 1.5, min_free_gb: 8.0, backoff_free_gb: 4.0, ..Thresholds::default() };
    for files in [v1, missing, none] {
        let r = report(64, "10.00", &files, &files, 500);
        assert_eq!(r.cgroup_cpu, None, "{files:?}");
        let want = decide(
            &Reading { load1: 10.0, cpus: 64, avail_bytes: 32 << 30, mem_known: true, cgroup_mem: false, ..Reading::default() },
            &th,
        );
        assert_eq!((r.verdict.as_str(), r.reason.as_str()), (want.verdict.as_str(), want.reason.as_str()));
    }
    let r = Host { os: Kind::Darwin, runner: &FakeRunner::new(), fs: &MapFs::new(v2("1 1\n", IDLE_PSI, "")), cpus: 8, cgroup_pid: 0 }
        .cgroup_cpu_source();
    assert_eq!(r, None, "no cgroups off Linux");
}

// Pin: the host load verdict is unchanged, host loadavg against host CPUs.
#[test]
fn host_load_above_the_host_limit_still_holds() {
    let files = v2("200000 100000\n", IDLE_PSI, "usage_usec 1000\nnr_periods 100\nnr_throttled 0\n");
    let r = report(64, "100.00", &files, &files, 500);
    assert_eq!((r.verdict.as_str(), r.load_limit), ("hold", 96.0));
    assert_eq!(r.reason, "1-minute load 100.00 is at or above the limit 96.00 (1.5 x 64 CPUs)");
    assert_eq!(r.cgroup_cpu.map(|c| c.verdict), Some("admit".to_string()));
}

type Files = Vec<(&'static str, &'static str)>;

fn throttled_files() -> (Files, Files) {
    (
        v2("200000 100000\n", IDLE_PSI, "usage_usec 1000\nnr_periods 100\nnr_throttled 10\n"),
        v2("200000 100000\n", IDLE_PSI, "usage_usec 501000\nnr_periods 110\nnr_throttled 13\n"),
    )
}

/// A tracker baseline taken 500 ms before [`NOW`], holding `cgroup_cpu`.
fn baseline_500ms_ago(cgroup_cpu: &[(&str, CpuStat)]) -> Baseline {
    let at = NOW.parse::<jiff::Timestamp>().expect("ts") - jiff::SignedDuration::from_millis(500);
    Baseline {
        at,
        times: Default::default(),
        cgroup_cpu: cgroup_cpu.iter().map(|(d, s)| ((*d).to_string(), CpuStatReading { stat: *s, at })).collect(),
    }
}

// #1093 review: the daemon's tracker baseline skips the sleep, so the first cpu.stat comes with
// the baseline and the verdict matches the sampled path.
#[test]
fn tracker_baseline_judges_throttling_like_the_sampled_path() {
    let (before, after) = throttled_files();
    let sampled = report(64, "10.00", &before, &after, 500);
    let b = baseline_500ms_ago(&[("/sys/fs/cgroup/job.scope", stat(1000, 100, 10))]);
    let tracked = report_with(64, "10.00", &before, &after, 500, Some(b));
    assert_eq!((tracked.verdict.as_str(), tracked.exit_code), ("hold", 3));
    assert_eq!(tracked.reason, sampled.reason);
    assert_eq!(tracked.cgroup_cpu, sampled.cgroup_cpu);
}

// #1096: a baseline without this cgroup's cpu.stat predates its watch, so it counts as no
// baseline: the call samples by sleeping and judges like the sampled path, here BACKOFF at 60%.
#[test]
fn tracker_baseline_without_this_cgroup_samples_like_the_sampled_path() {
    let before = v2("200000 100000\n", IDLE_PSI, "usage_usec 1000\nnr_periods 100\nnr_throttled 10\n");
    let after = v2("200000 100000\n", IDLE_PSI, "usage_usec 501000\nnr_periods 110\nnr_throttled 16\n");
    let sampled = report(64, "10.00", &before, &after, 500);
    assert_eq!((sampled.verdict.as_str(), sampled.exit_code), ("backoff", 4), "{}", sampled.reason);
    let b = baseline_500ms_ago(&[("/sys/fs/cgroup/other.scope", stat(1000, 100, 10))]);
    let (r, sleeps) = report_counting_sleeps(64, "10.00", &before, &after, 500, Some(b));
    assert_eq!(sleeps, 1, "no usable baseline, so the sleep path runs");
    assert_eq!((r.verdict.as_str(), r.exit_code), ("backoff", 4), "{}", r.reason);
    assert_eq!(r.reason, sampled.reason);
    assert_eq!(r.cgroup_cpu, sampled.cgroup_cpu);
}

// #1096: an empty cgroup_cpu (a baseline taken before any watch) is the same gap.
#[test]
fn tracker_baseline_with_no_cgroup_entries_samples() {
    let (before, after) = throttled_files();
    let (r, sleeps) = report_counting_sleeps(64, "10.00", &before, &after, 500, Some(baseline_500ms_ago(&[])));
    assert_eq!(sleeps, 1);
    assert_eq!((r.verdict.as_str(), r.exit_code), ("hold", 3), "{}", r.reason);
}

// #1096: a baseline that has the entry is still used, with no sleep.
#[test]
fn tracker_baseline_with_this_cgroup_does_not_sleep() {
    let (before, after) = throttled_files();
    let b = baseline_500ms_ago(&[("/sys/fs/cgroup/job.scope", stat(1000, 100, 10))]);
    let (r, sleeps) = report_counting_sleeps(64, "10.00", &before, &after, 500, Some(b));
    assert_eq!(sleeps, 0);
    assert_eq!(r.verdict, "hold");
}

/// The quota is on `agent.slice` only; `job.scope` has none, so its own `cpu.stat` has no periods.
fn parent_quota(slice_stat: &'static str) -> Vec<(&'static str, &'static str)> {
    vec![
        ("/proc/self/cgroup", "0::/agent.slice/job.scope\n"),
        ("/sys/fs/cgroup/agent.slice/job.scope/cgroup.controllers", "cpu memory\n"),
        ("/sys/fs/cgroup/agent.slice/cpu.max", "200000 100000\n"),
        ("/sys/fs/cgroup/agent.slice/cpu.stat", slice_stat),
        ("/sys/fs/cgroup/agent.slice/cpu.pressure", "some avg10=99.00 avg60=1.00 avg300=0.00 total=1\n"),
        ("/sys/fs/cgroup/agent.slice/job.scope/cpu.max", "max 100000\n"),
        ("/sys/fs/cgroup/agent.slice/job.scope/cpu.pressure", IDLE_PSI),
        ("/sys/fs/cgroup/agent.slice/job.scope/cpu.stat", "usage_usec 1000\n"),
    ]
}

// #1093 review: throttling at a parent's quota is read where that quota is set; pressure stays
// on the leaf.
#[test]
fn throttling_at_a_parent_quota_is_judged_there() {
    let before = parent_quota("usage_usec 1000\nnr_periods 100\nnr_throttled 10\n");
    let src = Host { os: Kind::Linux, runner: &FakeRunner::new(), fs: &MapFs::new(before.clone()), cpus: 64, cgroup_pid: 0 }
        .cgroup_cpu_source()
        .expect("source");
    assert_eq!(
        (src.dir.as_str(), src.stat_dir.as_str(), src.quota_cpus),
        ("/sys/fs/cgroup/agent.slice/job.scope", "/sys/fs/cgroup/agent.slice", Some(2.0))
    );

    let after = parent_quota("usage_usec 501000\nnr_periods 110\nnr_throttled 17\n");
    let r = report(64, "10.00", &before, &after, 500);
    assert_eq!((r.verdict.as_str(), r.exit_code), ("backoff", 4), "{}", r.reason);
    assert_eq!(r.reason, "cgroup cpu throttled 70% of periods, at or above the backoff threshold 50%");
    let c = r.cgroup_cpu.expect("cgroup_cpu");
    assert_eq!((c.pressure_some_avg10, c.throttled_ratio, c.usage_ratio), (Some(0.5), Some(0.7), Some(0.5)));

    let after = parent_quota("usage_usec 501000\nnr_periods 110\nnr_throttled 14\n");
    let r = report(64, "10.00", &before, &after, 500);
    assert_eq!((r.verdict.as_str(), r.exit_code), ("hold", 3), "{}", r.reason);
}

// #1096: on equal quotas the directory nearest the leaf supplies cpu.stat, so throttling is read
// there; a strictly tighter ancestor still wins.
#[test]
fn equal_quotas_pick_the_stat_dir_nearest_the_leaf() {
    let src = |parent_max: &'static str| {
        let files = vec![
            ("/proc/self/cgroup", "0::/agent.slice/job.scope\n"),
            ("/sys/fs/cgroup/agent.slice/job.scope/cgroup.controllers", "cpu memory\n"),
            ("/sys/fs/cgroup/agent.slice/cpu.max", parent_max),
            ("/sys/fs/cgroup/agent.slice/job.scope/cpu.max", "200000 100000\n"),
            ("/sys/fs/cgroup/cpu.max", "200000 100000\n"),
        ];
        Host { os: Kind::Linux, runner: &FakeRunner::new(), fs: &MapFs::new(files), cpus: 64, cgroup_pid: 0 }
            .cgroup_cpu_source()
            .expect("source")
    };
    let tie = src("200000 100000\n");
    assert_eq!((tie.stat_dir.as_str(), tie.quota_cpus), ("/sys/fs/cgroup/agent.slice/job.scope", Some(2.0)));
    let tighter = src("100000 100000\n");
    assert_eq!((tighter.stat_dir.as_str(), tighter.quota_cpus), ("/sys/fs/cgroup/agent.slice", Some(1.0)));
}
