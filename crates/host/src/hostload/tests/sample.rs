use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use jiff::Timestamp;
use spectra_base::clock::{Clock, FakeClock, Sleeper};
use spectra_base::fs::{DirEntry, FileInfo, FileType, Fs};
use spectra_base::gojson::{GoDuration, GoTime};
use spectra_base::hostos::Kind;
use spectra_base::proc::FakeRunner;

use super::super::analyze::{self, Options};
use super::super::collect::Host;
use super::super::sample::*;
use crate::process::Info;

pub(super) fn stat_line(pid: i64, cpu_ticks: i64, start: i64) -> String {
    // utime=cpu_ticks stime=0; fields 3..24 after "(comm)".
    format!("{pid} (w) S 1 1 1 0 -1 0 0 0 0 0 {cpu_ticks} 0 0 0 20 0 1 0 {start} 0 0\n")
}

/// A mutable `/proc`: files that tests change while the clock is "sleeping".
#[derive(Default)]
pub(super) struct SharedFs(pub Mutex<BTreeMap<String, String>>);

impl SharedFs {
    pub fn set(&self, path: &str, content: String) {
        self.0.lock().expect("lock").insert(path.to_string(), content);
    }

    pub fn remove(&self, path: &str) {
        self.0.lock().expect("lock").remove(path);
    }
}

impl Fs for SharedFs {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        let key = path.to_str().unwrap_or_default();
        self.0.lock().expect("lock").get(key).map(|s| s.clone().into_bytes()).ok_or_else(|| io::Error::from_raw_os_error(2))
    }
    fn read_dir(&self, path: &Path) -> io::Result<Vec<DirEntry>> {
        let prefix = format!("{}/", path.to_str().unwrap_or_default().trim_end_matches('/'));
        let names: std::collections::BTreeSet<String> = self
            .0
            .lock()
            .expect("lock")
            .keys()
            .filter_map(|k| k.strip_prefix(&prefix))
            .map(|rest| rest.split('/').next().unwrap_or_default().to_string())
            .collect();
        Ok(names.into_iter().map(|name| DirEntry { name, file_type: FileType::Dir }).collect())
    }
    fn metadata(&self, _path: &Path) -> io::Result<FileInfo> {
        Err(io::Error::from_raw_os_error(2))
    }
    fn symlink_metadata(&self, _path: &Path) -> io::Result<FileInfo> {
        Err(io::Error::from_raw_os_error(2))
    }
    fn read_link(&self, _path: &Path) -> io::Result<PathBuf> {
        Err(io::Error::from_raw_os_error(2))
    }
}

/// Runs `on_sleep`, then moves the clock by the slept duration.
pub(super) struct TestSleeper {
    pub clock: Arc<FakeClock>,
    pub on_sleep: Box<dyn Fn() + Send + Sync>,
}

impl Sleeper for TestSleeper {
    fn sleep(&self, d: Duration) {
        (self.on_sleep)();
        self.clock.advance(d);
    }
}

pub(super) fn info(pid: i64, cpu: f64) -> Info {
    Info { pid, cpu_pct: cpu, ..Info::default() }
}

struct Fake {
    fs: Arc<SharedFs>,
    clock: Arc<FakeClock>,
    /// The processes the n-th collect call returns; the last repeats.
    rounds: Vec<Vec<Info>>,
    calls: std::cell::Cell<usize>,
}

impl Fake {
    fn new(files: &[(&str, String)], rounds: Vec<Vec<Info>>) -> Fake {
        let fs = Arc::new(SharedFs::default());
        for (k, v) in files {
            fs.set(k, v.clone());
        }
        Fake { fs, clock: Arc::new(FakeClock::new(Timestamp::from_second(1000).expect("time"))), rounds, calls: 0.into() }
    }

    fn collect(&self) -> Vec<Info> {
        let r = self.rounds[self.calls.get().min(self.rounds.len() - 1)].clone();
        self.calls.set(self.calls.get() + 1);
        r
    }

    fn sleeper(&self, on_sleep: impl Fn() + Send + Sync + 'static) -> TestSleeper {
        TestSleeper { clock: Arc::clone(&self.clock), on_sleep: Box::new(on_sleep) }
    }

    fn sample(&self, os: Kind, interval: GoDuration, sleeper: &TestSleeper) -> (Vec<Info>, GoDuration, CpuBasis, Option<HostCpuSample>) {
        let runner = FakeRunner::new();
        let fs: &dyn Fs = self.fs.as_ref();
        let collect = || self.collect();
        let s = Sampler {
            host: Host { os, runner: &runner, fs, cpus: 1, cgroup_pid: 0 },
            collect: &collect,
            clock: Some(self.clock.as_ref()),
            sleeper: Some(sleeper),
            baseline: None,
            before_sleep: None,
            cpu_ticks: None,
        };
        s.sample(interval)
    }
}

fn by_pid(procs: &[Info]) -> BTreeMap<i64, &Info> {
    procs.iter().map(|p| (p.pid, p)).collect()
}

fn ms(n: i64) -> GoDuration {
    GoDuration(n * 1_000_000)
}

// Go: TestSampleRecentOutranksFormerlyBusy.
#[test]
fn recent_cpu_outranks_a_formerly_busy_process() {
    // pid 1: day-old worker, lifetime 0.07%, burned 50 ticks in the window.
    // pid 2: formerly busy sleeper, lifetime 90%, no ticks in the window.
    let f = Fake::new(
        &[("/proc/1/stat", stat_line(1, 1000, 5)), ("/proc/2/stat", stat_line(2, 9000, 6))],
        vec![vec![info(1, 0.07), info(2, 90.0)]],
    );
    let fs = Arc::clone(&f.fs);
    let sleeper = f.sleeper(move || fs.set("/proc/1/stat", stat_line(1, 1050, 5)));
    let (procs, window, _, _) = f.sample(Kind::Linux, ms(500), &sleeper);
    assert_eq!(window, ms(500));
    let m = by_pid(&procs);
    assert_eq!((m[&1].cpu_pct, m[&2].cpu_pct), (100.0, 0.0));
    let a = analyze::analyze(
        &procs,
        &BTreeMap::new(),
        &Options { top_n: 2, roots: &[], exists: None, now: GoTime::zero(), boot_window: GoDuration(0) },
    );
    assert_eq!(a.top_cpu[0].pid, 1, "{:?}", a.top_cpu);
    assert!(a.cause.kind != analyze::CAUSE_NONE && a.cause.cpu_pct == 100.0, "{:?}", a.cause);
}

// Go: TestSampleSkipsReusedPID.
#[test]
fn a_reused_pid_is_not_diffed() {
    let f = Fake::new(&[("/proc/1/stat", stat_line(1, 5000, 5))], vec![vec![info(1, 42.0)]]);
    let fs = Arc::clone(&f.fs);
    // Same pid, different start time and a lower counter: a new process.
    let sleeper = f.sleeper(move || fs.set("/proc/1/stat", stat_line(1, 10, 99)));
    let (procs, window, _, _) = f.sample(Kind::Linux, ms(1000), &sleeper);
    assert_eq!((window, procs[0].cpu_pct), (GoDuration(0), 42.0), "collector value kept");
}

// Go: TestSampleGoneDroppedNewKept.
#[test]
fn exited_processes_are_dropped_and_new_ones_keep_the_collector_value() {
    let f = Fake::new(
        &[("/proc/1/stat", stat_line(1, 100, 5)), ("/proc/2/stat", stat_line(2, 100, 6))],
        vec![vec![info(1, 1.0), info(2, 2.0)], vec![info(1, 1.0), info(3, 7.0)]],
    );
    let fs = Arc::clone(&f.fs);
    let sleeper = f.sleeper(move || {
        fs.set("/proc/1/stat", stat_line(1, 110, 5));
        fs.remove("/proc/2/stat");
        fs.set("/proc/3/stat", stat_line(3, 500, 8));
    });
    let (procs, window, _, _) = f.sample(Kind::Linux, ms(1000), &sleeper);
    let m = by_pid(&procs);
    // The collector's second table lists pids 1 and 3; pid 2 is gone from it.
    assert!(!m.contains_key(&2) && procs.len() == 2, "{procs:?}");
    assert_eq!(m[&3].cpu_pct, 7.0, "new pid keeps the collector value");
    assert_eq!((m[&1].cpu_pct, window), (10.0, ms(1000)));
}

// Go: TestSampleDisabledAndMacOS.
#[test]
fn sampling_is_off_for_zero_and_for_macos() {
    for (name, os, interval) in [("zero", Kind::Linux, ms(0)), ("darwin", Kind::Darwin, ms(1000))] {
        let f = Fake::new(&[("/proc/1/stat", stat_line(1, 100, 5))], vec![vec![info(1, 33.0)]]);
        let fs = Arc::clone(&f.fs);
        let sleeper = f.sleeper(move || fs.set("/proc/1/stat", stat_line(1, 900, 5)));
        let (procs, window, _, _) = f.sample(os, interval, &sleeper);
        assert_eq!((window, procs[0].cpu_pct, f.calls.get()), (GoDuration(0), 33.0, 1), "{name}");
    }
}

// Go: TestSampleBasis.
#[test]
fn the_basis_says_what_the_cpu_means() {
    let mk = || Fake::new(&[("/proc/1/stat", stat_line(1, 100, 5))], vec![vec![info(1, 33.0)]]);
    let noop = |f: &Fake| f.sleeper(|| {});
    let f = mk();
    assert_eq!(f.sample(Kind::Darwin, ms(1000), &noop(&f)).2, CpuBasis::Recent);
    let f = mk();
    assert_eq!(f.sample(Kind::Linux, ms(0), &noop(&f)).2, CpuBasis::Lifetime, "--sample 0");
    let f = mk();
    let fs = Arc::clone(&f.fs);
    let sleeper = f.sleeper(move || fs.set("/proc/1/stat", stat_line(1, 150, 5)));
    let (_, w, b, _) = f.sample(Kind::Linux, ms(1000), &sleeper);
    assert_eq!((b, w), (CpuBasis::Window, ms(1000)));
    // Nothing diffable: falls back to lifetime.
    let f = mk();
    let fs = Arc::clone(&f.fs);
    let sleeper = f.sleeper(move || fs.remove("/proc/1/stat"));
    let (_, w, b, _) = f.sample(Kind::Linux, ms(1000), &sleeper);
    assert_eq!((b, w), (CpuBasis::Lifetime, GoDuration(0)), "undiffable");
    assert_eq!((CpuBasis::Window.as_str(), CpuBasis::Recent.as_str(), CpuBasis::Lifetime.as_str()), ("window", "recent", "lifetime"));
}

// Go: TestSampleStartedInsideWindow.
#[test]
fn a_process_started_inside_the_window_is_scored_on_all_its_cpu() {
    let at = |ms_before: i64| GoTime::utc(Timestamp::from_millisecond(1_000_000 - ms_before).expect("time"));
    let f = Fake::new(
        &[
            ("/proc/1/stat", stat_line(1, 1000, 5)),
            ("/proc/2/stat", stat_line(2, 1, 6)), // unreadable in the first reading, old
        ],
        vec![
            vec![info(1, 1.0)],
            vec![
                info(1, 1.0),
                // Lifetime of ~0.02s: the collector says 150%.
                Info { start_time: at(500), ..info(3, 150.0) },
                Info { start_time: at(3_600_000), ..info(2, 12.0) },
            ],
        ],
    );
    let fs = Arc::clone(&f.fs);
    let sleeper = f.sleeper(move || {
        fs.set("/proc/1/stat", stat_line(1, 1090, 5)); // 90 ticks / 1s = 90%
        fs.set("/proc/3/stat", stat_line(3, 2, 8)); // 2 ticks over 1s = 2%
    });
    let (procs, _, _, _) = f.sample(Kind::Linux, ms(1000), &sleeper);
    let m = by_pid(&procs);
    assert_eq!(m[&3].cpu_pct, 2.0, "new pid cpu");
    assert_eq!(m[&2].cpu_pct, 12.0, "old unreadable pid keeps the collector value");
    let a = analyze::analyze(
        &procs,
        &BTreeMap::new(),
        &Options { top_n: 1, roots: &[], exists: None, now: GoTime::zero(), boot_window: GoDuration(0) },
    );
    assert_eq!(a.top_cpu[0].pid, 1, "steady 90% process outranks: {:?}", a.top_cpu);
}

#[test]
fn host_cpu_on_macos_is_measured_over_the_sample_window() {
    use crate::hostcpu::from_mach;
    use std::cell::Cell;
    let f = Fake::new(&[("/proc/1/stat", stat_line(1, 100, 5))], vec![vec![info(1, 33.0)]]);
    let runner = FakeRunner::new();
    let fs: &dyn Fs = f.fs.as_ref();
    let collect = || f.collect();
    let sleeper = f.sleeper(|| {});
    // 30 user + 10 system + 60 idle ticks: 40% busy.
    let samples = [[1000, 500, 8000, 0], [1300, 600, 8600, 0]];
    let next = Cell::new(0usize);
    let ticks = || {
        let i = next.get().min(samples.len() - 1);
        next.set(i + 1);
        Some(from_mach(samples[i]))
    };
    let s = Sampler {
        host: Host { os: Kind::Darwin, runner: &runner, fs, cpus: 1, cgroup_pid: 0 },
        collect: &collect,
        clock: Some(f.clock.as_ref()),
        sleeper: Some(&sleeper),
        baseline: None,
        before_sleep: None,
        cpu_ticks: Some(&ticks),
    };
    let (procs, window, basis, host) = s.sample(ms(500));
    assert_eq!((procs[0].cpu_pct, window, basis), (33.0, GoDuration(0), CpuBasis::Recent));
    let host = host.expect("host CPU");
    assert_eq!(host.window_ms, 500);
    assert!((host.pct - 40.0).abs() < 1e-9, "{}", host.pct);
    // Without ticks the source is not read and the window is not slept.
    let no_ticks = Sampler {
        host: Host { os: Kind::Darwin, runner: &runner, fs, cpus: 1, cgroup_pid: 0 },
        collect: &collect,
        clock: Some(f.clock.as_ref()),
        sleeper: Some(&sleeper),
        baseline: None,
        before_sleep: None,
        cpu_ticks: None,
    };
    assert_eq!(no_ticks.sample(ms(500)).3, None);
}

#[test]
fn a_held_baseline_replaces_the_first_reading_and_the_sleep() {
    // The baseline is exercised through the tracker in tracker.rs; here a hand-made one.
    let f = Fake::new(
        &[("/proc/1/stat", stat_line(1, 1000, 5)), ("/proc/2/stat", stat_line(2, 9000, 6))],
        vec![vec![info(1, 0.07), info(2, 90.0)]],
    );
    let runner = FakeRunner::new();
    let fs: &dyn Fs = f.fs.as_ref();
    let collect = || f.collect();
    // Take the "held" reading, then let a second pass.
    let tracker = super::tracker::tracker_for(&f.fs, &f.clock);
    tracker.record();
    f.clock.advance(Duration::from_secs(1));
    f.fs.set("/proc/1/stat", stat_line(1, 1050, 5));
    let baseline = |w: Duration| tracker.baseline(w);
    let s = Sampler {
        host: Host { os: Kind::Linux, runner: &runner, fs, cpus: 1, cgroup_pid: 0 },
        collect: &collect,
        clock: Some(f.clock.as_ref()),
        sleeper: None,
        baseline: Some(&baseline),
        before_sleep: None,
        cpu_ticks: None,
    };
    let (procs, window, basis, _) = s.sample(ms(500));
    assert_eq!((basis, window), (CpuBasis::Window, GoDuration(1_000_000_000)), "window over the 1s since the baseline");
    let m = by_pid(&procs);
    assert_eq!((m[&1].cpu_pct, m[&2].cpu_pct), (50.0, 0.0));
    assert_eq!(f.calls.get(), 1, "collected once");
    let _ = f.clock.now();
}
