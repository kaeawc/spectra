//! Recent CPU on Linux (Go's `sample.go`), where the collector only supplies a whole-lifetime
//! average. macOS `ps` already reports a decaying recent average, so [`Sampler::sample`] returns
//! its result untouched there.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use jiff::Timestamp;
use serde::Serialize;
use spectra_base::clock::{Clock, Sleeper};
use spectra_base::fs::Fs;
use spectra_base::gojson::GoDuration;
use spectra_base::hostos::Kind;

use super::cgroupcpu::CpuStatReading;
use super::collect::Host;
use crate::process::{Info, LINUX_CLK_TCK, duration_seconds, parse_linux_cpu_times, sub_nanos};

/// One process's cumulative CPU and start time, both in clock ticks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CpuTimes {
    pub cpu: i64,
    pub start: i64,
}

/// One earlier reading of every process's cumulative CPU.
#[derive(Clone, Debug)]
pub struct Baseline {
    pub at: Timestamp,
    pub(crate) times: BTreeMap<i64, CpuTimes>,
    /// The `cpu.stat` of each cgroup directory the tracker was asked to watch, keyed by
    /// directory; the cgroup CPU check diffs against it when the baseline replaces the sleep.
    pub cgroup_cpu: BTreeMap<String, CpuStatReading>,
}

/// What a process's CPU% means.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CpuBasis {
    /// A Linux delta over a measured window.
    Window,
    /// macOS `ps`'s decaying recent average.
    Recent,
    /// A Linux whole-lifetime average: sampling was off or nothing could be diffed.
    Lifetime,
}

impl CpuBasis {
    pub fn as_str(self) -> &'static str {
        match self {
            CpuBasis::Window => "window",
            CpuBasis::Recent => "recent",
            CpuBasis::Lifetime => "lifetime",
        }
    }
}

/// The whole-second precision of process start times.
const START_TOLERANCE_NS: i128 = 1_000_000_000;

/// Measures recent CPU on Linux.
pub struct Sampler<'a> {
    pub host: Host<'a>,
    pub collect: &'a dyn Fn() -> Vec<Info>,
    pub clock: Option<&'a dyn Clock>,
    pub sleeper: Option<&'a dyn Sleeper>,
    /// When it has a reading at least the window old, replaces the first reading and the sleep.
    pub baseline: Option<&'a dyn Fn(Duration) -> Option<Baseline>>,
    /// Runs just before the sleep, so a caller can take its own first reading of the window.
    /// It does not run when `baseline` replaces the sleep.
    pub before_sleep: Option<&'a dyn Fn()>,
}

impl Sampler<'_> {
    /// Collects processes and, on Linux with a positive interval, replaces each surviving
    /// process's CPU% with its CPU use over the window between two `/proc` readings. Processes
    /// are matched by pid and start time so a reused pid is not diffed; processes that exited
    /// are dropped. A process that started inside the window is scored on all its CPU over the
    /// window; one that was merely unreadable in the first reading keeps the collector value.
    /// The returned window is zero unless the basis is [`CpuBasis::Window`].
    pub fn sample(&self, interval: GoDuration) -> (Vec<Info>, GoDuration, CpuBasis) {
        if self.host.os() != Kind::Linux {
            return ((self.collect)(), GoDuration(0), CpuBasis::Recent);
        }
        let Some(clock) = self.clock.filter(|_| interval.0 > 0) else {
            return ((self.collect)(), GoDuration(0), CpuBasis::Lifetime);
        };
        let interval_d = Duration::from_nanos(u64::try_from(interval.0).unwrap_or(0));
        let (before, t0) = match self.baseline.and_then(|b| b(interval_d)) {
            Some(b) => (b.times, b.at),
            None => {
                let Some(sleeper) = self.sleeper else {
                    return ((self.collect)(), GoDuration(0), CpuBasis::Lifetime);
                };
                let before = self.read_times(&(self.collect)());
                let t0 = clock.now();
                if let Some(f) = self.before_sleep {
                    f();
                }
                sleeper.sleep(interval_d);
                (before, t0)
            }
        };
        let mut procs = (self.collect)();
        let after = self.read_times(&procs);
        let window = GoDuration(sub_nanos(clock.now().as_nanosecond(), t0.as_nanosecond()));
        if window.0 <= 0 {
            return (procs, GoDuration(0), CpuBasis::Lifetime);
        }
        let mut diffed = 0;
        for p in &mut procs {
            if apply_window(p, &before, &after, t0, window) {
                diffed += 1;
            }
        }
        if diffed == 0 {
            return (procs, GoDuration(0), CpuBasis::Lifetime);
        }
        (procs, window, CpuBasis::Window)
    }

    fn read_times(&self, procs: &[Info]) -> BTreeMap<i64, CpuTimes> {
        procs.iter().filter_map(|p| read_times(self.host.fs, p.pid).map(|ct| (p.pid, ct))).collect()
    }
}

/// Reads one process's [`CpuTimes`] from `/proc/<pid>/stat`.
pub(crate) fn read_times(fs: &dyn Fs, pid: i64) -> Option<CpuTimes> {
    let data = fs.read(Path::new(&format!("/proc/{pid}/stat"))).ok()?;
    parse_linux_cpu_times(&data).map(|(cpu, start)| CpuTimes { cpu, start })
}

/// Rewrites `p`'s CPU% from the two readings and reports whether it did.
fn apply_window(
    p: &mut Info,
    before: &BTreeMap<i64, CpuTimes>,
    after: &BTreeMap<i64, CpuTimes>,
    t0: Timestamp,
    window: GoDuration,
) -> bool {
    let Some(b) = after.get(&p.pid) else { return false };
    let ticks = match before.get(&p.pid) {
        Some(a) if a.start == b.start && b.cpu >= a.cpu => b.cpu - a.cpu,
        // Started inside the window, so all of its CPU was accrued in it. The tolerance covers
        // start times having whole-second precision.
        None if !p.start_time.is_zero() && p.start_time.instant.as_nanosecond() >= t0.as_nanosecond() - START_TOLERANCE_NS => b.cpu,
        _ => return false,
    };
    p.cpu_pct = 100.0 * (ticks as f64 / LINUX_CLK_TCK as f64) / duration_seconds(window.0);
    p.cpu_percent = 0.0;
    true
}
