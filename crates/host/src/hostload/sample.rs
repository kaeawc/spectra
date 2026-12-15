//! Recent CPU on Linux (Go's `sample.go`), where the collector only supplies a whole-lifetime
//! average. macOS `ps` already reports a decaying recent average, so [`Sampler::sample`] leaves
//! per-process CPU untouched there, but still measures host-wide CPU over the window when the
//! source supplies tick readings.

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
use crate::hostcpu::{self, Ticks};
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

/// Host-wide CPU over the sample window: busy share in percent and the measured window.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HostCpuSample {
    pub pct: f64,
    pub window_ms: i64,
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
    /// Host CPU ticks outside the filesystem seam (macOS); `None` disables host CPU sampling
    /// there. Linux reads `/proc/stat` through `host.fs`.
    pub cpu_ticks: Option<&'a dyn Fn() -> Option<Ticks>>,
}

impl Sampler<'_> {
    /// Collects processes and, on Linux with a positive interval, replaces each surviving
    /// process's CPU% with its CPU use over the window between two `/proc` readings. Processes
    /// are matched by pid and start time so a reused pid is not diffed; processes that exited
    /// are dropped. A process that started inside the window is scored on all its CPU over the
    /// window; one that was merely unreadable in the first reading keeps the collector value.
    /// The returned window is zero unless the basis is [`CpuBasis::Window`]. The host-wide CPU
    /// sample is present only when ticks were read on both ends of a positive window.
    pub fn sample(&self, interval: GoDuration) -> (Vec<Info>, GoDuration, CpuBasis, Option<HostCpuSample>) {
        if self.host.os() != Kind::Linux {
            let host_cpu = self.sample_macos_host_cpu(interval);
            return ((self.collect)(), GoDuration(0), CpuBasis::Recent, host_cpu);
        }
        let Some(clock) = self.clock.filter(|_| interval.0 > 0) else {
            return ((self.collect)(), GoDuration(0), CpuBasis::Lifetime, None);
        };
        let interval_d = Duration::from_nanos(u64::try_from(interval.0).unwrap_or(0));
        let mut before_ticks = None;
        let (before, t0) = match self.baseline.and_then(|b| b(interval_d)) {
            Some(b) => (b.times, b.at),
            None => {
                let Some(sleeper) = self.sleeper else {
                    return ((self.collect)(), GoDuration(0), CpuBasis::Lifetime, None);
                };
                let before = self.read_times(&(self.collect)());
                before_ticks = hostcpu::read(Kind::Linux, self.host.fs);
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
        let after_ticks = before_ticks.and_then(|_| hostcpu::read(Kind::Linux, self.host.fs));
        let window = GoDuration(sub_nanos(clock.now().as_nanosecond(), t0.as_nanosecond()));
        if window.0 <= 0 {
            return (procs, GoDuration(0), CpuBasis::Lifetime, None);
        }
        let host_cpu = before_ticks
            .zip(after_ticks)
            .and_then(|(b, a)| hostcpu::between(&b, &a).map(|c| HostCpuSample { pct: 100.0 * c.busy(), window_ms: window.0 / 1_000_000 }));
        let mut diffed = 0;
        for p in &mut procs {
            if apply_window(p, &before, &after, t0, window) {
                diffed += 1;
            }
        }
        if diffed == 0 {
            return (procs, GoDuration(0), CpuBasis::Lifetime, host_cpu);
        }
        (procs, window, CpuBasis::Window, host_cpu)
    }

    /// Host-wide CPU on macOS: read `before` ticks, sleep out the interval, read `after` ticks.
    /// Missing ticks or a non-positive window yield `None` without sleeping more.
    fn sample_macos_host_cpu(&self, interval: GoDuration) -> Option<HostCpuSample> {
        if interval.0 <= 0 {
            return None;
        }
        let clock = self.clock?;
        let sleeper = self.sleeper?;
        let ticks = self.cpu_ticks?;
        let before = ticks()?;
        let t0 = clock.now();
        let interval_d = Duration::from_nanos(u64::try_from(interval.0).ok()?);
        sleeper.sleep(interval_d);
        let after = ticks()?;
        let window = sub_nanos(clock.now().as_nanosecond(), t0.as_nanosecond());
        if window <= 0 {
            return None;
        }
        let cpu = hostcpu::between(&before, &after)?;
        Some(HostCpuSample { pct: 100.0 * cpu.busy(), window_ms: window / 1_000_000 })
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
