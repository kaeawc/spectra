//! Per-process CPU over a window on the real host (Go's `sample.go`). Linux reuses
//! [`crate::hostload`]'s two `/proc/<pid>/stat` readings; macOS diffs the cumulative CPU time
//! `ps -o time` reports, since ps's own `%cpu` is a decaying average.

use std::collections::BTreeMap;
use std::time::Duration;

use spectra_base::clock::{Clock, Sleeper};
use spectra_base::fs::Fs;
use spectra_base::gojson::GoDuration;
use spectra_base::hostos::{Kind, Unsupported};
use spectra_base::proc::{self, Cmd, Runner};

use super::{BASIS_WINDOW, START_TOLERANCE_NS, Sample};
use crate::hostload::{Baseline, CpuBasis, Host, Sampler};
use crate::process::{Info, duration_seconds, sub_nanos};

/// Measures per-process CPU over a window.
pub struct HostSampler<'a> {
    /// [`Kind::Unknown`] means the host.
    pub os: Kind,
    pub runner: &'a dyn Runner,
    pub fs: &'a dyn Fs,
    /// The logical CPU count (Linux's cgroup-aware readings use it).
    pub cpus: usize,
    pub collect: &'a dyn Fn() -> Vec<Info>,
    pub clock: &'a dyn Clock,
    pub sleeper: &'a dyn Sleeper,
    /// Why the wait was cut short (Go's `ctx.Err()`), when it was.
    pub cancelled: &'a dyn Fn() -> Option<String>,
    /// An earlier CPU reading (a [`crate::hostload::Tracker`]'s) that spares Linux the window's
    /// wait; `None` always samples live.
    pub baseline: Option<&'a dyn Fn(Duration) -> Option<Baseline>>,
}

impl HostSampler<'_> {
    /// Go's `Sample`: collects the process table and CPU over `window`.
    pub fn sample(&self, window: Duration) -> Result<Sample, String> {
        if window.is_zero() {
            return Err("sample window must be positive".to_string());
        }
        let os = self.os.resolve();
        let s = match os {
            Kind::Linux => self.sample_linux(window),
            Kind::Darwin => self.sample_darwin(window)?,
            Kind::Unknown => return Err(Unsupported::new("idle sampling", os).to_string()),
        };
        if let Some(e) = (self.cancelled)() {
            return Err(format!("sampling CPU: {e}"));
        }
        Ok(s)
    }

    fn sample_linux(&self, window: Duration) -> Sample {
        let host = Host { os: Kind::Linux, runner: self.runner, fs: self.fs, cpus: self.cpus, cgroup_pid: 0 };
        let ls = Sampler {
            host,
            collect: self.collect,
            clock: Some(self.clock),
            sleeper: Some(self.sleeper),
            baseline: self.baseline,
            before_sleep: None,
            cpu_ticks: None,
        };
        let (procs, win, basis, _) = ls.sample(GoDuration::from_std(window));
        let mut s = Sample {
            window: Duration::from_nanos(u64::try_from(win.0).unwrap_or(0)),
            basis: basis.as_str().to_string(),
            procs,
            ..Sample::default()
        };
        if basis == CpuBasis::Window {
            s.cpu = s.procs.iter().map(|p| (p.pid, p.cpu_pct)).collect();
        }
        s
    }

    fn sample_darwin(&self, window: Duration) -> Result<Sample, String> {
        let before = self.ps_times()?;
        let t0 = self.clock.now();
        self.sleeper.sleep(window);
        let procs = (self.collect)();
        let after = self.ps_times()?;
        let win = sub_nanos(self.clock.now().as_nanosecond(), t0.as_nanosecond());
        let mut s = Sample {
            procs,
            basis: BASIS_WINDOW.to_string(),
            window: Duration::from_nanos(u64::try_from(win).unwrap_or(0)),
            ..Sample::default()
        };
        if win <= 0 {
            s.basis = "none".to_string();
            s.window = Duration::ZERO;
            return Ok(s);
        }
        let new_since = t0.as_nanosecond() - i128::from(START_TOLERANCE_NS);
        for p in &s.procs {
            let Some(&b) = after.get(&p.pid) else { continue };
            let started = !p.start_time.is_zero() && p.start_time.instant.as_nanosecond() >= new_since;
            let used = match before.get(&p.pid) {
                // New, or a reused pid: all its CPU accrued inside the window.
                _ if started => b,
                Some(&a) if b >= a => b - a,
                _ => continue,
            };
            s.cpu.insert(p.pid, 100.0 * duration_seconds(used) / duration_seconds(win));
        }
        Ok(s)
    }

    fn ps_times(&self) -> Result<BTreeMap<i64, i64>, String> {
        let out = proc::output(self.runner, &Cmd::new("ps", ["-axo", "pid=,time="])).map_err(|e| format!("ps: {e}"))?;
        Ok(parse_ps_times(&out))
    }
}

/// Go's `ParsePsTimes`: `ps -o pid=,time=` rows as cumulative CPU time in nanoseconds.
pub fn parse_ps_times(out: &[u8]) -> BTreeMap<i64, i64> {
    let mut res = BTreeMap::new();
    for line in String::from_utf8_lossy(out).lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let [pid, time] = f.as_slice() else { continue };
        let Ok(pid) = crate::goerr::parse_int(pid) else { continue };
        if let Some(d) = parse_cpu_time(time) {
            res.insert(pid, d);
        }
    }
    res
}

/// Go's `ParseCPUTime`: ps's `[[dd-]hh:]mm:ss[.cc]` cumulative CPU time in nanoseconds.
pub fn parse_cpu_time(s: &str) -> Option<i64> {
    let (days, s) = match s.split_once('-') {
        Some((d, rest)) => {
            let n = crate::goerr::parse_int(d).ok().filter(|n| *n >= 0)?;
            (n, rest)
        }
        None => (0, s),
    };
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() < 2 || parts.len() > 3 {
        return None;
    }
    let sec = crate::goerr::parse_float(parts[parts.len() - 1]).ok().filter(|s| *s >= 0.0)?;
    let mut total = (days * 86400) as f64 + sec;
    let mut mult = 60.0;
    for part in parts[..parts.len() - 1].iter().rev() {
        let n = crate::goerr::parse_int(part).ok().filter(|n| *n >= 0)?;
        total += n as f64 * mult;
        mult *= 60.0;
    }
    Some((total * 1e9) as i64)
}
