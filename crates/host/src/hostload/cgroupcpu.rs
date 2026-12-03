//! The cgroup's own CPU check (#1032). The host load verdict compares host-wide `/proc/loadavg`
//! with the host's CPUs, so it cannot see a container that is saturating or being throttled at
//! its own quota. This check reads the cgroup v2 `cpu.pressure` and the change in `cpu.stat` over
//! the sample window, and can only make the verdict stricter.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use super::verdict::{
    CGROUP_CPU_PRESSURE_BACKOFF, CGROUP_CPU_PRESSURE_HOLD, CGROUP_CPU_THROTTLED_BACKOFF, CGROUP_CPU_THROTTLED_HOLD, CGROUP_CPU_USAGE_HOLD,
    Verdict, fmt_f,
};
use crate::goerr::parse_uint;

/// The `cgroup_cpu` object of the load report: present only on Linux with cgroup v2 when the
/// cgroup's `cpu.pressure` or two `cpu.stat` readings could be read.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CgroupCpu {
    /// `cpu.pressure` "some" avg10, in percent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pressure_some_avg10: Option<f64>,
    /// Throttled periods over all periods in the window; absent without a quota or a window.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub throttled_ratio: Option<f64>,
    /// CPU used in the window over what the quota allows in it; absent without a quota or a
    /// window.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage_ratio: Option<f64>,
    /// The tightest `cpu.max` on the cgroup or an ancestor; absent when unlimited.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quota_cpus: Option<f64>,
    pub verdict: String,
}

/// The `cpu.stat` counters the check diffs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuStat {
    pub usage_usec: u64,
    /// Absent when the cgroup has no bandwidth limit of its own.
    pub nr_periods: Option<u64>,
    pub nr_throttled: Option<u64>,
}

/// One `cpu.stat` reading and when it was taken, held with a tracker's [`super::Baseline`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuStatReading {
    pub stat: CpuStat,
    pub at: Timestamp,
}

/// Parses `cpu.stat`; `None` without `usage_usec`.
pub fn parse_cpu_stat(data: &[u8]) -> Option<CpuStat> {
    let text = String::from_utf8_lossy(data);
    let (mut usage, mut periods, mut throttled) = (None, None, None);
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() != 2 {
            continue;
        }
        let v = parse_uint(f[1]).ok();
        match f[0] {
            "usage_usec" => usage = v,
            "nr_periods" => periods = v,
            "nr_throttled" => throttled = v,
            _ => {}
        }
    }
    Some(CpuStat { usage_usec: usage?, nr_periods: periods, nr_throttled: throttled })
}

/// Two `cpu.stat` readings `nanos` apart.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CpuWindow {
    pub before: CpuStat,
    pub after: CpuStat,
    pub nanos: i128,
}

/// The check's outcome: the report object, its verdict, and the reason when it is not admit.
#[derive(Clone, Debug, PartialEq)]
pub struct CgroupCpuCheck {
    pub report: CgroupCpu,
    pub verdict: Verdict,
    pub reason: Option<String>,
}

/// Builds the check from what could be read; `None` when nothing could. Without a quota only the
/// pressure applies; without a window (sampling off, or no first reading) likewise.
pub fn measure(pressure: Option<f64>, quota_cpus: Option<f64>, window: Option<CpuWindow>) -> Option<CgroupCpuCheck> {
    if pressure.is_none() && window.is_none() {
        return None;
    }
    let mut report = CgroupCpu { pressure_some_avg10: pressure, quota_cpus, ..CgroupCpu::default() };
    if let (Some(q), Some(w)) = (quota_cpus.filter(|&q| q > 0.0), window.filter(|w| w.nanos > 0)) {
        report.throttled_ratio = throttled_ratio(&w.before, &w.after);
        let used = w.after.usage_usec.checked_sub(w.before.usage_usec);
        report.usage_ratio = used.map(|u| u as f64 / (w.nanos as f64 / 1000.0 * q));
    }
    let (verdict, reason) = decide(&report);
    report.verdict = verdict.as_str().to_string();
    Some(CgroupCpuCheck { report, verdict, reason })
}

fn throttled_ratio(before: &CpuStat, after: &CpuStat) -> Option<f64> {
    let periods = after.nr_periods?.checked_sub(before.nr_periods?)?;
    let throttled = after.nr_throttled?.checked_sub(before.nr_throttled?)?;
    (periods > 0).then(|| throttled as f64 / periods as f64)
}

/// The worst of the pressure, throttling and usage parts; on a tie the first of them names the
/// reason. A value exactly at a threshold trips it.
fn decide(c: &CgroupCpu) -> (Verdict, Option<String>) {
    let mut parts: Vec<(Verdict, String)> = Vec::new();
    if let Some(p) = c.pressure_some_avg10 {
        let (v, t) = level(p, CGROUP_CPU_PRESSURE_HOLD, Some(CGROUP_CPU_PRESSURE_BACKOFF));
        parts.push((v, format!("cgroup cpu pressure {} is at or above the {v} threshold {}", fmt_f(p, 2), fmt_f(t, 2))));
    }
    if let Some(r) = c.throttled_ratio {
        let (v, t) = level(r, CGROUP_CPU_THROTTLED_HOLD, Some(CGROUP_CPU_THROTTLED_BACKOFF));
        parts.push((v, format!("cgroup cpu throttled {}% of periods, at or above the {v} threshold {}%", pct(r), pct(t))));
    }
    if let (Some(u), Some(q)) = (c.usage_ratio, c.quota_cpus) {
        let (v, t) = level(u, CGROUP_CPU_USAGE_HOLD, None);
        parts.push((
            v,
            format!("cgroup cpu usage is {}% of the {}-CPU quota, at or above the {v} threshold {}%", pct(u), fmt_f(q, 2), pct(t)),
        ));
    }
    let worst = parts.iter().map(|(v, _)| *v).max().unwrap_or(Verdict::Admit);
    let reason = parts.into_iter().find(|(v, _)| *v == worst && worst != Verdict::Admit).map(|(_, r)| r);
    (worst, reason)
}

/// The verdict `v` earns and the threshold it reached.
fn level(v: f64, hold: f64, backoff: Option<f64>) -> (Verdict, f64) {
    match backoff {
        Some(b) if v >= b => (Verdict::Backoff, b),
        _ if v >= hold => (Verdict::Hold, hold),
        _ => (Verdict::Admit, hold),
    }
}

fn pct(r: f64) -> String {
    fmt_f(r * 100.0, 0)
}
