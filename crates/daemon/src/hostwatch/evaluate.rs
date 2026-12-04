//! Turning a window of host samples into alert conditions (Go's `evaluate.go`).

use spectra_base::gojson::GoTime;
use spectra_base::hostos::Kind;

use super::config::Config;
use super::model::{Condition, Sample};

const FIVE_MINUTES_NANOS: i64 = 5 * 60_000_000_000;
const MINUTE_NANOS: i64 = 60_000_000_000;

/// `a - b` in nanoseconds, saturating as Go's `Time.Sub` does.
pub(super) fn sub_nanos(a: &GoTime, b: &GoTime) -> i64 {
    let d = a.instant.as_nanosecond() - b.instant.as_nanosecond();
    i64::try_from(d).unwrap_or(if d < 0 { i64::MIN } else { i64::MAX })
}

/// Go's `Duration.Minutes`: whole minutes plus the fraction, so the float arithmetic matches.
pub(super) fn minutes(nanos: i64) -> f64 {
    (nanos / MINUTE_NANOS) as f64 + (nanos % MINUTE_NANOS) as f64 / (60.0 * 1e9)
}

/// The conditions `window`'s newest sample trips under `cfg` on an `os` host, sorted by key (Go's
/// `Evaluate`).
pub fn evaluate(cfg: &Config, window: &[Sample], os: Kind) -> Vec<Condition> {
    let Some(s) = window.last() else { return Vec::new() };
    let mut out = eval_load(cfg, window, s);
    out.extend(eval_memory(cfg, window, s));
    out.extend(eval_limits(cfg, s));
    out.extend(eval_disk_thermal(cfg, window, s, os));
    out.extend(eval_kinds(cfg, window, s));
    out.sort_by(|a, b| a.key.cmp(&b.key));
    out
}

fn eval_load(c: &Config, w: &[Sample], s: &Sample) -> Vec<Condition> {
    if s.ncpu <= 0 {
        return Vec::new();
    }
    let n = s.ncpu as f64;
    let mut out = Vec::new();
    let detail = || format!("1-minute load {:.1} across {} CPUs", s.load1, s.ncpu);
    if sustained(w, c.load.sustain, |x| x.load1 > c.load.critical_multiple * n) {
        out.push(Condition::new("load.high", "critical", "Host load is critical", detail()));
    } else if sustained(w, c.load.sustain, |x| x.load1 > c.load.warn_multiple * n) {
        out.push(Condition::new("load.high", "warn", "Host load is high", detail()));
    }
    if s.load1 > n && slope(w, c.load.trend_minutes.saturating_mul(MINUTE_NANOS)) > c.load.trend_slope_multiple * n {
        out.push(Condition::new("load.climbing", "warn", "Load climbing", format!("1-minute load {:.1} is rising", s.load1)));
    }
    out
}

fn eval_memory(c: &Config, w: &[Sample], s: &Sample) -> Vec<Condition> {
    let mut out = Vec::new();
    let swap = format!("swap {:.0} MiB", s.swap_used_mb);
    if s.memory_pressure == "critical" {
        out.push(Condition::new("memory.pressure", "critical", "Memory pressure is critical", swap));
    } else if sustained(w, c.memory.warn_sustain, |x| x.memory_pressure == "warn") {
        out.push(Condition::new("memory.pressure", "warn", "Memory pressure is elevated", swap));
    }
    for x in w.iter().rev().skip(1) {
        if sub_nanos(&s.at, &x.at) > FIVE_MINUTES_NANOS {
            break;
        }
        if s.swap_used_mb - x.swap_used_mb > c.memory.swap_growth_mb {
            out.push(Condition::new(
                "memory.swap_growth",
                "warn",
                "Swap growing quickly",
                format!("swap grew {:.0} MiB", s.swap_used_mb - x.swap_used_mb),
            ));
            break;
        }
    }
    out
}

fn eval_limits(c: &Config, s: &Sample) -> Vec<Condition> {
    let mut out = Vec::new();
    for (key, v) in s.limits.iter().flatten() {
        if key == "procs" || key == "procs_per_uid" || v.limit <= 0 {
            continue;
        }
        let detail = format!("{key}: {:.0}%", v.pct);
        if v.pct > c.limits.critical_pct {
            out.push(Condition::new(format!("limit:{key}"), "critical", "Resource limit near exhaustion", detail));
        } else if v.pct > c.limits.warn_pct {
            out.push(Condition::new(format!("limit:{key}"), "warn", "Resource limit elevated", detail));
        }
    }
    out
}

/// While a GB threshold is still its default, a small disk also needs to be below these percents
/// free to alert: the absolute thresholds alone would call a 10 GB disk with 4 GB (40%) free
/// critical. Every disk of 100 GB or more crosses the default absolute thresholds below these, so
/// it alerts exactly as before. A threshold the user configured alerts on the absolute GB alone.
const DISK_WARN_PCT: f64 = 20.0;
const DISK_CRITICAL_PCT: f64 = 10.0;

fn eval_disk_thermal(c: &Config, w: &[Sample], s: &Sample, os: Kind) -> Vec<Condition> {
    let mut out = Vec::new();
    let defaults = Config::default().disk;
    let low = |gb: f64, default_gb: f64, pct: f64| {
        let gated = gb.to_bits() == default_gb.to_bits();
        s.data_free_gb >= 0.0 && s.data_free_gb < gb && (!gated || s.data_free_pct.is_none_or(|p| p < pct))
    };
    let (full, low_title) =
        if os.resolve() == Kind::Darwin { ("Data disk nearly full", "Data disk low") } else { ("Disk nearly full", "Disk low") };
    let detail = || match s.data_free_pct {
        Some(p) => format!("{:.1} GB free ({p:.0}%)", s.data_free_gb),
        None => format!("{:.1} GB free", s.data_free_gb),
    };
    if low(c.disk.critical_gb, defaults.critical_gb, DISK_CRITICAL_PCT) {
        out.push(Condition::new("disk.free", "critical", full, detail()));
    } else if low(c.disk.warn_gb, defaults.warn_gb, DISK_WARN_PCT) {
        out.push(Condition::new("disk.free", "warn", low_title, detail()));
    }
    if sustained(w, c.thermal.sustain, |x| x.thermal_throttled) {
        out.push(Condition::new("thermal.throttled", "warn", "CPU thermally throttled", "thermal speed limit active"));
    }
    out
}

fn eval_kinds(c: &Config, w: &[Sample], s: &Sample) -> Vec<Condition> {
    let mut out = Vec::new();
    for (kind, stat) in s.kinds.iter().flatten() {
        if kind != "other"
            && stat.cpu_pct >= c.kinds.cpu_pct
            && sustained(w, c.kinds.cpu_sustain, |x| x.kind(kind).cpu_pct >= c.kinds.cpu_pct)
        {
            out.push(Condition::new(format!("kind.cpu:{kind}"), "warn", format!("{kind} CPU high"), format!("{:.0}% CPU", stat.cpu_pct)));
        }
    }
    let counts = [("gradle", c.kinds.gradle), ("simulator", c.kinds.simulator), ("qemu", c.kinds.qemu), ("agents", c.kinds.agents)];
    for (key, threshold) in counts {
        let count = kind_count(s, key);
        if count >= threshold && sustained(w, c.kinds.count_sustain, |x| kind_count(x, key) >= threshold) {
            out.push(Condition::new(
                format!("kind.count:{key}"),
                "warn",
                format!("{key} process count high"),
                format!("{count} processes"),
            ));
        }
    }
    out
}

fn kind_count(s: &Sample, kind: &str) -> i64 {
    if kind == "agents" { s.kind("codex").count + s.kind("claude").count } else { s.kind(kind).count }
}

/// Whether the last `n` samples (at least one) all satisfy `ok`.
fn sustained(w: &[Sample], n: i64, ok: impl Fn(&Sample) -> bool) -> bool {
    let n = usize::try_from(n.max(1)).unwrap_or(1);
    w.len() >= n && w[w.len() - n..].iter().all(ok)
}

/// The least-squares slope of 1-minute load per minute over the samples within `window_nanos` of
/// the newest.
fn slope(w: &[Sample], window_nanos: i64) -> f64 {
    let Some(last) = w.last() else { return 0.0 };
    if w.len() < 2 {
        return 0.0;
    }
    let (mut n, mut sx, mut sy, mut sxx, mut sxy) = (0.0_f64, 0.0_f64, 0.0_f64, 0.0_f64, 0.0_f64);
    for v in w {
        if sub_nanos(&last.at, &v.at) > window_nanos {
            continue;
        }
        let x = minutes(sub_nanos(&v.at, &last.at));
        n += 1.0;
        sx += x;
        sy += v.load1;
        sxx += x * x;
        sxy += x * v.load1;
    }
    let den = n * sxx - sx * sx;
    if n < 2.0 || den.abs() < 1e-9 {
        return 0.0;
    }
    (n * sxy - sx * sy) / den
}
