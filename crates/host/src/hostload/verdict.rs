//! The admission decision (Go's `verdict.go`): backoff first, then hold, then admit.

use std::fmt;

/// The admission decision, ordered from least to most severe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    Admit,
    Hold,
    Backoff,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Admit => "admit",
            Verdict::Hold => "hold",
            Verdict::Backoff => "backoff",
        }
    }

    /// The `spectra load` process exit status.
    pub fn exit_code(self) -> i32 {
        match self {
            Verdict::Hold => 3,
            Verdict::Backoff => 4,
            Verdict::Admit => 0,
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

const GIB: f64 = (1u64 << 30) as f64;

/// One point-in-time host measurement.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Reading {
    pub load1: f64,
    pub cpus: i64,
    pub avail_bytes: u64,
    /// False when available memory could not be read.
    pub mem_known: bool,
    /// `avail_bytes` is the cgroup's available memory, which was below the host's.
    pub cgroup_mem: bool,
    /// Free bytes on the volume of `disk_path`; ignored unless a disk threshold is set.
    pub disk_bytes: u64,
    /// False when the disk check is active and free space could not be read.
    pub disk_known: bool,
    /// The directory whose volume is checked, named in the reason.
    pub disk_path: String,
}

impl Reading {
    /// Bounds the reading's available memory by the cgroup's (from
    /// [`super::cgroup::effective_slice`]), recording whether the cgroup was tighter than the host.
    /// The CPU quota does not bind: `load1` is the host-wide load average, which counts every
    /// cgroup's runnable tasks, so it cannot be compared to this cgroup's share (#1032).
    pub fn bound_by(&mut self, effective_avail: Option<u64>) {
        if let Some(a) = effective_avail.filter(|&a| self.mem_known && a < self.avail_bytes) {
            self.avail_bytes = a;
            self.cgroup_mem = true;
        }
    }
}

/// The cgroup's own CPU check (#1032), separate from the host load limit: `cpu.pressure` "some"
/// avg10, in percent.
pub const CGROUP_CPU_PRESSURE_HOLD: f64 = 40.0;
pub const CGROUP_CPU_PRESSURE_BACKOFF: f64 = 80.0;
/// The share of `cpu.stat` periods throttled over the sample window.
pub const CGROUP_CPU_THROTTLED_HOLD: f64 = 0.25;
pub const CGROUP_CPU_THROTTLED_BACKOFF: f64 = 0.50;
/// `usage_usec` over the window against the quota. Usage alone never backs off: a container
/// using its whole quota is busy, not failing.
pub const CGROUP_CPU_USAGE_HOLD: f64 = 0.90;

/// The admission limits.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Thresholds {
    pub max_load_per_cpu: f64,
    /// GiB.
    pub min_free_gb: f64,
    /// GiB.
    pub backoff_free_gb: f64,
    /// GiB; 0 disables the disk check.
    pub min_free_disk_gb: f64,
    /// GiB; 0 disables disk backoff.
    pub backoff_free_disk_gb: f64,
}

impl Thresholds {
    fn disk_active(&self) -> bool {
        self.min_free_disk_gb > 0.0 || self.backoff_free_disk_gb > 0.0
    }
}

/// A verdict plus the single number that decided it.
#[derive(Clone, Debug, PartialEq)]
pub struct Decision {
    pub verdict: Verdict,
    pub reason: String,
    pub load_limit: f64,
    /// True when the disk gate decided the verdict.
    pub disk: bool,
}

/// Go's `Decide`. A reading exactly at a threshold passes it. When the cgroup's available memory
/// is tighter than the host's the reason says "cgroup available memory".
pub fn decide(r: &Reading, t: &Thresholds) -> Decision {
    let cpus = r.cpus.max(1);
    // The OS reports load to 2 decimals; round so 1.1 x 3 is 3.30, not 3.3000000000000003.
    let limit = (t.max_load_per_cpu * cpus as f64 * 100.0).round() / 100.0;
    let avail_gb = r.avail_bytes as f64 / GIB;
    let disk_gb = r.disk_bytes as f64 / GIB;
    let disk_active = t.disk_active();
    let mem = if r.cgroup_mem { "cgroup available memory" } else { "available memory" };
    let (verdict, reason, disk) = if r.mem_known && avail_gb < t.backoff_free_gb {
        (
            Verdict::Backoff,
            format!("{mem} {} GiB is below the backoff threshold {} GiB", fmt_f(avail_gb, 1), fmt_f(t.backoff_free_gb, 1)),
            false,
        )
    } else if disk_active && r.disk_known && t.backoff_free_disk_gb > 0.0 && disk_gb < t.backoff_free_disk_gb {
        (
            Verdict::Backoff,
            format!(
                "free disk space {} GiB on {} is below the backoff threshold {} GiB",
                fmt_f(disk_gb, 1),
                r.disk_path,
                fmt_f(t.backoff_free_disk_gb, 1)
            ),
            true,
        )
    } else if r.load1 >= limit {
        (
            Verdict::Hold,
            format!(
                "1-minute load {} is at or above the limit {} ({} x {cpus} CPUs)",
                fmt_f(r.load1, 2),
                fmt_f(limit, 2),
                fmt_g(t.max_load_per_cpu, 2)
            ),
            false,
        )
    } else if !r.mem_known {
        // Fail closed: this gates starting more work.
        (Verdict::Hold, "available memory could not be read".to_string(), false)
    } else if avail_gb < t.min_free_gb {
        (Verdict::Hold, format!("{mem} {} GiB is below the minimum {} GiB", fmt_f(avail_gb, 1), fmt_f(t.min_free_gb, 1)), false)
    } else if disk_active && !r.disk_known {
        // Fail closed: this gates starting more work.
        (Verdict::Hold, format!("free disk space on {} could not be read", r.disk_path), true)
    } else if disk_active && disk_gb < t.min_free_disk_gb {
        (
            Verdict::Hold,
            format!(
                "free disk space {} GiB on {} is below the minimum {} GiB",
                fmt_f(disk_gb, 1),
                r.disk_path,
                fmt_f(t.min_free_disk_gb, 1)
            ),
            true,
        )
    } else {
        let mut reason = format!(
            "1-minute load {} is below the limit {} and {mem} {} GiB is at least {} GiB",
            fmt_f(r.load1, 2),
            fmt_f(limit, 2),
            fmt_f(avail_gb, 1),
            fmt_f(t.min_free_gb, 1)
        );
        if disk_active {
            reason += &format!(
                " and free disk space {} GiB on {} is at least {} GiB",
                fmt_f(disk_gb, 1),
                r.disk_path,
                fmt_f(t.min_free_disk_gb, 1)
            );
        }
        (Verdict::Admit, reason, false)
    };
    Decision { verdict, reason, load_limit: limit, disk }
}

/// Go's `%.<prec>f`: like Rust's, except that NaN and the infinities print as Go prints them.
pub fn fmt_f(v: f64, prec: usize) -> String {
    if v.is_nan() {
        "NaN".to_string()
    } else if v.is_infinite() {
        if v > 0.0 { "+Inf" } else { "-Inf" }.to_string()
    } else {
        format!("{v:.prec$}")
    }
}

/// Go's `%.<prec>g` for a finite float (`NaN`, `+Inf` and `-Inf` as Go prints them): `prec`
/// significant digits with trailing zeros dropped, in exponent form when the decimal exponent is
/// below -4 or at least `prec`.
pub fn fmt_g(v: f64, prec: usize) -> String {
    if v.is_nan() {
        return "NaN".to_string();
    }
    if v.is_infinite() {
        return if v > 0.0 { "+Inf" } else { "-Inf" }.to_string();
    }
    let prec = prec.max(1);
    let sci = format!("{:.*e}", prec - 1, v);
    let (mantissa, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let neg = mantissa.starts_with('-');
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let digits = digits.trim_end_matches('0');
    let digits = if digits.is_empty() { "0" } else { digits };
    let nd = digits.len() as i32;
    let sign = if neg { "-" } else { "" };
    let mut eprec = prec as i32;
    // dp is the decimal point position: the value is 0.<digits> x 10^dp.
    let dp = exp + 1;
    if eprec > nd && nd >= dp {
        eprec = nd;
    }
    if digits == "0" {
        return format!("{sign}0");
    }
    if exp < -4 || exp >= eprec {
        let frac = if nd > 1 { format!(".{}", &digits[1..]) } else { String::new() };
        let sign_e = if exp < 0 { '-' } else { '+' };
        return format!("{sign}{}{frac}e{sign_e}{:02}", &digits[..1], exp.abs());
    }
    if dp <= 0 {
        return format!("{sign}0.{}{digits}", "0".repeat((-dp) as usize));
    }
    if dp >= nd {
        return format!("{sign}{digits}{}", "0".repeat((dp - nd) as usize));
    }
    format!("{sign}{}.{}", &digits[..dp as usize], &digits[dp as usize..])
}
