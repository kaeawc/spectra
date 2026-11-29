//! `fd-pressure` (Go's `fd_pressure.go`): processes near their descriptor soft limit, rising
//! descriptor counts, and the system file table near `kern.maxfiles`.

use std::collections::BTreeMap;

use spectra_host::process::Info as ProcessInfo;
use spectra_store::snapshot::{FdSample, Snapshot};

use super::history::{has_fd_trend_for, rising_fds_for};
use super::jvm_rules::finding;
use super::types::{Finding, Rule, Severity};

const FD_WARN_PCT: i64 = 80;
const FD_CRITICAL_PCT: i64 = 95;
const FD_SYSTEM_PCT: i64 = 80;

pub(crate) fn fd_pressure() -> Rule {
    Rule::new("fd-pressure", Severity::Medium, |s: &Snapshot| {
        let mut out = Vec::new();
        let mut total: i64 = 0;
        let soft = s.fd_limit.soft;
        for proc in &s.processes {
            if proc.open_fds > 0 {
                total = total.wrapping_add(proc.open_fds);
            }
            if let Some(f) = process_finding_with_history(proc, soft, &s.fd_history) {
                out.push(f);
            }
        }
        if let Some(f) = system_finding(total, &s.sysctls) {
            out.push(f);
        }
        out
    })
}

fn process_finding_with_history(proc: &ProcessInfo, soft: i64, h: &[FdSample]) -> Option<Finding> {
    let rising = has_fd_trend_for(h, proc.pid) && rising_fds_for(h, proc.pid);
    if let Some(mut f) = process_finding(proc, soft) {
        if rising {
            let pct = proc.open_fds.wrapping_mul(100) / soft;
            f.severity = Severity::High;
            f.message = format!(
                "open_fds={} is {pct}% of the default fd soft limit ({soft}) and rising across recent samples; this is a probable file-descriptor leak.",
                proc.open_fds
            );
        }
        return Some(f);
    }
    if !rising || proc.open_fds <= 0 || soft <= 0 {
        return None;
    }
    Some(finding(
        "fd-pressure",
        Severity::Medium,
        format!("PID {} ({})", proc.pid, process_name(proc)),
        format!(
            "open_fds={} is rising across recent samples while still below the fd soft limit ({soft}); this looks like an early file-descriptor leak.",
            proc.open_fds
        ),
        "Investigate a possible file-descriptor leak before the process approaches its limit (`lsof -p <pid>` to see what is accumulating).".into(),
    ))
}

fn process_finding(proc: &ProcessInfo, soft: i64) -> Option<Finding> {
    if proc.open_fds <= 0 || soft <= 0 {
        return None;
    }
    let pct = proc.open_fds.wrapping_mul(100) / soft;
    if pct < FD_WARN_PCT {
        return None;
    }
    let severity = if pct >= FD_CRITICAL_PCT { Severity::High } else { Severity::Medium };
    Some(finding(
        "fd-pressure",
        severity,
        format!("PID {} ({})", proc.pid, process_name(proc)),
        format!(
            "open_fds={} is {pct}% of the default fd soft limit ({soft}); process may be approaching descriptor exhaustion.",
            proc.open_fds
        ),
        "Raise the descriptor limit for this process (`launchctl limit maxfiles` or `ulimit -n`), or investigate a possible file-descriptor leak.".into(),
    ))
}

fn system_finding(total: i64, sysctls: &BTreeMap<String, String>) -> Option<Finding> {
    if total <= 0 {
        return None;
    }
    let maxfiles = parse_maxfiles(sysctls)?;
    let pct = total.wrapping_mul(100) / maxfiles;
    if pct < FD_SYSTEM_PCT {
        return None;
    }
    Some(finding(
        "fd-pressure",
        Severity::High,
        "system file table".into(),
        format!("open file descriptors across all processes total {total}, which is {pct}% of kern.maxfiles ({maxfiles}); the system file table may be approaching exhaustion."),
        "Raise kern.maxfiles (`sudo sysctl -w kern.maxfiles=...` and a matching /etc/sysctl.conf entry), or investigate processes leaking descriptors with `spectra process --deep`.".into(),
    ))
}

/// Go's `parseMaxfiles`: `strconv.Atoi` of the trimmed value, which must be positive.
fn parse_maxfiles(sysctls: &BTreeMap<String, String>) -> Option<i64> {
    let raw = sysctls.get("kern.maxfiles")?;
    let n = spectra_host::goerr::parse_int(raw.trim()).ok()?;
    (n > 0).then_some(n)
}

fn process_name(proc: &ProcessInfo) -> &str {
    if !proc.command.is_empty() {
        &proc.command
    } else if !proc.bsd_name.is_empty() {
        &proc.bsd_name
    } else {
        "unknown"
    }
}
