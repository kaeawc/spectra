//! Whether a machine, and optionally one app, can produce a debuggable crash before one happens
//! (Go's `internal/crashready`): "if this crashes right now, will I get anything I can debug?"
//! The evaluation is pure over [`Host`], so it runs against recorded answers anywhere.

use std::path::Path;
use std::sync::Arc;

use serde::Serialize;
use spectra_base::fs::{FileType, Fs};
use spectra_base::gojson;
use spectra_base::proc::{Cmd, Runner};

pub const STATUS_OK: &str = "ok";
pub const STATUS_WARN: &str = "warn";
pub const STATUS_CRITICAL: &str = "critical";

/// One readiness signal with a human explanation and, when it is not ok, a fix (Go's `Check`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Check {
    pub name: String,
    pub status: &'static str,
    pub detail: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub fix: String,
}

/// The outcome of a readiness audit (Go's `Report`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub app: String,
    pub checks: Vec<Check>,
}

impl Report {
    /// No check is critical.
    pub fn ready(&self) -> bool {
        !self.checks.iter().any(|c| c.status == STATUS_CRITICAL)
    }

    /// How many checks are warnings and how many are critical.
    pub fn counts(&self) -> (usize, usize) {
        let warn = self.checks.iter().filter(|c| c.status == STATUS_WARN).count();
        let crit = self.checks.iter().filter(|c| c.status == STATUS_CRITICAL).count();
        (warn, crit)
    }
}

/// The part of an inspected app the audit reasons about (Go's `AppDebug`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppDebug {
    pub name: String,
    pub hardened_runtime: bool,
    pub get_task_allow: bool,
}

/// The live machine facts the audit reads (Go's `Host`). Errors are Go's text.
pub trait Host {
    /// The trimmed value of a sysctl key (e.g. `kern.coredump`).
    fn sysctl(&self, key: &str) -> Result<String, String>;
    /// The `RLIMIT_CORE` soft and hard limits.
    fn core_rlimit(&self) -> Result<(u64, u64), String>;
    /// Whether `/cores` exists as a directory.
    fn cores_dir(&self) -> bool;
    /// `com.apple.CrashReporter DialogType`, or empty when unset.
    fn crash_reporter_dialog_type(&self) -> String;
}

/// Where `RLIMIT_CORE` comes from.
pub trait CoreLimit: Send + Sync {
    fn core_rlimit(&self) -> Result<(u64, u64), String>;
}

/// This process's limit (`getrlimit`).
#[derive(Clone, Copy, Debug, Default)]
pub struct HostCoreLimit;

impl CoreLimit for HostCoreLimit {
    #[cfg(unix)]
    fn core_rlimit(&self) -> Result<(u64, u64), String> {
        spectra_sys::core_rlimit().map_err(|e| spectra_host::goerr::errno_text(&e))
    }

    #[cfg(not(unix))]
    fn core_rlimit(&self) -> Result<(u64, u64), String> {
        Err("not supported by windows".into())
    }
}

/// A recorded limit, or the error reading it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FixedCoreLimit(pub Result<(u64, u64), String>);

impl CoreLimit for FixedCoreLimit {
    fn core_rlimit(&self) -> Result<(u64, u64), String> {
        self.0.clone()
    }
}

/// `exec.Command(name, args...).Output()` through `runner` with Go's error texts (Go's
/// `proc.BoundedOutput`).
pub fn bounded_output(runner: &dyn Runner, name: &str, args: &[&str]) -> Result<Vec<u8>, String> {
    match runner.run(&Cmd::new(name, args.iter().copied()).bounded()) {
        Ok(out) if out.exit_code == 0 => Ok(out.stdout),
        Ok(out) if out.exit_code == -1 => Err("signal: killed".into()),
        Ok(out) => Err(format!("exit status {}", out.exit_code)),
        Err(spectra_base::proc::RunError::TimedOut { .. }) => Err(format!("{name} timed out after 2m0s: context deadline exceeded")),
        Err(e) => Err(crate::xpcattr::go_run_error(name, &e)),
    }
}

/// The running machine: `sysctl` and `defaults` through the runner, `/cores` through the
/// filesystem, `RLIMIT_CORE` from `limit` (Go's `NewLiveHost`).
pub struct LiveHost<'a> {
    pub runner: &'a dyn Runner,
    pub fs: &'a dyn Fs,
    pub limit: Arc<dyn CoreLimit>,
}

impl Host for LiveHost<'_> {
    fn sysctl(&self, key: &str) -> Result<String, String> {
        let out = bounded_output(self.runner, "sysctl", &["-n", key])?;
        Ok(String::from_utf8_lossy(&out).trim().to_string())
    }

    fn core_rlimit(&self) -> Result<(u64, u64), String> {
        self.limit.core_rlimit()
    }

    fn cores_dir(&self) -> bool {
        self.fs.metadata(Path::new("/cores")).is_ok_and(|fi| fi.file_type == FileType::Dir)
    }

    fn crash_reporter_dialog_type(&self) -> String {
        // `defaults read` exits non-zero when the key is unset; that reads as "".
        match bounded_output(self.runner, "defaults", &["read", "com.apple.CrashReporter", "DialogType"]) {
            Ok(out) => String::from_utf8_lossy(&out).trim().to_string(),
            Err(_) => String::new(),
        }
    }
}

/// `RLIM_INFINITY` as Go's unsigned value (all bits set).
const RLIM_INFINITY: u64 = u64::MAX;

/// Go's `Evaluate`: every readiness check against `host`, and `app`'s debuggability when given.
pub fn evaluate(host: &dyn Host, app: Option<&AppDebug>) -> Report {
    let mut r = Report { app: app.map(|a| a.name.clone()).unwrap_or_default(), checks: Vec::new() };
    r.checks.extend([coredump_check(host), core_limit_check(host), cores_dir_check(host), dialog_type_check(host)]);
    if let Some(a) = app {
        r.checks.push(app_debug_check(a));
    }
    r
}

fn check(name: &str, status: &'static str, detail: impl Into<String>, fix: &str) -> Check {
    Check { name: name.into(), status, detail: detail.into(), fix: fix.into() }
}

fn coredump_enabled(host: &dyn Host) -> bool {
    host.sysctl("kern.coredump").is_ok_and(|v| v.trim() == "1")
}

fn coredump_check(host: &dyn Host) -> Check {
    let v = match host.sysctl("kern.coredump") {
        Ok(v) => v,
        Err(e) => return check("kern.coredump", STATUS_WARN, format!("could not read sysctl kern.coredump: {e}"), ""),
    };
    if v.trim() != "1" {
        return check(
            "kern.coredump",
            STATUS_WARN,
            "full core dumps are disabled (macOS default) — a crash leaves no core file. Crash reports (.ips) are still written to ~/Library/Logs/DiagnosticReports.",
            "Enable cores before you need them: sudo sysctl kern.coredump=1 and raise the size limit with `ulimit -c unlimited`.",
        );
    }
    let mut detail = "full core dumps are enabled".to_string();
    if let Ok(pattern) = host.sysctl("kern.corefile") {
        let p = pattern.trim();
        if !p.is_empty() {
            detail.push_str(&format!("; core file pattern {p}"));
        }
    }
    check("kern.coredump", STATUS_OK, detail, "")
}

fn core_limit_check(host: &dyn Host) -> Check {
    let (soft, hard) = match host.core_rlimit() {
        Ok(l) => l,
        Err(e) => return check("core size limit", STATUS_WARN, format!("could not read RLIMIT_CORE: {e}"), ""),
    };
    if soft == 0 {
        return check(
            "core size limit",
            STATUS_WARN,
            "RLIMIT_CORE soft limit is 0 — no core is written even when kern.coredump is enabled.",
            "Raise it in the launching context: `ulimit -c unlimited`, or set LimitCORE in the launchd job.",
        );
    }
    check("core size limit", STATUS_OK, format!("RLIMIT_CORE soft={} hard={}", limit_string(soft), limit_string(hard)), "")
}

fn cores_dir_check(host: &dyn Host) -> Check {
    if host.cores_dir() {
        return check("/cores", STATUS_OK, "/cores exists — the kernel writes core files here as root", "");
    }
    if coredump_enabled(host) {
        return check(
            "/cores",
            STATUS_WARN,
            "/cores is absent while kern.coredump is enabled — confirm kern.corefile points at an existing, writable directory.",
            "Create it (`sudo mkdir -m 1777 /cores`) or point kern.corefile at a writable path.",
        );
    }
    check("/cores", STATUS_OK, "/cores is absent (moot while core dumps are disabled)", "")
}

fn dialog_type_check(host: &dyn Host) -> Check {
    let dt = host.crash_reporter_dialog_type();
    let mut detail = if dt.is_empty() { "DialogType unset (default)".to_string() } else { format!("DialogType={dt}") };
    detail.push_str(" — crash reports are written to ~/Library/Logs/DiagnosticReports regardless.");
    check("CrashReporter", STATUS_OK, detail, "")
}

fn app_debug_check(a: &AppDebug) -> Check {
    let name = format!("app: {}", a.name);
    if a.get_task_allow {
        return check(
            &name,
            STATUS_OK,
            "carries get-task-allow — a debugger can attach and read its memory, and cores are symbolicable.",
            "",
        );
    }
    if a.hardened_runtime {
        return check(
            &name,
            STATUS_WARN,
            "hardened runtime without get-task-allow — task_for_pid is blocked, so lldb attach fails and cores may be unsymbolicable. Normal for release builds.",
            "To debug it, use a build signed with the com.apple.security.get-task-allow entitlement (an Xcode Debug build, or re-sign with it).",
        );
    }
    check(&name, STATUS_OK, "no hardened runtime — a debugger can generally attach (system apps are still gated by SIP).", "")
}

/// Go's `limitString`.
pub fn limit_string(v: u64) -> String {
    if v == RLIM_INFINITY { "unlimited".into() } else { v.to_string() }
}

#[cfg(test)]
mod tests;
