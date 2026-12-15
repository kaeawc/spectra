//! Asking the running daemon for the load and idle reports (Go's `cmd/spectra/daemon_reports.go`),
//! whose CPU tracker answers without sleeping through the sample window. A missing daemon, or one
//! too old to know the method, is not an error: the command measures in this process.

use std::io::Write;
use std::sync::Mutex;
use std::time::Duration;

use serde::Serialize;
use serde_json::value::RawValue;
use spectra_base::fs::FileType;
use spectra_base::gojson::{self, GoDuration};
use spectra_daemon::client::{CallError, Client};
use spectra_daemon::daemonhost::{METHOD_IDLE, METHOD_LOAD};
use spectra_daemon::watchclient;
use spectra_host::hostload::{self, resolve};
use spectra_host::idle;

use crate::api::Ctx;

/// What the daemon's rejection of an unknown method looks like (`-32601`, method not found).
const CODE_METHOD_NOT_FOUND: i64 = -32601;

/// Where report requests go. The real one is [`HostReports`]; recorded cases replay
/// [`FixedReports`].
pub trait Source: Send + Sync {
    /// One call to the daemon. `Ok(None)` when no daemon answered (none running, access turned
    /// off, or one that does not know `method`); `Err` is the text of a failed call.
    fn call(&self, ctx: &Ctx, method: &str, params: &RawValue, timeout: Duration) -> Result<Option<Box<RawValue>>, String>;
}

/// The per-user daemon, found through `ctx.env` and `ctx.os` (Go's `callDaemonReport`).
#[derive(Clone, Copy, Debug, Default)]
pub struct HostReports;

impl Source for HostReports {
    fn call(&self, ctx: &Ctx, method: &str, params: &RawValue, timeout: Duration) -> Result<Option<Box<RawValue>>, String> {
        if watchclient::disabled(ctx.env.as_ref()) {
            return Ok(None);
        }
        let Ok(paths) = crate::daemon::daemon_paths(ctx, ctx.os.resolve()) else { return Ok(None) };
        if paths.socket.is_empty() {
            return Ok(None);
        }
        let Ok(client) = Client::dial(&paths.socket) else { return Ok(None) };
        let answer = client.call_raw(method, Some(params), timeout);
        client.close();
        match answer {
            // A reply without a result leaves the report at its zero value.
            Ok(raw) => Ok(Some(raw.unwrap_or_else(|| RawValue::from_string("{}".into()).unwrap_or_default()))),
            Err(CallError::Rpc(e)) if e.code == CODE_METHOD_NOT_FOUND => Ok(None),
            Err(CallError::Closed) => Ok(None),
            Err(CallError::Send(s)) if !s.starts_with("daemon client marshal") => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// No daemon at all: every command measures in this process.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoDaemon;

impl Source for NoDaemon {
    fn call(&self, _: &Ctx, _: &str, _: &RawValue, _: Duration) -> Result<Option<Box<RawValue>>, String> {
        Ok(None)
    }
}

/// What a recorded daemon answers a report request with.
#[derive(Clone, Debug, Default, serde::Deserialize)]
#[serde(default)]
pub struct Answer {
    /// The report, as JSON.
    pub json: String,
    /// A failed call, with the error's text.
    pub error: String,
    /// No daemon answered.
    pub absent: bool,
}

/// The call a recorded daemon expects to receive.
#[derive(Clone, Debug, Default, serde::Deserialize)]
#[serde(default)]
pub struct Expect {
    pub method: String,
    pub params: Option<Box<RawValue>>,
    pub timeout_ms: u64,
}

/// A scripted daemon that checks the one call it is asked for.
pub struct FixedReports {
    pub answer: Answer,
    pub expect: Option<Expect>,
    calls: Mutex<Vec<String>>,
}

impl FixedReports {
    pub fn new(answer: Answer, expect: Option<Expect>) -> FixedReports {
        FixedReports { answer, expect, calls: Mutex::new(Vec::new()) }
    }

    /// The methods asked of this daemon, in order.
    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }
}

impl Source for FixedReports {
    fn call(&self, _: &Ctx, method: &str, params: &RawValue, timeout: Duration) -> Result<Option<Box<RawValue>>, String> {
        self.calls.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(method.to_string());
        if let Some(want) = &self.expect {
            let got: serde_json::Value = serde_json::from_str(params.get()).unwrap_or_default();
            let wanted: serde_json::Value = want.params.as_deref().and_then(|p| serde_json::from_str(p.get()).ok()).unwrap_or_default();
            let ok = want.method == method && got == wanted && Duration::from_millis(want.timeout_ms) == timeout;
            if !ok {
                return Err(format!(
                    "unexpected call: {method} {} within {timeout:?}; want {} {} within {}ms",
                    params.get(),
                    want.method,
                    want.params.as_deref().map(RawValue::get).unwrap_or("null"),
                    want.timeout_ms
                ));
            }
        }
        if self.answer.absent {
            return Ok(None);
        }
        if !self.answer.error.is_empty() {
            return Err(self.answer.error.clone());
        }
        RawValue::from_string(self.answer.json.clone()).map(Some).map_err(|e| e.to_string())
    }
}

/// `spectra load`'s flags on the wire (Go's `LoadParams`).
#[derive(Serialize)]
struct LoadParams {
    top: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    roots: Vec<String>,
    max_load_per_cpu: f64,
    min_free_gb: f64,
    backoff_free_gb: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    path: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    min_free_disk_gb: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    backoff_free_disk_gb: f64,
    sample_ms: i64,
    boot_window_ms: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    caller_pid: i64,
}

/// `spectra idle`'s flags on the wire (Go's `IdleParams`).
#[derive(Serialize)]
struct IdleParams {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    roots: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pids: Vec<i64>,
    min_age_ms: i64,
    max_cpu: f64,
    window_ms: i64,
    timeout_ms: i64,
    exclude_pid: i64,
}

fn millis(d: GoDuration) -> i64 {
    d.0 / 1_000_000
}

fn std_millis(d: std::time::Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

fn encode(params: &impl Serialize) -> Option<Box<RawValue>> {
    let bytes = gojson::to_vec(params).ok()?;
    RawValue::from_string(String::from_utf8(bytes).ok()?).ok()
}

/// Roots made absolute, since the daemon's working directory is not ours.
fn absolute(ctx: &Ctx, roots: &[String]) -> Option<Vec<String>> {
    let cwd = ctx.load.cwd();
    roots.iter().map(|r| resolve::abs(r, cwd.as_deref())).collect()
}

/// Asks the daemon for the load report (Go's `loadViaDaemon`). `None` when the command should
/// measure itself, after a line on `stderr` if the daemon failed.
pub fn load_via_daemon(ctx: &Ctx, opts: &hostload::ReportOptions, stderr: &mut dyn Write) -> Option<hostload::Report> {
    let roots = absolute(ctx, &opts.roots)?;
    let params = LoadParams {
        top: opts.top,
        roots,
        max_load_per_cpu: opts.max_load_per_cpu,
        min_free_gb: opts.min_free_gb,
        backoff_free_gb: opts.backoff_free_gb,
        path: opts.path.clone(),
        min_free_disk_gb: opts.min_free_disk_gb,
        backoff_free_disk_gb: opts.backoff_free_disk_gb,
        sample_ms: millis(opts.sample),
        boot_window_ms: millis(opts.boot_window),
        caller_pid: ctx.system.pid(),
    };
    let timeout = std::time::Duration::from_nanos(u64::try_from(opts.sample.0).unwrap_or(0)) + std::time::Duration::from_secs(15);
    let reply = ctx.reports.call(ctx, METHOD_LOAD, &encode(&params)?, timeout);
    decode(reply, "load", stderr)
}

/// Asks the daemon for the idle report, excluding this process's ancestors and descendants as a
/// local run would (Go's `idleViaDaemon`).
pub fn idle_via_daemon(ctx: &Ctx, opts: &idle::ReportOptions, stderr: &mut dyn Write) -> Option<idle::Report> {
    let mut roots = opts.roots.clone();
    if roots.is_empty() && opts.pids.is_empty() {
        roots = vec![ctx.load.cwd()?];
    }
    let roots = absolute(ctx, &roots)?;
    for r in &roots {
        // Leave a bad root to the local run, which reports it as usual.
        if !ctx.fs.metadata(std::path::Path::new(r)).is_ok_and(|m| m.file_type == FileType::Dir) {
            return None;
        }
    }
    let params = IdleParams {
        roots,
        pids: opts.pids.clone(),
        min_age_ms: std_millis(opts.min_age),
        max_cpu: opts.max_cpu,
        window_ms: std_millis(opts.window),
        timeout_ms: std_millis(opts.timeout),
        exclude_pid: ctx.system.pid(),
    };
    let reply = ctx.reports.call(ctx, METHOD_IDLE, &encode(&params)?, opts.timeout + std::time::Duration::from_secs(5));
    decode(reply, "idle", stderr)
}

fn decode<T: serde::de::DeserializeOwned>(
    reply: Result<Option<Box<RawValue>>, String>,
    command: &str,
    stderr: &mut dyn Write,
) -> Option<T> {
    let failed = |stderr: &mut dyn Write, e: &str| {
        let _ = writeln!(stderr, "spectra {command}: daemon: {e}; measuring locally");
    };
    match reply {
        Ok(None) => None,
        Ok(Some(raw)) => match serde_json::from_str(raw.get()) {
            Ok(report) => Some(report),
            Err(e) => {
                failed(stderr, &format!("daemon client decode: {e}"));
                None
            }
        },
        Err(e) => {
            failed(stderr, &e);
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reply_that_does_not_decode_keeps_the_daemon_clients_prefix() {
        let mut err = Vec::new();
        let reply = RawValue::from_string("\"not a report\"".into()).expect("json");
        let got: Option<idle::Report> = decode(Ok(Some(reply)), "idle", &mut err);
        assert!(got.is_none());
        let text = String::from_utf8(err).expect("utf8");
        assert!(text.starts_with("spectra idle: daemon: daemon client decode: "), "{text}");
        assert!(text.ends_with("; measuring locally\n"), "{text}");
    }
}
