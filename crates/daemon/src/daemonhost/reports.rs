//! `load.report` and `idle.report` (Go's `reports.go`): `spectra load --json` and
//! `spectra idle --json` for the flags in the call.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde_json::value::RawValue;
use spectra_base::gojson::GoDuration;
use spectra_base::proc::CancelToken;
use spectra_host::goerr::quote;
use spectra_host::hostload::ReportOptions as LoadOptions;
use spectra_host::idle::ReportOptions as IdleOptions;

use super::{METHOD_IDLE, METHOD_LOAD};
use crate::rpc::{Kind, Scalar, Spec, decode_scalars, raw_params};
use crate::server::{HandlerError, HandlerResult, Request, Server, Signal};
use spectra_base::goduration::format_duration;

/// How long one load report may run before its sleeps are cut short (Go's `loadReportTimeout`).
const LOAD_REPORT_TIMEOUT: Duration = Duration::from_secs(30);
const IDLE_MAX_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// One load report asked for.
#[derive(Clone, Debug)]
pub struct LoadRequest {
    pub options: LoadOptions,
    /// Whose cgroup the report describes; zero for the daemon's own.
    pub caller_pid: i64,
}

/// One idle report asked for.
#[derive(Clone, Debug)]
pub struct IdleRequest {
    pub options: IdleOptions,
    /// The caller, whose ancestors and descendants are left out as the CLI leaves out its own;
    /// zero for none.
    pub exclude_pid: i64,
}

/// Builds the load report, encoded as the CLI prints it. It measures against a CPU reading the
/// daemon already holds where it has one, and should stop once the token is cancelled.
pub type LoadFn = Arc<dyn Fn(&LoadRequest, &CancelToken) -> Result<Box<RawValue>, String> + Send + Sync>;
/// Builds the idle report, encoded as the CLI prints it.
pub type IdleFn = Arc<dyn Fn(&IdleRequest, &CancelToken) -> Result<Box<RawValue>, String> + Send + Sync>;

pub(super) struct Reports {
    pub(super) load: Option<LoadFn>,
    pub(super) idle: Option<IdleFn>,
}

const MS: i64 = 1_000_000;

fn millis(ms: i64) -> GoDuration {
    GoDuration(ms.wrapping_mul(MS))
}

/// `time.Duration(ms) * time.Millisecond`, wrapping as Go's does, as a duration: a negative one is
/// zero, which every check below rejects as Go's negative duration is.
fn std_millis(ms: i64) -> Duration {
    Duration::from_nanos(u64::try_from(millis(ms).0).unwrap_or(0))
}

impl Reports {
    pub(super) fn register(&self, server: &Server) {
        if let Some(load) = &self.load {
            let load = Arc::clone(load);
            server.register(
                METHOD_LOAD,
                Arc::new(move |req| {
                    let load = Arc::clone(&load);
                    Box::pin(async move { load_rpc(&load, req).await })
                }),
            );
        }
        if let Some(idle) = &self.idle {
            let idle = Arc::clone(idle);
            server.register(
                METHOD_IDLE,
                Arc::new(move |req| {
                    let idle = Arc::clone(&idle);
                    Box::pin(async move { idle_rpc(&idle, req).await })
                }),
            );
        }
    }
}

fn params_required(req: &Request) -> Result<(), HandlerError> {
    match raw_params(req) {
        Some(_) => Ok(()),
        None => Err(HandlerError::invalid_params("params are required")),
    }
}

fn absolute(roots: &[String]) -> Result<(), HandlerError> {
    match roots.iter().find(|r| !Path::new(r).is_absolute()) {
        Some(r) => Err(HandlerError::invalid_params(format!("root {} must be absolute", quote(r)))),
        None => Ok(()),
    }
}

async fn load_rpc(load: &LoadFn, req: Request) -> HandlerResult {
    // `spectra load`'s flags; durations are milliseconds and roots must be absolute, since the
    // daemon's working directory is not the caller's (Go's `LoadParams`).
    const SPEC: Spec = Spec {
        go_type: "daemonhost.LoadParams",
        fields: &[
            ("top", Kind::Int),
            ("roots", Kind::Strs),
            ("max_load_per_cpu", Kind::Float),
            ("min_free_gb", Kind::Float),
            ("backoff_free_gb", Kind::Float),
            ("path", Kind::Str),
            ("min_free_disk_gb", Kind::Float),
            ("backoff_free_disk_gb", Kind::Float),
            ("sample_ms", Kind::Int64),
            ("boot_window_ms", Kind::Int64),
            ("caller_pid", Kind::Int),
        ],
    };
    params_required(&req)?;
    let p = decode_scalars(&req, &SPEC)?;
    let options = LoadOptions {
        top: Scalar::int(&p, "top"),
        roots: Scalar::strs(&p, "roots"),
        max_load_per_cpu: Scalar::float(&p, "max_load_per_cpu"),
        min_free_gb: Scalar::float(&p, "min_free_gb"),
        backoff_free_gb: Scalar::float(&p, "backoff_free_gb"),
        path: Scalar::text(&p, "path"),
        min_free_disk_gb: Scalar::float(&p, "min_free_disk_gb"),
        backoff_free_disk_gb: Scalar::float(&p, "backoff_free_disk_gb"),
        sample: millis(Scalar::int(&p, "sample_ms")),
        boot_window: millis(Scalar::int(&p, "boot_window_ms")),
    };
    options.validate().map_err(|e| HandlerError::invalid_params(e.to_string()))?;
    absolute(&options.roots)?;
    let request = LoadRequest { options, caller_pid: Scalar::int(&p, "caller_pid").max(0) };
    let load = Arc::clone(load);
    run(&req.done, LOAD_REPORT_TIMEOUT, move |token| load(&request, token)).await
}

async fn idle_rpc(idle: &IdleFn, req: Request) -> HandlerResult {
    // `spectra idle`'s flags. Roots or pids are required and roots must be absolute (Go's
    // `IdleParams`).
    const SPEC: Spec = Spec {
        go_type: "daemonhost.IdleParams",
        fields: &[
            ("roots", Kind::Strs),
            ("pids", Kind::Ints),
            ("min_age_ms", Kind::Int64),
            ("max_cpu", Kind::Float),
            ("window_ms", Kind::Int64),
            ("timeout_ms", Kind::Int64),
            ("exclude_pid", Kind::Int),
        ],
    };
    params_required(&req)?;
    let p = decode_scalars(&req, &SPEC)?;
    let min_age_ms = Scalar::int(&p, "min_age_ms");
    let options = IdleOptions {
        roots: Scalar::strs(&p, "roots"),
        pids: Scalar::ints(&p, "pids"),
        min_age: std_millis(min_age_ms),
        max_cpu: Scalar::float(&p, "max_cpu"),
        window: std_millis(Scalar::int(&p, "window_ms")),
        timeout: std_millis(Scalar::int(&p, "timeout_ms")),
    };
    if millis(min_age_ms).0 < 0 {
        // Go's negative min age fails the same check as the other options.
        return Err(HandlerError::invalid_params(
            "invalid idle options: need min_age >= 0, max_cpu > 0, window >= 100ms, timeout > window",
        ));
    }
    options.validate().map_err(HandlerError::invalid_params)?;
    if options.timeout > IDLE_MAX_TIMEOUT {
        return Err(HandlerError::invalid_params(format!(
            "timeout must be at most {}",
            format_duration(GoDuration::from_std(IDLE_MAX_TIMEOUT))
        )));
    }
    if options.roots.is_empty() && options.pids.is_empty() {
        return Err(HandlerError::invalid_params("roots or pids are required"));
    }
    absolute(&options.roots)?;
    let timeout = options.timeout;
    let request = IdleRequest { options, exclude_pid: Scalar::int(&p, "exclude_pid").max(0) };
    let idle = Arc::clone(idle);
    run(&req.done, timeout, move |token| idle(&request, token)).await
}

/// Runs `job` on a blocking thread for a call bounded by `timeout` that ends when the caller's
/// connection does (Go's `callContext`). At the timeout the job's token is cancelled and its own
/// answer awaited, as the Go report returns what it has once its context ends; if the caller
/// goes first the job is cancelled and nobody waits for it.
async fn run<F>(gone: &Signal, timeout: Duration, job: F) -> HandlerResult
where
    F: FnOnce(&CancelToken) -> Result<Box<RawValue>, String> + Send + 'static,
{
    let token = CancelToken::new();
    let t = token.clone();
    let mut handle = tokio::task::spawn_blocking(move || job(&t));
    let mut timed_out = false;
    loop {
        tokio::select! {
            r = &mut handle => {
                return match r {
                    Ok(report) => report.map_err(HandlerError::internal),
                    Err(e) => Err(HandlerError::internal(format!("report panicked: {e}"))),
                };
            }
            () = tokio::time::sleep(timeout), if !timed_out => {
                timed_out = true;
                token.cancel();
            }
            () = gone.wait() => {
                token.cancel();
                return Err(HandlerError::internal("context canceled"));
            }
        }
    }
}
