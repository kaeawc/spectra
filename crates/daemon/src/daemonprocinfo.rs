//! Per-process and per-service reads (process lineage, owner lookups, launchd services and
//! unified-log queries) served from the daemon (Go's `internal/daemonprocinfo`), so clients skip a
//! CLI spawn per read. Each method returns exactly the JSON the matching `spectra <cmd> --json`
//! prints, built by the same function the CLI calls. Nothing is cached: each call collects under
//! its own deadline and stops when the client goes away.
//!
//! The collectors are the CLI's own, handed in as [`Collectors`]; this module owns the params, the
//! checks that need no host and the deadline.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde_json::value::RawValue;
use spectra_base::gojson::GoDuration;
use spectra_base::proc::CancelToken;
use spectra_host::goerr::quote;
use spectra_host::owner::{self, Target, TargetKind};

use crate::goduration::format_duration;
use crate::rpc::{Kind, Scalar, Spec, decode_scalars};
use crate::server::{HandlerError, HandlerResult, Request, Server, Signal};

/// `spectra lineage --json <pid>`.
pub const METHOD_LINEAGE: &str = "lineage.report";
/// `spectra owner --json <target>` and `spectra owner --under --json <dir>...`.
pub const METHOD_OWNER: &str = "owner.report";
/// `spectra services --json`.
pub const METHOD_SERVICES: &str = "services.list";
/// `spectra logs --json` (not `--stream`).
pub const METHOD_LOGS: &str = "logs.query";

pub const DEFAULT_LINEAGE_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_SERVICES_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_LOGS_TIMEOUT: Duration = Duration::from_secs(2 * 60);
/// Caps `owner.report`'s `timeout_ms`; the default is the CLI's 30 second `--timeout`.
pub const MAX_OWNER_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// The CLI's `spectra logs` flag defaults.
pub const DEFAULT_LOGS_LAST: Duration = Duration::from_secs(60 * 60);
pub const DEFAULT_LOGS_TOP: i64 = 5000;

/// Builds the lineage of a pid, encoded as the CLI prints it. `Err` is the text after `lineage: `.
pub type LineageFn = Arc<dyn Fn(i64, &CancelToken) -> Result<Box<RawValue>, String> + Send + Sync>;

/// What an owner lookup asks.
#[derive(Clone, Debug, PartialEq)]
pub enum OwnerQuery {
    /// Who has this port, path or pid.
    Target(Target),
    /// Who works under these absolute, cleaned directories, leaving out `exclude_pid` (the
    /// caller) and its children as the CLI leaves out itself.
    Under { dirs: Vec<String>, exclude_pid: i64 },
}

/// Answers an owner lookup within `timeout`, encoded as the CLI prints it. `Err` is the text after
/// `owner: `.
pub type OwnerFn = Arc<dyn Fn(&OwnerQuery, Duration, &CancelToken) -> Result<Box<RawValue>, String> + Send + Sync>;

/// `spectra services`' flags.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServicesParams {
    pub domain: String,
    pub label: String,
    pub running: bool,
    pub on_demand: bool,
}

/// `spectra logs`' query flags; `last_ms` and `top` default to the CLI's one hour and 5000 rows.
/// Raw predicates and `--stream` are not served.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogsParams {
    pub process: String,
    pub subsystem: String,
    pub level: String,
    pub last_ms: i64,
    pub grep: String,
    pub top: i64,
    pub allow_long_window: bool,
}

/// Lists launchd services. It checks the params and the host (`services` is macOS only) itself,
/// as Go's handler does after decoding.
pub type ServicesFn = Arc<dyn Fn(&ServicesParams, &CancelToken) -> HandlerResult + Send + Sync>;

/// Queries the unified log. It checks the params the daemon cannot (the `grep` expression, the
/// window) and the host (`logs` is macOS only) itself.
pub type LogsFn = Arc<dyn Fn(&LogsParams, &CancelToken) -> HandlerResult + Send + Sync>;

/// What the methods collect. A method without a collector is not registered.
#[derive(Clone, Default)]
pub struct Collectors {
    pub lineage: Option<LineageFn>,
    pub owner: Option<OwnerFn>,
    pub services: Option<ServicesFn>,
    pub logs: Option<LogsFn>,
}

/// How a [`Service`] runs. Zero timeouts select the defaults.
#[derive(Clone, Default)]
pub struct Options {
    pub collectors: Collectors,
    pub lineage_timeout: Duration,
    pub services_timeout: Duration,
    pub logs_timeout: Duration,
}

/// `spectra owner`'s arguments: a `target` (`:8080`, `tcp:8080`, `udp:53`, an absolute path or a
/// pid), or `under` with `dirs` (absolute directories). `timeout_ms` defaults to the CLI's 30
/// seconds; `exclude_pid` is the caller (Go's `OwnerParams`).
struct OwnerParams {
    target: String,
    under: bool,
    dirs: Vec<String>,
    timeout_ms: i64,
    exclude_pid: i64,
}

/// Serves the four methods.
pub struct Service {
    collectors: Collectors,
    lineage_timeout: Duration,
    services_timeout: Duration,
    logs_timeout: Duration,
}

impl Service {
    pub fn new(opts: Options) -> Arc<Service> {
        let or = |v: Duration, d: Duration| if v.is_zero() { d } else { v };
        Arc::new(Service {
            collectors: opts.collectors,
            lineage_timeout: or(opts.lineage_timeout, DEFAULT_LINEAGE_TIMEOUT),
            services_timeout: or(opts.services_timeout, DEFAULT_SERVICES_TIMEOUT),
            logs_timeout: or(opts.logs_timeout, DEFAULT_LOGS_TIMEOUT),
        })
    }

    /// Registers every method that has a collector.
    pub fn register(self: &Arc<Self>, server: &Server) {
        if self.collectors.lineage.is_some() {
            let svc = Arc::clone(self);
            server.register(METHOD_LINEAGE, Arc::new(move |req| Box::pin(Arc::clone(&svc).lineage_rpc(req))));
        }
        if self.collectors.owner.is_some() {
            let svc = Arc::clone(self);
            server.register(METHOD_OWNER, Arc::new(move |req| Box::pin(Arc::clone(&svc).owner_rpc(req))));
        }
        if self.collectors.services.is_some() {
            let svc = Arc::clone(self);
            server.register(METHOD_SERVICES, Arc::new(move |req| Box::pin(Arc::clone(&svc).services_rpc(req))));
        }
        if self.collectors.logs.is_some() {
            let svc = Arc::clone(self);
            server.register(METHOD_LOGS, Arc::new(move |req| Box::pin(Arc::clone(&svc).logs_rpc(req))));
        }
    }

    async fn lineage_rpc(self: Arc<Self>, req: Request) -> HandlerResult {
        const SPEC: Spec = Spec { go_type: "daemonprocinfo.LineageParams", fields: &[("pid", Kind::Int)] };
        let pid = Scalar::int(&decode_scalars(&req, &SPEC)?, "pid");
        if pid <= 0 {
            return Err(HandlerError::invalid_params("positive pid required"));
        }
        let Some(lineage) = self.collectors.lineage.clone() else { return Err(not_found()) };
        bounded(&req.done, METHOD_LINEAGE, self.lineage_timeout, move |t| {
            lineage(pid, t).map_err(|e| HandlerError::internal(format!("lineage: {e}")))
        })
        .await
    }

    async fn owner_rpc(self: Arc<Self>, req: Request) -> HandlerResult {
        const SPEC: Spec = Spec {
            go_type: "daemonprocinfo.OwnerParams",
            fields: &[
                ("target", Kind::Str),
                ("under", Kind::Bool),
                ("dirs", Kind::Strs),
                ("timeout_ms", Kind::Int64),
                ("exclude_pid", Kind::Int),
            ],
        };
        let d = decode_scalars(&req, &SPEC)?;
        let p = OwnerParams {
            target: Scalar::text(&d, "target"),
            under: Scalar::flag(&d, "under"),
            dirs: Scalar::strs(&d, "dirs"),
            timeout_ms: Scalar::int(&d, "timeout_ms"),
            exclude_pid: Scalar::int(&d, "exclude_pid"),
        };
        let max_ms = i64::try_from(MAX_OWNER_TIMEOUT.as_millis()).unwrap_or(i64::MAX);
        let timeout = match p.timeout_ms {
            t if t < 0 => return Err(HandlerError::invalid_params("timeout_ms must be positive")),
            t if t > max_ms => return Err(HandlerError::invalid_params(format!("timeout_ms must be at most {max_ms}"))),
            0 => owner::DEFAULT_TIMEOUT,
            t => Duration::from_millis(u64::try_from(t).unwrap_or(0)),
        };
        let query = if p.under {
            if !p.target.is_empty() {
                return Err(HandlerError::invalid_params("target cannot be combined with under"));
            }
            if p.dirs.is_empty() {
                return Err(HandlerError::invalid_params("under needs at least one dir"));
            }
            if let Some(d) = p.dirs.iter().find(|d| !Path::new(d).is_absolute()) {
                return Err(HandlerError::invalid_params(format!("dir {} must be absolute", quote(d))));
            }
            if p.exclude_pid < 0 {
                return Err(HandlerError::invalid_params("exclude_pid must be positive"));
            }
            OwnerQuery::Under { dirs: owner::abs_dirs(&p.dirs, "/"), exclude_pid: p.exclude_pid }
        } else {
            if !p.dirs.is_empty() || p.exclude_pid != 0 {
                return Err(HandlerError::invalid_params("dirs and exclude_pid need under"));
            }
            let t = owner::parse_target(&p.target, "/").map_err(|e| HandlerError::invalid_params(e.0))?;
            if t.kind == TargetKind::Path && !Path::new(p.target.trim()).is_absolute() {
                return Err(HandlerError::invalid_params(format!("path target {} must be absolute", quote(&p.target))));
            }
            OwnerQuery::Target(t)
        };
        let Some(find) = self.collectors.owner.clone() else { return Err(not_found()) };
        bounded(&req.done, METHOD_OWNER, timeout, move |t| {
            find(&query, timeout, t).map_err(|e| HandlerError::internal(format!("owner: {e}")))
        })
        .await
    }

    async fn services_rpc(self: Arc<Self>, req: Request) -> HandlerResult {
        const SPEC: Spec = Spec {
            go_type: "daemonprocinfo.ServicesParams",
            fields: &[("domain", Kind::Str), ("label", Kind::Str), ("running", Kind::Bool), ("on_demand", Kind::Bool)],
        };
        let d = decode_scalars(&req, &SPEC)?;
        let p = ServicesParams {
            domain: Scalar::text(&d, "domain"),
            label: Scalar::text(&d, "label"),
            running: Scalar::flag(&d, "running"),
            on_demand: Scalar::flag(&d, "on_demand"),
        };
        let Some(services) = self.collectors.services.clone() else { return Err(not_found()) };
        bounded(&req.done, METHOD_SERVICES, self.services_timeout, move |t| services(&p, t)).await
    }

    async fn logs_rpc(self: Arc<Self>, req: Request) -> HandlerResult {
        const SPEC: Spec = Spec {
            go_type: "daemonprocinfo.LogsParams",
            fields: &[
                ("process", Kind::Str),
                ("subsystem", Kind::Str),
                ("level", Kind::Str),
                ("last_ms", Kind::Int64),
                ("grep", Kind::Str),
                ("top", Kind::Int),
                ("allow_long_window", Kind::Bool),
            ],
        };
        let d = decode_scalars(&req, &SPEC)?;
        let p = LogsParams {
            process: Scalar::text(&d, "process"),
            subsystem: Scalar::text(&d, "subsystem"),
            level: Scalar::text(&d, "level"),
            last_ms: Scalar::int(&d, "last_ms"),
            grep: Scalar::text(&d, "grep"),
            top: Scalar::int(&d, "top"),
            allow_long_window: Scalar::flag(&d, "allow_long_window"),
        };
        if p.last_ms < 0 || p.top < 0 {
            return Err(HandlerError::invalid_params("last_ms and top must be positive"));
        }
        let Some(logs) = self.collectors.logs.clone() else { return Err(not_found()) };
        bounded(&req.done, METHOD_LOGS, self.logs_timeout, move |t| logs(&p, t)).await
    }
}

fn not_found() -> HandlerError {
    HandlerError::invalid_params("method not found")
}

/// Runs `job` under `timeout` on a blocking thread, cancelling it when the client goes away (Go's
/// `call`). A job that ignores its token still releases the caller at the deadline, and a panic
/// becomes an error; a result that arrives after the deadline is not waited for. Like Go, a result
/// that arrives once the deadline has passed or the client is gone is dropped for the context's
/// error, so a finder's own timeout text never races the daemon's.
async fn bounded<F>(gone: &Signal, name: &str, timeout: Duration, job: F) -> HandlerResult
where
    F: FnOnce(&CancelToken) -> HandlerResult + Send + 'static,
{
    let deadline = tokio::time::Instant::now() + timeout;
    let token = CancelToken::new();
    let t = token.clone();
    let mut handle = tokio::task::spawn_blocking(move || catch_unwind(AssertUnwindSafe(|| job(&t))));
    let timed_out = || {
        HandlerError::internal(format!(
            "{name}: timed out after {}: context deadline exceeded",
            format_duration(GoDuration::from_std(timeout))
        ))
    };
    let canceled = || HandlerError::internal(format!("{name}: context canceled"));
    tokio::select! {
        r = &mut handle => {
            if gone.is_set() {
                return Err(canceled());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(timed_out());
            }
            match r {
                Ok(Ok(result)) => result,
                Ok(Err(panic)) => Err(HandlerError::internal(format!("{name}: panicked: {}", panic_text(&panic)))),
                Err(e) => Err(HandlerError::internal(format!("{name}: panicked: {e}"))),
            }
        }
        () = tokio::time::sleep_until(deadline) => {
            token.cancel();
            Err(timed_out())
        }
        () = gone.wait() => {
            token.cancel();
            Err(canceled())
        }
    }
}

fn panic_text(p: &Box<dyn std::any::Any + Send>) -> String {
    p.downcast_ref::<&str>().map(|s| (*s).to_string()).or_else(|| p.downcast_ref::<String>().cloned()).unwrap_or_else(|| "panic".into())
}

#[cfg(test)]
mod tests;
