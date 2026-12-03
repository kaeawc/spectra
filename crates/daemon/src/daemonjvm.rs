//! JVM inventory and per-JVM reads served from the daemon (Go's `internal/daemonjvm`), so MCP and
//! desktop clients skip a cold CLI collection. `jvm.list` is cached for a few seconds; the per-pid
//! reads (`jvm.explain`, `jvm.gc_stats`, `jvm.heap_histogram`, `jvm.thread_dump`, `jvm.vm_memory`,
//! `jvm.nmt`) return exactly what the matching `spectra jvm <cmd> --json` prints, built by the
//! function the CLI calls, and fail with the CLI's message. Those are not cached: each call runs
//! under its own deadline and stops when the client goes away.
//!
//! The collectors are the CLI's own, handed in as [`Collectors`].

use std::sync::Arc;
use std::time::Duration;

use serde_json::value::RawValue;
use spectra_base::clock::Clock;
use spectra_base::gojson::GoDuration;
use spectra_base::proc::CancelToken;

use crate::bounded::{Messages, bounded, bounded_with};
use crate::cache::{Cached, CollectFn, Policy};
use crate::daemonhost::cached_rpc;
use crate::rpc::{Kind, Scalar, Spec, decode_scalars};
use crate::server::{HandlerError, HandlerResult, Request, Server};
use spectra_base::goduration::format_duration;

pub const METHOD_LIST: &str = "jvm.list";
pub const METHOD_EXPLAIN: &str = "jvm.explain";
pub const METHOD_GC_STATS: &str = "jvm.gc_stats";
pub const METHOD_HEAP_HISTOGRAM: &str = "jvm.heap_histogram";
pub const METHOD_THREAD_DUMP: &str = "jvm.thread_dump";
pub const METHOD_VM_MEMORY: &str = "jvm.vm_memory";
pub const METHOD_NMT: &str = "jvm.nmt";
/// The rule findings about one JVM.
pub const METHOD_FINDINGS: &str = "jvm.findings";

/// How stale a cached `jvm.list` answer may be.
pub const DEFAULT_TTL: Duration = Duration::from_secs(5);
/// Bounds one shared `jvm.list` collection.
pub const DEFAULT_LIST_TIMEOUT: Duration = Duration::from_secs(30);
/// Bounds the snapshot behind one `jvm.findings` call.
pub const DEFAULT_FINDINGS_TIMEOUT: Duration = Duration::from_secs(60);
/// Bounds one per-pid read; `jvm.explain` adds its trend window on top.
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(60);
/// Caps `jvm.explain`'s samples.
pub const MAX_EXPLAIN_SAMPLES: i64 = 120;
/// Caps `(samples - 1) * interval` for `jvm.explain`.
pub const MAX_EXPLAIN_TREND_WINDOW: Duration = Duration::from_secs(10 * 60);
/// The CLI's `--interval` default.
const DEFAULT_EXPLAIN_INTERVAL: Duration = Duration::from_secs(1);

/// The text of a `jvm.list` failure when `jps` is missing, so an empty list would not mean "no
/// JVMs" (Go's `ErrJPSUnavailable`, wrapped as `jvm list: `).
pub const JPS_UNAVAILABLE: &str = "jvm list: jps not found in PATH; JVM discovery unavailable";

/// Reads one pid, encoded as the CLI prints it. `Err` is the CLI's message.
pub type PidFn = Arc<dyn Fn(i64, &CancelToken) -> Result<Box<RawValue>, String> + Send + Sync>;
/// Ranks the classes of a heap histogram of a pid; `suspects` is zero for the default count.
pub type HistogramFn = Arc<dyn Fn(i64, i64, &CancelToken) -> Result<Box<RawValue>, String> + Send + Sync>;
/// Reads Native Memory Tracking for a pid in `summary`, `detail` or `diff` mode (empty is summary).
pub type NmtFn = Arc<dyn Fn(i64, &str, &CancelToken) -> Result<Box<RawValue>, String> + Send + Sync>;
/// Explains a JVM from `request`.
pub type ExplainFn = Arc<dyn Fn(&ExplainRequest, &CancelToken) -> Result<Box<RawValue>, String> + Send + Sync>;

/// Builds a snapshot of the host, evaluates the rule catalog against it and keeps the findings
/// about `pid`, encoded as [`FindingsResult`]'s JSON. `Err` is the call's message, such as `pid 9
/// is not a running JVM`.
pub type FindingsFn = Arc<dyn Fn(i64, &CancelToken) -> Result<Box<RawValue>, String> + Send + Sync>;

/// The only process rule whose subject is `<command> pid <n>`: its command is arbitrary, so only
/// the suffix is trustworthy there (Go's `processMemoryHogRule`).
pub const PROCESS_MEMORY_HOG_RULE: &str = "process-memory-hog";

/// Whether a finding is about `pid`. Every other process rule (per-JVM rules, fd-pressure) uses
/// `PID <n>` optionally followed by a space and detail (Go's `findingIsPID`).
pub fn finding_is_pid(rule_id: &str, subject: &str, pid: i64) -> bool {
    if rule_id == PROCESS_MEMORY_HOG_RULE {
        return subject.ends_with(&format!(" pid {pid}"));
    }
    let prefix = format!("PID {pid}");
    subject == prefix || subject.starts_with(&format!("{prefix} "))
}

/// `spectra jvm explain`'s flags, defaults filled in.
#[derive(Clone, Debug, PartialEq)]
pub struct ExplainRequest {
    pub pid: i64,
    pub samples: i64,
    pub interval: Duration,
    pub soft_refs: bool,
}

/// What the methods collect. A method without a collector is not registered.
#[derive(Clone, Default)]
pub struct Collectors {
    /// The running JVMs as a JSON array, or `Err(`[`JPS_UNAVAILABLE`]`)` when discovery could not
    /// run.
    pub list: Option<CollectFn>,
    pub explain: Option<ExplainFn>,
    pub gc_stats: Option<PidFn>,
    pub heap_histogram: Option<HistogramFn>,
    pub thread_dump: Option<PidFn>,
    pub vm_memory: Option<PidFn>,
    pub nmt: Option<NmtFn>,
    pub findings: Option<FindingsFn>,
}

/// How a [`Service`] runs. Zero durations select the defaults.
#[derive(Clone)]
pub struct Options {
    pub collectors: Collectors,
    pub clock: Arc<dyn Clock>,
    pub ttl: Duration,
    pub list_timeout: Duration,
    pub read_timeout: Duration,
    pub findings_timeout: Duration,
}

/// Serves the JVM methods.
pub struct Service {
    collectors: Collectors,
    list: Option<Arc<Cached>>,
    read_timeout: Duration,
    findings_timeout: Duration,
}

impl Service {
    pub fn new(opts: Options) -> Arc<Service> {
        let or = |v: Duration, d: Duration| if v.is_zero() { d } else { v };
        let list = opts.collectors.list.clone().map(|collect| {
            let policy = Policy {
                name: "jvm list".into(),
                ttl: or(opts.ttl, DEFAULT_TTL),
                stale: Duration::ZERO,
                timeout: or(opts.list_timeout, DEFAULT_LIST_TIMEOUT),
                answer_within: Duration::ZERO,
                mark_stale: false,
            };
            Cached::new(policy, collect, opts.clock.clone())
        });
        Arc::new(Service {
            collectors: opts.collectors,
            list,
            read_timeout: or(opts.read_timeout, DEFAULT_READ_TIMEOUT),
            findings_timeout: or(opts.findings_timeout, DEFAULT_FINDINGS_TIMEOUT),
        })
    }

    /// The `jvm.list` cache.
    pub fn list_cache(&self) -> Option<&Arc<Cached>> {
        self.list.as_ref()
    }

    /// Registers every method that has a collector.
    pub fn register(self: &Arc<Self>, server: &Server) {
        if let Some(list) = &self.list {
            let list = Arc::clone(list);
            server.register(
                METHOD_LIST,
                Arc::new(move |req| {
                    let list = Arc::clone(&list);
                    Box::pin(async move { cached_rpc(&list, req).await })
                }),
            );
        }
        macro_rules! read {
            ($field:ident, $method:expr, $handler:ident) => {
                if self.collectors.$field.is_some() {
                    let svc = Arc::clone(self);
                    server.register($method, Arc::new(move |req| Box::pin(Arc::clone(&svc).$handler(req))));
                }
            };
        }
        read!(explain, METHOD_EXPLAIN, explain_rpc);
        read!(gc_stats, METHOD_GC_STATS, gc_stats_rpc);
        read!(heap_histogram, METHOD_HEAP_HISTOGRAM, heap_histogram_rpc);
        read!(thread_dump, METHOD_THREAD_DUMP, thread_dump_rpc);
        read!(vm_memory, METHOD_VM_MEMORY, vm_memory_rpc);
        read!(nmt, METHOD_NMT, nmt_rpc);
        read!(findings, METHOD_FINDINGS, findings_rpc);
    }

    async fn pid_read(self: Arc<Self>, req: Request, method: &'static str, read: Option<PidFn>) -> HandlerResult {
        const SPEC: Spec = Spec { go_type: "daemonjvm.PIDParams", fields: &[("pid", Kind::Int)] };
        let pid = valid_pid(Scalar::int(&decode_scalars(&req, &SPEC)?, "pid"))?;
        let Some(read) = read else { return Err(HandlerError::invalid_params("method not found")) };
        bounded(&req.done, method, self.read_timeout, move |t| read(pid, t).map_err(HandlerError::internal)).await
    }

    async fn gc_stats_rpc(self: Arc<Self>, req: Request) -> HandlerResult {
        let read = self.collectors.gc_stats.clone();
        self.pid_read(req, METHOD_GC_STATS, read).await
    }

    async fn thread_dump_rpc(self: Arc<Self>, req: Request) -> HandlerResult {
        let read = self.collectors.thread_dump.clone();
        self.pid_read(req, METHOD_THREAD_DUMP, read).await
    }

    async fn vm_memory_rpc(self: Arc<Self>, req: Request) -> HandlerResult {
        let read = self.collectors.vm_memory.clone();
        self.pid_read(req, METHOD_VM_MEMORY, read).await
    }

    async fn heap_histogram_rpc(self: Arc<Self>, req: Request) -> HandlerResult {
        const SPEC: Spec = Spec { go_type: "daemonjvm.HeapHistogramParams", fields: &[("pid", Kind::Int), ("suspects", Kind::Int)] };
        let p = decode_scalars(&req, &SPEC)?;
        let pid = valid_pid(Scalar::int(&p, "pid"))?;
        let suspects = Scalar::int(&p, "suspects");
        if suspects < 0 {
            return Err(HandlerError::invalid_params("suspects must not be negative"));
        }
        let Some(read) = self.collectors.heap_histogram.clone() else { return Err(not_found()) };
        bounded(&req.done, METHOD_HEAP_HISTOGRAM, self.read_timeout, move |t| read(pid, suspects, t).map_err(HandlerError::internal)).await
    }

    async fn nmt_rpc(self: Arc<Self>, req: Request) -> HandlerResult {
        const SPEC: Spec = Spec { go_type: "daemonjvm.NMTParams", fields: &[("pid", Kind::Int), ("mode", Kind::Str)] };
        let p = decode_scalars(&req, &SPEC)?;
        let pid = valid_pid(Scalar::int(&p, "pid"))?;
        let mode = Scalar::text(&p, "mode");
        if !matches!(mode.as_str(), "" | "summary" | "detail" | "diff") {
            return Err(HandlerError::invalid_params("mode must be summary, detail, or diff"));
        }
        let Some(read) = self.collectors.nmt.clone() else { return Err(not_found()) };
        bounded(&req.done, METHOD_NMT, self.read_timeout, move |t| read(pid, &mode, t).map_err(HandlerError::internal)).await
    }

    async fn findings_rpc(self: Arc<Self>, req: Request) -> HandlerResult {
        const SPEC: Spec = Spec { go_type: "struct { PID int \"json:\\\"pid\\\"\" }", fields: &[("pid", Kind::Int)] };
        let pid = valid_pid(Scalar::int(&decode_scalars(&req, &SPEC)?, "pid"))?;
        let Some(findings) = self.collectors.findings.clone() else { return Err(not_found()) };
        let msg = Messages {
            timed_out: "jvm findings: snapshot: context deadline exceeded".into(),
            canceled: "jvm findings: snapshot: context canceled".into(),
            panicked: "jvm findings: snapshot panicked:".into(),
        };
        bounded_with(&req.done, self.findings_timeout, msg, move |t| findings(pid, t).map_err(HandlerError::internal)).await
    }

    async fn explain_rpc(self: Arc<Self>, req: Request) -> HandlerResult {
        const SPEC: Spec = Spec {
            go_type: "daemonjvm.ExplainParams",
            fields: &[("pid", Kind::Int), ("samples", Kind::Int), ("interval_ms", Kind::Int64), ("soft_refs", Kind::Bool)],
        };
        let p = decode_scalars(&req, &SPEC)?;
        let request = explain_request(&p)?;
        let Some(read) = self.collectors.explain.clone() else { return Err(not_found()) };
        let timeout = self.read_timeout + request.interval * u32::try_from(request.samples - 1).unwrap_or(0);
        bounded(&req.done, METHOD_EXPLAIN, timeout, move |t| read(&request, t).map_err(HandlerError::internal)).await
    }
}

fn not_found() -> HandlerError {
    HandlerError::invalid_params("method not found")
}

fn valid_pid(pid: i64) -> Result<i64, HandlerError> {
    if pid <= 0 {
        return Err(HandlerError::invalid_params("positive pid required"));
    }
    Ok(pid)
}

/// Validates `jvm.explain`'s params and fills the CLI's defaults (Go's `explainOptions`).
fn explain_request(p: &std::collections::BTreeMap<&'static str, Scalar>) -> Result<ExplainRequest, HandlerError> {
    let pid = valid_pid(Scalar::int(p, "pid"))?;
    let (samples, interval_ms) = (Scalar::int(p, "samples"), Scalar::int(p, "interval_ms"));
    if !(0..=MAX_EXPLAIN_SAMPLES).contains(&samples) {
        return Err(HandlerError::invalid_params(format!("samples must be between 1 and {MAX_EXPLAIN_SAMPLES}")));
    }
    let max_ms = i64::try_from(MAX_EXPLAIN_TREND_WINDOW.as_millis()).unwrap_or(i64::MAX);
    if !(0..=max_ms).contains(&interval_ms) {
        return Err(HandlerError::invalid_params(format!("interval_ms must be between 0 and {max_ms}")));
    }
    let samples = samples.max(1);
    let mut interval = Duration::from_millis(u64::try_from(interval_ms).unwrap_or(0));
    if interval.is_zero() {
        interval = DEFAULT_EXPLAIN_INTERVAL;
    }
    let soft_refs = if p.contains_key("soft_refs") { Scalar::flag(p, "soft_refs") } else { true };
    if interval * u32::try_from(samples - 1).unwrap_or(0) > MAX_EXPLAIN_TREND_WINDOW {
        return Err(HandlerError::invalid_params(format!(
            "(samples-1) * interval_ms must not exceed {}",
            format_duration(GoDuration::from_std(MAX_EXPLAIN_TREND_WINDOW))
        )));
    }
    Ok(ExplainRequest { pid, samples, interval, soft_refs })
}

#[cfg(test)]
mod tests;
