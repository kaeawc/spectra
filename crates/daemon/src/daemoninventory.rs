//! The toolchain inventory, the incident timeline and stored-snapshot reads, served from the
//! daemon (Go's `internal/daemoninventory`), so clients skip a CLI spawn per read. Each method
//! returns exactly the JSON the matching `spectra <cmd> --json` prints, built by the function the
//! CLI calls. Nothing is cached: each call collects under its own deadline and stops when the
//! client goes away.

use std::sync::Arc;
use std::time::Duration;

use serde_json::value::RawValue;
use spectra_base::gojson::GoDuration;
use spectra_base::logger::{Logger, Value};
use spectra_base::proc::CancelToken;
use spectra_store::snapshotquery::{self, DiffOptions, Reader};
use spectra_store::store::Db;

use crate::bounded::bounded;
use crate::jsonrpc::to_raw;
use crate::rpc::{Kind, Scalar, Spec, decode_scalars};
use crate::server::{HandlerError, HandlerResult, Request, Server};

/// `spectra toolchain --json`.
pub const METHOD_TOOLCHAIN: &str = "toolchain.current";
/// `spectra timeline --since <d> --json`.
pub const METHOD_TIMELINE: &str = "timeline.report";
/// `spectra snapshot list --json`.
pub const METHOD_SNAPSHOT_LIST: &str = "snapshot.list";
/// `spectra snapshot diff --json`.
pub const METHOD_SNAPSHOT_DIFF: &str = "snapshot.diff";

pub const DEFAULT_TOOLCHAIN_TIMEOUT: Duration = Duration::from_secs(60);
pub const DEFAULT_TIMELINE_TIMEOUT: Duration = Duration::from_secs(120);
pub const DEFAULT_SNAPSHOT_LIST_TIMEOUT: Duration = Duration::from_secs(10);
/// Leaves room for a live snapshot, which inspects every installed app on macOS.
pub const DEFAULT_SNAPSHOT_DIFF_TIMEOUT: Duration = Duration::from_secs(180);

/// The window `timeline.report` covers when the call names none, as the CLI's `--since` does.
pub const DEFAULT_TIMELINE_SINCE: Duration = Duration::from_secs(3600);

/// Collects the toolchains, encoded as the CLI prints them.
pub type ToolchainFn = Arc<dyn Fn(&CancelToken) -> Result<Box<RawValue>, String> + Send + Sync>;

/// What a timeline collection found: the timeline as the CLI prints it, and one text per source
/// that failed (the others still count), which the daemon logs.
pub struct TimelineAnswer {
    pub timeline: Box<RawValue>,
    pub errors: Vec<String>,
}

/// Collects the events of the last `since`, which Go's wrapping arithmetic can make negative.
pub type TimelineFn = Arc<dyn Fn(GoDuration, &CancelToken) -> Result<TimelineAnswer, String> + Send + Sync>;

/// Compares the two snapshots `opts` names, read from the store, a `live` one captured under the
/// token; encoded as the CLI prints the diff.
pub type SnapshotDiffFn = Arc<dyn Fn(&dyn Reader, &DiffOptions, &CancelToken) -> Result<Box<RawValue>, String> + Send + Sync>;

/// The stored snapshots a list or a diff reads.
pub trait SnapshotLister: Send + Sync {
    /// The rows of `kind` (all when empty), newest first, as the CLI prints them; never `null`.
    fn list(&self, kind: &str) -> Result<Box<RawValue>, String>;

    /// The store a diff resolves its operands against.
    fn reader(&self) -> &dyn Reader;
}

impl SnapshotLister for Db {
    fn list(&self, kind: &str) -> Result<Box<RawValue>, String> {
        let rows = snapshotquery::list(self, kind)?;
        to_raw(&rows).map_err(|e| format!("json: {e}"))
    }

    fn reader(&self) -> &dyn Reader {
        self
    }
}

/// How a [`Service`] runs. Zero timeouts select the defaults.
#[derive(Clone, Default)]
pub struct Options {
    /// A method without a collector is not registered.
    pub toolchain: Option<ToolchainFn>,
    pub timeline: Option<TimelineFn>,
    /// The snapshot store; without one the snapshot methods are not registered.
    pub snapshots: Option<Arc<dyn SnapshotLister>>,
    pub snapshot_diff: Option<SnapshotDiffFn>,
    /// Where a failed timeline source is logged; nowhere when absent.
    pub logger: Option<Arc<dyn Logger>>,
    pub toolchain_timeout: Duration,
    pub timeline_timeout: Duration,
    pub snapshot_list_timeout: Duration,
    pub snapshot_diff_timeout: Duration,
}

/// Serves the inventory methods.
pub struct Service {
    opts: Options,
}

impl Service {
    pub fn new(opts: Options) -> Arc<Service> {
        let or = |v: Duration, d: Duration| if v.is_zero() { d } else { v };
        let toolchain_timeout = or(opts.toolchain_timeout, DEFAULT_TOOLCHAIN_TIMEOUT);
        let timeline_timeout = or(opts.timeline_timeout, DEFAULT_TIMELINE_TIMEOUT);
        let snapshot_list_timeout = or(opts.snapshot_list_timeout, DEFAULT_SNAPSHOT_LIST_TIMEOUT);
        let snapshot_diff_timeout = or(opts.snapshot_diff_timeout, DEFAULT_SNAPSHOT_DIFF_TIMEOUT);
        Arc::new(Service { opts: Options { toolchain_timeout, timeline_timeout, snapshot_list_timeout, snapshot_diff_timeout, ..opts } })
    }

    /// Registers every method that has what it reads.
    pub fn register(self: &Arc<Self>, server: &Server) {
        if self.opts.toolchain.is_some() {
            let svc = Arc::clone(self);
            server.register(METHOD_TOOLCHAIN, Arc::new(move |req| Box::pin(Arc::clone(&svc).toolchain_rpc(req))));
        }
        if self.opts.timeline.is_some() {
            let svc = Arc::clone(self);
            server.register(METHOD_TIMELINE, Arc::new(move |req| Box::pin(Arc::clone(&svc).timeline_rpc(req))));
        }
        if self.opts.snapshots.is_some() {
            let svc = Arc::clone(self);
            server.register(METHOD_SNAPSHOT_LIST, Arc::new(move |req| Box::pin(Arc::clone(&svc).snapshot_list_rpc(req))));
            if self.opts.snapshot_diff.is_some() {
                let svc = Arc::clone(self);
                server.register(METHOD_SNAPSHOT_DIFF, Arc::new(move |req| Box::pin(Arc::clone(&svc).snapshot_diff_rpc(req))));
            }
        }
    }

    async fn toolchain_rpc(self: Arc<Self>, req: Request) -> HandlerResult {
        // Any object is accepted; the method takes no params.
        const SPEC: Spec = Spec { go_type: "struct {}", fields: &[] };
        decode_scalars(&req, &SPEC)?;
        let Some(toolchain) = self.opts.toolchain.clone() else { return Err(HandlerError::invalid_params("method not found")) };
        bounded(&req.done, METHOD_TOOLCHAIN, self.opts.toolchain_timeout, move |t| toolchain(t).map_err(HandlerError::internal)).await
    }

    async fn timeline_rpc(self: Arc<Self>, req: Request) -> HandlerResult {
        const SPEC: Spec = Spec { go_type: "daemoninventory.TimelineParams", fields: &[("since_ms", Kind::Int64)] };
        let since_ms = Scalar::int(&decode_scalars(&req, &SPEC)?, "since_ms");
        if since_ms < 0 {
            return Err(HandlerError::invalid_params("since_ms must be positive"));
        }
        // Go multiplies `time.Duration(since_ms)` by a millisecond without checking for overflow.
        let nanos = since_ms.wrapping_mul(1_000_000);
        let since = if nanos == 0 { GoDuration::from_std(DEFAULT_TIMELINE_SINCE) } else { GoDuration(nanos) };
        let Some(timeline) = self.opts.timeline.clone() else { return Err(HandlerError::invalid_params("method not found")) };
        let logger = self.opts.logger.clone();
        bounded(&req.done, METHOD_TIMELINE, self.opts.timeline_timeout, move |t| {
            let answer = timeline(since, t).map_err(HandlerError::internal)?;
            if let Some(logger) = &logger {
                for e in &answer.errors {
                    logger.warn("timeline source failed", &[("error", Value::from(e.clone()))]);
                }
            }
            Ok(answer.timeline)
        })
        .await
    }

    async fn snapshot_list_rpc(self: Arc<Self>, req: Request) -> HandlerResult {
        const SPEC: Spec = Spec { go_type: "daemoninventory.SnapshotListParams", fields: &[("kind", Kind::Str)] };
        let kind = Scalar::text(&decode_scalars(&req, &SPEC)?, "kind");
        if !snapshotquery::valid_kind(&kind) {
            return Err(HandlerError::invalid_params("kind must be live or baseline"));
        }
        let Some(snapshots) = self.opts.snapshots.clone() else { return Err(HandlerError::internal("snapshot store unavailable")) };
        bounded(&req.done, METHOD_SNAPSHOT_LIST, self.opts.snapshot_list_timeout, move |_| {
            snapshots.list(&kind).map_err(HandlerError::internal)
        })
        .await
    }

    async fn snapshot_diff_rpc(self: Arc<Self>, req: Request) -> HandlerResult {
        const SPEC: Spec = Spec {
            go_type: "daemoninventory.SnapshotDiffParams",
            fields: &[("a", Kind::Str), ("b", Kind::Str), ("baseline", Kind::Bool), ("since_ms", Kind::Int64)],
        };
        let p = decode_scalars(&req, &SPEC)?;
        let opts = DiffOptions {
            a: Scalar::text(&p, "a"),
            b: Scalar::text(&p, "b"),
            baseline: Scalar::flag(&p, "baseline"),
            // Go multiplies `time.Duration(since_ms)` by a millisecond without checking for overflow.
            since: GoDuration(Scalar::int(&p, "since_ms").wrapping_mul(1_000_000)),
        };
        opts.validate().map_err(HandlerError::invalid_params)?;
        let (Some(snapshots), Some(diff)) = (self.opts.snapshots.clone(), self.opts.snapshot_diff.clone()) else {
            return Err(HandlerError::internal("snapshot store unavailable"));
        };
        bounded(&req.done, METHOD_SNAPSHOT_DIFF, self.opts.snapshot_diff_timeout, move |t| {
            diff(snapshots.reader(), &opts, t).map_err(HandlerError::internal)
        })
        .await
    }
}

#[cfg(test)]
mod tests;
