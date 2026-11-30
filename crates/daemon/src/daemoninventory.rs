//! The toolchain inventory and stored-snapshot reads, served from the daemon (Go's
//! `internal/daemoninventory`), so clients skip a CLI spawn per read. Each method returns exactly
//! the JSON the matching `spectra <cmd> --json` prints, built by the function the CLI calls.
//! Nothing is cached: each call collects under its own deadline and stops when the client goes
//! away.
//!
//! `timeline.report` and `snapshot.diff` are not served yet: their commands (`spectra timeline`,
//! `spectra snapshot diff`) are not ported.

use std::sync::Arc;
use std::time::Duration;

use serde_json::value::RawValue;
use spectra_base::proc::CancelToken;
use spectra_store::snapshotquery;
use spectra_store::store::Db;

use crate::bounded::bounded;
use crate::jsonrpc::to_raw;
use crate::rpc::{Kind, Scalar, Spec, decode_scalars};
use crate::server::{HandlerError, HandlerResult, Request, Server};

/// `spectra toolchain --json`.
pub const METHOD_TOOLCHAIN: &str = "toolchain.current";
/// `spectra snapshot list --json`.
pub const METHOD_SNAPSHOT_LIST: &str = "snapshot.list";

pub const DEFAULT_TOOLCHAIN_TIMEOUT: Duration = Duration::from_secs(60);
pub const DEFAULT_SNAPSHOT_LIST_TIMEOUT: Duration = Duration::from_secs(10);

/// Collects the toolchains, encoded as the CLI prints them.
pub type ToolchainFn = Arc<dyn Fn(&CancelToken) -> Result<Box<RawValue>, String> + Send + Sync>;

/// The stored snapshots a list reads.
pub trait SnapshotLister: Send + Sync {
    /// The rows of `kind` (all when empty), newest first, as the CLI prints them; never `null`.
    fn list(&self, kind: &str) -> Result<Box<RawValue>, String>;
}

impl SnapshotLister for Db {
    fn list(&self, kind: &str) -> Result<Box<RawValue>, String> {
        let rows = snapshotquery::list(self, kind)?;
        to_raw(&rows).map_err(|e| format!("json: {e}"))
    }
}

/// How a [`Service`] runs. Zero timeouts select the defaults.
#[derive(Clone, Default)]
pub struct Options {
    /// A method without a collector is not registered.
    pub toolchain: Option<ToolchainFn>,
    /// The snapshot store; without one `snapshot.list` is not registered.
    pub snapshots: Option<Arc<dyn SnapshotLister>>,
    pub toolchain_timeout: Duration,
    pub snapshot_list_timeout: Duration,
}

/// Serves the inventory methods.
pub struct Service {
    opts: Options,
}

impl Service {
    pub fn new(opts: Options) -> Arc<Service> {
        let or = |v: Duration, d: Duration| if v.is_zero() { d } else { v };
        let toolchain_timeout = or(opts.toolchain_timeout, DEFAULT_TOOLCHAIN_TIMEOUT);
        let snapshot_list_timeout = or(opts.snapshot_list_timeout, DEFAULT_SNAPSHOT_LIST_TIMEOUT);
        Arc::new(Service { opts: Options { toolchain_timeout, snapshot_list_timeout, ..opts } })
    }

    /// Registers every method that has what it reads.
    pub fn register(self: &Arc<Self>, server: &Server) {
        if self.opts.toolchain.is_some() {
            let svc = Arc::clone(self);
            server.register(METHOD_TOOLCHAIN, Arc::new(move |req| Box::pin(Arc::clone(&svc).toolchain_rpc(req))));
        }
        if self.opts.snapshots.is_some() {
            let svc = Arc::clone(self);
            server.register(METHOD_SNAPSHOT_LIST, Arc::new(move |req| Box::pin(Arc::clone(&svc).snapshot_list_rpc(req))));
        }
    }

    async fn toolchain_rpc(self: Arc<Self>, req: Request) -> HandlerResult {
        // Any object is accepted; the method takes no params.
        const SPEC: Spec = Spec { go_type: "struct {}", fields: &[] };
        decode_scalars(&req, &SPEC)?;
        let Some(toolchain) = self.opts.toolchain.clone() else { return Err(HandlerError::invalid_params("method not found")) };
        bounded(&req.done, METHOD_TOOLCHAIN, self.opts.toolchain_timeout, move |t| toolchain(t).map_err(HandlerError::internal)).await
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
}

#[cfg(test)]
mod tests;
