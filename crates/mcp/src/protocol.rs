//! What the server needs beyond the tools to answer resources, prompts, completions and
//! subscriptions: the artifact store and the command layer's seams (from [`Deps`]), the stored
//! snapshots, the daemon-fed live resources and the completion caches.
//!
//! [`register`] hangs a [`Protocol`] on the tool registry, so `Server::new(registry, cfg)` serves
//! these methods with the seams the tools use; a registry without one (the protocol cases'
//! bare server) still answers the static resources, the prompts and the subscriptions.

use std::sync::Arc;
use std::time::Duration;

use spectra_base::clock::{Clock, SystemClock};
use spectra_base::env::Env;
use spectra_cli::api::Ctx;
use spectra_store::store::{self, Db};

use crate::artifacts::{self, SnapshotSource};
use crate::completion::{BUDGET, Caches};
use crate::ctx::Cancel;
use crate::live::{Alert, HostWatch, Hub, Sample, Stream, Timing, WatchError};
use crate::registry::Registry;
use crate::resources::{self, FIRING_ALERTS_URI, HOST_HEALTH_URI, Read};
use crate::tools::Deps;
use crate::wire::RpcError;

/// The local snapshot store behind `spectra://artifact/snapshot/<id>` and the snapshot-id
/// completions (Go's `openStore`).
pub struct StoreSnapshots {
    ctx: Arc<Ctx>,
}

impl StoreSnapshots {
    pub fn new(ctx: Arc<Ctx>) -> StoreSnapshots {
        StoreSnapshots { ctx }
    }

    fn open(&self) -> Option<Db> {
        let env: &dyn Env = self.ctx.env.as_ref();
        let path = store::default_path(env).ok()?;
        Db::open(&self.ctx.local.path(&path)).ok()
    }
}

impl SnapshotSource for StoreSnapshots {
    fn snapshot_json(&self, id: &str) -> Option<Vec<u8>> {
        self.open()?.get_snapshot_json(id).ok().flatten().filter(|raw| !raw.is_empty())
    }

    fn snapshot_ids(&self) -> Vec<String> {
        self.open().and_then(|db| db.list_snapshots("").ok()).map(|rows| rows.into_iter().map(|r| r.id).collect()).unwrap_or_default()
    }
}

/// The live resources' source when the Rust build has no daemon watch client: it can tell
/// whether a daemon runs (so a host without one answers as Go does), but cannot ask a running
/// one for alerts or samples, or sample the host itself.
pub struct DaemonProbe {
    ctx: Arc<Ctx>,
}

impl DaemonProbe {
    pub fn new(ctx: Arc<Ctx>) -> DaemonProbe {
        DaemonProbe { ctx }
    }

    /// Go's `connect` failing: no daemon answers on its socket.
    fn running(&self) -> bool {
        let Ok(paths) = spectra_cli::daemon::daemon_paths(&self.ctx, self.ctx.os.resolve()) else { return false };
        self.ctx.daemon.discover(&paths).is_some()
    }

    fn ask(&self) -> WatchError {
        if self.running() { WatchError::NotPorted } else { WatchError::Unavailable }
    }
}

impl HostWatch for DaemonProbe {
    fn current(&self, _: &Cancel) -> Result<(Sample, Vec<Alert>), WatchError> {
        Err(self.ask())
    }

    fn alerts(&self, _: &Cancel, _: &str, _: i64) -> Result<Option<Vec<Alert>>, WatchError> {
        Err(self.ask())
    }

    fn connect(&self) -> Option<Box<dyn Stream>> {
        None
    }

    fn local_sample(&self, _: &Cancel) -> Result<Sample, String> {
        Err("the host sampler is not yet ported to the Rust build of spectra-mcp".to_string())
    }
}

/// The seams of the non-tool methods.
pub struct Protocol {
    pub(crate) deps: Deps,
    pub(crate) snapshots: Arc<dyn SnapshotSource>,
    /// Times the completion caches: wall time even when the result clock is fixed, so cached
    /// listings expire.
    pub(crate) wall: Arc<dyn Clock>,
    /// How long one completion waits for a host listing.
    pub(crate) budget: Duration,
    /// Whether a session warms the process listing as it starts (Go's `!skipWarm`).
    pub(crate) warm: bool,
    pub(crate) caches: Caches,
    pub(crate) hub: Arc<Hub>,
}

impl Protocol {
    pub fn new(deps: &Deps) -> Protocol {
        Protocol {
            deps: deps.clone(),
            snapshots: Arc::new(StoreSnapshots::new(Arc::clone(&deps.cli))),
            wall: Arc::new(SystemClock),
            budget: BUDGET,
            warm: true,
            caches: Caches::default(),
            hub: Arc::new(Hub::new(Arc::new(DaemonProbe::new(Arc::clone(&deps.cli))), Arc::clone(&deps.cli.clock), Timing::default())),
        }
    }

    /// Another snapshot store.
    #[must_use]
    pub fn with_snapshots(mut self, snapshots: Arc<dyn SnapshotSource>) -> Protocol {
        self.snapshots = snapshots;
        self
    }

    /// Another source of daemon data and local host samples, and the hub's intervals.
    #[must_use]
    pub fn with_watch(mut self, source: Arc<dyn HostWatch>, timing: Timing) -> Protocol {
        self.hub = Arc::new(Hub::new(source, Arc::clone(&self.deps.cli.clock), timing));
        self
    }

    /// The clock the completion caches expire on.
    #[must_use]
    pub fn with_wall_clock(mut self, wall: Arc<dyn Clock>) -> Protocol {
        self.wall = wall;
        self
    }

    /// How long one completion waits for a host listing.
    #[must_use]
    pub fn with_budget(mut self, budget: Duration) -> Protocol {
        self.budget = budget;
        self
    }

    /// Whether a session starts by listing processes in the background.
    #[must_use]
    pub fn with_warm(mut self, warm: bool) -> Protocol {
        self.warm = warm;
        self
    }

    pub fn hub(&self) -> &Arc<Hub> {
        &self.hub
    }

    /// Whether reading `uri` takes the call slot (Go's `s.acquire`): the artifact reads and the
    /// two live resources do; the markdown ones do not.
    pub fn read_takes_slot(uri: &str) -> bool {
        uri == FIRING_ALERTS_URI || uri == HOST_HEALTH_URI || uri.starts_with(artifacts::URI_PREFIX)
    }

    /// `resources/read` of `uri`: a listed resource, or an artifact the template covers; anything
    /// else is `Resource not found`.
    pub fn read(&self, cancel: &Cancel, uri: &str) -> Result<Read, RpcError> {
        if let Some(read) = resources::read_static(uri) {
            return Ok(read);
        }
        match uri {
            FIRING_ALERTS_URI => self.hub.read_alerts(cancel),
            HOST_HEALTH_URI => self.hub.read_health(cancel),
            _ if uri.starts_with(artifacts::URI_PREFIX) => {
                self.deps.artifacts.read(uri, self.snapshots.as_ref()).map(Read::of).map_err(|_| resources::not_found(uri))
            }
            _ => Err(resources::not_found(uri)),
        }
    }
}

/// Serves resources, prompts, completions and subscriptions over `deps`' seams.
pub fn register(reg: &mut Registry, deps: &Deps) {
    reg.set_protocol(Arc::new(Protocol::new(deps)));
}

#[cfg(test)]
mod tests;
