//! What a long-lived caller keeps across captures: Go's one `FootprintCache` per MCP server,
//! which serves a stale `~/Library` footprint while a single background walk refreshes it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use spectra_host::storagestate;
use spectra_store::cache::Stores;
use spectra_store::snapshot::footprint_cache::CollectFn;
use spectra_store::snapshot::{FootprintCache, FootprintPolicy};

use crate::api::Ctx;

/// How long dropping a [`ServedFootprint`] waits for a walk still in flight. A walk cannot be
/// interrupted, so a longer one is left to end with the process.
const DRAIN_WAIT: Duration = Duration::from_secs(1);

/// Walks in flight and whether the session has ended.
#[derive(Default)]
struct Gate {
    active: Mutex<usize>,
    idle: Condvar,
    closed: AtomicBool,
}

impl Gate {
    fn active(&self) -> MutexGuard<'_, usize> {
        self.active.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Counts one walk while it runs.
struct Walking(Arc<Gate>);

impl Walking {
    fn enter(gate: &Arc<Gate>) -> Walking {
        *gate.active() += 1;
        Walking(Arc::clone(gate))
    }
}

impl Drop for Walking {
    fn drop(&mut self) {
        *self.0.active() -= 1;
        self.0.idle.notify_all();
    }
}

/// One footprint cache shared by every capture of a session, opened by the first.
///
/// At most one walk runs at a time (the cache is single-flight per key). [`close`] ends the
/// session's background refreshes: no new one starts and it waits, bounded, for the one running.
///
/// [`close`]: ServedFootprint::close
#[derive(Default)]
pub struct ServedFootprint {
    cache: OnceLock<Arc<FootprintCache>>,
    gate: Arc<Gate>,
    /// Replaces the `~/Library` walk (tests count and hold walks instead of touching a home).
    walk: Option<Arc<CollectFn>>,
}

impl ServedFootprint {
    pub fn new() -> ServedFootprint {
        ServedFootprint::default()
    }

    #[cfg(test)]
    pub(crate) fn with_walk(walk: Arc<CollectFn>) -> ServedFootprint {
        let mut served = ServedFootprint::default();
        served.walk = Some(walk);
        served
    }

    /// The shared cache, opened on `stores` and `ctx`'s seams by the first caller; without
    /// `stores` (no cache root) it lives in memory for the session.
    pub(super) fn cache(&self, ctx: &Ctx, stores: Option<&Stores>) -> Arc<FootprintCache> {
        Arc::clone(self.cache.get_or_init(|| {
            let walk = self.walk.clone().unwrap_or_else(|| {
                let (fs, env) = (Arc::clone(&ctx.fs), Arc::clone(&ctx.env));
                Arc::new(move |os, home, now| storagestate::collect_footprint(fs.as_ref(), env.as_ref(), os, home, now))
            });
            let gate = Arc::clone(&self.gate);
            let counted: Arc<CollectFn> = Arc::new(move |os, home, now| {
                let _walking = Walking::enter(&gate);
                walk(os, home, now)
            });
            super::footprint_cache(ctx, stores, counted)
        }))
    }

    /// `policy`, except that a closed session no longer starts background walks.
    pub(super) fn policy(&self, policy: FootprintPolicy) -> FootprintPolicy {
        match policy {
            FootprintPolicy::ServeStale if self.gate.closed.load(Ordering::SeqCst) => FootprintPolicy::AcceptStale,
            other => other,
        }
    }

    /// Ends the session: no further background refresh starts, and a walk in flight gets `wait`
    /// to finish. Whether none is left running.
    pub fn close(&self, wait: Duration) -> bool {
        self.gate.closed.store(true, Ordering::SeqCst);
        self.wait_idle(wait)
    }

    /// Waits up to `wait` for the walks in flight to end. Whether none is left running.
    pub fn wait_idle(&self, wait: Duration) -> bool {
        let active = self.gate.active();
        let (active, _) = self.gate.idle.wait_timeout_while(active, wait, |n| *n > 0).unwrap_or_else(PoisonError::into_inner);
        *active == 0
    }

    /// Walks in flight now.
    pub fn walks_in_flight(&self) -> usize {
        *self.gate.active()
    }
}

impl std::fmt::Debug for ServedFootprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServedFootprint")
            .field("opened", &self.cache.get().is_some())
            .field("walks_in_flight", &self.walks_in_flight())
            .finish()
    }
}

impl Drop for ServedFootprint {
    fn drop(&mut self) {
        self.close(DRAIN_WAIT);
    }
}
