//! The host facts a desktop Machine page polls (memory, thermal, power, network) and the load and
//! idle reports, served from the daemon (Go's `internal/daemonhost`), so clients skip a CLI spawn
//! per poll. Each method returns exactly the JSON the matching `spectra <cmd> --json` prints,
//! behind a short per-method TTL cache; the slow ones (power) also serve a recent stale value at
//! once while one background collection refreshes it.
//!
//! The collectors are the CLI's own, handed in as [`Collectors`]: they read the host through the
//! seams of the command context, which this crate does not know.

mod reports;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use spectra_base::clock::Clock;

pub use reports::{IdleFn, IdleRequest, LoadFn, LoadRequest};

use crate::cache::{Cached, CollectFn, Policy};
use crate::rpc::{Kind, Scalar, Spec, decode_scalars};
use crate::server::{HandlerError, HandlerResult, Request, Server};

pub const METHOD_MEMORY: &str = "memory.current";
pub const METHOD_THERMAL: &str = "thermal.current";
pub const METHOD_POWER: &str = "power.current";
pub const METHOD_NETWORK: &str = "network.current";
/// `spectra whatswrong --json`. The CLI command is not ported yet, so no collector serves it.
pub const METHOD_WHATSWRONG: &str = "whatswrong.current";
/// `spectra load --json` for the given flags.
pub const METHOD_LOAD: &str = "load.report";
/// `spectra idle --json` for the given flags.
pub const METHOD_IDLE: &str = "idle.report";

pub const DEFAULT_MEMORY_TTL: Duration = Duration::from_secs(2);
pub const DEFAULT_THERMAL_TTL: Duration = Duration::from_secs(5);
pub const DEFAULT_POWER_TTL: Duration = Duration::from_secs(5);
pub const DEFAULT_NETWORK_TTL: Duration = Duration::from_secs(10);
pub const DEFAULT_WHATSWRONG_TTL: Duration = Duration::from_secs(15);
/// How long past its TTL a value is still served immediately while a background refresh runs.
/// Older values are recollected while the caller waits.
pub const DEFAULT_POWER_STALE: Duration = Duration::from_secs(120);
pub const DEFAULT_WHATSWRONG_STALE: Duration = Duration::from_secs(300);
/// Bounds one shared collection.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(20);
/// Bounds the slow collections below the 20 second budget desktop clients allow a call, so a cold
/// call under heavy load fails with a clear timeout instead of outliving the client.
pub const DEFAULT_POWER_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_WHATSWRONG_TIMEOUT: Duration = Duration::from_secs(15);
/// How long a call waits on a collection before answering with the last good reading, marked
/// stale, when it has one.
pub const DEFAULT_ANSWER_WITHIN: Duration = Duration::from_secs(3);

/// Builds a collector that reads the daemon's own host-watch service in-process (Go's
/// `DefaultWhatswrong(watch)`), so the daemon never dials its own socket.
pub type WatchedFn = Arc<dyn Fn(Arc<crate::hostwatch::Service>) -> CollectFn + Send + Sync>;

/// What each method collects. A method without a collector is not registered.
#[derive(Clone, Default)]
pub struct Collectors {
    pub memory: Option<CollectFn>,
    pub thermal: Option<CollectFn>,
    pub power: Option<CollectFn>,
    pub network: Option<CollectFn>,
    pub whatswrong: Option<CollectFn>,
    pub load: Option<LoadFn>,
    pub idle: Option<IdleFn>,
}

/// How a [`Service`] runs. Zero values select production defaults.
#[derive(Clone)]
pub struct Options {
    pub collectors: Collectors,
    pub clock: Arc<dyn Clock>,
    /// Bounds every collection when positive; otherwise power and whatswrong use their 15 second
    /// defaults and the rest [`DEFAULT_TIMEOUT`].
    pub timeout: Duration,
    /// Overrides [`DEFAULT_ANSWER_WITHIN`] when positive.
    pub answer_within: Duration,
}

/// The per-method caches.
pub struct Service {
    methods: BTreeMap<&'static str, Arc<Cached>>,
    reports: reports::Reports,
}

impl Service {
    pub fn new(opts: Options) -> Service {
        let or = |v: Duration, default: Duration| if v.is_zero() { default } else { v };
        let answer_within = or(opts.answer_within, DEFAULT_ANSWER_WITHIN);
        let mut methods = BTreeMap::new();
        let mut add = |name: &'static str, collect: &Option<CollectFn>, ttl: Duration, stale: Duration, timeout: Duration| {
            let Some(collect) = collect else { return };
            let policy = Policy { name: name.to_string(), ttl, stale, timeout: or(opts.timeout, timeout), answer_within, mark_stale: true };
            methods.insert(name, Cached::new(policy, Arc::clone(collect), Arc::clone(&opts.clock)));
        };
        let c = &opts.collectors;
        add(METHOD_MEMORY, &c.memory, DEFAULT_MEMORY_TTL, Duration::ZERO, DEFAULT_TIMEOUT);
        add(METHOD_THERMAL, &c.thermal, DEFAULT_THERMAL_TTL, Duration::ZERO, DEFAULT_TIMEOUT);
        add(METHOD_POWER, &c.power, DEFAULT_POWER_TTL, DEFAULT_POWER_STALE, DEFAULT_POWER_TIMEOUT);
        add(METHOD_NETWORK, &c.network, DEFAULT_NETWORK_TTL, Duration::ZERO, DEFAULT_TIMEOUT);
        add(METHOD_WHATSWRONG, &c.whatswrong, DEFAULT_WHATSWRONG_TTL, DEFAULT_WHATSWRONG_STALE, DEFAULT_WHATSWRONG_TIMEOUT);
        Service { methods, reports: reports::Reports { load: c.load.clone(), idle: c.idle.clone() } }
    }

    /// The cache of `method`, if it is served.
    pub fn method(&self, method: &str) -> Option<&Arc<Cached>> {
        self.methods.get(method)
    }

    /// Registers every served method on `server`.
    pub fn register(self: &Arc<Self>, server: &Server) {
        for (name, cached) in &self.methods {
            let cached = Arc::clone(cached);
            server.register(
                name,
                Arc::new(move |req| {
                    let cached = Arc::clone(&cached);
                    Box::pin(async move { cached_rpc(&cached, req).await })
                }),
            );
        }
        self.reports.register(server);
    }
}

/// Go's `cached.rpc`: `{"refresh": bool}` and the cached reply.
pub(crate) async fn cached_rpc(cached: &Arc<Cached>, req: Request) -> HandlerResult {
    const SPEC: Spec = Spec { go_type: "struct { Refresh bool \"json:\\\"refresh\\\"\" }", fields: &[("refresh", Kind::Bool)] };
    let refresh = Scalar::flag(&decode_scalars(&req, &SPEC)?, "refresh");
    cached.get(&req.done, refresh).await.map_err(HandlerError::internal)
}

#[cfg(test)]
mod tests;
