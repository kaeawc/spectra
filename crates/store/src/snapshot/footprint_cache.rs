//! The `~/Library` footprint on its own TTL (Go's `footprint_cache.go`).

use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use spectra_base::clock::Clock;
use spectra_base::env::Env;
use spectra_base::gojson::{self, GoTime};
use spectra_base::hostos::Kind;
use spectra_host::storagestate::{DirSize, Footprint, footprint_root};

use crate::cache::TtlStore;

/// How long a footprint is fresh (Go's `footprintFreshFor`).
pub const FOOTPRINT_FRESH_FOR: Duration = Duration::from_secs(10 * 60);
/// How long a stale footprint may still be served (Go's `footprintMaxStale`).
pub const FOOTPRINT_MAX_STALE: Duration = Duration::from_secs(24 * 3600);

/// How a read trades age for latency (Go's `FootprintPolicy`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FootprintPolicy {
    /// Serve an entry younger than the fresh window, else walk in the foreground. Required for
    /// anything persisted (snapshots, baselines).
    #[default]
    FreshOnly,
    /// Serve an entry younger than the stale window (marked stale past the fresh one) and
    /// refresh it with one background walk. Long-lived callers only.
    ServeStale,
    /// Serve an entry younger than the stale window without refreshing it.
    AcceptStale,
    /// Always walk, and store the result.
    Refresh,
}

/// A footprint walk: `(os, home, now)`.
pub type CollectFn = dyn Fn(Kind, &str, GoTime) -> Footprint + Send + Sync;

/// One walk in flight; callers for the same key wait on it.
struct Flight {
    done: Mutex<Option<Footprint>>,
    cv: Condvar,
}

impl Flight {
    fn wait(&self) -> Footprint {
        let mut done = self.done.lock().unwrap_or_else(PoisonError::into_inner);
        while done.is_none() {
            done = self.cv.wait(done).unwrap_or_else(PoisonError::into_inner);
        }
        done.clone().unwrap_or_default()
    }

    fn finished(fp: Footprint) -> Arc<Flight> {
        Arc::new(Flight { done: Mutex::new(Some(fp)), cv: Condvar::new() })
    }
}

#[derive(Default)]
struct State {
    mem: HashMap<Vec<u8>, Footprint>,
    flights: HashMap<Vec<u8>, Arc<Flight>>,
}

/// The user footprint served on its own TTL, separate from the rest of the storage state, with
/// single-flight walks per key (Go's `FootprintCache`).
pub struct FootprintCache {
    /// Persists entries across processes; `None` keeps them in memory.
    pub store: Option<Arc<TtlStore>>,
    /// Judges entry age and stamps new entries.
    pub clock: Arc<dyn Clock>,
    /// Resolves `XDG_CACHE_HOME` for the Linux walk root.
    pub env: Arc<dyn Env>,
    pub fresh_for: Duration,
    pub max_stale: Duration,
    collect: Arc<CollectFn>,
    state: Mutex<State>,
}

/// The JSON a footprint is stored as (Go's `storagestate.Footprint` tags).
#[derive(Serialize, Deserialize)]
struct StoredFootprint {
    library_bytes: i64,
    caches_bytes: i64,
    #[serde(default, skip_serializing_if = "gojson::is_empty")]
    skipped_dirs: i64,
    as_of: GoTime,
    #[serde(default, skip_serializing_if = "gojson::is_empty")]
    top: Vec<DirSize>,
    #[serde(default, skip_serializing_if = "gojson::is_empty")]
    reclaimable: Vec<DirSize>,
}

/// Go's `json.Marshal` of a footprint.
pub fn encode_footprint(fp: &Footprint) -> Vec<u8> {
    let stored = StoredFootprint {
        library_bytes: fp.library_bytes,
        caches_bytes: fp.caches_bytes,
        skipped_dirs: fp.skipped_dirs,
        as_of: fp.as_of,
        top: fp.top.clone(),
        reclaimable: fp.reclaimable.clone(),
    };
    gojson::to_vec(&stored).unwrap_or_default()
}

/// Go's `json.Unmarshal` into a footprint.
pub fn decode_footprint(blob: &[u8]) -> Option<Footprint> {
    let s: StoredFootprint = serde_json::from_slice(blob).ok()?;
    Some(Footprint {
        library_bytes: s.library_bytes,
        caches_bytes: s.caches_bytes,
        skipped_dirs: s.skipped_dirs,
        as_of: s.as_of,
        top: s.top,
        reclaimable: s.reclaimable,
    })
}

/// Go's `footprintCacheKey`: the resolved walk root, so a changed `XDG_CACHE_HOME` never reads
/// another directory's entry.
pub fn footprint_cache_key(os: Kind, home: &str, env: &dyn Env) -> Vec<u8> {
    let os = os.resolve();
    let root = footprint_root(os, home, env);
    let joined = ["storage-footprint-v2".to_string(), kind_number(os).to_string(), root].join("\0");
    crate::cache::key(&[joined.as_bytes()])
}

/// Go's `int(hostos.Kind)`.
pub(crate) fn kind_number(k: Kind) -> i32 {
    match k {
        Kind::Unknown => 0,
        Kind::Darwin => 1,
        Kind::Linux => 2,
    }
}

impl FootprintCache {
    /// Go's `NewFootprintCache` with its walk supplied (`storagestate.CollectFootprint` in
    /// production).
    pub fn new(store: Option<Arc<TtlStore>>, clock: Arc<dyn Clock>, env: Arc<dyn Env>, collect: Arc<CollectFn>) -> FootprintCache {
        FootprintCache {
            store,
            clock,
            env,
            fresh_for: FOOTPRINT_FRESH_FOR,
            max_stale: FOOTPRINT_MAX_STALE,
            collect,
            state: Mutex::new(State::default()),
        }
    }

    fn now(&self) -> GoTime {
        GoTime::utc(self.clock.now())
    }

    fn age(&self, fp: &Footprint) -> i128 {
        self.now().instant.as_nanosecond() - fp.as_of.instant.as_nanosecond()
    }

    fn fresh(&self, fp: &Footprint) -> bool {
        let age = self.age(fp);
        age >= 0 && age < self.fresh_for.as_nanos() as i128
    }

    /// Go's `Footprint`: the footprint for `home` under `policy`, and whether it is past its
    /// fresh window.
    pub fn footprint(self: &Arc<Self>, os: Kind, home: &str, policy: FootprintPolicy) -> (Footprint, bool) {
        let os = os.resolve();
        let key = footprint_cache_key(os, home, self.env.as_ref());
        if policy == FootprintPolicy::Refresh {
            return (self.start(&key, os, home, true).wait(), false);
        }
        if let Some(fp) = self.lookup(&key) {
            if self.fresh(&fp) {
                return (fp, false);
            }
            if self.age(&fp) < self.max_stale.as_nanos() as i128 {
                match policy {
                    FootprintPolicy::ServeStale => {
                        self.start(&key, os, home, false);
                        return (fp, true);
                    }
                    FootprintPolicy::AcceptStale => return (fp, true),
                    _ => {}
                }
            }
        }
        (self.start(&key, os, home, false).wait(), false)
    }

    /// Go's `Refresh`: walks now (joining a walk in flight) and stores the result.
    pub fn refresh(self: &Arc<Self>, os: Kind, home: &str) -> Footprint {
        self.footprint(os, home, FootprintPolicy::Refresh).0
    }

    /// The newer of the in-memory and the persisted entry.
    fn lookup(&self, key: &[u8]) -> Option<Footprint> {
        let mut fp = self.state.lock().unwrap_or_else(PoisonError::into_inner).mem.get(key).cloned();
        if let Some(stored) = self.store.as_ref().and_then(|s| s.get(key)).and_then(|b| decode_footprint(&b))
            && fp.as_ref().is_none_or(|m| stored.as_of.instant > m.as_of.instant)
        {
            fp = Some(stored);
        }
        fp
    }

    /// Go's `start`: the walk in flight for `key`, launching one if none runs. Unless `force`,
    /// a fresh in-memory result stored after this caller's lookup comes back as a finished
    /// flight, so racing callers never walk twice.
    fn start(self: &Arc<Self>, key: &[u8], os: Kind, home: &str, force: bool) -> Arc<Flight> {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(f) = st.flights.get(key) {
            return Arc::clone(f);
        }
        if !force && let Some(fp) = st.mem.get(key).filter(|fp| self.fresh(fp)) {
            return Flight::finished(fp.clone());
        }
        let flight = Arc::new(Flight { done: Mutex::new(None), cv: Condvar::new() });
        st.flights.insert(key.to_vec(), Arc::clone(&flight));
        drop(st);
        let (me, key, home, f) = (Arc::clone(self), key.to_vec(), home.to_string(), Arc::clone(&flight));
        std::thread::spawn(move || me.run(&key, os, &home, &f));
        flight
    }

    fn run(&self, key: &[u8], os: Kind, home: &str, f: &Flight) {
        let fp = (self.collect)(os, home, self.now());
        {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            st.mem.insert(key.to_vec(), fp.clone());
            st.flights.remove(key);
        }
        if let Some(store) = &self.store {
            // Freshness is judged from as_of; the store keeps the entry for the whole stale
            // window so stale-tolerant readers can use it.
            let _ = store.put(key, &encode_footprint(&fp), self.max_stale);
        }
        *f.done.lock().unwrap_or_else(PoisonError::into_inner) = Some(fp);
        f.cv.notify_all();
    }

    /// Whether a walk is in flight (tests wait for background refreshes).
    pub fn in_flight(&self) -> usize {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).flights.len()
    }

    /// Seeds the in-memory entry for `key` (tests: a racing caller's finished walk).
    #[cfg(test)]
    pub(crate) fn seed(&self, key: &[u8], fp: Footprint) {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).mem.insert(key.to_vec(), fp);
    }

    #[cfg(test)]
    pub(crate) fn start_for_test(self: &Arc<Self>, key: &[u8], os: Kind, home: &str, force: bool) -> Footprint {
        self.start(key, os, home, force).wait()
    }
}
