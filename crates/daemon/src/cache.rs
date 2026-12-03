//! One cached, single-flight collection behind an RPC method (Go's `daemonhost.cached`): a reply
//! is served from memory while it is younger than its TTL, a slow method serves an older one at
//! once while a background collection refreshes it, and a caller that has an older good reading
//! gets it marked stale rather than an error or a long wait.

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use jiff::Timestamp;
use serde_json::value::RawValue;
use spectra_base::clock::Clock;
use spectra_base::gojson::{self, GoDuration, GoTime};
use spectra_base::proc::CancelToken;
use tokio::sync::watch;

use crate::cancel::CancelOnDrop;
use crate::server::Signal;
use spectra_base::goduration::format_duration;

/// Collects one reply payload, already encoded as Go's `json.Marshal` would. It should honor the
/// token so a timed-out collection stops its children. An error is never cached.
pub type CollectFn = Arc<dyn Fn(&CancelToken) -> Result<Box<RawValue>, String> + Send + Sync>;

/// How one method is cached.
pub struct Policy {
    pub name: String,
    pub ttl: Duration,
    /// How long past `ttl` a value is still served while a background refresh runs; zero turns
    /// stale-while-revalidate off.
    pub stale: Duration,
    /// Bounds one shared collection.
    pub timeout: Duration,
    /// How long a call waits on a collection before answering with the last good reading, marked
    /// stale, when it has one.
    pub answer_within: Duration,
    /// Whether a failed or overrunning collection answers with the last good reading marked
    /// stale. Off, a call waits for the collection and gets its error.
    pub mark_stale: bool,
}

type Outcome = Result<Box<RawValue>, String>;

struct Reading {
    raw: Box<RawValue>,
    at: Timestamp,
}

struct Flight {
    done: watch::Receiver<Option<Outcome>>,
}

#[derive(Default)]
struct State {
    value: Option<Reading>,
    inflight: Option<Arc<Flight>>,
}

/// The cache of one method.
pub struct Cached {
    policy: Policy,
    collect: CollectFn,
    clock: Arc<dyn Clock>,
    state: Mutex<State>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn nanos(d: Duration) -> i128 {
    i128::try_from(d.as_nanos()).unwrap_or(i128::MAX)
}

impl Cached {
    pub fn new(policy: Policy, collect: CollectFn, clock: Arc<dyn Clock>) -> Arc<Cached> {
        Arc::new(Cached { policy, collect, clock, state: Mutex::new(State::default()) })
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Whether a collection is running.
    pub fn is_collecting(&self) -> bool {
        lock(&self.state).inflight.is_some()
    }

    /// Serves from cache while younger than the TTL, and within the stale window past it returns
    /// the old value at once while starting a background refresh. Concurrent callers share one
    /// collection, detached from any single caller but bounded by the timeout; `refresh` skips
    /// the cache yet joins a collection in flight. When a collection fails, or (without
    /// `refresh`) runs past `answer_within`, a caller holding an older good value gets that
    /// value marked stale instead of an error; the collection carries on and refills the cache.
    /// `gone` ends the wait when the caller's connection closes. Must run inside a tokio runtime.
    pub async fn get(self: &Arc<Self>, gone: &Signal, refresh: bool) -> Result<Box<RawValue>, String> {
        let (flight, old) = {
            let mut st = lock(&self.state);
            if !refresh && let Some(v) = &st.value {
                let age = self.clock.now().as_nanosecond() - v.at.as_nanosecond();
                if age < nanos(self.policy.ttl) + nanos(self.policy.stale) {
                    let raw = v.raw.clone();
                    if age >= nanos(self.policy.ttl) {
                        self.start_locked(&mut st);
                    }
                    return Ok(raw);
                }
            }
            let flight = self.start_locked(&mut st);
            (flight, st.value.as_ref().map(|v| (v.raw.clone(), v.at)))
        };
        let answer = self.policy.mark_stale && old.is_some() && !refresh;
        let mut done = flight.done.clone();
        let outcome = tokio::select! {
            r = done.wait_for(Option::is_some) => match r {
                Ok(v) => v.clone().unwrap_or_else(|| Err(String::new())),
                Err(_) => Err(format!("{}: collection ended", self.policy.name)),
            },
            () = tokio::time::sleep(self.policy.answer_within), if answer => {
                let (raw, at) = old.unwrap_or_else(|| unreachable!("answer needs an old reading"));
                let reason = format!("collection still running after {}", format_duration(GoDuration::from_std(self.policy.answer_within)));
                return mark_stale(raw, at, &reason);
            }
            () = gone.wait() => return Err(format!("{}: context canceled", self.policy.name)),
        };
        match (outcome, old) {
            (Err(e), Some((raw, at))) if self.policy.mark_stale => mark_stale(raw, at, &e),
            (outcome, _) => outcome,
        }
    }

    /// The collection in flight, starting one if none is. The state must be held.
    fn start_locked(self: &Arc<Self>, st: &mut State) -> Arc<Flight> {
        if let Some(f) = &st.inflight {
            return Arc::clone(f);
        }
        let (tx, rx) = watch::channel(None);
        let flight = Arc::new(Flight { done: rx });
        st.inflight = Some(Arc::clone(&flight));
        tokio::spawn(Arc::clone(self).run(tx));
        flight
    }

    /// Collects on a blocking thread, so a collector that ignores its token still releases
    /// waiters at the deadline and a panic becomes an error. Failures are never cached and the
    /// flight is always cleared.
    async fn run(self: Arc<Self>, tx: watch::Sender<Option<Outcome>>) {
        let token = CancelToken::new();
        let _stop = CancelOnDrop(token.clone());
        let name = self.policy.name.clone();
        let collect = Arc::clone(&self.collect);
        let t = token.clone();
        let mut job = tokio::task::spawn_blocking(move || catch_unwind(AssertUnwindSafe(|| collect(&t))));
        let outcome: Outcome = tokio::select! {
            r = &mut job => match r {
                Ok(Ok(result)) => result,
                Ok(Err(panic)) => Err(format!("{name}: collector panicked: {}", panic_text(&panic))),
                Err(e) => Err(format!("{name}: collector panicked: {e}")),
            },
            () = tokio::time::sleep(self.policy.timeout) => {
                token.cancel();
                Err(format!(
                    "{name}: collection timed out after {}: context deadline exceeded",
                    format_duration(GoDuration::from_std(self.policy.timeout))
                ))
            }
        };
        let mut st = lock(&self.state);
        if let Ok(raw) = &outcome {
            st.value = Some(Reading { raw: raw.clone(), at: self.clock.now() });
        }
        st.inflight = None;
        drop(st);
        let _ = tx.send(Some(outcome));
    }
}

fn panic_text(p: &Box<dyn std::any::Any + Send>) -> String {
    p.downcast_ref::<&str>().map(|s| (*s).to_string()).or_else(|| p.downcast_ref::<String>().cloned()).unwrap_or_else(|| "panic".into())
}

/// Adds `stale`, `stale_reason` and (unless the payload has its own) `sampled_at` to a cached
/// object payload, so a caller can tell an old reading from a fresh one without the reply's
/// shape changing otherwise. Keys come out sorted, as Go encodes the map it builds. A payload
/// that is not an object is returned as it is.
pub fn mark_stale(raw: Box<RawValue>, at: Timestamp, reason: &str) -> Result<Box<RawValue>, String> {
    let Ok(Some(mut obj)) = serde_json::from_str::<Option<BTreeMap<String, Box<RawValue>>>>(raw.get()) else {
        return Ok(raw);
    };
    obj.insert("stale".into(), encode(&true)?);
    obj.insert("stale_reason".into(), encode(reason)?);
    if !obj.contains_key("sampled_at") {
        obj.insert("sampled_at".into(), encode(&GoTime::utc(at))?);
    }
    encode(&obj)
}

fn encode<T: serde::Serialize + ?Sized>(v: &T) -> Result<Box<RawValue>, String> {
    let bytes = gojson::to_vec(v).map_err(|e| format!("stale reading: {e}"))?;
    RawValue::from_string(String::from_utf8_lossy(&bytes).into_owned()).map_err(|e| format!("stale reading: {e}"))
}

#[cfg(test)]
mod tests;
