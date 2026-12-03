//! The process table, served from the daemon (Go's `internal/daemonprocess`), so desktop clients
//! that poll it every few seconds skip a CLI spawn per poll.
//!
//! The host-watch sampler is not reused: it keeps only aggregates and the top CPU consumers, not
//! the full per-process rows `spectra process --json` prints, so the rows are collected on
//! demand and shared through a short-TTL cache. The plain table and the classified one (the
//! `--classify` columns) are cached and single-flighted separately.

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use jiff::Timestamp;
use serde::Serialize;
use spectra_base::clock::Clock;
use spectra_base::gojson::{self, GoDuration, GoTime};
use spectra_base::proc::CancelToken;
use spectra_host::gosort;
use spectra_host::process::Info;
use tokio::sync::{mpsc, watch};

use crate::cancel::CancelOnDrop;
use crate::rpc::{Kind, Scalar, Spec, decode_scalars};
use crate::server::{HandlerError, HandlerResult, Notifier, Request, Server, Signal, Trigger, reply, signal};
use spectra_base::goduration::format_duration;

pub const METHOD_LIST: &str = "process.list";
pub const METHOD_SUBSCRIBE: &str = "process.subscribe";
/// The notification streamed to subscribers.
pub const NOTIFY_UPDATE: &str = "process.update";

/// Bounds how stale a cached `process.list` answer may be.
pub const DEFAULT_TTL: Duration = Duration::from_secs(2);
/// Bounds one shared collection.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);
/// How long a call waits on a collection before answering with the previous snapshot, marked
/// stale, when there is one.
pub const DEFAULT_ANSWER_WITHIN: Duration = Duration::from_secs(3);
/// The `process.update` cadence.
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(15);
/// How long a timed-out classification may still finish the in-flight work it returns partial
/// results from.
pub const CLASSIFY_GRACE: Duration = Duration::from_secs(2);

/// What `process.list` with no processes in it means on a live host: `ps` (or procfs) failed.
pub const NO_PROCESSES: &str = "process list: collection returned no processes";

/// Collects every process. It should honor the token. An error means the collection failed and
/// must not be served or cached.
pub type CollectFn = Arc<dyn Fn(&CancelToken) -> Result<Vec<Info>, String> + Send + Sync>;

/// Fills the `--classify` fields (role, runtime, app, signing, evidence) on the rows in place,
/// like `process::classify`. An error means the rest were left unknown; it is reported as a
/// warning, not a failed call.
pub type ClassifyFn = Arc<dyn Fn(&CancelToken, &mut [Info]) -> Result<(), String> + Send + Sync>;

/// What the process methods collect. Without a collector they are not registered.
#[derive(Clone, Default)]
pub struct Collectors {
    pub collect: Option<CollectFn>,
    pub classify: Option<ClassifyFn>,
}

/// The `process.list` result and the `process.update` payload. `processes` holds the rows
/// `spectra process --json` prints, in its default order (RSS descending), with the `--classify`
/// fields when classified.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Snapshot {
    pub sampled_at: GoTime,
    pub processes: Vec<Info>,
    /// Set only when classification failed or timed out and the remaining rows were left
    /// unknown.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub warning: String,
    /// An earlier snapshot served because a new collection failed or was still running after the
    /// answer deadline; `sampled_at` says how old.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub stale: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub stale_reason: String,
}

/// How a [`Service`] runs. Zero durations select the defaults.
#[derive(Clone)]
pub struct Options {
    pub collectors: Collectors,
    pub clock: Arc<dyn Clock>,
    pub ttl: Duration,
    pub timeout: Duration,
    pub interval: Duration,
    pub answer_within: Duration,
    /// Zero is [`CLASSIFY_GRACE`].
    pub grace: Duration,
}

type Outcome = Result<Snapshot, String>;

/// What a classification job on the blocking pool ends with: the classifier's answer, or its
/// panic, or the pool's own failure.
type JobResult = Result<Result<Result<(), String>, Box<dyn std::any::Any + Send>>, tokio::task::JoinError>;

struct Flight {
    done: watch::Receiver<Option<Outcome>>,
}

/// One cached variant (plain or classified) with its single flight.
#[derive(Default)]
struct Slot {
    cached: Option<Snapshot>,
    /// When the variant finished building; freshness is measured from it, so slow
    /// classification does not eat the TTL.
    at: Option<Timestamp>,
    inflight: Option<Arc<Flight>>,
}

struct Subscriber {
    id: u64,
    classify: bool,
    tx: mpsc::Sender<Snapshot>,
}

#[derive(Default)]
struct State {
    plain: Slot,
    classed: Slot,
    subs: Vec<Subscriber>,
    next_sub: u64,
    /// Stops the update loop; set while there are subscribers.
    loop_stop: Option<Trigger>,
}

/// The shared process snapshot and the update stream.
pub struct Service {
    collect: CollectFn,
    classify: Option<ClassifyFn>,
    clock: Arc<dyn Clock>,
    ttl: Duration,
    timeout: Duration,
    interval: Duration,
    answer: Duration,
    grace: Duration,
    state: Mutex<State>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn nanos(d: Duration) -> i128 {
    i128::try_from(d.as_nanos()).unwrap_or(i128::MAX)
}

fn panic_text(p: &Box<dyn std::any::Any + Send>) -> String {
    p.downcast_ref::<&str>().map(|s| (*s).to_string()).or_else(|| p.downcast_ref::<String>().cloned()).unwrap_or_else(|| "panic".into())
}

fn go_duration(d: Duration) -> String {
    format_duration(GoDuration::from_std(d))
}

/// Matches `spectra process`'s default `--sort rss`, with Go's unstable sort so ties land where
/// Go puts them.
fn sort_by_rss(procs: &mut [Info]) {
    let rss = |p: &Info| if p.rss_kib <= 0 { 0 } else { (p.rss_kib as u64).wrapping_mul(1024) };
    gosort::slice(procs, |a, b| rss(a) > rss(b));
}

impl Service {
    /// `None` when there is no collector, which leaves the methods unregistered.
    pub fn new(opts: Options) -> Option<Arc<Service>> {
        let or = |v: Duration, d: Duration| if v.is_zero() { d } else { v };
        Some(Arc::new(Service {
            collect: opts.collectors.collect?,
            classify: opts.collectors.classify,
            clock: opts.clock,
            ttl: or(opts.ttl, DEFAULT_TTL),
            timeout: or(opts.timeout, DEFAULT_TIMEOUT),
            interval: or(opts.interval, DEFAULT_INTERVAL),
            answer: or(opts.answer_within, DEFAULT_ANSWER_WITHIN),
            grace: or(opts.grace, CLASSIFY_GRACE),
            state: Mutex::new(State::default()),
        }))
    }

    /// Registers `process.list` and `process.subscribe`.
    pub fn register(self: &Arc<Self>, server: &Server) {
        let svc = Arc::clone(self);
        server.register(
            METHOD_LIST,
            Arc::new(move |req| {
                let svc = Arc::clone(&svc);
                Box::pin(async move { svc.list_rpc(req).await })
            }),
        );
        let svc = Arc::clone(self);
        server.register(
            METHOD_SUBSCRIBE,
            Arc::new(move |req| {
                let svc = Arc::clone(&svc);
                Box::pin(async move { svc.subscribe_rpc(req) })
            }),
        );
    }

    /// The cached snapshot when it is younger than the TTL, otherwise a collection. Concurrent
    /// callers share one collection, detached from any single caller but bounded by the
    /// timeout. `refresh` skips the cache but joins a collection already in flight, since that
    /// one is fresh. Failed collections are not cached.
    pub async fn list(self: &Arc<Self>, gone: Option<&Signal>, refresh: bool) -> Result<Snapshot, String> {
        self.get(gone, refresh, false, None).await
    }

    /// [`Service::list`] with the `--classify` fields filled. The classified snapshot is cached
    /// and single-flighted separately from the plain one and is built from the latest plain
    /// collection, so a plain caller never pays for classification and a classified one never
    /// sees stale classification.
    pub async fn list_classified(self: &Arc<Self>, gone: Option<&Signal>, refresh: bool) -> Result<Snapshot, String> {
        self.get(gone, refresh, true, None).await
    }

    /// Classifies exactly `plain` (the update loop's snapshot), so both variants of a tick share
    /// one collection and `sampled_at`.
    async fn classify_from(self: &Arc<Self>, gone: Option<&Signal>, plain: Snapshot) -> Result<Snapshot, String> {
        self.get(gone, false, true, Some(plain)).await
    }

    /// Whether a collection or a classification is running.
    pub fn is_collecting(&self) -> bool {
        let st = lock(&self.state);
        st.plain.inflight.is_some() || st.classed.inflight.is_some()
    }

    /// How many clients are subscribed.
    pub fn subscribers(&self) -> usize {
        lock(&self.state).subs.len()
    }

    /// Serves a variant. `from`, for the classified one, pins the plain snapshot to classify
    /// instead of fetching the latest one.
    fn get<'a>(
        self: &'a Arc<Self>,
        gone: Option<&'a Signal>,
        refresh: bool,
        classified: bool,
        from: Option<Snapshot>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Snapshot, String>> + Send + 'a>> {
        Box::pin(async move {
            let (flight, old) = {
                let mut st = lock(&self.state);
                let now = self.clock.now();
                let sl = if classified { &mut st.classed } else { &mut st.plain };
                if !refresh && let (Some(snap), Some(at)) = (&sl.cached, sl.at) {
                    let age = now.as_nanosecond() - at.as_nanosecond();
                    let pinned = from.as_ref().is_some_and(|f| f.sampled_at.instant == snap.sampled_at.instant);
                    if age < nanos(self.ttl) || pinned {
                        return Ok(snap.clone());
                    }
                }
                let old = if from.is_none() { sl.cached.clone() } else { None };
                let flight = match &sl.inflight {
                    Some(f) => Arc::clone(f),
                    None => {
                        let (tx, rx) = watch::channel(None);
                        let flight = Arc::new(Flight { done: rx });
                        sl.inflight = Some(Arc::clone(&flight));
                        let svc = Arc::clone(self);
                        if classified {
                            tokio::spawn(svc.run_classified(tx, refresh, from));
                        } else {
                            tokio::spawn(svc.run(tx));
                        }
                        flight
                    }
                };
                (flight, old)
            };
            self.await_flight(gone, &flight, old, !refresh).await
        })
    }

    /// Waits for `flight`. With an earlier snapshot it answers with that one, marked stale, when
    /// the flight fails or (if `early`) is still running at the deadline.
    async fn await_flight(&self, gone: Option<&Signal>, flight: &Flight, old: Option<Snapshot>, early: bool) -> Result<Snapshot, String> {
        let mut done = flight.done.clone();
        let answer = early && old.is_some();
        let never = async {
            match gone {
                Some(g) => g.wait().await,
                None => std::future::pending().await,
            }
        };
        let outcome = tokio::select! {
            r = done.wait_for(Option::is_some) => match r {
                Ok(v) => v.clone().unwrap_or_else(|| Err(String::new())),
                Err(_) => Err("process list: collection ended".to_string()),
            },
            () = tokio::time::sleep(self.answer), if answer => {
                let mut snap = old.unwrap_or_default();
                snap.stale = true;
                snap.stale_reason = format!("collection still running after {}", go_duration(self.answer));
                return Ok(snap);
            }
            () = never => return Err("process list: context canceled".to_string()),
        };
        match (outcome, old) {
            (Err(e), Some(mut snap)) => {
                snap.stale = true;
                snap.stale_reason = e;
                Ok(snap)
            }
            (outcome, _) => outcome,
        }
    }

    /// Collects on a blocking thread, so a collector that ignores its token still releases
    /// waiters at the deadline and a panic becomes an error. The flight is always cleared.
    async fn run(self: Arc<Self>, tx: watch::Sender<Option<Outcome>>) {
        let token = CancelToken::new();
        let _stop = CancelOnDrop(token.clone());
        let (collect, t) = (Arc::clone(&self.collect), token.clone());
        let mut job = tokio::task::spawn_blocking(move || catch_unwind(AssertUnwindSafe(|| collect(&t))));
        let result: Result<Vec<Info>, String> = tokio::select! {
            r = &mut job => match r {
                Ok(Ok(result)) => result,
                Ok(Err(panic)) => Err(format!("process list: collector panicked: {}", panic_text(&panic))),
                Err(e) => Err(format!("process list: collector panicked: {e}")),
            },
            () = tokio::time::sleep(self.timeout) => {
                token.cancel();
                Err(format!("process list: collection timed out after {}: context deadline exceeded", go_duration(self.timeout)))
            }
        };
        let outcome = result.map(|mut procs| {
            sort_by_rss(&mut procs);
            Snapshot { sampled_at: GoTime::utc(self.clock.now()), processes: procs, ..Snapshot::default() }
        });
        self.finish(false, tx, outcome);
    }

    /// Classifies a copy of the latest plain snapshot (the plain cache is never mutated). A
    /// collection failure fails the call; a classifier error, timeout or panic keeps the rows and
    /// sets the warning.
    async fn run_classified(self: Arc<Self>, tx: watch::Sender<Option<Outcome>>, refresh: bool, from: Option<Snapshot>) {
        let plain = match from {
            Some(p) => p,
            None => match self.get(None, refresh, false, None).await {
                Ok(p) => p,
                Err(e) => {
                    self.finish(true, tx, Err(e));
                    return;
                }
            },
        };
        let (procs, werr) = self.classify_bounded(&plain.processes).await;
        let mut snap = Snapshot { sampled_at: plain.sampled_at, processes: procs, ..Snapshot::default() };
        if let Some(e) = werr {
            snap.warning = format!("classify: {e} (remaining processes left unknown)");
        }
        self.finish(true, tx, Ok(snap));
    }

    /// Classifies a copy of `rows` on a blocking thread under the timeout; a panic becomes an
    /// error. After an error the classifier's partial results are returned. After the timeout
    /// the classifier gets a short grace to hand back what it finished (it waits for in-flight
    /// codesign calls); only if that also expires, the thread may still be writing its copy, so
    /// the untouched rows are returned instead.
    async fn classify_bounded(&self, rows: &[Info]) -> (Vec<Info>, Option<String>) {
        let Some(classify) = self.classify.clone() else { return (rows.to_vec(), None) };
        let work = Arc::new(Mutex::new(rows.to_vec()));
        let token = CancelToken::new();
        // Dropped with this future when the runtime shuts down mid-classification.
        let _stop = CancelOnDrop(token.clone());
        let (w, t) = (Arc::clone(&work), token.clone());
        let mut job = tokio::task::spawn_blocking(move || {
            catch_unwind(AssertUnwindSafe(|| {
                let mut rows = lock(&w);
                classify(&t, &mut rows)
            }))
        });
        let take = |work: &Arc<Mutex<Vec<Info>>>| std::mem::take(&mut *lock(work));
        let finished = |r: JobResult| match r {
            Ok(Ok(result)) => result.err(),
            Ok(Err(panic)) => Some(format!("classifier panicked: {}", panic_text(&panic))),
            Err(e) => Some(format!("classifier panicked: {e}")),
        };
        tokio::select! {
            r = &mut job => return (take(&work), finished(r)),
            () = tokio::time::sleep(self.timeout) => {}
        }
        token.cancel();
        let mut terr = format!("timed out after {}: context deadline exceeded", go_duration(self.timeout));
        tokio::select! {
            r = &mut job => {
                if let Some(e) = finished(r)
                    && e != "context canceled"
                {
                    terr = format!("{terr}; classifier: {e}");
                }
                (take(&work), Some(terr))
            }
            () = tokio::time::sleep(self.grace) => (rows.to_vec(), Some(terr)),
        }
    }

    fn finish(&self, classified: bool, tx: watch::Sender<Option<Outcome>>, outcome: Outcome) {
        {
            let mut st = lock(&self.state);
            let sl = if classified { &mut st.classed } else { &mut st.plain };
            if let Ok(snap) = &outcome {
                sl.cached = Some(snap.clone());
                sl.at = Some(self.clock.now());
            }
            sl.inflight = None;
        }
        let _ = tx.send(Some(outcome));
    }

    /// Streams a snapshot to the caller on every collection until its connection closes.
    /// Collection runs only while at least one subscriber exists: the first starts the loop
    /// (which collects at once, then once per interval) and the last one leaving stops it.
    /// Each tick classifies once, and only if some current subscriber asked for it. Must run
    /// inside the server's runtime.
    pub fn subscribe(self: &Arc<Self>, notifier: Notifier, gone: Signal, classify: bool) {
        let (tx, mut rx) = mpsc::channel(2);
        let id = {
            let mut st = lock(&self.state);
            st.next_sub += 1;
            let id = st.next_sub;
            st.subs.push(Subscriber { id, classify, tx });
            if st.loop_stop.is_none() {
                let (trigger, stop) = signal();
                st.loop_stop = Some(trigger);
                tokio::spawn(Arc::clone(self).update_loop(stop));
            }
            id
        };
        let svc = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = gone.wait() => break,
                    snap = rx.recv() => {
                        let Some(snap) = snap else { break };
                        if notifier.notify_wait(NOTIFY_UPDATE, &snap).await.is_err() {
                            break;
                        }
                    }
                }
            }
            svc.unsubscribe(id);
        });
    }

    fn unsubscribe(&self, id: u64) {
        let mut st = lock(&self.state);
        st.subs.retain(|s| s.id != id);
        if st.subs.is_empty()
            && let Some(trigger) = st.loop_stop.take()
        {
            trigger.fire();
        }
    }

    async fn update_loop(self: Arc<Self>, stop: Signal) {
        let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + self.interval, self.interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let (mut last_plain, mut last_class): (Option<Timestamp>, Option<Timestamp>) = (None, None);
        loop {
            let (want_plain, want_class) = self.wanted();
            let (mut plain, mut class) = (None, None);
            if (want_plain || want_class)
                && let Ok(base) = self.list(Some(&stop), false).await
            {
                if want_plain && Some(base.sampled_at.instant) != last_plain {
                    last_plain = Some(base.sampled_at.instant);
                    plain = Some(base.clone());
                }
                if want_class
                    && Some(base.sampled_at.instant) != last_class
                    && let Ok(snap) = self.classify_from(Some(&stop), base).await
                {
                    last_class = Some(snap.sampled_at.instant);
                    class = Some(snap);
                }
            }
            self.fanout(plain.as_ref(), class.as_ref());
            tokio::select! {
                () = stop.wait() => return,
                _ = ticker.tick() => {}
            }
        }
    }

    /// Which variants the current subscribers need.
    fn wanted(&self) -> (bool, bool) {
        let st = lock(&self.state);
        (st.subs.iter().any(|s| !s.classify), st.subs.iter().any(|s| s.classify))
    }

    fn fanout(&self, plain: Option<&Snapshot>, classified: Option<&Snapshot>) {
        let st = lock(&self.state);
        for sub in &st.subs {
            let snap = if sub.classify { classified } else { plain };
            if let Some(snap) = snap {
                // A slow client drops this one; the next snapshot supersedes it.
                let _ = sub.tx.try_send(snap.clone());
            }
        }
    }

    async fn list_rpc(self: Arc<Self>, req: Request) -> HandlerResult {
        const SPEC: Spec = Spec {
            go_type: "struct { Refresh bool \"json:\\\"refresh\\\"\"; Classify bool \"json:\\\"classify\\\"\" }",
            fields: &[("refresh", Kind::Bool), ("classify", Kind::Bool)],
        };
        let p = decode_scalars(&req, &SPEC)?;
        let refresh = Scalar::flag(&p, "refresh");
        let snap = if Scalar::flag(&p, "classify") {
            self.list_classified(Some(&req.done), refresh).await
        } else {
            self.list(Some(&req.done), refresh).await
        };
        reply(&snap.map_err(HandlerError::internal)?)
    }

    fn subscribe_rpc(self: Arc<Self>, req: Request) -> HandlerResult {
        const SPEC: Spec = Spec { go_type: "struct { Classify bool \"json:\\\"classify\\\"\" }", fields: &[("classify", Kind::Bool)] };
        let classify = Scalar::flag(&decode_scalars(&req, &SPEC)?, "classify");
        self.subscribe(req.notifier.clone(), req.done.clone(), classify);
        reply(&BTreeMap::from([("subscribed", true)]))
    }
}

#[cfg(test)]
mod tests;
