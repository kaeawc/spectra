//! The host-watch service (Go's `service.go`): one tick samples the host, evaluates the
//! thresholds, persists samples and alerts, tells subscribers and desktop notifications, and
//! trims what it stored. The spawn probe, the sustained-CPU detector and the JVM history sampler
//! run beside it and share its alert engine.

use std::collections::VecDeque;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use spectra_base::clock::{Clock, SystemClock};
use spectra_base::env::{Env, SystemEnv};
use spectra_base::fs::{Fs, OsFs};
use spectra_base::gojson::{self, GoTime};
use spectra_base::hostos::Kind;
use spectra_base::idgen::IdGen;
use spectra_base::logger::{self, Logger, Value};
use spectra_base::proc::{CancelToken, OsRunner, Runner};
use spectra_host::process::{HostProcesses, ProcessSource};
use spectra_host::spawnorigin;
use spectra_store::store::{AlertRow, ProcessMetricRow};

use super::config::Config;
use super::engine::Engine;
use super::evaluate::evaluate;
use super::jvmsampler::{JvmSampler, JvmSource};
use super::model::{Alert, Event, Sample, usage};
use super::notify::{NoopNotifier, Notifier};
use super::platform::{HostSys, RealSys};
use super::sample::{Collector, Sampler};
use super::spawn::{SpawnBackend, new_spawn_backend};
use super::spawn_service::SpawnRuntime;
use super::store::{JvmHistoryStore, SampleStore, StoreResult};
use super::subqueue;
use super::sustained_probe::SustainedState;
use crate::metrics;
use crate::stop::Stop;

const TWO_HOURS_NANOS: i64 = 2 * 3600 * 1_000_000_000;
/// The most rows `watch.samples` and `process.history` return.
pub(super) const MAX_ROWS: i64 = 2000;

/// What the service runs commands and reads files through: the real host, or a recorded one.
#[derive(Clone)]
pub struct Host {
    pub os: Kind,
    pub runner: Arc<dyn Runner>,
    pub fs: Arc<dyn Fs>,
    pub env: Arc<dyn Env>,
    pub sys: Arc<dyn HostSys>,
    /// The process table's kernel-side facts, for the JVM sampler's start times.
    pub processes: Arc<dyn ProcessSource>,
}

impl Host {
    /// This machine.
    pub fn real() -> Host {
        Host {
            os: Kind::current(),
            runner: Arc::new(OsRunner),
            fs: Arc::new(OsFs),
            env: Arc::new(SystemEnv),
            sys: Arc::new(RealSys),
            processes: Arc::new(HostProcesses),
        }
    }
}

/// How a [`Service`] runs (Go's `ServiceOptions`).
#[derive(Default)]
pub struct ServiceOptions {
    /// Takes the host samples; the real sampler over `host` when `None`.
    pub collector: Option<Arc<dyn Sampler>>,
    pub store: Option<Arc<dyn SampleStore>>,
    pub metrics: Option<Arc<metrics::Collector>>,
    /// The thresholds; the defaults when `None`.
    pub config: Option<Config>,
    /// The base sampling interval; 15 seconds when zero.
    pub interval: Duration,
    pub clock: Option<Arc<dyn Clock>>,
    pub ids: Option<Arc<dyn IdGen>>,
    pub logger: Option<Arc<dyn Logger>>,
    pub notifier: Option<Arc<dyn Notifier>>,
    pub spawn_backend: Option<Arc<dyn SpawnBackend>>,
    /// The user whose processes the spawn probe watches; this process's uid when `None`.
    pub uid: Option<i64>,
    /// What the sampler, the sustained-CPU probe and the JVM history sampler run commands and read
    /// files through. A custom `collector` without one leaves the probe and the sampler off.
    pub host: Option<Host>,
    /// The JVM history sampler's source; the real one over `host` when `None`.
    pub jvm_source: Option<JvmSource>,
    /// Where JVM samples go; the store itself when it keeps them.
    pub jvm_history: Option<Arc<dyn JvmHistoryStore>>,
    /// Bounds the in-memory spawn-origin store; zero picks its default.
    pub origin_max_records: usize,
}

/// A notification sent to a subscriber.
#[derive(Clone, Debug)]
pub(super) enum Notification {
    Sample(Sample),
    Event(Event),
}

#[cfg(test)]
impl Notification {
    pub(super) fn event(&self) -> Option<&Event> {
        match self {
            Notification::Event(e) => Some(e),
            Notification::Sample(_) => None,
        }
    }
}

pub(super) struct Subscriber {
    id: u64,
    tx: subqueue::Sender,
    samples: bool,
}

pub(super) struct Core {
    pub(super) engine: Engine,
    pub(super) window: VecDeque<Sample>,
    pub(super) current: Sample,
    subscribers: Vec<Subscriber>,
    next_subscriber: u64,
    pub(super) interval: Duration,
    cpu_history: Vec<f64>,
}

struct Maint {
    last_flush: Option<GoTime>,
    last_prune: Option<GoTime>,
    metrics_save_failing: bool,
}

/// The host-watch service (Go's `Service`).
pub struct Service {
    pub(super) cfg: Config,
    /// The sampled host's OS, which words the disk alerts.
    pub(super) os: Kind,
    pub(super) store: Option<Arc<dyn SampleStore>>,
    pub(super) collector: Arc<dyn Sampler>,
    pub(super) metrics: Arc<metrics::Collector>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) logger: Arc<dyn Logger>,
    pub(super) notifier: Arc<dyn Notifier>,
    pub(super) backend: Option<Arc<dyn SpawnBackend>>,
    pub(super) uid: i64,
    pub(super) base_interval: Duration,
    pub(super) core: Mutex<Core>,
    sample_mu: Mutex<()>,
    maint: Mutex<Maint>,
    pub(super) sustained: Mutex<Option<SustainedState>>,
    pub(super) jvm: Option<JvmSampler>,
    pub(super) spawn: SpawnRuntime,
    pub(super) origins: spawnorigin::Store,
}

pub(super) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(super) fn to_row(a: &Alert) -> AlertRow {
    AlertRow {
        id: a.id.clone(),
        key: a.key.clone(),
        severity: a.severity.clone(),
        title: a.title.clone(),
        detail: a.detail.clone(),
        state: a.state.clone(),
        fired_at: a.fired_at,
        resolved_at: a.resolved_at,
        acked_at: a.acked_at,
    }
}

pub(super) fn from_row(r: &AlertRow) -> Alert {
    Alert {
        id: r.id.clone(),
        key: r.key.clone(),
        severity: r.severity.clone(),
        title: r.title.clone(),
        detail: r.detail.clone(),
        state: r.state.clone(),
        fired_at: r.fired_at,
        resolved_at: r.resolved_at,
        acked_at: r.acked_at,
        spawn: None,
    }
}

impl Service {
    /// Builds the service from `opts`, filling in the defaults (Go's `NewService`).
    pub fn new(opts: ServiceOptions) -> Arc<Service> {
        let clock = opts.clock.unwrap_or_else(|| Arc::new(SystemClock));
        let logger = opts.logger.unwrap_or_else(logger::discard);
        let base_interval = if opts.interval.is_zero() { Duration::from_secs(15) } else { opts.interval };
        let mut cfg = opts.config.unwrap_or_default();
        if cfg.spawn.interval.0 < 1_000_000_000 {
            cfg.spawn = Config::default().spawn;
        }
        let metrics = opts.metrics.unwrap_or_default();
        let custom_collector = opts.collector.is_some();
        let host = opts.host.or_else(|| (!custom_collector).then(Host::real));
        let collector: Arc<dyn Sampler> = opts.collector.unwrap_or_else(|| {
            let h = host.clone().unwrap_or_else(Host::real);
            Arc::new(
                Collector::new(h.os, h.runner, Arc::clone(&clock), h.fs, h.sys, Arc::clone(&logger)).with_metrics(Arc::clone(&metrics)),
            )
        });
        let uid = opts.uid.unwrap_or_else(spectra_sys::uid);
        let backend = opts.spawn_backend.or_else(|| {
            let h = host.clone().unwrap_or_else(Host::real);
            new_spawn_backend(h.os, h.fs, h.sys, h.runner, Arc::clone(&logger))
        });
        let store = opts.store;
        let jvm_history = opts.jvm_history;
        let svc_logger = Arc::clone(&logger);
        let os = host.as_ref().map_or_else(Kind::current, |h| h.os.resolve());
        let mut svc = Service {
            cfg,
            os,
            store: store.clone(),
            collector,
            metrics,
            clock: Arc::clone(&clock),
            logger,
            notifier: opts.notifier.unwrap_or_else(|| Arc::new(NoopNotifier)),
            backend,
            uid,
            base_interval,
            core: Mutex::new(Core {
                engine: Engine::new(opts.ids),
                window: VecDeque::new(),
                current: Sample::default(),
                subscribers: Vec::new(),
                next_subscriber: 0,
                interval: base_interval,
                cpu_history: Vec::new(),
            }),
            sample_mu: Mutex::new(()),
            maint: Mutex::new(Maint { last_flush: None, last_prune: None, metrics_save_failing: false }),
            sustained: Mutex::new(None),
            jvm: None,
            spawn: SpawnRuntime::default(),
            origins: spawnorigin::Store::new(spawnorigin::Options {
                max_records: opts.origin_max_records,
                uid,
                ..spawnorigin::Options::default()
            }),
        };
        svc.init_sustained(host.as_ref());
        svc.jvm = JvmSampler::init(&svc.cfg.jvm_history, host.as_ref(), &clock, opts.jvm_source, jvm_history, store.as_ref(), &svc_logger);
        let svc = Arc::new(svc);
        let weak: Weak<Service> = Arc::downgrade(&svc);
        svc.collector.set_spawn_source(Arc::new(move || weak.upgrade().and_then(|s| lock(&s.core).current.spawn.clone())));
        svc
    }

    pub(super) fn store(&self) -> Result<&Arc<dyn SampleStore>, String> {
        self.store.as_ref().ok_or_else(|| "watch store is required".to_string())
    }

    /// Loads firing alerts into the engine and seeds the sustained tracker with the restored
    /// sustained alerts so they survive warm-up unresolved.
    fn restore(&self) -> Result<(), String> {
        let rows = self.store()?.list_alerts("firing", 2000).map_err(|e| format!("watch restore alerts: {e}"))?;
        let restored: Vec<Alert> = rows.iter().map(from_row).collect();
        lock(&self.core).engine.restore(&restored);
        self.seed_sustained(self.clock.now(), &restored);
        Ok(())
    }

    /// Samples at once and then every interval until `stop`, running the spawn probe and the JVM
    /// sampler beside it (Go's `Run`).
    pub fn run(self: &Arc<Service>, stop: &Stop) -> Result<(), String> {
        self.store()?;
        self.restore()?;
        let spawn_stop = stop.child();
        let spawn_thread = {
            let svc = Arc::clone(self);
            let s = spawn_stop.clone();
            std::thread::spawn(move || svc.run_spawn(&s))
        };
        let jvm_stop = self.start_jvm_sampler(stop);
        self.tick_loop(stop);
        spawn_stop.stop();
        self.wait_for_spawn(spawn_thread);
        self.stop_spawn_persister();
        if let Some(f) = jvm_stop {
            f();
        }
        Ok(())
    }

    fn tick_loop(self: &Arc<Service>, stop: &Stop) {
        let mut in_flight: Option<mpsc::Receiver<Result<(), String>>> = None;
        let mut wait = Duration::ZERO;
        loop {
            if stop.wait_timeout(wait) {
                self.wait_for_tick(in_flight.take());
                return;
            }
            in_flight = self.drain_tick(in_flight);
            match in_flight.take() {
                None => in_flight = self.run_tick(stop),
                Some(busy) => {
                    self.logger.warn("watch tick skipped: collector still busy", &[]);
                    in_flight = Some(busy);
                }
            }
            wait = lock(&self.core).interval;
        }
    }

    /// Runs one tick on its own thread, waiting up to the interval for it. A tick that overruns is
    /// cancelled and left in flight: the next timer skips while it is still running.
    fn run_tick(self: &Arc<Service>, stop: &Stop) -> Option<mpsc::Receiver<Result<(), String>>> {
        let interval = lock(&self.core).interval;
        let tick_stop = stop.child();
        let (tx, rx) = mpsc::channel();
        let svc = Arc::clone(self);
        let token = tick_stop.token();
        std::thread::spawn(move || {
            let _ = tx.send(svc.tick(&token));
        });
        let mut waited = Duration::ZERO;
        let step = Duration::from_millis(20);
        loop {
            match rx.recv_timeout(step.min(interval.saturating_sub(waited).max(Duration::from_millis(1)))) {
                Ok(res) => {
                    if let Err(e) = res {
                        self.logger.warn("watch tick failed", &[("error", Value::from(e))]);
                    }
                    tick_stop.stop();
                    return None;
                }
                Err(RecvTimeoutError::Disconnected) => {
                    tick_stop.stop();
                    return None;
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
            waited += step;
            if waited >= interval || stop.is_stopped() {
                if !stop.is_stopped() {
                    self.logger.warn("watch tick timed out", &[]);
                }
                tick_stop.stop();
                return Some(rx);
            }
        }
    }

    /// `None` if the in-flight tick has finished (logging its error), else the same receiver.
    fn drain_tick(&self, in_flight: Option<mpsc::Receiver<Result<(), String>>>) -> Option<mpsc::Receiver<Result<(), String>>> {
        let rx = in_flight?;
        match rx.try_recv() {
            Ok(Err(e)) => {
                self.logger.warn("watch tick failed", &[("error", Value::from(e))]);
                None
            }
            Ok(Ok(())) | Err(mpsc::TryRecvError::Disconnected) => None,
            Err(mpsc::TryRecvError::Empty) => Some(rx),
        }
    }

    fn wait_for_tick(&self, done: Option<mpsc::Receiver<Result<(), String>>>) {
        let Some(rx) = done else { return };
        match rx.recv_timeout(Duration::from_secs(2)) {
            Ok(Err(e)) => self.logger.warn("watch tick failed", &[("error", Value::from(e))]),
            Err(RecvTimeoutError::Timeout) => self.logger.warn("watch tick still running after shutdown wait", &[]),
            _ => {}
        }
    }

    fn wait_for_spawn(&self, thread: std::thread::JoinHandle<()>) {
        if !crate::stop::join_within(thread, Duration::from_secs(2)) {
            self.logger.warn("spawn probe still running after shutdown wait", &[]);
        }
    }

    /// One sampling pass (Go's `Tick`).
    pub fn tick(&self, cancel: &CancelToken) -> Result<(), String> {
        let mut sample = {
            let _guard = lock(&self.sample_mu);
            self.collector.collect(cancel).map_err(|e| format!("watch collect: {e}"))?
        };
        if cancel.is_cancelled() {
            return Err("context canceled".to_string());
        }
        let events = {
            let mut core = lock(&self.core);
            if let Some(state) = core.current.spawn.clone() {
                sample.spawn = Some(state.clone());
                sample
                    .limits
                    .get_or_insert_with(Default::default)
                    .insert("procs_per_uid".to_string(), usage(state.procs_uid, state.uid_limit));
            }
            core.current = sample.clone();
            append_window(&mut core.window, sample.clone());
            let conditions = evaluate(&self.cfg, core.window.make_contiguous(), self.os);
            let events = core.engine.evaluate_slow(&sample.at, &conditions);
            self.update_self_guard(&mut core, sample.self_cpu_pct);
            events
        };
        let data = gojson::to_vec(&sample).map_err(|e| format!("watch encode sample: {e}"))?;
        let store = self.store()?;
        if let Err(e) = store.save_host_sample(sample.at, &data) {
            self.logger.error("watch sample persistence failed", &[("error", Value::from(e.to_string()))]);
        }
        for event in &events {
            if let Err(e) = store.upsert_alert(&to_row(&event.alert)) {
                self.logger.error("watch alert persistence failed", &[("error", Value::from(e.to_string()))]);
            }
        }
        {
            let mut core = lock(&self.core);
            self.fanout(&mut core, &Notification::Sample(sample.clone()), true);
            for event in &events {
                self.fanout(&mut core, &Notification::Event(event.clone()), false);
            }
        }
        for event in events.iter().filter(|e| e.kind != "resolved") {
            if let Err(e) = self.notifier.notify(cancel, &event.alert) {
                self.logger.warn("watch desktop notification failed", &[("error", Value::from(e))]);
            }
        }
        self.maintenance(&sample.at);
        // Last, so a slow one-shot `sample` (3s cap) never delays the slow-tick alert persistence,
        // notifications or maintenance. It takes its own timestamp: sample.at predates
        // collection, persistence and maintenance, and `ps` etime is only meaningful against the
        // time of the `ps` snapshot.
        self.tick_sustained(cancel, self.clock.now());
        Ok(())
    }

    /// Backs the interval off when the daemon itself uses CPU, and restores it when it calms.
    fn update_self_guard(&self, core: &mut Core, cpu: f64) {
        core.cpu_history.push(cpu);
        if core.cpu_history.len() > 10 {
            core.cpu_history.remove(0);
        }
        if core.cpu_history.len() < 10 {
            return;
        }
        let avg = core.cpu_history.iter().sum::<f64>() / core.cpu_history.len() as f64;
        let old = core.interval;
        if avg > 2.0 && core.interval < self.base_interval * 4 {
            core.interval = (core.interval * 2).min(self.base_interval * 4);
        } else if avg < 0.5 && core.interval > self.base_interval {
            core.interval = self.base_interval;
        }
        if old != core.interval {
            self.logger.warn(
                "watch interval adjusted for daemon CPU",
                &[("cpu_pct", Value::from(avg)), ("interval", Value::from(format!("{:?}", core.interval)))],
            );
        }
    }

    /// Flushes process metrics every minute and prunes old rows every hour (Go's `maintenance`).
    pub(super) fn maintenance(&self, at: &GoTime) {
        let mut m = lock(&self.maint);
        let (Some(last_flush), Some(last_prune)) = (m.last_flush, m.last_prune) else {
            m.last_flush = Some(*at);
            m.last_prune = Some(*at);
            return;
        };
        let Some(store) = self.store.as_ref() else { return };
        if super::evaluate::sub_nanos(at, &last_flush) >= 60_000_000_000 {
            let (aggs, commit) = self.metrics.flush_aggregates(at.instant, metrics::DEFAULT_RETAIN_WINDOW);
            let rows: Vec<ProcessMetricRow> = aggs
                .iter()
                .map(|a| ProcessMetricRow {
                    pid: a.pid,
                    minute_at: a.minute_at,
                    avg_rss_kib: a.avg_rss_kib,
                    max_rss_kib: a.max_rss_kib,
                    avg_cpu_pct: a.avg_cpu_pct,
                    max_cpu_pct: a.max_cpu_pct,
                    sample_count: a.sample_count,
                })
                .collect();
            // Mark the minutes written only once saved; a failed save retries them.
            match store.save_process_metrics(&rows) {
                Err(e) => {
                    if !m.metrics_save_failing {
                        self.logger.warn(
                            "watch process metrics flush failed; retrying each minute, minutes of processes gone 30 minutes are dropped",
                            &[("error", Value::from(e.to_string()))],
                        );
                        m.metrics_save_failing = true;
                    }
                }
                Ok(()) => {
                    commit.commit();
                    if m.metrics_save_failing {
                        self.logger.info("watch process metrics flush recovered", &[]);
                        m.metrics_save_failing = false;
                    }
                }
            }
            m.last_flush = Some(*at);
        }
        if super::evaluate::sub_nanos(at, &last_prune) < 3600 * 1_000_000_000 {
            return;
        }
        let prunes: [(&str, StoreResult<i64>); 4] = [
            ("host samples", store.prune_host_samples(7)),
            ("resolved alerts", store.prune_resolved_alerts(30)),
            ("jvm samples", store.prune_jvm_samples(7)),
            ("fd samples", store.prune_fd_samples(7)),
        ];
        for (_, res) in prunes {
            if let Err(e) = res {
                self.logger.warn("watch prune failed", &[("error", Value::from(e.to_string()))]);
            }
        }
        m.last_prune = Some(*at);
    }

    /// Sends `n` to every subscriber that wants it. A subscriber whose queue is full loses its
    /// oldest queued sample instead, or `n` when only events are queued (see [`subqueue`]).
    pub(super) fn fanout(&self, core: &mut Core, n: &Notification, samples: bool) {
        for sub in &core.subscribers {
            if samples && !sub.samples {
                continue;
            }
            if let Some(dropped) = sub.tx.push(n.clone()) {
                let method = match dropped {
                    Notification::Sample(_) => "watch.sample",
                    Notification::Event(_) => "alerts.event",
                };
                self.logger.warn("watch subscriber dropped message", &[("method", Value::from(method))]);
            }
        }
    }

    /// Adds a subscriber with a [`subqueue::CAPACITY`]-message queue; the receiver is its end.
    /// Dropping the receiver or calling [`Service::unsubscribe`] removes it.
    pub(super) fn add_subscriber(&self, samples: bool) -> (u64, subqueue::Receiver) {
        let (tx, rx) = subqueue::channel();
        let mut core = lock(&self.core);
        core.next_subscriber += 1;
        let id = core.next_subscriber;
        core.subscribers.push(Subscriber { id, tx, samples });
        (id, rx)
    }

    pub(super) fn unsubscribe(&self, id: u64) {
        lock(&self.core).subscribers.retain(|s| s.id != id);
    }

    /// The latest sample and the active alerts (Go's `Current`).
    pub fn current(&self) -> (Sample, Vec<Alert>) {
        let core = lock(&self.core);
        (core.current.clone(), core.engine.active())
    }

    /// Samples at or after `since`, newest first, at most `limit` (Go's `Samples`). `None` is Go's
    /// nil slice, which encodes as `null`.
    pub fn samples(&self, since: Option<GoTime>, limit: i64) -> Result<Option<Vec<Sample>>, String> {
        let limit = if limit <= 0 || limit > MAX_ROWS { MAX_ROWS } else { limit };
        let n = usize::try_from(limit).unwrap_or(usize::MAX);
        let w: Vec<Sample> = lock(&self.core).window.iter().cloned().collect();
        if let Some(first) = w.first() {
            let from_window = match since {
                None => w.len() >= n,
                Some(since) => since.instant >= first.at.instant,
            };
            if from_window {
                let out: Vec<Sample> =
                    w.iter().rev().filter(|s| since.is_none_or(|since| s.at.instant >= since.instant)).take(n).cloned().collect();
                return Ok((!out.is_empty()).then_some(out));
            }
        }
        let rows = self.store()?.list_host_samples(since.unwrap_or_else(GoTime::zero), limit).map_err(|e| e.to_string())?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(serde_json::from_slice::<Sample>(&r.json).map_err(|e| format!("watch decode sample: {e}"))?);
        }
        Ok(Some(out))
    }

    /// Stored alerts in `state` (`firing`, `resolved` or `all`) (Go's `Alerts`).
    pub fn alerts(&self, state: &str, limit: i64) -> Result<Vec<Alert>, String> {
        let rows = self.store()?.list_alerts(state, limit).map_err(|e| e.to_string())?;
        Ok(rows.iter().map(from_row).collect())
    }

    /// Acknowledges alert `id` (Go's `Ack`); a missing one is [`StoreError::not_found`].
    pub fn ack(&self, id: &str) -> StoreResult<Alert> {
        let at = GoTime::utc(self.clock.now());
        let row = self.store().map_err(super::store::StoreError::new)?.ack_alert(id, at)?;
        lock(&self.core).engine.ack(id, &at);
        Ok(from_row(&row))
    }

    /// One process's recent samples, newest first (Go's `ProcessHistory`).
    pub fn process_history(&self, pid: i64, limit: i64) -> Result<Vec<metrics::Sample>, String> {
        let limit = if limit <= 0 || limit > MAX_ROWS { MAX_ROWS } else { limit };
        let recent = {
            let _guard = lock(&self.sample_mu);
            self.metrics.recent(pid, usize::try_from(limit).unwrap_or(usize::MAX))
        };
        if let Some(mut v) = recent.filter(|v| !v.is_empty()) {
            v.sort_by_key(|s| std::cmp::Reverse(s.taken_at.instant));
            return Ok(v);
        }
        let rows = self.store()?.get_process_metrics(pid, limit).map_err(|e| e.to_string())?;
        Ok(rows
            .into_iter()
            .map(|r| metrics::Sample { taken_at: r.minute_at, pid: r.pid, rss_kib: r.avg_rss_kib, cpu_pct: r.avg_cpu_pct, vsize_kib: 0 })
            .collect())
    }

    /// The recorded spawn origins of `queries` (Go's `Origins`).
    pub fn origins(&self, queries: &[spawnorigin::Query]) -> spawnorigin::Response {
        self.origins.answer(queries)
    }
}

/// Adds `sample` to the two-hour evaluation window and drops older samples.
pub(super) fn append_window(window: &mut VecDeque<Sample>, sample: Sample) {
    let cutoff = super::sustained::add(sample.at.instant, -TWO_HOURS_NANOS);
    window.push_back(sample);
    while window.front().is_some_and(|s| s.at.instant < cutoff) {
        window.pop_front();
    }
    if window.capacity() > 2 * window.len() + 64 {
        window.shrink_to(window.len() + 16);
    }
}

#[cfg(test)]
impl Service {
    /// Replaces the latest sample, for a test of what the RPC methods answer before any tick.
    pub(super) fn set_current_for_test(&self, s: Sample) {
        lock(&self.core).current = s;
    }

    pub(super) fn add_subscriber_for_test(&self, samples: bool) -> (u64, subqueue::Receiver) {
        self.add_subscriber(samples)
    }

    pub(super) fn unsubscribe_for_test(&self, id: u64) {
        self.unsubscribe(id);
    }

    pub(super) fn origin_len_for_test(&self) -> usize {
        self.origins.len()
    }

    pub(super) fn restore_for_test(&self) -> Result<(), String> {
        self.restore()
    }

    /// The current tick interval, which the self guard adjusts.
    pub(super) fn interval_for_test(&self) -> Duration {
        lock(&self.core).interval
    }
}
