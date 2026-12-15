//! The spawn probe's half of the [`Service`] (Go's `spawn.go` and `origins.go` methods): probes
//! on their own cadence, publishes the state and its alerts, records origins, and persists on a
//! bounded queue so a slow store never delays a probe.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use serde_json::value::RawValue;
use spectra_base::gojson::{self, GoTime};
use spectra_base::logger::Value;
use spectra_base::proc::CancelToken;
use spectra_host::spawnorigin;

use super::model::{Alert, Condition, Event, LimitUsage, Sample, SpawnState, usage};
use super::service::{Notification, Service, lock, to_row};
use super::spawn::{SpawnProcess, SpawnTracker, attribute_spawn, evaluate_spawn, spawn_detail, truncate_runes};
use crate::stop::{Stop, join_within};

/// How many persistence items may wait before new ones are dropped.
const PERSIST_QUEUE: usize = 16;
const THIRTY_SECONDS: i64 = 30_000_000_000;
/// The argv and cwd reads one probe makes, so a burst of new parents costs a few probes rather
/// than one long one.
const ORIGIN_DETAIL_PER_PROBE: usize = 32;

/// What one probe has to write: the alert rows, and whether a host sample goes with them.
pub(super) struct PersistItem {
    state: SpawnState,
    events: Vec<Event>,
    sample: bool,
}

#[derive(Clone, Debug)]
struct PersistRecord {
    at: GoTime,
    detail: String,
}

struct Queue {
    items: VecDeque<PersistItem>,
    /// Whether the worker holds an item it has not finished writing.
    busy: bool,
    worker: Option<(Stop, JoinHandle<()>)>,
    /// Set once the service stops, so a late item cannot start a worker nobody will stop.
    closed: bool,
    dropped: u64,
    warn_at: Option<GoTime>,
}

struct Loop {
    overrun: bool,
    cpu_at: Option<GoTime>,
    cpu: i64,
}

/// The spawn probe's state (the `spawn*` fields of Go's `Service`).
pub(super) struct SpawnRuntime {
    pub(super) tracker: Mutex<SpawnTracker>,
    persisted: Mutex<BTreeMap<String, PersistRecord>>,
    queue: Mutex<Queue>,
    wake: Condvar,
    /// Raised when the worker finishes an item.
    idle: Condvar,
    run: Mutex<Loop>,
}

impl Default for SpawnRuntime {
    fn default() -> Self {
        SpawnRuntime {
            tracker: Mutex::new(SpawnTracker::default()),
            persisted: Mutex::new(BTreeMap::new()),
            queue: Mutex::new(Queue { items: VecDeque::new(), busy: false, worker: None, closed: false, dropped: 0, warn_at: None }),
            wake: Condvar::new(),
            idle: Condvar::new(),
            run: Mutex::new(Loop { overrun: false, cpu_at: None, cpu: 0 }),
        }
    }
}

impl Service {
    /// One probe: lists the processes, records origins, publishes the state and queues what to
    /// store (Go's `TickSpawn`).
    pub fn tick_spawn(self: &Arc<Service>, cancel: &CancelToken) -> Result<(), String> {
        let Some(backend) = self.backend.as_ref() else { return Ok(()) };
        let started = GoTime::utc(self.clock.now());
        let processes = backend.list().map_err(|e| format!("spawn process list: {e}"))?;
        self.record_origins(cancel, &started, &processes);
        let (state, conditions) = self.sample_spawn(&started, &processes);
        let (events, item, previous) = self.publish_spawn(state, &conditions);
        for event in &events {
            let severity_changed = previous.get(&event.alert.key).is_some_and(|s| *s != event.alert.severity);
            if event.kind == "fired" || (event.kind == "updated" && severity_changed) {
                self.notify_spawn(&event.alert);
            }
        }
        self.enqueue_spawn_persistence(item);
        Ok(())
    }

    /// Folds one probe into the origin store, then reads argv and cwd for new parents while they
    /// are still alive. A pid can be reused between the list and the read; at one probe interval
    /// that is accepted. A parent younger than the backend's detail age is left pending, so a
    /// later probe reads it if it is still alive then; one that exits first keeps no detail.
    fn record_origins(&self, cancel: &CancelToken, at: &GoTime, processes: &[SpawnProcess]) {
        let Some(backend) = self.backend.as_ref() else { return };
        let rows: Vec<spawnorigin::Proc<'_>> =
            processes.iter().map(|p| spawnorigin::Proc { pid: p.pid, ppid: p.ppid, uid: p.uid, comm: &p.comm, start: p.start }).collect();
        self.origins.observe(at, &rows);
        if !self.cfg.spawn.details {
            return;
        }
        let min_age = backend.detail_min_age();
        let born_by = (!min_age.is_zero()).then(|| at.instant.as_nanosecond() - i128::try_from(min_age.as_nanos()).unwrap_or(i128::MAX));
        let pending: Vec<spawnorigin::Key> = self
            .origins
            .pending_detail(0)
            .into_iter()
            .filter(|k| born_by.is_none_or(|born_by| k.start <= born_by))
            .take(ORIGIN_DETAIL_PER_PROBE)
            .collect();
        if pending.is_empty() {
            return;
        }
        let pids: Vec<i64> = pending.iter().map(|k| k.pid).collect();
        let cwds = backend.cwds(cancel, &pids).unwrap_or_default();
        for k in pending {
            let argv = backend.argv(k.pid).unwrap_or_default();
            self.origins.set_detail(k, &argv, cwds.get(&k.pid).map_or("", String::as_str));
        }
    }

    fn spawn_has_active(&self) -> bool {
        lock(&self.core).engine.active.keys().any(|k| super::engine::spawn_key(k))
    }

    fn sample_spawn(&self, started: &GoTime, processes: &[SpawnProcess]) -> (SpawnState, Vec<Condition>) {
        let backend = self.backend.as_ref().map(Arc::clone);
        let (uid_limit, total_limit) = backend.as_ref().map_or((0, 0), |b| b.limits());
        let mut tracker = lock(&self.spawn.tracker);
        let mut state = tracker.update(*started, processes, self.uid, uid_limit, total_limit);
        let mut conditions = evaluate_spawn(&self.cfg, &mut tracker, &state);
        if !conditions.is_empty() || self.spawn_has_active() {
            if let Some(b) = backend.as_deref() {
                attribute_spawn(&mut state, processes, b, false);
                if self.cfg.spawn.details {
                    self.fill_spawn_argv(&mut tracker, &mut state, b);
                }
            }
            let detail = spawn_detail(&state);
            for c in &mut conditions {
                c.detail.clone_from(&detail);
            }
        }
        (state, conditions)
    }

    /// Reads each top parent's argv once while it stays a top parent.
    fn fill_spawn_argv(&self, tracker: &mut SpawnTracker, state: &mut SpawnState, backend: &dyn super::spawn::SpawnBackend) {
        let cache = tracker.argv.get_or_insert_with(BTreeMap::new);
        cache.retain(|pid, _| state.top_parents.iter().any(|p| p.pid == *pid));
        for parent in &mut state.top_parents {
            if !cache.contains_key(&parent.pid)
                && let Ok(argv) = backend.argv(parent.pid)
            {
                cache.insert(parent.pid, truncate_runes(&argv, 200));
            }
            parent.argv = cache.get(&parent.pid).cloned().unwrap_or_default();
        }
    }

    #[allow(clippy::type_complexity)]
    fn publish_spawn(&self, state: SpawnState, conditions: &[Condition]) -> (Vec<Event>, PersistItem, BTreeMap<String, String>) {
        let mut core = lock(&self.core);
        core.current.spawn = Some(state.clone());
        let previous: BTreeMap<String, String> = conditions
            .iter()
            .map(|c| (c.key.clone(), core.engine.active.get(&c.key).map(|a| a.severity.clone()).unwrap_or_default()))
            .collect();
        let parent_pid = state.top_parents.first().map_or(0, |p| p.pid);
        let mut events = core.engine.evaluate_spawn(&state.at, conditions, Some(parent_pid));
        for c in conditions {
            if let Some(a) = core.engine.active.get_mut(&c.key) {
                a.spawn = Some(state.clone());
            }
        }
        for e in &mut events {
            e.alert.spawn = Some(state.clone());
        }
        let item = self.spawn_persistence_item(&core.engine.active(), &state, &events, &previous);
        let current = core.current.clone();
        self.fanout(&mut core, &Notification::Sample(current), true);
        for e in &events {
            self.fanout(&mut core, &Notification::Event(e.clone()), false);
        }
        (events, item, previous)
    }

    /// Chooses which alert changes of a probe are written: every fire, resolve and severity
    /// change, a detail refresh at most every 30 seconds.
    fn spawn_persistence_item(
        &self,
        active: &[Alert],
        state: &SpawnState,
        events: &[Event],
        previous: &BTreeMap<String, String>,
    ) -> PersistItem {
        let mut persisted = lock(&self.spawn.persisted);
        let mut item = PersistItem { state: state.clone(), events: Vec::new(), sample: false };
        for event in events {
            if event.kind == "resolved" {
                persisted.remove(&event.alert.key);
                item.events.push(event.clone());
                continue;
            }
            let severity_changed = event.kind == "updated" && previous.get(&event.alert.key).is_some_and(|p| *p != event.alert.severity);
            if !severity_changed
                && event.kind == "updated"
                && let Some(prev) = persisted.get(&event.alert.key)
                && super::evaluate::sub_nanos(&state.at, &prev.at) < THIRTY_SECONDS
            {
                continue;
            }
            item.events.push(event.clone());
            persisted.insert(event.alert.key.clone(), PersistRecord { at: state.at, detail: event.alert.detail.clone() });
            if event.kind == "fired" || severity_changed {
                item.sample = true;
            }
        }
        for alert in active.iter().filter(|a| super::engine::spawn_key(&a.key)) {
            if let Some(prev) = persisted.get(&alert.key)
                && (prev.detail == alert.detail || super::evaluate::sub_nanos(&state.at, &prev.at) < THIRTY_SECONDS)
            {
                continue;
            }
            item.events.push(Event::new("detail", alert.clone()));
            persisted.insert(alert.key.clone(), PersistRecord { at: state.at, detail: alert.detail.clone() });
        }
        item
    }

    fn persist_spawn(&self, item: &PersistItem) -> Result<(), String> {
        if item.events.is_empty() {
            return Ok(());
        }
        let store = self.store()?;
        for event in &item.events {
            if let Err(e) = store.upsert_alert(&to_row(&event.alert)) {
                self.logger.error("spawn alert persistence failed", &[("error", Value::from(e.to_string()))]);
            }
        }
        if !item.sample {
            return Ok(());
        }
        let state = &item.state;
        let mut limits: BTreeMap<String, LimitUsage> = BTreeMap::new();
        limits.insert("procs_per_uid".to_string(), usage(state.procs_uid, state.uid_limit));
        limits.insert("procs".to_string(), usage(state.procs_total, state.total_limit));
        let sample = Sample { at: state.at, spawn: Some(state.clone()), limits: Some(limits), ..Sample::default() };
        let data = gojson::to_vec(&sample).map_err(|e| format!("spawn encode sample: {e}"))?;
        store.save_host_sample(state.at, &data).map_err(|e| format!("spawn save sample: {e}"))
    }

    fn enqueue_spawn_persistence(self: &Arc<Service>, item: PersistItem) {
        if item.events.is_empty() {
            return;
        }
        let mut q = lock(&self.spawn.queue);
        if q.closed {
            return;
        }
        if q.worker.is_none() {
            let stop = Stop::new();
            let svc = Arc::clone(self);
            let s = stop.clone();
            q.worker = Some((stop, std::thread::spawn(move || svc.run_spawn_persister(&s))));
        }
        if q.items.len() >= PERSIST_QUEUE {
            q.dropped += 1;
            let at = GoTime::utc(self.clock.now());
            if q.warn_at.is_none_or(|w| super::evaluate::sub_nanos(&at, &w) >= THIRTY_SECONDS) {
                self.logger.warn("spawn persistence queue full", &[("dropped", Value::from(q.dropped))]);
                q.warn_at = Some(at);
            }
            return;
        }
        q.items.push_back(item);
        self.spawn.wake.notify_one();
    }

    fn run_spawn_persister(&self, stop: &Stop) {
        loop {
            let item = {
                let mut q = lock(&self.spawn.queue);
                loop {
                    if stop.is_stopped() {
                        return;
                    }
                    if let Some(item) = q.items.pop_front() {
                        q.busy = true;
                        break item;
                    }
                    q = self.spawn.wake.wait_timeout(q, Duration::from_millis(100)).unwrap_or_else(std::sync::PoisonError::into_inner).0;
                }
            };
            if let Err(e) = self.persist_spawn(&item) {
                self.logger.error("spawn sample persistence failed", &[("error", Value::from(e))]);
            }
            lock(&self.spawn.queue).busy = false;
            self.spawn.idle.notify_all();
        }
    }

    /// Waits until the persistence queue is empty and its worker has written what it held; false
    /// if that takes longer than `within`. For a caller that reads the store back after a probe.
    pub fn wait_spawn_persisted(&self, within: Duration) -> bool {
        let q = lock(&self.spawn.queue);
        let (q, timeout) = self
            .spawn
            .idle
            .wait_timeout_while(q, within, |q| q.worker.is_some() && (!q.items.is_empty() || q.busy))
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        drop(q);
        !timeout.timed_out()
    }

    /// Stops the persistence worker, waiting up to two seconds for it (Go's `stopSpawnPersister`).
    pub fn stop_spawn_persister(&self) {
        let worker = {
            let mut q = lock(&self.spawn.queue);
            q.closed = true;
            q.worker.take()
        };
        let Some((stop, thread)) = worker else { return };
        stop.stop();
        self.spawn.wake.notify_all();
        if !join_within(thread, Duration::from_secs(2)) {
            self.logger.warn("spawn probe still running after shutdown wait", &[]);
        }
    }

    /// Queues a detail write for `alert`, for a test of the queue's bound.
    #[cfg(test)]
    pub(super) fn enqueue_for_test(self: &Arc<Service>, state: SpawnState, alert: Alert) {
        self.enqueue_spawn_persistence(PersistItem { state, events: vec![Event::new("detail", alert)], sample: false });
    }

    /// Whether a persistence worker is running.
    #[cfg(test)]
    pub(super) fn spawn_worker_running_for_test(&self) -> bool {
        lock(&self.spawn.queue).worker.is_some()
    }

    /// How many persistence items were dropped for a full queue.
    #[cfg(test)]
    pub(super) fn spawn_persist_dropped_for_test(&self) -> u64 {
        lock(&self.spawn.queue).dropped
    }

    /// How many parents' argv the probe is caching.
    #[cfg(test)]
    pub(super) fn spawn_argv_cache_len_for_test(&self) -> usize {
        lock(&self.spawn.tracker).argv.as_ref().map_or(0, BTreeMap::len)
    }

    /// A desktop notification for a spawn alert, on its own thread with a two-second budget.
    fn notify_spawn(self: &Arc<Service>, alert: &Alert) {
        let svc = Arc::clone(self);
        let alert = alert.clone();
        std::thread::spawn(move || {
            let token = CancelToken::new();
            let stop = Stop::new();
            let (t, s) = (token.clone(), stop.clone());
            std::thread::spawn(move || {
                if !s.wait_timeout(Duration::from_secs(2)) {
                    t.cancel();
                }
            });
            if let Err(e) = svc.notifier.notify(&token, &alert) {
                svc.logger.warn("spawn desktop notification failed", &[("error", Value::from(e))]);
            }
            stop.stop();
        });
    }

    /// Probes at the configured cadence until `stop` (Go's `runSpawn`).
    pub(super) fn run_spawn(self: &Arc<Service>, stop: &Stop) {
        if self.backend.is_none() {
            return;
        }
        let interval = Duration::from_nanos(u64::try_from(self.cfg.spawn.interval.0).unwrap_or(0));
        let mut last_tick = self.clock.now();
        let mut skip = false;
        loop {
            if skip {
                skip = false;
                if self.wait_tick(stop, &mut last_tick, interval) {
                    return;
                }
                continue;
            }
            let started = self.clock.now();
            let cpu_before = self.self_cpu();
            let probe = stop.child();
            let watchdog = {
                let (p, s) = (probe.clone(), stop.clone());
                std::thread::spawn(move || {
                    if !p.wait_timeout(interval) && !s.is_stopped() {
                        p.stop();
                    }
                })
            };
            if let Err(e) = self.tick_spawn(&probe.token())
                && !stop.is_stopped()
            {
                self.logger.warn("spawn probe failed", &[("error", Value::from(e))]);
            }
            probe.stop();
            let _ = watchdog.join();
            let duration = super::sustained::diff(self.clock.now(), started);
            if duration > i64::try_from(interval.as_nanos()).unwrap_or(i64::MAX) {
                skip = true;
                let mut l = lock(&self.spawn.run);
                if !l.overrun {
                    self.logger.warn("spawn probe exceeded interval", &[("duration", Value::from(format!("{duration}ns")))]);
                    l.overrun = true;
                }
            }
            if let (Some(before), Some(after)) = (cpu_before, self.self_cpu()) {
                self.record_spawn_cpu(&GoTime::utc(started), after - before);
            }
            if self.wait_tick(stop, &mut last_tick, interval) {
                return;
            }
        }
    }

    /// Waits for the next tick of the cadence; true when `stop` rose first.
    fn wait_tick(&self, stop: &Stop, last_tick: &mut jiff::Timestamp, interval: Duration) -> bool {
        let elapsed = super::sustained::diff(self.clock.now(), *last_tick);
        let interval_ns = i64::try_from(interval.as_nanos()).unwrap_or(i64::MAX);
        if elapsed < interval_ns && stop.wait_timeout(Duration::from_nanos(u64::try_from(interval_ns - elapsed).unwrap_or(0))) {
            return true;
        }
        *last_tick = self.clock.now();
        stop.is_stopped()
    }

    fn self_cpu(&self) -> Option<i64> {
        spectra_sys::self_cpu_nanos().ok()
    }

    fn record_spawn_cpu(&self, at: &GoTime, cpu: i64) {
        let mut l = lock(&self.spawn.run);
        let start = *l.cpu_at.get_or_insert(*at);
        l.cpu += cpu;
        let window = super::evaluate::sub_nanos(at, &start);
        if window < 60_000_000_000 {
            return;
        }
        let pct = 100.0 * l.cpu as f64 / window as f64;
        if pct > 1.0 {
            self.logger.warn("spawn probe CPU above 1%", &[("cpu_pct", Value::from(pct))]);
        }
        l.cpu_at = Some(*at);
        l.cpu = 0;
    }

    /// Shorthand for the `watch.sample` and `alerts.event` fanout of a probe's raw result, for
    /// callers holding the lock.
    #[allow(dead_code)]
    fn raw(&self, _: &RawValue) {}
}

/// The unused-import guard for builds without tests.
#[allow(dead_code)]
fn _unused(_: &Notification) {}
