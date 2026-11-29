//! Resource subscriptions and the live resources (Go's `live.go` and the resource half of
//! `daemon.go`): `spectra://alerts/firing` and `spectra://host/health` change while a client
//! watches them, and a subscribed client is told with `notifications/resources/updated`.
//!
//! One watcher thread serves every subscription of a server and runs only while some live
//! resource is subscribed. It follows the daemon's alert and sample stream; with no daemon it
//! samples the host itself every [`POLL_INTERVAL`] and retries the daemon at that pace. Raw load
//! and free memory move with every sample, so a notification is sent only when the *level*
//! changes: the load verdict (with hysteresis), memory pressure or throttling, at most once per
//! [`HEALTH_MIN_INTERVAL`]; a burst of alert events becomes one update after [`ALERT_DEBOUNCE`].
//!
//! The daemon is reached through [`HostWatch`]. The Rust build has no daemon client for the
//! watch RPCs yet (#809), so [`NotPorted`] is the default source and the two resources answer
//! that they are not ported; everything else here runs against any other source.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use jiff::Timestamp;
use serde::Serialize;
use serde_json::value::RawValue;
use spectra_base::clock::Clock;
use spectra_base::gojson::{self, GoTime};

use crate::ctx::{Cancel, lock};
use crate::resources::{FIRING_ALERTS_URI, HOST_HEALTH_URI, Read, live};
use crate::wire::{RpcError, quote};

/// Go's `defaultLivePollInterval`: local sampling and daemon reconnects while no stream is up.
pub const POLL_INTERVAL: Duration = Duration::from_secs(30);
/// Go's `defaultHealthMinInterval`: the shortest gap between two host-health notifications.
pub const HEALTH_MIN_INTERVAL: Duration = Duration::from_secs(10);
/// Go's `defaultAlertDebounce`.
pub const ALERT_DEBOUNCE: Duration = Duration::from_secs(1);
/// Go's `loadHoldPerCPU`: the `load` tool's default limit.
pub const LOAD_HOLD_PER_CPU: f64 = 1.5;
/// Go's `loadReleasePerCPU`: a holding verdict returns to admit below this.
pub const LOAD_RELEASE_PER_CPU: f64 = 1.35;
/// Go's `alertsTTLMs` and `hostHealthTTLMs`: cache hints of the live resources. Both describe
/// this host, so they are never shared; a subscriber is told about changes.
pub const ALERTS_TTL_MS: i64 = 5_000;
pub const HOST_HEALTH_TTL_MS: i64 = 10_000;

/// The daemon's host sample, as far as `spectra://host/health` reads it (Go's
/// `hostwatch.Sample`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Sample {
    pub at: Option<Timestamp>,
    pub ncpu: i64,
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
    pub memory_pressure: String,
    pub swap_used_mb: f64,
    pub mem_free_pct: f64,
    pub data_free_gb: f64,
    pub thermal_throttled: bool,
}

/// One alert, as the daemon's JSON writes it (Go's `hostwatch.Alert`), passed through.
pub type Alert = Box<RawValue>;

/// Why a daemon call failed (Go's `errDaemonUnavailable`, `errDaemonTimeout` and the daemon's
/// own errors).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WatchError {
    /// "spectra daemon is not running".
    Unavailable,
    /// "spectra daemon call timed out".
    Timeout,
    /// The daemon answered with an error.
    Daemon(String),
    /// The Rust build cannot reach the daemon's watch RPCs yet.
    NotPorted,
}

impl std::fmt::Display for WatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WatchError::Unavailable => f.write_str("spectra daemon is not running"),
            WatchError::Timeout => f.write_str("spectra daemon call timed out"),
            WatchError::Daemon(m) => f.write_str(m),
            WatchError::NotPorted => f.write_str("the daemon watch client is not ported to the Rust build"),
        }
    }
}

/// A dedicated daemon connection streaming alert events and host samples (Go's
/// `daemonStreamClient`). Dropping it closes it.
pub trait Stream: Send {
    /// Delivers events and samples until `cancel` fires (`Ok`) or the stream fails.
    fn subscribe(&mut self, cancel: &Cancel, on_event: &mut dyn FnMut(), on_sample: &mut dyn FnMut(Sample)) -> Result<(), String>;
}

/// Where the live resources get their data (Go's daemon client and local sampler).
pub trait HostWatch: Send + Sync {
    /// The daemon's current sample and active alerts.
    fn current(&self, cancel: &Cancel) -> Result<(Sample, Vec<Alert>), WatchError>;
    /// The daemon's alerts in `state` (at most `limit`); `None` is the nil slice the daemon's
    /// `null` decodes to, which the resource shows as `null`.
    fn alerts(&self, cancel: &Cancel, state: &str, limit: i64) -> Result<Option<Vec<Alert>>, WatchError>;
    /// A connection for the watcher's stream, `None` when the daemon is not running.
    fn connect(&self) -> Option<Box<dyn Stream>>;
    /// One local host sample, for a host without a daemon.
    fn local_sample(&self, cancel: &Cancel) -> Result<Sample, String>;
}

/// The default source: the Rust build cannot ask the daemon or sample the host for these
/// resources yet.
#[derive(Clone, Copy, Debug, Default)]
pub struct NotPorted;

impl HostWatch for NotPorted {
    fn current(&self, _: &Cancel) -> Result<(Sample, Vec<Alert>), WatchError> {
        Err(WatchError::NotPorted)
    }
    fn alerts(&self, _: &Cancel, _: &str, _: i64) -> Result<Option<Vec<Alert>>, WatchError> {
        Err(WatchError::NotPorted)
    }
    fn connect(&self) -> Option<Box<dyn Stream>> {
        None
    }
    fn local_sample(&self, _: &Cancel) -> Result<Sample, String> {
        Err("the host sampler is not ported to the Rust build".to_string())
    }
}

/// Go's `loadPerCPU`.
pub fn load_per_cpu(load1: f64, ncpu: i64) -> f64 {
    load1 / ncpu.max(1) as f64
}

/// Go's `loadVerdict`: `hold` when the 1-minute load per CPU reaches [`LOAD_HOLD_PER_CPU`] and
/// `admit` otherwise; once holding, it stays `hold` until load drops below
/// [`LOAD_RELEASE_PER_CPU`].
pub fn load_verdict(load1: f64, ncpu: i64, prev: &str) -> &'static str {
    let per = load_per_cpu(load1, ncpu);
    if per >= LOAD_HOLD_PER_CPU || (prev == "hold" && per >= LOAD_RELEASE_PER_CPU) { "hold" } else { "admit" }
}

/// Go's `round2`.
pub fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

/// What a host-health notification tracks (Go's `healthLevel`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HealthLevel {
    pub daemon: bool,
    pub load_verdict: String,
    pub memory_pressure: String,
    pub thermal: bool,
}

/// Go's `healthLevelOf`.
pub fn health_level_of(s: &Sample, prev_verdict: &str, daemon: bool) -> HealthLevel {
    HealthLevel {
        daemon,
        load_verdict: load_verdict(s.load1, s.ncpu, prev_verdict).to_string(),
        memory_pressure: s.memory_pressure.clone(),
        thermal: s.thermal_throttled,
    }
}

/// The compact host-health resource (Go's `hostHealthDoc`).
#[derive(Serialize)]
struct HealthDoc {
    daemon: &'static str,
    at: GoTime,
    ncpu: i64,
    load1: f64,
    load5: f64,
    load15: f64,
    load_per_cpu: f64,
    load_verdict: String,
    memory_pressure: String,
    mem_free_pct: f64,
    swap_used_mb: f64,
    data_free_gb: f64,
    thermal_throttled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    active_alerts: Option<usize>,
}

fn health_doc(s: &Sample, daemon_up: bool, active_alerts: usize, verdict: &str) -> HealthDoc {
    let verdict = if verdict.is_empty() { load_verdict(s.load1, s.ncpu, "") } else { verdict };
    HealthDoc {
        daemon: if daemon_up { "running" } else { "not running" },
        at: s.at.map_or_else(GoTime::zero, GoTime::utc),
        ncpu: s.ncpu,
        load1: round2(s.load1),
        load5: round2(s.load5),
        load15: round2(s.load15),
        load_per_cpu: round2(load_per_cpu(s.load1, s.ncpu)),
        load_verdict: verdict.to_string(),
        memory_pressure: s.memory_pressure.clone(),
        mem_free_pct: round2(s.mem_free_pct),
        swap_used_mb: round2(s.swap_used_mb),
        data_free_gb: round2(s.data_free_gb),
        thermal_throttled: s.thermal_throttled,
        active_alerts: daemon_up.then_some(active_alerts),
    }
}

/// `-32000`, the code the live resources answer daemon errors with.
const CODE_SERVER_ERROR: i64 = -32000;

/// A map as Go marshals it: the keys sorted.
#[derive(Serialize)]
struct Unavailable<'a> {
    alerts: &'a [Alert],
    daemon: &'a str,
    message: &'a str,
}

/// Go's `jsonResource`.
fn json_read<T: Serialize + ?Sized>(uri: &str, value: &T, ttl_ms: i64) -> Result<Read, RpcError> {
    let doc = gojson::to_vec(value).map_err(|e| RpcError::new(-32603, e.to_string()))?;
    Ok(Read::json(uri, &doc, ttl_ms))
}

/// The per-server watcher and its subscriptions (Go's `liveHub`).
pub struct Hub {
    source: Arc<dyn HostWatch>,
    now: Arc<dyn Clock>,
    timing: Timing,
    notify: Mutex<Option<Notify>>,
    state: Mutex<State>,
}

/// The hub's intervals (Go's `liveConfig`).
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    pub poll_interval: Duration,
    pub health_min_interval: Duration,
    pub alert_debounce: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Timing { poll_interval: POLL_INTERVAL, health_min_interval: HEALTH_MIN_INTERVAL, alert_debounce: ALERT_DEBOUNCE }
    }
}

type Notify = Arc<dyn Fn(&str) + Send + Sync>;

/// A flag a thread raises when it ends.
#[derive(Default)]
struct Flag {
    set: Mutex<bool>,
    cv: Condvar,
}

impl Flag {
    fn raise(&self) {
        *lock(&self.set) = true;
        self.cv.notify_all();
    }

    fn is_set(&self) -> bool {
        *lock(&self.set)
    }

    /// Waits for the flag; false when `cancel` fired first.
    fn wait(&self, cancel: Option<&Cancel>) -> bool {
        let mut g = lock(&self.set);
        while !*g {
            if cancel.is_some_and(Cancel::is_cancelled) {
                return false;
            }
            g = self.cv.wait_timeout(g, Duration::from_millis(5)).unwrap_or_else(std::sync::PoisonError::into_inner).0;
        }
        true
    }
}

/// Raises its flag when dropped, so a watcher that panics still ends.
struct Raise(Arc<Flag>);

impl Drop for Raise {
    fn drop(&mut self) {
        self.0.raise();
    }
}

#[derive(Default)]
struct State {
    closed: bool,
    /// Each session's live subscriptions.
    sessions: HashMap<u64, HashSet<String>>,
    counts: HashMap<String, usize>,
    epoch: u64,
    cancel: Option<Cancel>,
    /// The newest watcher's end.
    done: Option<Arc<Flag>>,
    daemon_known: bool,
    daemon_up: bool,
    /// Hysteresis state, advanced on every sample.
    level: HealthLevel,
    /// The level last sent in a notification.
    notified: HealthLevel,
    have_level: bool,
    last_health_notify: Option<Timestamp>,
    local_sample: Option<(Sample, Timestamp)>,
    /// A pending debounced alerts update.
    alert_stop: Option<Cancel>,
    /// Why the daemon's stream is unusable, if it is.
    stream_err: String,
}

impl Hub {
    pub fn new(source: Arc<dyn HostWatch>, now: Arc<dyn Clock>, timing: Timing) -> Hub {
        Hub { source, now, timing, notify: Mutex::new(None), state: Mutex::new(State::default()) }
    }

    /// Sets where `resources/updated` goes.
    pub fn set_notify(&self, f: impl Fn(&str) + Send + Sync + 'static) {
        *lock(&self.notify) = Some(Arc::new(f));
    }

    fn send(&self, uri: &str) {
        let f = lock(&self.notify).clone();
        if let Some(f) = f {
            f(uri);
        }
    }

    pub fn source(&self) -> &Arc<dyn HostWatch> {
        &self.source
    }

    /// Go's `liveHub.add`: a session's subscription to a live resource starts the watcher if
    /// none is running.
    pub fn add(self: &Arc<Self>, session: u64, uri: &str) {
        if !live(uri) {
            return;
        }
        let mut st = lock(&self.state);
        if st.closed || !st.sessions.entry(session).or_default().insert(uri.to_string()) {
            return;
        }
        *st.counts.entry(uri.to_string()).or_default() += 1;
        self.start(&mut st);
    }

    pub fn remove(&self, session: u64, uri: &str) {
        let mut st = lock(&self.state);
        if !st.sessions.get_mut(&session).is_some_and(|s| s.remove(uri)) {
            return;
        }
        Self::dec(&mut st, uri);
        Self::stop_if_idle(&mut st);
    }

    /// A closed session's subscriptions go with it.
    pub fn drop_session(&self, session: u64) {
        let mut st = lock(&self.state);
        for uri in st.sessions.remove(&session).unwrap_or_default() {
            Self::dec(&mut st, &uri);
        }
        Self::stop_if_idle(&mut st);
    }

    fn dec(st: &mut State, uri: &str) {
        let n = st.counts.entry(uri.to_string()).or_default();
        *n = n.saturating_sub(1);
        if *n == 0 {
            st.counts.remove(uri);
            if uri == HOST_HEALTH_URI {
                // No sample updates the level without a host-health subscriber.
                st.have_level = false;
            }
        }
    }

    fn start(self: &Arc<Self>, st: &mut State) {
        if st.cancel.is_some() {
            return;
        }
        let cancel = Cancel::new();
        let prev = st.done.take();
        let done = Arc::new(Flag::default());
        st.done = Some(Arc::clone(&done));
        st.epoch += 1;
        let epoch = st.epoch;
        st.cancel = Some(cancel.clone());
        st.daemon_known = false;
        st.have_level = false;
        st.last_health_notify = None;
        st.stream_err.clear();
        let hub = Arc::clone(self);
        std::thread::spawn(move || {
            let _end = Raise(done);
            hub.run(&cancel, epoch, prev.as_deref());
        });
    }

    fn stop_if_idle(st: &mut State) {
        if !st.counts.is_empty() || st.cancel.is_none() {
            return;
        }
        if let Some(c) = st.cancel.take() {
            c.cancel();
        }
        Self::retire(st);
    }

    /// Forgets the stopped watcher's state and moves to a new generation, so late updates from
    /// the cancelled watcher are ignored.
    fn retire(st: &mut State) {
        st.epoch += 1;
        st.stream_err.clear();
        if let Some(c) = st.alert_stop.take() {
            c.cancel();
        }
    }

    /// Stops the watcher and waits for it; later subscriptions are ignored.
    pub fn close(&self) {
        let done = {
            let mut st = lock(&self.state);
            st.closed = true;
            if let Some(c) = st.cancel.take() {
                c.cancel();
            }
            Self::retire(&mut st);
            st.done.clone()
        };
        if let Some(done) = done {
            done.wait(None);
        }
    }

    /// Makes a closed hub take subscriptions again, for a server that serves another session.
    pub fn reopen(&self) {
        lock(&self.state).closed = false;
    }

    /// Whether a watcher is active.
    pub fn running(&self) -> bool {
        lock(&self.state).done.as_ref().is_some_and(|d| !d.is_set())
    }

    fn run(self: &Arc<Self>, cancel: &Cancel, epoch: u64, prev: Option<&Flag>) {
        if let Some(prev) = prev
            && !prev.wait(Some(cancel))
        {
            return;
        }
        loop {
            if !self.follow_daemon(cancel, epoch) && !cancel.is_cancelled() {
                self.poll_local(cancel, epoch);
            }
            if cancel.wait_timeout(self.timing.poll_interval) {
                return;
            }
        }
    }

    /// Streams the daemon's alert events and samples until the stream ends. It reports whether
    /// the daemon is still reachable afterwards, so a stream that cannot be opened does not
    /// flap the daemon state.
    fn follow_daemon(self: &Arc<Self>, cancel: &Cancel, epoch: u64) -> bool {
        let Some(mut client) = self.source.connect() else {
            self.set_daemon(epoch, false);
            return false;
        };
        self.set_daemon(epoch, true);
        let got = AtomicBool::new(false);
        let (on_event_hub, on_sample_hub) = (Arc::clone(self), Arc::clone(self));
        let result = client.subscribe(
            cancel,
            &mut || {
                got.store(true, Ordering::SeqCst);
                on_event_hub.set_stream_err(epoch, "");
                on_event_hub.alert_event(epoch);
            },
            &mut |sample| {
                got.store(true, Ordering::SeqCst);
                on_sample_hub.set_stream_err(epoch, "");
                on_sample_hub.observe(epoch, &sample, true);
            },
        );
        drop(client);
        if cancel.is_cancelled() {
            return true;
        }
        if let Err(e) = &result {
            // The daemon accepted the connection but its stream failed (an older or broken
            // daemon, or a stream that broke midway): sample locally and retry at the poll pace.
            self.set_stream_err(epoch, e);
            if !got.load(Ordering::SeqCst) {
                return false;
            }
        }
        // Reachability is probed separately: a failed stream says nothing about whether the
        // daemon still answers requests.
        if self.source.connect().is_some() {
            return result.is_ok();
        }
        self.set_daemon(epoch, false);
        false
    }

    fn poll_local(&self, cancel: &Cancel, epoch: u64) {
        if !self.wants(epoch, HOST_HEALTH_URI) {
            return;
        }
        if let Ok(sample) = self.source.local_sample(cancel) {
            self.observe(epoch, &sample, false);
        }
    }

    fn wants(&self, epoch: u64, uri: &str) -> bool {
        let st = lock(&self.state);
        epoch == st.epoch && st.counts.contains_key(uri)
    }

    /// Records whether the daemon is reachable. A change after the first observation changes
    /// both resources' contents, so both are notified.
    fn set_daemon(&self, epoch: u64, up: bool) {
        let uris: Vec<&str> = {
            let mut st = lock(&self.state);
            if epoch != st.epoch || (st.daemon_known && st.daemon_up == up) {
                return;
            }
            let changed = st.daemon_known;
            st.daemon_known = true;
            st.daemon_up = up;
            st.have_level = false;
            if changed {
                [FIRING_ALERTS_URI, HOST_HEALTH_URI].into_iter().filter(|u| st.counts.contains_key(*u)).collect()
            } else {
                Vec::new()
            }
        };
        for uri in uris {
            self.send(uri);
        }
    }

    /// Records why the daemon's stream is unusable (`""` once it delivers again). The reason
    /// changes the firing-alerts content, so a change notifies its subscribers.
    fn set_stream_err(&self, epoch: u64, reason: &str) {
        let send = {
            let mut st = lock(&self.state);
            if epoch != st.epoch || st.stream_err == reason {
                return;
            }
            st.stream_err = reason.to_string();
            st.counts.contains_key(FIRING_ALERTS_URI)
        };
        if send {
            self.send(FIRING_ALERTS_URI);
        }
    }

    /// Why the daemon's alert stream cannot be used; `""` when it can.
    pub fn alerts_unavailable(&self) -> String {
        lock(&self.state).stream_err.clone()
    }

    /// The load verdict the hub last notified for the given source, so resource content agrees
    /// with notifications.
    pub fn level_verdict(&self, daemon: bool) -> Option<String> {
        let st = lock(&self.state);
        (st.have_level && st.counts.contains_key(HOST_HEALTH_URI) && st.level.daemon == daemon).then(|| st.level.load_verdict.clone())
    }

    /// One firing-alerts update per burst: the first event starts the debounce timer and later
    /// ones until it fires are absorbed.
    fn alert_event(self: &Arc<Self>, epoch: u64) {
        let stop = {
            let mut st = lock(&self.state);
            if epoch != st.epoch || !st.counts.contains_key(FIRING_ALERTS_URI) || st.alert_stop.is_some() {
                return;
            }
            let stop = Cancel::new();
            st.alert_stop = Some(stop.clone());
            stop
        };
        let hub = Arc::clone(self);
        std::thread::spawn(move || {
            if stop.wait_timeout(hub.timing.alert_debounce) {
                return;
            }
            lock(&hub.state).alert_stop = None;
            if hub.wants(epoch, FIRING_ALERTS_URI) {
                hub.send(FIRING_ALERTS_URI);
            }
        });
    }

    /// Advances the health level with every sample and compares it with the last one notified,
    /// sending at most one host-health notification per `health_min_interval`. A change held
    /// back by the interval is sent with the first later sample that still differs.
    pub fn observe(&self, epoch: u64, sample: &Sample, daemon: bool) {
        let now = self.now.now();
        let send = {
            let mut st = lock(&self.state);
            if epoch != st.epoch || !st.counts.contains_key(HOST_HEALTH_URI) {
                return;
            }
            if !daemon {
                st.local_sample = Some((sample.clone(), now));
            }
            let prev = if st.have_level { st.level.load_verdict.clone() } else { String::new() };
            let level = health_level_of(sample, &prev, daemon);
            let gap_ok = st.last_health_notify.is_none_or(|last| {
                now.duration_since(last) >= jiff::SignedDuration::try_from(self.timing.health_min_interval).unwrap_or_default()
            });
            let mut send = false;
            if !st.have_level {
                st.notified = level.clone();
                st.have_level = true;
            } else if level != st.notified && gap_ok {
                st.notified = level.clone();
                st.last_health_notify = Some(now);
                send = true;
            }
            st.level = level;
            send
        };
        if send {
            self.send(HOST_HEALTH_URI);
        }
    }

    /// The generation a test feeds [`Hub::observe`] with.
    pub fn generation(&self) -> u64 {
        lock(&self.state).epoch
    }

    /// The watcher's last local sample if it is younger than the poll interval, so reads
    /// between polls do not resample the host.
    pub fn cached_local_sample(&self) -> Option<Sample> {
        let st = lock(&self.state);
        let (sample, at) = st.local_sample.as_ref()?;
        let age = self.now.now().duration_since(*at);
        (age < jiff::SignedDuration::try_from(self.timing.poll_interval).unwrap_or_default()).then(|| sample.clone())
    }

    /// Go's `readFiringAlerts` after the call slot is held.
    pub fn read_alerts(&self, cancel: &Cancel) -> Result<Read, RpcError> {
        let reason = self.alerts_unavailable();
        match self.source.alerts(cancel, "firing", 2000) {
            Ok(alerts) if reason.is_empty() => json_read(FIRING_ALERTS_URI, &alerts, ALERTS_TTL_MS),
            Ok(_) => {
                let message = format!("the daemon accepted the connection but its alert stream failed: {reason}");
                json_read(FIRING_ALERTS_URI, &Unavailable { daemon: "alerts unavailable", message: &message, alerts: &[] }, ALERTS_TTL_MS)
            }
            // A subscriber keeps reading this resource while the daemon is down; say so in the
            // content and send resources/updated when it returns.
            Err(WatchError::Unavailable) => json_read(
                FIRING_ALERTS_URI,
                &Unavailable {
                    daemon: "not running",
                    message: "start it with `spectra daemon start` or install it with `spectra daemon install`",
                    alerts: &[],
                },
                ALERTS_TTL_MS,
            ),
            Err(WatchError::NotPorted) => Err(not_ported(FIRING_ALERTS_URI)),
            Err(e) => Err(RpcError::new(CODE_SERVER_ERROR, format!("{e}; start it with `spectra daemon start`"))),
        }
    }

    /// Go's `readHostHealth` after the call slot is held: the daemon's current sample, or a
    /// local one when the daemon is not running.
    pub fn read_health(&self, cancel: &Cancel) -> Result<Read, RpcError> {
        match self.source.current(cancel) {
            Ok((sample, alerts)) => {
                if !self.alerts_unavailable().is_empty()
                    && let Ok(local) = self.local_host_sample(cancel)
                {
                    // The watcher samples locally while the daemon's stream is unusable; serve
                    // that sample so content matches its updates.
                    let verdict = self.level_verdict(false).unwrap_or_default();
                    return json_read(HOST_HEALTH_URI, &health_doc(&local, true, alerts.len(), &verdict), HOST_HEALTH_TTL_MS);
                }
                let verdict = self.level_verdict(true).unwrap_or_default();
                json_read(HOST_HEALTH_URI, &health_doc(&sample, true, alerts.len(), &verdict), HOST_HEALTH_TTL_MS)
            }
            Err(WatchError::NotPorted) => Err(not_ported(HOST_HEALTH_URI)),
            Err(WatchError::Unavailable) => {
                let sample = self.local_host_sample(cancel).map_err(|e| RpcError::new(CODE_SERVER_ERROR, format!("sample host: {e}")))?;
                let verdict = self.level_verdict(false).unwrap_or_default();
                json_read(HOST_HEALTH_URI, &health_doc(&sample, false, 0, &verdict), HOST_HEALTH_TTL_MS)
            }
            Err(e) => Err(RpcError::new(CODE_SERVER_ERROR, e.to_string())),
        }
    }

    fn local_host_sample(&self, cancel: &Cancel) -> Result<Sample, String> {
        if let Some(sample) = self.cached_local_sample() {
            return Ok(sample);
        }
        self.source.local_sample(cancel)
    }
}

/// The answer for a live resource whose source is not ported.
fn not_ported(uri: &str) -> RpcError {
    RpcError::new(
        0,
        format!(
            "resource {} needs the daemon watch client, which is not yet ported to the Rust build of spectra-mcp; use the Go build",
            quote(uri)
        ),
    )
}

#[cfg(test)]
mod tests;
