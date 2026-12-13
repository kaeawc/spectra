//! Model 3: host-watch alert state (#1289).
//!
//! The host runs a real [`Service`] on a fake clock with a scripted sampler, an in-memory store
//! and a recording notifier. Each `Sample` action sets the host's load and memory pressure and
//! runs one `tick`; `Advance` moves the clock between ticks (a long gap ages the two-hour window
//! out). The model keeps only what the service can't report about itself: the levels it was fed,
//! when, and so which alerts the thresholds and the clear-after hysteresis call for.
//!
//! Invariants:
//! - `fires-once-per-episode`: an alert key fires again only after its last alert resolved, and
//!   a resolved alert never fires again.
//! - `debounce`: `load.high` and `memory.pressure` are active, at the model's severity, exactly
//!   when the sustain counts (two samples) say so.
//! - `clears-after-recovery`: an alert resolves after two ticks without its condition, not one.
//!
//! The planted bug `no-debounce` runs the service with a sustain count of one.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use spectra_base::clock::{Clock, FakeClock};
use spectra_base::gojson::GoTime;
use spectra_base::idgen::IdGen;
use spectra_base::proc::CancelToken;
use spectra_daemon::hostwatch::{
    Alert, Config, JvmHistoryStore, Notifier, Sample, SampleStore, Sampler, Service, ServiceOptions, StoreResult,
};
use spectra_store::store::{AlertRow, HostSampleRow, ProcessMetricRow};
use tear_host::{Choice, Failure, Host, HostCtx, Hosts, Sent, Test, TestInfo, World};

pub const BUG: &str = "no-debounce";
const HOST: &str = "hostwatch";
const NCPU: i64 = 4;
const TICK_SECS: u64 = 15;
/// Longer than the service's two-hour window.
const GAP_SECS: u64 = 3 * 3600;
const WINDOW_SECS: i64 = 2 * 3600;
const SUSTAIN: usize = 2;
const CLEAR_AFTER: u32 = 2;
/// 2026-01-01T00:00:00Z.
const START_SECS: i64 = 1_767_225_600;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Level {
    Normal,
    Warn,
    Critical,
}

impl Level {
    /// A 1-minute load for this level on [`NCPU`] CPUs (thresholds: 1.5x and 3x the CPUs).
    fn load(self) -> f64 {
        match self {
            Level::Normal => 1.0,
            Level::Warn => 7.0,
            Level::Critical => 13.0,
        }
    }

    fn pressure(self) -> &'static str {
        match self {
            Level::Normal => "normal",
            Level::Warn => "warn",
            Level::Critical => "critical",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    Sample { load: Level, memory: Level },
    Advance { secs: u64 },
}

/// The active alerts the model judges, by key, with their severities.
pub type Active = BTreeMap<String, String>;

/// What a tick left active, with the ids left out so replays compare equal.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reply {
    pub active: Active,
}

/// One persisted alert row, in upsert order.
#[derive(Clone, Debug, Serialize)]
pub struct Upsert {
    pub id: String,
    pub key: String,
    pub state: String,
}

#[derive(Default)]
struct Recorded {
    upserts: Vec<Upsert>,
    notified: Vec<String>,
}

#[derive(Clone, Default)]
struct Recorder(Arc<Mutex<Recorded>>);

impl Recorder {
    fn lock(&self) -> std::sync::MutexGuard<'_, Recorded> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl SampleStore for Recorder {
    fn list_alerts(&self, _state: &str, _limit: i64) -> StoreResult<Vec<AlertRow>> {
        Ok(Vec::new())
    }
    fn save_host_sample(&self, _at: GoTime, _data: &[u8]) -> StoreResult<()> {
        Ok(())
    }
    fn upsert_alert(&self, row: &AlertRow) -> StoreResult<()> {
        self.lock().upserts.push(Upsert { id: row.id.clone(), key: row.key.clone(), state: row.state.clone() });
        Ok(())
    }
    fn save_process_metrics(&self, _rows: &[ProcessMetricRow]) -> StoreResult<()> {
        Ok(())
    }
    fn prune_host_samples(&self, _keep_days: i64) -> StoreResult<i64> {
        Ok(0)
    }
    fn prune_resolved_alerts(&self, _keep_days: i64) -> StoreResult<i64> {
        Ok(0)
    }
    fn prune_jvm_samples(&self, _keep_days: i64) -> StoreResult<i64> {
        Ok(0)
    }
    fn prune_fd_samples(&self, _keep_days: i64) -> StoreResult<i64> {
        Ok(0)
    }
    fn list_host_samples(&self, _since: GoTime, _limit: i64) -> StoreResult<Vec<HostSampleRow>> {
        Ok(Vec::new())
    }
    fn get_process_metrics(&self, _pid: i64, _limit: i64) -> StoreResult<Vec<ProcessMetricRow>> {
        Ok(Vec::new())
    }
    fn ack_alert(&self, _id: &str, _at: GoTime) -> StoreResult<AlertRow> {
        Err(spectra_daemon::hostwatch::StoreError::new("not stored"))
    }
    fn jvm_history(&self) -> Option<&dyn JvmHistoryStore> {
        None
    }
}

impl Notifier for Recorder {
    fn notify(&self, _cancel: &CancelToken, alert: &Alert) -> Result<(), String> {
        self.lock().notified.push(alert.id.clone());
        Ok(())
    }
}

/// Feeds the service the levels the last `Sample` action set, stamped by the fake clock.
struct Scripted {
    clock: Arc<FakeClock>,
    next: Mutex<(Level, Level)>,
}

impl Sampler for Scripted {
    fn collect(&self, _cancel: &CancelToken) -> Result<Sample, String> {
        let (load, memory) = *self.next.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(Sample {
            at: GoTime::utc(self.clock.now()),
            ncpu: NCPU,
            load1: load.load(),
            load5: load.load(),
            load15: load.load(),
            memory_pressure: memory.pressure().to_string(),
            mem_free_pct: 50.0,
            data_free_gb: 500.0,
            data_free_pct: Some(50.0),
            ..Sample::default()
        })
    }
}

struct Sequential(Mutex<u64>);

impl IdGen for Sequential {
    fn next(&self) -> String {
        let mut n = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        *n += 1;
        format!("alert-{n}")
    }
}

pub struct AlertsApp {
    svc: Arc<Service>,
    clock: Arc<FakeClock>,
    sampler: Arc<Scripted>,
    recorder: Recorder,
}

impl AlertsApp {
    pub fn open(bug: bool) -> AlertsApp {
        let clock = Arc::new(FakeClock::new(Timestamp::from_second(START_SECS).unwrap_or(Timestamp::UNIX_EPOCH)));
        let sampler = Arc::new(Scripted { clock: Arc::clone(&clock), next: Mutex::new((Level::Normal, Level::Normal)) });
        let recorder = Recorder::default();
        let mut cfg = Config::default();
        if bug {
            cfg.load.sustain = 1;
            cfg.memory.warn_sustain = 1;
        }
        let svc = Service::new(ServiceOptions {
            collector: Some(sampler.clone()),
            store: Some(Arc::new(recorder.clone())),
            config: Some(cfg),
            interval: Duration::from_secs(TICK_SECS),
            clock: Some(clock.clone()),
            ids: Some(Arc::new(Sequential(Mutex::new(0)))),
            notifier: Some(Arc::new(recorder.clone())),
            uid: Some(501),
            ..ServiceOptions::default()
        });
        AlertsApp { svc, clock, sampler, recorder }
    }

    /// The judged alerts the service reports active.
    pub fn active(&self) -> Active {
        self.svc.current().1.into_iter().filter(|a| judged(&a.key)).map(|a| (a.key, a.severity)).collect()
    }

    pub fn apply(&self, action: Action) -> Result<Reply, Failure> {
        match action {
            Action::Sample { load, memory } => {
                *self.sampler.next.lock().unwrap_or_else(PoisonError::into_inner) = (load, memory);
                self.svc.tick(&CancelToken::new()).map_err(|e| Failure::assert("tick", e))?;
                self.clock.advance(Duration::from_secs(TICK_SECS));
            }
            Action::Advance { secs } => self.clock.advance(Duration::from_secs(secs)),
        }
        Ok(Reply { active: self.active() })
    }

    pub fn upserts(&self) -> Vec<Upsert> {
        self.recorder.lock().upserts.clone()
    }
}

fn judged(key: &str) -> bool {
    key == "load.high" || key == "memory.pressure"
}

/// `fires-once-per-episode` over the persisted rows: per key, a new alert id appears only while
/// no other alert of that key is firing, and a resolved id never fires again.
pub fn check_episodes(upserts: &[Upsert]) -> Result<(), Failure> {
    let mut firing: BTreeMap<&str, &str> = BTreeMap::new();
    let mut resolved = std::collections::BTreeSet::new();
    for u in upserts {
        if resolved.contains(u.id.as_str()) {
            return Err(Failure::assert("fires-once-per-episode", format!("{} ({}) changed after it resolved", u.id, u.key)));
        }
        match (u.state.as_str(), firing.get(u.key.as_str())) {
            ("firing", Some(id)) if *id != u.id => {
                return Err(Failure::assert("fires-once-per-episode", format!("{} fired {} while {id} was still firing", u.key, u.id)));
            }
            ("firing", _) => {
                firing.insert(&u.key, &u.id);
            }
            ("resolved", Some(id)) if *id == u.id => {
                firing.remove(u.key.as_str());
                resolved.insert(u.id.as_str());
            }
            (state, _) => return Err(Failure::assert("fires-once-per-episode", format!("{} {} as {state} out of turn", u.key, u.id))),
        }
    }
    Ok(())
}

/// The model: the levels the service was fed and when, and what it should have active.
#[derive(Clone, Debug, Default, Serialize)]
pub struct AlertsState {
    /// Seconds since the start, and the levels fed then.
    pub window: Vec<(i64, Level, Level)>,
    pub now: i64,
    pub active: Active,
    /// Ticks in a row each active judged alert has gone without its condition.
    pub misses: BTreeMap<String, u32>,
    /// The keys the last tick cleared.
    pub cleared: std::collections::BTreeSet<String>,
}

impl AlertsState {
    fn last(&self, ok: impl Fn(&(i64, Level, Level)) -> bool) -> bool {
        self.window.len() >= SUSTAIN && self.window[self.window.len() - SUSTAIN..].iter().all(ok)
    }

    /// The conditions the thresholds call for on the current window.
    fn conditions(&self) -> Active {
        let mut out = Active::new();
        if self.last(|s| s.1 == Level::Critical) {
            out.insert("load.high".into(), "critical".into());
        } else if self.last(|s| s.1 >= Level::Warn) {
            out.insert("load.high".into(), "warn".into());
        }
        match self.window.last() {
            Some((_, _, Level::Critical)) => {
                out.insert("memory.pressure".into(), "critical".into());
            }
            // Only `warn` counts toward the warn sustain; a `critical` sample breaks the run.
            _ if self.last(|s| s.2 == Level::Warn) => {
                out.insert("memory.pressure".into(), "warn".into());
            }
            _ => {}
        }
        out
    }

    pub fn tick(&mut self, load: Level, memory: Level) {
        self.window.push((self.now, load, memory));
        let cutoff = self.now - WINDOW_SECS;
        self.window.retain(|s| s.0 >= cutoff);
        let conditions = self.conditions();
        self.cleared.clear();
        for key in ["load.high", "memory.pressure"] {
            if let Some(severity) = conditions.get(key) {
                self.active.insert(key.into(), severity.clone());
                self.misses.remove(key);
            } else if self.active.contains_key(key) {
                let misses = self.misses.entry(key.into()).or_insert(0);
                *misses += 1;
                if *misses >= CLEAR_AFTER {
                    self.active.remove(key);
                    self.misses.remove(key);
                    self.cleared.insert(key.into());
                }
            }
        }
        self.now += i64::try_from(TICK_SECS).unwrap_or(0);
    }

    pub fn advance(&mut self, secs: u64) {
        self.now += i64::try_from(secs).unwrap_or(0);
    }
}

/// `debounce` and `clears-after-recovery`: the service's active alerts against the model's. A
/// difference on a key the model just cleared, or holds through its clear-after ticks, is the
/// hysteresis; any other is the sustain count.
pub fn check_active(model: &AlertsState, got: &Active) -> Result<(), Failure> {
    let keys = got.keys().chain(model.active.keys());
    for key in keys {
        if got.get(key) != model.active.get(key) {
            let name = if model.misses.contains_key(key) || model.cleared.contains(key) { "clears-after-recovery" } else { "debounce" };
            return Err(Failure::mismatch(name, &model.active, got));
        }
    }
    Ok(())
}

pub struct AlertsHost;

impl Host for AlertsHost {
    type App = AlertsApp;
    type Action = Action;
    type Reply = Reply;
    type Snap = Value;

    fn open(&self, ctx: &HostCtx) -> Result<AlertsApp, Failure> {
        Ok(AlertsApp::open(ctx.bug.as_deref() == Some(BUG)))
    }

    fn act(&self, app: &mut AlertsApp, action: Action, _ctx: &HostCtx) -> Result<Reply, Failure> {
        app.apply(action)
    }

    fn observe(&self, app: &AlertsApp, _ctx: &HostCtx) -> Option<Value> {
        serde_json::to_value(app.active()).ok()
    }
}

pub struct AlertsTest;

fn levels() -> [Level; 3] {
    [Level::Normal, Level::Warn, Level::Critical]
}

impl Test for AlertsTest {
    type State = AlertsState;
    type Action = Action;

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "hostwatch-alerts".to_owned(),
            description: Some("host-watch alerts: load and memory samples on a fake clock fire, update and resolve alerts".to_owned()),
            max_steps: Some(12),
            bug: Some(BUG.to_owned()),
            services: None,
            hosts: vec![HOST.to_owned()],
            concurrency: None,
            allow_pending: None,
            processes: None,
        }
    }

    fn hosts(&self) -> Hosts {
        Hosts::new().host(HOST, AlertsHost)
    }

    fn state(&self) -> AlertsState {
        AlertsState::default()
    }

    fn choices(&self, _w: &World<'_, AlertsState>) -> Vec<Choice<Action>> {
        let mut out = Vec::new();
        for load in levels() {
            for memory in levels() {
                // Staying put is what sustains or clears an alert, so it is drawn most.
                let weight = if load == memory { 3 } else { 1 };
                out.push(Choice::exact(Action::Sample { load, memory }).weight(weight));
            }
        }
        out.push(Choice::exact(Action::Advance { secs: TICK_SECS }));
        out.push(Choice::exact(Action::Advance { secs: GAP_SECS }));
        out
    }

    fn act(&self, w: &mut World<'_, AlertsState>, action: Action) -> Result<(), Failure> {
        match action {
            Action::Sample { load, memory } => w.state.tick(load, memory),
            Action::Advance { secs } => w.state.advance(secs),
        }
        w.send(HOST, action);
        Ok(())
    }

    fn reply(&self, w: &mut World<'_, AlertsState>, _sent: &Sent, reply: Value) -> Result<(), Failure> {
        let reply: Reply = serde_json::from_value(reply).map_err(|e| Failure::assert("reply", format!("not a tick reply: {e}")))?;
        check_active(w.state, &reply.active)
    }

    fn check(&self, w: &World<'_, AlertsState>) -> Result<(), Failure> {
        let app = w.app::<AlertsApp>(HOST);
        check_episodes(&app.upserts())?;
        check_active(w.state, &app.active())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drive(bug: bool, actions: &[Action]) -> Result<(), Failure> {
        let app = AlertsApp::open(bug);
        let mut model = AlertsState::default();
        for a in actions {
            match *a {
                Action::Sample { load, memory } => model.tick(load, memory),
                Action::Advance { secs } => model.advance(secs),
            }
            let reply = app.apply(*a)?;
            check_active(&model, &reply.active)?;
            check_episodes(&app.upserts())?;
        }
        Ok(())
    }

    const fn sample(load: Level, memory: Level) -> Action {
        Action::Sample { load, memory }
    }

    const N: Level = Level::Normal;
    const W: Level = Level::Warn;
    const C: Level = Level::Critical;

    #[test]
    fn alerts_fire_after_two_samples_and_clear_after_two_quiet_ticks() {
        drive(
            false,
            &[
                sample(W, W),
                sample(W, W),
                sample(C, C),
                sample(C, W),
                sample(N, N),
                sample(N, N),
                sample(W, N),
                Action::Advance { secs: GAP_SECS },
                sample(W, W),
                sample(W, W),
                sample(N, N),
            ],
        )
        .expect("the service agrees with the model");
    }

    #[test]
    fn the_planted_bug_fires_on_one_sample() {
        let err = drive(true, &[sample(W, N)]).expect_err("a single high sample fires without the sustain");
        assert_eq!(err.name.as_deref(), Some("debounce"));
    }

    #[test]
    fn a_second_firing_while_one_is_active_is_caught() {
        let up = |id: &str, state: &str| Upsert { id: id.into(), key: "load.high".into(), state: state.into() };
        check_episodes(&[up("a", "firing"), up("a", "firing"), up("a", "resolved"), up("b", "firing")]).expect("one episode, then another");
        let err = check_episodes(&[up("a", "firing"), up("b", "firing")]).expect_err("two alerts for one key");
        assert_eq!(err.name.as_deref(), Some("fires-once-per-episode"));
    }
}
