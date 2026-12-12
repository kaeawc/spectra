//! Model 3: the host-watch alert state. Each step feeds one host sample (load and memory
//! pressure) through `hostwatch::evaluate` and the slow scope of `hostwatch::Engine`, or
//! acknowledges an active alert, on a fake clock that moves one minute per sample.
//!
//! The oracle keeps only what the engine can't report about itself: the sample history and, per
//! modelled key (`load.high`, `memory.pressure`), whether it is active, at which severity, and how
//! many evaluations in a row it has been missing. Invariants: an alert fires once per episode,
//! only after its debounce (`sustain` samples in a row), and resolves after two evaluations
//! without its condition; an acknowledgement never resolves or refires an alert.
//!
//! Planted bug `no-debounce`: the host runs with `sustain` 1, the regression where a config default
//! loses its debounce.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use spectra_base::clock::{Clock, FakeClock};
use spectra_base::gojson::GoTime;
use spectra_base::hostos::Kind;
use spectra_base::idgen::Sequence;
use spectra_daemon::hostwatch::{Config, Engine, Sample, evaluate};
use tear_host::{Choice, Failure, Host, HostCtx, Hosts, Sent, Test, TestInfo, World, expect_eq};

const HOST: &str = "hostwatch";
const NCPU: i64 = 4;
/// The slow scope's clear-after count (`Engine::evaluate_slow`).
const CLEAR_AFTER: u32 = 2;
/// The default `load.sustain` and `memory.warn_sustain`.
const SUSTAIN: usize = 2;
const LOAD_KEY: &str = "load.high";
const MEMORY_KEY: &str = "memory.pressure";
const MODELLED: [&str; 2] = [LOAD_KEY, MEMORY_KEY];
const BUG: &str = "no-debounce";

/// A reading's band: under the warn threshold, between warn and critical, or over critical.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Level {
    Normal,
    Warn,
    Critical,
}

const LEVELS: [Level; 3] = [Level::Normal, Level::Warn, Level::Critical];

impl Level {
    /// A 1-minute load in this band: the defaults warn above 1.5 and go critical above 3 per CPU.
    fn load(self) -> f64 {
        let per_cpu = match self {
            Level::Normal => 0.5,
            Level::Warn => 2.0,
            Level::Critical => 4.0,
        };
        per_cpu * NCPU as f64
    }

    fn pressure(self) -> &'static str {
        match self {
            Level::Normal => "normal",
            Level::Warn => "warn",
            Level::Critical => "critical",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Action {
    /// One sample at the next minute.
    Sample { load: Level, memory: Level },
    /// Acknowledge the active alert with this key.
    Ack { key: String },
}

/// One engine event, as the oracle compares it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Ev {
    pub kind: String,
    pub key: String,
    pub severity: String,
}

pub struct App {
    cfg: Config,
    clock: Arc<FakeClock>,
    window: Vec<Sample>,
    engine: Engine,
}

/// How many samples the host keeps, as the service's ring does for its window.
const WINDOW: usize = 30;

impl App {
    fn sample(&mut self, load: Level, memory: Level) -> Vec<Ev> {
        self.clock.advance(Duration::from_secs(60));
        let at = GoTime::utc(self.clock.now());
        let l = load.load();
        self.window.push(Sample {
            at,
            ncpu: NCPU,
            load1: l,
            load5: l,
            load15: l,
            memory_pressure: memory.pressure().to_string(),
            data_free_gb: 500.0,
            ..Sample::default()
        });
        if self.window.len() > WINDOW {
            self.window.remove(0);
        }
        let conditions = evaluate(&self.cfg, &self.window, Kind::Linux);
        let events = self.engine.evaluate_slow(&at, &conditions);
        events.into_iter().map(|e| Ev { kind: e.kind, key: e.alert.key, severity: e.alert.severity }).collect()
    }

    fn ack(&mut self, key: &str) -> Vec<Ev> {
        let at = GoTime::utc(self.clock.now());
        let Some(id) = self.engine.active().into_iter().find(|a| a.key == key).map(|a| a.id) else { return Vec::new() };
        match self.engine.ack(&id, &at) {
            Some(a) => vec![Ev { kind: "acked".into(), key: a.key, severity: a.severity }],
            None => Vec::new(),
        }
    }
}

pub struct HostwatchHost;

impl Host for HostwatchHost {
    type App = App;
    type Action = Action;
    type Reply = Vec<Ev>;
    type Snap = Value;

    fn open(&self, ctx: &HostCtx) -> Result<App, Failure> {
        let mut cfg = Config::default();
        if ctx.bug.as_deref() == Some(BUG) {
            cfg.load.sustain = 1;
            cfg.memory.warn_sustain = 1;
        }
        let start = jiff::Timestamp::from_second(1_767_225_600).map_err(|e| Failure::assert("open", e.to_string()))?;
        Ok(App {
            cfg,
            clock: Arc::new(FakeClock::new(start)),
            window: Vec::new(),
            engine: Engine::new(Some(Arc::new(Sequence::new("alert")))),
        })
    }

    fn act(&self, app: &mut App, action: Action, _ctx: &HostCtx) -> Result<Vec<Ev>, Failure> {
        Ok(match action {
            Action::Sample { load, memory } => app.sample(load, memory),
            Action::Ack { key } => app.ack(&key),
        })
    }

    fn observe(&self, app: &App, _ctx: &HostCtx) -> Option<Value> {
        let active: Vec<Value> =
            app.engine.active().iter().map(|a| json!({ "key": a.key, "severity": a.severity, "acked": a.acked_at.is_some() })).collect();
        Some(json!({ "samples": app.window.len(), "active": active }))
    }
}

/// What the oracle knows about one modelled key.
#[derive(Clone, Debug, Default, Serialize)]
pub struct KeyState {
    /// The severity while active.
    pub severity: Option<String>,
    /// Evaluations in a row without the condition, while active.
    pub missing: u32,
    pub acked: bool,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct State {
    pub loads: Vec<Level>,
    pub memory: Vec<Level>,
    pub keys: BTreeMap<String, KeyState>,
    /// The modelled events the last sample must produce.
    pub expected: Vec<Ev>,
}

/// Whether the newest `n` levels are all at least `min`.
fn sustained(levels: &[Level], min: Level) -> bool {
    levels.len() >= SUSTAIN && levels[levels.len() - SUSTAIN..].iter().all(|l| at_least(*l, min))
}

fn at_least(l: Level, min: Level) -> bool {
    let rank = |l: Level| LEVELS.iter().position(|x| *x == l).unwrap_or(0);
    rank(l) >= rank(min)
}

impl State {
    /// The severity each modelled key's condition has after the newest sample, as the defaults
    /// define it: load needs `sustain` samples over the band; critical memory pressure counts at
    /// once, warn needs `warn_sustain` samples of exactly `warn`.
    fn conditions(&self) -> BTreeMap<&'static str, &'static str> {
        let mut out = BTreeMap::new();
        if sustained(&self.loads, Level::Critical) {
            out.insert(LOAD_KEY, "critical");
        } else if sustained(&self.loads, Level::Warn) {
            out.insert(LOAD_KEY, "warn");
        }
        let n = self.memory.len();
        if self.memory.last() == Some(&Level::Critical) {
            out.insert(MEMORY_KEY, "critical");
        } else if n >= SUSTAIN && self.memory[n - SUSTAIN..].iter().all(|l| *l == Level::Warn) {
            out.insert(MEMORY_KEY, "warn");
        }
        out
    }

    /// Applies one evaluation to the modelled keys and returns the events it must emit.
    fn evaluate(&mut self) -> Vec<Ev> {
        let conditions = self.conditions();
        let mut events = Vec::new();
        for key in MODELLED {
            let ks = self.keys.entry(key.to_string()).or_default();
            let ev = |kind: &str, severity: &str| Ev { kind: kind.into(), key: key.into(), severity: severity.into() };
            match (conditions.get(key), ks.severity.clone()) {
                (Some(sev), None) => {
                    *ks = KeyState { severity: Some((*sev).to_string()), missing: 0, acked: false };
                    events.push(ev("fired", sev));
                }
                (Some(sev), Some(prior)) => {
                    ks.missing = 0;
                    if prior != *sev {
                        ks.severity = Some((*sev).to_string());
                        events.push(ev("updated", sev));
                    }
                }
                (None, Some(prior)) => {
                    ks.missing += 1;
                    if ks.missing >= CLEAR_AFTER {
                        *ks = KeyState::default();
                        events.push(ev("resolved", &prior));
                    }
                }
                (None, None) => {}
            }
        }
        events
    }
}

pub struct HostwatchTest;

impl Test for HostwatchTest {
    type State = State;
    type Action = Action;

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "hostwatch-alerts".to_owned(),
            description: Some("host-watch alerts fire once per episode, after their debounce, and clear after recovery".to_owned()),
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
        Hosts::new().host(HOST, HostwatchHost)
    }

    fn state(&self) -> State {
        State::default()
    }

    fn choices(&self, w: &World<'_, State>) -> Vec<Choice<Action>> {
        let mut out = Vec::new();
        for load in LEVELS {
            for memory in LEVELS {
                // Mostly calm samples, so episodes start, persist and recover.
                let weight = match (load, memory) {
                    (Level::Normal, Level::Normal) => 6,
                    (Level::Normal, _) | (_, Level::Normal) => 3,
                    _ => 1,
                };
                out.push(Choice::exact(Action::Sample { load, memory }).weight(weight));
            }
        }
        for (key, ks) in &w.state.keys {
            if ks.severity.is_some() && !ks.acked {
                out.push(Choice::exact(Action::Ack { key: key.clone() }));
            }
        }
        out
    }

    fn act(&self, w: &mut World<'_, State>, action: Action) -> Result<(), Failure> {
        match &action {
            Action::Sample { load, memory } => {
                w.state.loads.push(*load);
                w.state.memory.push(*memory);
                w.state.expected = w.state.evaluate();
            }
            Action::Ack { key } => {
                let ks = w.state.keys.entry(key.clone()).or_default();
                let severity = ks.severity.clone().unwrap_or_default();
                ks.acked = true;
                w.state.expected = vec![Ev { kind: "acked".into(), key: key.clone(), severity }];
            }
        }
        w.send(HOST, action);
        Ok(())
    }

    fn reply(&self, w: &mut World<'_, State>, _sent: &Sent, reply: Value) -> Result<(), Failure> {
        let events: Vec<Ev> =
            serde_json::from_value(reply).map_err(|e| Failure::assert("reply", format!("the reply isn't a list of events: {e}")))?;
        let mut modelled: Vec<Ev> = events.into_iter().filter(|e| MODELLED.contains(&e.key.as_str())).collect();
        modelled.sort();
        let mut expected = std::mem::take(&mut w.state.expected);
        expected.sort();
        expect_eq!("events", modelled, expected);
        Ok(())
    }

    fn check(&self, w: &World<'_, State>) -> Result<(), Failure> {
        let app = w.app::<App>(HOST);
        let active: BTreeMap<String, (String, bool)> = app
            .engine
            .active()
            .into_iter()
            .filter(|a| MODELLED.contains(&a.key.as_str()))
            .map(|a| (a.key, (a.severity, a.acked_at.is_some())))
            .collect();
        let expected: BTreeMap<String, (String, bool)> =
            w.state.keys.iter().filter_map(|(k, ks)| ks.severity.clone().map(|s| (k.clone(), (s, ks.acked)))).collect();
        expect_eq!("active-alerts", active, expected);
        Ok(())
    }
}
