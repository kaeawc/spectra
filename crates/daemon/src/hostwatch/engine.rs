//! The alert state machine (Go's `engine.go`): conditions in, `fired`/`updated`/`resolved` events
//! out, with the hysteresis (clear-after counts) per scope.

use std::collections::BTreeMap;
use std::sync::Arc;

use spectra_base::gojson::GoTime;
use spectra_base::idgen::{IdGen, OsRandom, UuidGen};

use super::model::{Alert, Condition, Event};
use super::sustained::SUSTAINED_KEY_PREFIX;

/// The conditions an evaluation covers: the slow host checks, the spawn probe's, or the sustained
/// CPU detector's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scope {
    Slow,
    Spawn,
    Sustained,
}

/// Whether `key` belongs to the spawn probe.
pub fn spawn_key(key: &str) -> bool {
    key == "spawn.rate" || key == "procs.uid" || key == "procs.total"
}

fn within_scope(scope: Scope, key: &str) -> bool {
    let sustained = key.starts_with(SUSTAINED_KEY_PREFIX);
    match scope {
        Scope::Spawn => spawn_key(key),
        Scope::Sustained => sustained,
        Scope::Slow => !spawn_key(key) && !sustained,
    }
}

/// Tracks the active alerts (Go's `Engine`).
pub struct Engine {
    pub(super) active: BTreeMap<String, Alert>,
    clears: BTreeMap<String, i64>,
    parents: BTreeMap<String, i64>,
    ids: Arc<dyn IdGen>,
}

impl Engine {
    /// An engine minting ids from `ids` (random ones when `None`).
    pub fn new(ids: Option<Arc<dyn IdGen>>) -> Engine {
        Engine {
            active: BTreeMap::new(),
            clears: BTreeMap::new(),
            parents: BTreeMap::new(),
            ids: ids.unwrap_or_else(|| Arc::new(UuidGen::<OsRandom>::default())),
        }
    }

    /// All three scopes at once, sorted by key (Go's `Evaluate`).
    pub fn evaluate(&mut self, at: &GoTime, conditions: &[Condition]) -> Vec<Event> {
        let mut out = self.evaluate_slow(at, conditions);
        out.extend(self.evaluate_scope(at, conditions, Scope::Spawn, 3, -1));
        out.extend(self.evaluate_sustained(at, conditions));
        out.sort_by(|a, b| a.alert.key.cmp(&b.alert.key));
        out
    }

    /// The slow host checks: an alert clears after two evaluations without its condition.
    pub fn evaluate_slow(&mut self, at: &GoTime, conditions: &[Condition]) -> Vec<Event> {
        self.evaluate_scope(at, conditions, Scope::Slow, 2, 0)
    }

    /// The spawn probe's conditions; `top_pid` is the biggest parent, or `None` when unknown.
    pub fn evaluate_spawn(&mut self, at: &GoTime, conditions: &[Condition], top_pid: Option<i64>) -> Vec<Event> {
        self.evaluate_scope(at, conditions, Scope::Spawn, 3, top_pid.unwrap_or(-1))
    }

    pub fn evaluate_sustained(&mut self, at: &GoTime, conditions: &[Condition]) -> Vec<Event> {
        self.evaluate_scope(at, conditions, Scope::Sustained, 2, -1)
    }

    fn evaluate_scope(&mut self, at: &GoTime, conditions: &[Condition], scope: Scope, clear_after: i64, top_pid: i64) -> Vec<Event> {
        let mut seen = std::collections::BTreeSet::new();
        let mut out = Vec::new();
        for c in conditions {
            if !within_scope(scope, &c.key) {
                continue;
            }
            seen.insert(c.key.as_str());
            if let Some(event) = self.apply_condition(at, c, scope, top_pid) {
                out.push(event);
            }
        }
        out.extend(self.resolve_missing(at, &seen, scope, clear_after));
        out.sort_by(|a, b| a.alert.key.cmp(&b.alert.key));
        out
    }

    fn apply_condition(&mut self, at: &GoTime, c: &Condition, scope: Scope, top_pid: i64) -> Option<Event> {
        self.clears.insert(c.key.clone(), 0);
        let Some(a) = self.active.get_mut(&c.key) else {
            let a = Alert {
                id: self.ids.next(),
                key: c.key.clone(),
                severity: c.severity.clone(),
                title: c.title.clone(),
                detail: c.detail.clone(),
                state: "firing".to_string(),
                fired_at: *at,
                ..Alert::default()
            };
            self.active.insert(c.key.clone(), a.clone());
            if scope == Scope::Spawn && top_pid >= 0 {
                self.parents.insert(c.key.clone(), top_pid);
            }
            return Some(Event::new("fired", a));
        };
        let severity_changed = a.severity != c.severity;
        let prior_pid = self.parents.get(&c.key).copied();
        let parent_changed = scope == Scope::Spawn && top_pid >= 0 && prior_pid.is_some_and(|p| p != top_pid);
        if a.title != c.title || a.detail != c.detail || severity_changed {
            a.severity.clone_from(&c.severity);
            a.title.clone_from(&c.title);
            a.detail.clone_from(&c.detail);
        }
        let updated = a.clone();
        if scope == Scope::Spawn && top_pid >= 0 {
            self.parents.insert(c.key.clone(), top_pid);
        }
        (severity_changed || parent_changed).then(|| Event::new("updated", updated))
    }

    fn resolve_missing(&mut self, at: &GoTime, seen: &std::collections::BTreeSet<&str>, scope: Scope, clear_after: i64) -> Vec<Event> {
        let mut out = Vec::new();
        let keys: Vec<String> = self.active.keys().filter(|k| within_scope(scope, k) && !seen.contains(k.as_str())).cloned().collect();
        for key in keys {
            let clears = self.clears.entry(key.clone()).or_insert(0);
            *clears += 1;
            if *clears < clear_after {
                continue;
            }
            if let Some(mut a) = self.active.remove(&key) {
                a.state = "resolved".to_string();
                a.resolved_at = Some(*at);
                out.push(Event::new("resolved", a));
            }
            self.clears.remove(&key);
            self.parents.remove(&key);
        }
        out
    }

    /// Replaces an active alert's detail without touching its severity or clear counter. Returns
    /// the updated alert, or `None` if the key is not active or the detail is unchanged.
    pub fn set_detail(&mut self, key: &str, detail: &str) -> Option<Alert> {
        let a = self.active.get_mut(key)?;
        if a.detail == detail {
            return None;
        }
        a.detail = detail.to_string();
        Some(a.clone())
    }

    /// The active alerts, sorted by key.
    pub fn active(&self) -> Vec<Alert> {
        self.active.values().cloned().collect()
    }

    /// Loads the firing alerts of an earlier run.
    pub fn restore(&mut self, alerts: &[Alert]) {
        for a in alerts.iter().filter(|a| a.state == "firing") {
            self.active.insert(a.key.clone(), a.clone());
        }
    }

    /// Marks the active alert `id` acknowledged at `at`.
    pub fn ack(&mut self, id: &str, at: &GoTime) -> Option<Alert> {
        let a = self.active.values_mut().find(|a| a.id == id)?;
        a.acked_at = Some(*at);
        Some(a.clone())
    }
}
