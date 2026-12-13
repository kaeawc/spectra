//! The host-watch wire types (Go's `Alert`, `Event`, `Sample` and `SpawnState`): what the daemon
//! stores, fans out to subscribers and answers `watch.*` and `alerts.*` with.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use spectra_base::gojson::{self, GoTime};

/// One firing or resolved alert (Go's `Alert`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Alert {
    pub id: String,
    pub key: String,
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub state: String,
    pub fired_at: GoTime,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub resolved_at: Option<GoTime>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub acked_at: Option<GoTime>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub spawn: Option<SpawnState>,
}

/// One alert transition (Go's `Event`): `fired`, `updated`, `resolved` or `detail`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Event {
    #[serde(rename = "type")]
    pub kind: String,
    pub alert: Alert,
}

impl Event {
    pub fn new(kind: &str, alert: Alert) -> Event {
        Event { kind: kind.to_string(), alert }
    }
}

/// Usage of one resource limit (Go's `LimitUsage`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LimitUsage {
    pub current: i64,
    pub limit: i64,
    pub pct: f64,
}

/// Usage of a limit: `pct` is 0 when there is no limit (Go's `usage`).
pub fn usage(current: i64, limit: i64) -> LimitUsage {
    let pct = if limit > 0 { 100.0 * current as f64 / limit as f64 } else { 0.0 };
    LimitUsage { current, limit, pct }
}

/// The processes of one kind (Go's `KindStat`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct KindStat {
    pub count: i64,
    pub cpu_pct: f64,
    pub rss_mb: f64,
}

/// One busy process (Go's `ProcStat`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProcStat {
    pub pid: i64,
    pub name: String,
    pub cpu_pct: f64,
    pub rss_mb: f64,
}

/// One host reading (Go's `Sample`). The maps and `top_cpu` are `Option` because Go encodes a nil
/// one as `null` and an empty one as `{}` or `[]`, and a stored sample keeps which it was.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Sample {
    pub at: GoTime,
    pub ncpu: i64,
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
    pub memory_pressure: String,
    pub swap_used_mb: f64,
    pub mem_free_pct: f64,
    pub limits: Option<BTreeMap<String, LimitUsage>>,
    pub data_free_gb: f64,
    /// The percent of the data disk available to this user, when its size was read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_free_pct: Option<f64>,
    pub thermal_throttled: bool,
    pub kinds: Option<BTreeMap<String, KindStat>>,
    pub top_cpu: Option<Vec<ProcStat>>,
    pub self_cpu_pct: f64,
    /// The host's busy CPU share since the previous sample, 0 to 100 across every logical core.
    /// Absent where there is no backend (macOS today) and on the first sample.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_cpu_pct: Option<f64>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub spawn: Option<SpawnState>,
}

impl Sample {
    /// What a stored or fresh reading's `kinds` hold for `kind` (Go's zero `KindStat` for a
    /// missing key).
    pub fn kind(&self, kind: &str) -> KindStat {
        self.kinds.as_ref().and_then(|k| k.get(kind)).cloned().unwrap_or_default()
    }
}

/// The biggest parent of the user's processes (Go's `SpawnParent`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SpawnParent {
    pub pid: i64,
    pub comm: String,
    pub child_count: i64,
    pub argv: String,
}

/// A command name and how many of the user's processes run it (Go's `SpawnCommand`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SpawnCommand {
    pub comm: String,
    pub count: i64,
}

/// One process-spawn probe (Go's `SpawnState`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SpawnState {
    pub at: GoTime,
    pub procs_total: i64,
    pub procs_uid: i64,
    pub uid: i64,
    pub uid_limit: i64,
    pub total_limit: i64,
    pub delta: i64,
    pub new_per_sec: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub top_parents: Vec<SpawnParent>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub top_commands: Vec<SpawnCommand>,
}

/// A threshold crossing the engine turns into an alert (Go's `Condition`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Condition {
    pub key: String,
    pub severity: String,
    pub title: String,
    pub detail: String,
}

impl Condition {
    pub fn new(key: impl Into<String>, severity: &str, title: impl Into<String>, detail: impl Into<String>) -> Condition {
        Condition { key: key.into(), severity: severity.to_string(), title: title.into(), detail: detail.into() }
    }
}
