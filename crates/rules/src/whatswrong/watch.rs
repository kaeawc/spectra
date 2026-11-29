//! The client side of the daemon's host-watch types (Go's `hostwatch.Alert`, `SpawnState` and
//! the `Sample` fields the whatswrong trend reads), as `watch.current` and `watch.samples`
//! return them.

use serde::{Deserialize, Serialize};
use spectra_base::gojson::GoTime;

/// One alert (Go's `hostwatch.Alert`).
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<GoTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acked_at: Option<GoTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spawn: Option<SpawnState>,
}

/// The process-spawn picture an alert carries (Go's `hostwatch.SpawnState`).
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
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub top_parents: Vec<SpawnParent>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub top_commands: Vec<SpawnCommand>,
}

/// Go's `hostwatch.SpawnParent`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SpawnParent {
    pub pid: i64,
    pub comm: String,
    pub child_count: i64,
    pub argv: String,
}

/// Go's `hostwatch.SpawnCommand`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SpawnCommand {
    pub comm: String,
    pub count: i64,
}

/// The fields of a host-watch sample the trend summary reads (Go's `hostwatch.Sample`).
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct Sample {
    pub at: GoTime,
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
    pub memory_pressure: String,
}
