//! Runtime-neutral process telemetry embedded in Spectra snapshots (Go's `internal/telemetry`
//! types). The JVM fills it in ([`crate::jvm::telemetry`]); the snapshot store and the daemon's
//! live collector that keep it land with waves 7 and 8.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use spectra_base::gojson::{self, GoTime};

/// The application architecture that produced telemetry (Go's `RuntimeJVM`).
pub const RUNTIME_JVM: &str = "jvm";

/// One runtime process observed during a snapshot (Go's `Process`). Go's `omitempty` never drops
/// a `time.Time`, so `collected` always prints.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Process {
    pub runtime: String,
    pub pid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub identity: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub config: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heap: Option<Heap>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gc: Option<Gc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threads: Option<Threads>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub profiles: Vec<Profile>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub sections: Vec<Section>,
    pub collected: GoTime,
}

/// Memory counters meaningful across managed runtimes (Go's `Heap`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Heap {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub used_bytes: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub committed_bytes: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub max_bytes: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub native_bytes: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub source: String,
}

/// Garbage-collector counters and pools (Go's `GC`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Gc {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub collections: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub collection_time_ms: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub pools: Vec<GcPool>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub source: String,
}

/// One memory pool (Go's `GCPool`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GcPool {
    pub name: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub capacity_bytes: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub used_bytes: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub collections: i64,
    #[serde(rename = "collection_time_ms", skip_serializing_if = "gojson::is_empty")]
    pub collection_time: i64,
}

/// Thread counts (Go's `Threads`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Threads {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub live: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub peak: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub daemon: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub states: BTreeMap<String, i64>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub source: String,
}

/// A profiling artifact's reference (Go's `Profile`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Profile {
    pub kind: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub event: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub artifact_id: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub path: String,
}

/// Runtime-specific diagnostic output (Go's `Section`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Section {
    pub name: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub command: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub output: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub error: String,
}

/// What a live telemetry point describes (Go's `Subject`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Subject {
    pub kind: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub runtime: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub pid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub bundle_id: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub path: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub name: String,
}
