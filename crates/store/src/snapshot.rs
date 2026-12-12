//! The structured capture of one host at one point in time (Go's `internal/snapshot`). See
//! `docs/design/system-inventory.md` for the data model.
//!
//! [`Snapshot`] and the types it holds serialize field for field like Go's, so a snapshot this
//! build stores (the `snapshot_json` column) is the JSON the Go build stores, and the reverse.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use spectra_base::gojson::{self, GoDuration, GoTime};

pub mod build;
pub mod cached;
#[cfg(test)]
mod decode_tests;
pub mod detect_cache;
pub mod footprint_cache;
pub mod gotypes;
pub mod history;
pub mod host;
pub mod jvmdata;
#[cfg(test)]
pub(crate) mod testfs;
#[cfg(test)]
mod tests;

pub use build::{BuildOptions, Collectors, build};
pub use footprint_cache::{FootprintCache, FootprintPolicy};

pub use history::{
    FdHistory, FdSample, JvmHistory, JvmSample, fd_sample_from, jvm_sample_from, nmt_sample_from, process_start, process_starts_by_pid,
};

/// Go's `Kind`: a live snapshot or an immutable baseline.
pub const KIND_LIVE: &str = "live";
/// See [`KIND_LIVE`].
pub const KIND_BASELINE: &str = "baseline";

/// One host at one point in time (Go's `Snapshot`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Snapshot {
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub id: String,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub taken_at: GoTime,
    /// [`KIND_LIVE`] or [`KIND_BASELINE`].
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub kind: String,
    #[serde(skip_serializing_if = "gojson::is_empty", deserialize_with = "gojson::null_as_zero")]
    pub tag: String,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub host: HostInfo,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub host_facts: HostFacts,
    /// `None` is Go's nil slice (`null`): no apps were scanned.
    pub apps: Option<Vec<spectra_macos::detect::Result>>,
    #[serde(skip_serializing_if = "gojson::is_empty", deserialize_with = "gojson::null_as_zero")]
    pub processes: Vec<spectra_host::process::Info>,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub toolchains: spectra_host::toolchain::Toolchains,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub power: spectra_host::sysinfo::power::PowerState,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub system_limits: spectra_host::syslimits::SystemLimits,
    #[serde(skip_serializing_if = "gojson::is_empty", deserialize_with = "gojson::null_as_zero")]
    pub sysctls: BTreeMap<String, String>,
    /// Go's `omitempty` never drops a struct.
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub fd_limit: spectra_host::sysinfo::fdlimit::FdLimit,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub network: spectra_host::netstate::State,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub storage: spectra_host::storagestate::State,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub services: spectra_macos::services::LaunchInventory,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub updates: spectra_macos::updates::LogResult,
    #[serde(skip_serializing_if = "gojson::is_empty", deserialize_with = "gojson::null_as_zero")]
    pub jvms: Vec<spectra_jvm::jvm::Info>,
    #[serde(skip_serializing_if = "gojson::is_empty", deserialize_with = "gojson::null_as_zero")]
    pub runtime_telemetry: Vec<spectra_jvm::telemetry::Process>,
    /// `OutOfMemoryError`s in running JVMs' discovered log files (deep mode only).
    #[serde(skip_serializing_if = "gojson::is_empty", deserialize_with = "gojson::null_as_zero")]
    pub oom_reports: Vec<OomReport>,
    /// Per-pid GC-pause summaries from GC logs among running JVMs' log files (deep mode only).
    #[serde(skip_serializing_if = "gojson::is_empty", deserialize_with = "gojson::null_as_zero")]
    pub gc_log_reports: Vec<GcLogReport>,
    /// `.hprof` files attributed to running JVMs.
    #[serde(skip_serializing_if = "gojson::is_empty", deserialize_with = "gojson::null_as_zero")]
    pub heap_dumps: Vec<HeapDump>,
    /// Thread-dump deadlock checks for the JVMs a caller named.
    #[serde(skip_serializing_if = "gojson::is_empty", deserialize_with = "gojson::null_as_zero")]
    pub jvm_deadlocks: Vec<JvmDeadlockReport>,
    /// Recent per-pid JVM samples (oldest first), filled by callers with a store.
    #[serde(skip_serializing_if = "gojson::is_empty", deserialize_with = "gojson::null_as_zero")]
    pub jvm_history: JvmHistory,
    /// Recent per-pid open-fd samples (oldest first), filled by callers with a store.
    #[serde(skip_serializing_if = "gojson::is_empty", deserialize_with = "gojson::null_as_zero")]
    pub fd_history: FdHistory,
    /// Collectors that could not run, so a partial snapshot is not mistaken for a clean machine.
    #[serde(skip_serializing_if = "gojson::is_empty", deserialize_with = "gojson::null_as_zero")]
    pub warnings: Vec<String>,
}

impl Default for Snapshot {
    /// Go's zero `Snapshot`.
    fn default() -> Self {
        Snapshot {
            id: String::new(),
            taken_at: GoTime::zero(),
            kind: String::new(),
            tag: String::new(),
            host: HostInfo::default(),
            host_facts: HostFacts::default(),
            apps: None,
            processes: Vec::new(),
            toolchains: Default::default(),
            power: Default::default(),
            system_limits: zero_system_limits(),
            sysctls: BTreeMap::new(),
            fd_limit: Default::default(),
            network: Default::default(),
            storage: Default::default(),
            services: Default::default(),
            updates: Default::default(),
            jvms: Vec::new(),
            runtime_telemetry: Vec::new(),
            oom_reports: Vec::new(),
            gc_log_reports: Vec::new(),
            heap_dumps: Vec::new(),
            jvm_deadlocks: Vec::new(),
            jvm_history: Vec::new(),
            fd_history: Vec::new(),
            warnings: Vec::new(),
        }
    }
}

/// Go's zero `syslimits.SystemLimits`.
pub fn zero_system_limits() -> spectra_host::syslimits::SystemLimits {
    spectra_host::syslimits::SystemLimits {
        pty: Default::default(),
        files: Default::default(),
        files_per_proc: 0,
        procs: Default::default(),
        procs_per_uid: Default::default(),
        collected_at: GoTime::zero(),
        partial_failures: Vec::new(),
    }
}

/// One host's identifying and capacity facts at snapshot time (Go's `HostInfo`). Every field is
/// best-effort.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct HostInfo {
    pub hostname: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub machine_uuid: String,
    pub os_name: String,
    pub os_version: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub os_build: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub cpu_brand: String,
    pub cpu_cores: i64,
    pub ram_bytes: u64,
    pub architecture: String,
    pub uptime_seconds: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub spectra_version: String,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub memory: spectra_host::memstate::MemoryState,
    /// `None` is Go's zero `TimeMachineState` (not collected: off macOS, or the collector
    /// failed), whose nil slices print `null`.
    #[serde(serialize_with = "serialize_time_machine", deserialize_with = "deserialize_time_machine")]
    pub time_machine: Option<spectra_macos::timemachine::TimeMachineState>,
    /// Go's `json:"-"`: the snapshot carries these as `host_facts`.
    #[serde(skip)]
    pub facts: HostFacts,
}

/// Go's zero `timemachine.TimeMachineState`, as `encoding/json` prints it.
#[derive(Serialize)]
struct ZeroTimeMachine {
    status: spectra_macos::timemachine::TmStatus,
    destinations: Option<Vec<()>>,
    local_snapshots: Option<Vec<()>>,
    auto_backup_enabled: bool,
    scheduler_loaded: bool,
    collected_at: GoTime,
}

fn serialize_time_machine<S: serde::Serializer>(
    tm: &Option<spectra_macos::timemachine::TimeMachineState>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match tm {
        Some(tm) => tm.serialize(serializer),
        None => ZeroTimeMachine {
            status: Default::default(),
            destinations: None,
            local_snapshots: None,
            auto_backup_enabled: false,
            scheduler_loaded: false,
            collected_at: GoTime::zero(),
        }
        .serialize(serializer),
    }
}

/// What Go's zero [`spectra_macos::timemachine::TimeMachineState`] reads back as: `None`, the
/// inverse of [`serialize_time_machine`]. A state with a nil list but any other field set is
/// kept as `Some` with empty lists.
fn deserialize_time_machine<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<spectra_macos::timemachine::TimeMachineState>, D::Error> {
    use spectra_macos::timemachine::{TimeMachineState, TmDestination, TmLocalSnapshot, TmStatus};
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Raw {
        status: TmStatus,
        destinations: Option<Vec<TmDestination>>,
        local_snapshots: Option<Vec<TmLocalSnapshot>>,
        auto_backup_enabled: bool,
        scheduler_loaded: bool,
        collected_at: GoTime,
    }
    let Some(raw) = Option::<Raw>::deserialize(deserializer)? else {
        return Ok(None);
    };
    let zero = raw.destinations.is_none()
        && raw.local_snapshots.is_none()
        && raw.status == TmStatus::default()
        && !raw.auto_backup_enabled
        && !raw.scheduler_loaded
        && raw.collected_at == GoTime::zero();
    if zero {
        return Ok(None);
    }
    Ok(Some(TimeMachineState {
        status: raw.status,
        destinations: raw.destinations.unwrap_or_default(),
        local_snapshots: raw.local_snapshots.unwrap_or_default(),
        auto_backup_enabled: raw.auto_backup_enabled,
        scheduler_loaded: raw.scheduler_loaded,
        collected_at: raw.collected_at,
    }))
}

/// The durable host baseline for each snapshot (Go's `HostFacts`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct HostFacts {
    pub hostname: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub kernel_version: String,
    pub architecture: String,
    pub os_product_name: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub os_product_version: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub os_build_version: String,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub hardware: Hardware,
    /// Go's `omitempty` never drops a `time.Time`.
    pub boot_time: GoTime,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub boot_uuid: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub uptime: GoDuration,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub load_averages: LoadAverages,
    #[serde(skip_serializing_if = "gojson::is_empty", deserialize_with = "gojson::null_as_zero")]
    pub recent_reboots: Vec<RebootEvent>,
}

/// Go's `Hardware`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Hardware {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub model_name: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub model_identifier: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub chip: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub serial_number: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub hardware_uuid: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub cpu_cores: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub performance_cores: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub efficiency_cores: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub memory_bytes: u64,
}

/// Go's `LoadAverages`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LoadAverages {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub one_minute: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub five_minute: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub fifteen_minute: f64,
    pub at: GoTime,
}

/// Go's `RebootEvent`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RebootEvent {
    pub at: GoTime,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub previous_shutdown_cause: i64,
}

/// The `OutOfMemoryError`s found in one log file of one running JVM (Go's `OOMReport`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OomReport {
    pub pid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub main_class: String,
    pub log_path: String,
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub events: Vec<spectra_jvm::oom::Event>,
}

/// Every GC log of one running JVM, merged into one summary (Go's `GCLogReport`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GcLogReport {
    pub pid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub main_class: String,
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub log_paths: Vec<String>,
    pub summary: spectra_jvm::gclog::Summary,
}

/// An `.hprof` file attributed to a running JVM (Go's `HeapDump`, which embeds `heapdump.Dump`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HeapDump {
    pub pid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub main_class: String,
    #[serde(flatten)]
    pub dump: spectra_jvm::heapdump::Dump,
}

/// The deadlock check for one JVM whose thread dump a caller asked for (Go's
/// `JVMDeadlockReport`). Empty `cycles`: the dump was taken and no deadlock was present.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct JvmDeadlockReport {
    pub pid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub main_class: String,
    pub captured_at: GoTime,
    #[serde(skip_serializing_if = "gojson::is_empty", deserialize_with = "gojson::null_as_zero")]
    pub cycles: Vec<spectra_jvm::threadinspect::DeadlockCycle>,
}
