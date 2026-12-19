//! The daemon's host monitoring (Go's `internal/hostwatch`): a sampler of load, memory, limits,
//! disk, thermal state and process kinds; the alert engine and its thresholds; the process-spawn
//! probe and its origin records; the sustained-CPU detector; the optional JVM history sampler;
//! and the `watch.*`, `alerts.*`, `process.history` and `process.origins` methods.

mod classify;
mod config;
mod engine;
mod evaluate;
mod jvmsampler;
mod jvmsource;
mod model;
mod notify;
mod platform;
mod proctable;
mod rpc;
mod sample;
mod service;
mod spawn;
mod spawn_service;
mod store;
mod subqueue;
mod sustained;
mod sustained_probe;
pub(crate) mod ticker;
mod yaml;

pub use classify::classify;
pub use config::{Config, JvmHistoryConfig, SustainedConfig, load_config};
pub use engine::{Engine, spawn_key};
pub use evaluate::evaluate;
pub use jvmsampler::{JvmSource, SourceError};
pub use jvmsource::{new_jvm_source, nmt_enabled_in_args};
pub use model::{Alert, Condition, Event, KindStat, LimitUsage, ProcStat, Sample, SpawnCommand, SpawnParent, SpawnState, usage};
pub use notify::{DesktopNotifier, NoopNotifier, Notifier, RateLimitedNotifier, apple_escape};
pub use platform::{FixedSys, HostSys, RealSys, SysProc};
pub use rpc::{METHOD_PROCESS_ORIGINS, register_methods};
pub use sample::{Collector, Overrides, Sampler, SpawnSource};
pub use service::{Host, Service, ServiceOptions};
pub use spawn::{DarwinBackend, LinuxBackend, SpawnBackend, SpawnProcess, join_proc_args2, new_spawn_backend};
pub use store::{JvmHistoryStore, SampleStore, StoreError, StoreResult};
pub use sustained::{
    ChainLink, ProcObs, SustainedFinding, SustainedTracker, allowed, offender_hint, parent_chain, path_match, suggest_next_command,
    sustained_detail,
};
pub use sustained::{diff as elapsed_nanos, rfc3339 as rfc3339_utc};

#[cfg(test)]
mod tests;
