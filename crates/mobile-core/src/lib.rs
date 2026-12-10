//! The single boundary the Spectra Mobile shells (the Android app and its `VpnService`, the iOS
//! app and its network extension) call. Packets and app metadata go in; classified flows,
//! tracker findings and reports come out.
//!
//! The crate runs no subprocesses and reads no clock itself: every timestamp it records is the
//! shell's, in microseconds. (With `persist`, the store runs on a clock set to each persist's `now_micros`, and its default id
//! generator names its rows.) The filesystem is touched only at [`EngineConfig::store_path`], through the
//! store crate, and only with the `persist` feature.
//!
//! The surface is shaped for UniFFI: one object handle ([`Engine`], `&self` methods), owned
//! records and flat enums ([`types`]), one error enum ([`MobileError`]). The `ffi` feature
//! exports it for the Kotlin and Swift bindings (`make mobile-bindings`). `docs/design/mobile-core-api.md` lists every type and call, the
//! feature matrix and which shell calls what when.
//!
//! # Features
//!
//! - `tier-store` < `tier-direct` < `tier-developer`: distribution tiers named by channel, each
//!   a superset of the one before ([`Tier::compiled`]). `tier-developer` adds the packet capture
//!   ([`Engine::export_pcap`]), which holds payload; a store build compiles it out.
//! - `intel`: tracker attribution from the embedded Exodus list and the findings built on it.
//! - `persist`: [`Engine::persist`] to the SQLite store.
//! - `full` = `intel` + `persist`. The default is `tier-store` + `full`. Without `full` the crate
//!   is the flow-only surface for the iOS network extension's memory limit: flows, names,
//!   attribution and stats, no tracker dataset and no store.
//! - `ffi`: the UniFFI scaffolding and derives. Off by default; the bindings build turns it on.

mod agg;
#[cfg(feature = "tier-developer")]
mod capture;
mod engine;
#[cfg(feature = "persist")]
pub mod persist;
mod sync;
#[cfg(feature = "intel")]
mod trackers;
pub mod types;

pub use engine::Engine;
pub use types::{
    AppMetadata, AppSummary, Capabilities, CategoryCount, DeclaredHost, EngineConfig, Finding, FlowKeyRecord, FlowRecord, IntelInfo,
    LOCATION_PERMISSIONS, MAX_FINDING_HOSTS, MobileError, NameSource, Report, Severity, Stats, StoredIssue, TRACKER_CONTACT_RULE,
    TRACKER_WITHOUT_PERMISSION_RULE, Tier, TrackerRef,
};

#[cfg(test)]
mod tests;

// The FFI functions the generated Kotlin and Swift call.
#[cfg(feature = "ffi")]
uniffi::setup_scaffolding!();
