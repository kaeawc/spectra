//! The `services, logs, updates, timemachine, network` tool handlers (Go's `toolServices`,
//! `toolLogs`, `toolUpdates`, `toolTimeMachine` in `host_tools.go` and `toolNetwork` in
//! `tools.go`).
//!
//! `updates` and `timemachine` are macOS only: off macOS they answer the structured unsupported
//! result, as Go's `darwinOnlyTool` and `toolErrorFrom` do, and `tools/list` leaves them out
//! there (`surface::DARWIN_ONLY_TOOLS`). `logs` reads the systemd journal and
//! `services` systemd's units on Linux. `storage`,
//! `core`, `cache` and `toolchain` are not in this module yet.

use crate::registry::Registry;
use crate::tools::Deps;

mod launchd;
mod logs;
mod network;

#[cfg(test)]
mod tests;

/// Registers this module's tools.
pub fn register(reg: &mut Registry, deps: &Deps) {
    launchd::register(reg, deps);
    logs::register(reg, deps);
    network::register(reg, deps);
}
