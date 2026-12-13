//! The Spectra privileged helper (`spectra-helper`; Go's `internal/helper` and
//! `cmd/spectra-helper`). It runs as root, listens on a Unix socket only root and the `_spectra`
//! (Linux: `spectra`) group can open, learns each caller's uid from the kernel, and serves a
//! small allowlist of root-only methods over length-framed JSON-RPC 2.0: an 8-byte big-endian
//! length, then the JSON payload.
//!
//! The helper is deliberately small: no networking, database, MCP or async runtime. See
//! docs/design/privileged-helper.md and docs/design/threat-model.md.

pub mod dispatcher;
pub mod eslogger;
pub mod fsusage;
pub mod jsonin;
pub mod launchd;
pub mod methods;
pub mod netcapture;
pub mod random;
pub mod serve;
pub mod session;
mod sha256;
pub mod systemd;
pub mod version;

#[cfg(test)]
mod testworld;

#[cfg(test)]
mod contract_tests;

pub use dispatcher::Dispatcher;
pub use methods::{register_all, register_all_with};
