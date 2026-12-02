//! Spectra's per-user daemon (Go's `internal/daemon`, `internal/daemonclient`,
//! `internal/peercred` and `internal/jsonrpc`): a newline-delimited JSON-RPC 2.0 server on a
//! Unix socket in a private directory, a single-instance lock, kernel-authenticated peer uid
//! checks, and the client the CLI and the desktop use, with detached startup.
//!
//! - [`server`]: the server, its built-in `daemon.*` methods and the [`server::Services`] seam
//!   the ported services register through.
//! - [`client`]: the persistent client (plain std threads, no runtime).
//! - [`lifecycle`]: the lock, stale-file cleanup and [`lifecycle::ensure_running`].
//! - [`paths`], [`protocol`], [`jsonrpc`], [`peercred`].
//!
//! Tokio is used here and nowhere else in the workspace.

mod bounded;
pub mod cache;
pub mod cancel;
pub mod client;
pub mod daemoncrash;
pub mod daemonfocus;
pub mod daemonhost;
pub mod daemoninventory;
pub mod daemonjvm;
pub mod daemonprocess;
pub mod daemonprocinfo;
pub mod daemonprofile;
pub mod gatekeeper_refresh;
pub mod goduration;
pub mod hostwatch;
pub mod jsonrpc;
pub mod lifecycle;
pub mod livehistory;
pub mod metrics;
pub mod paths;
pub mod peercred;
pub mod protocol;
pub mod rpc;
pub mod server;
pub mod services;
pub mod stop;
pub mod watchclient;

#[cfg(test)]
pub(crate) mod testutil;

pub use client::Client;
pub use paths::Paths;
pub use server::Server;
