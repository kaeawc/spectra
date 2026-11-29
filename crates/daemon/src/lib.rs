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

pub mod client;
pub mod jsonrpc;
pub mod lifecycle;
pub mod paths;
pub mod peercred;
pub mod protocol;
pub mod server;

#[cfg(test)]
pub(crate) mod testutil;

pub use client::Client;
pub use paths::Paths;
pub use server::Server;
