//! Spectra's local persistence (wave 7 of docs/design/rust-port.md): the SQLite store at
//! `~/.spectra/spectra.db` with the Go build's schema, migrations and pragmas, so either build
//! opens what the other wrote ([`store`]); the sharded blob cache under `~/.cache/spectra/v1`
//! ([`cache`]); structured snapshots and the read-only questions asked of stored ones
//! ([`snapshot`], [`snapshotquery`]); and the runtime-neutral telemetry and diagnostic models
//! ([`telemetry`], [`diag`]).

pub mod anomaly;
pub mod cache;
pub mod dbcheck;
pub mod dbinspect;
#[cfg(feature = "db")]
pub mod dbwire;
pub mod diag;
pub mod diff;
pub mod metrics;
pub mod snapshot;
pub mod snapshotquery;
pub mod store;
pub mod telemetry;
pub mod timeline;

use std::path::{Path, PathBuf};

/// Where the local database and blob cache really are. Commands compute Go's paths
/// (`$HOME/.spectra/spectra.db`, `os.UserCacheDir()/spectra/v1`) from the environment and open
/// them through this, so a recorded case can replay them from a scratch directory.
pub trait LocalDisk: Send + Sync {
    /// The on-disk path for `path`.
    fn path(&self, path: &Path) -> PathBuf;
}

/// The real paths.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostDisk;

impl LocalDisk for HostDisk {
    fn path(&self, path: &Path) -> PathBuf {
        path.to_path_buf()
    }
}

/// Every absolute path moved under a root directory (a test's scratch copy).
#[derive(Clone, Debug)]
pub struct RootedDisk(pub PathBuf);

impl LocalDisk for RootedDisk {
    fn path(&self, path: &Path) -> PathBuf {
        self.0.join(path.strip_prefix("/").unwrap_or(path))
    }
}
