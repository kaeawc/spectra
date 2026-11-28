//! Spectra's cross-platform host collectors. Each takes its seams (filesystem, clock,
//! subprocesses, and for macOS memory a [`memstate::MemorySource`]) and an OS
//! [`spectra_base::hostos::Kind`], so the Linux and macOS paths both run, against fixtures, on
//! any host.
//!
//! - [`memstate`]: memory pressure, compressor and swap (Go's `internal/memstate`).
//! - [`sysload`]: the memory-pressure and swap summary triage ranks (Go's `internal/sysload`).
//! - [`pressure`]: Linux PSI and cgroup v2 accounting (Go's `internal/pressure`).
//! - [`procdiag`]: why a Linux process is slow or stuck, from two `/proc` samples (Go's
//!   `internal/procdiag`).
//! - [`process`]: the process table, families, trees and argv (Go's `internal/process`), with
//!   macOS facts through a [`process::ProcessSource`].
//! - [`lineage`]: a process's ancestors and descendant subtree (Go's `internal/lineage`).
//! - [`sysinfo`]: kernel tunables, battery and thermal state, per-process energy (Go's
//!   `internal/sysinfo`).
//! - [`syslimits`]: kernel resource limits against current usage (Go's `internal/syslimits`).
//! - [`hostload`]: the admit/hold/backoff verdict and per-worktree load attribution (Go's
//!   `internal/hostload`).
//! - [`localtz`]: the local time zone, chosen as Go chooses `time.Local`.
//! - [`gosort`]: Go's unstable `sort.Slice`, for ties that must land where Go puts them.

pub mod classify;
pub(crate) mod cmdrun;
pub mod goerr;
pub mod gosort;
pub mod helperclient;
pub mod hostload;
pub mod lineage;
pub mod localtz;
pub mod memstate;
pub mod powerlog;
pub mod powerreport;
pub mod pressure;
pub mod procdiag;
pub mod process;
pub mod sysinfo;
pub mod syslimits;
pub mod sysload;
pub mod thermal;

/// Starts catching SIGINT (Go's `signal.Notify(ch, os.Interrupt)`): from here on Ctrl-C sets the
/// returned flag instead of ending the process. For the commands that run until interrupted.
#[cfg(unix)]
pub fn catch_sigint() -> &'static std::sync::atomic::AtomicBool {
    spectra_sys::catch_sigint()
}

#[cfg(test)]
mod testfs;
