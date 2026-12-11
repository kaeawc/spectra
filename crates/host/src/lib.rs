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
//! - [`hostcpu`]: host-wide user, system and idle CPU from kernel tick counters (#1280).
//! - [`hostload`]: the admit/hold/backoff verdict and per-worktree load attribution (Go's
//!   `internal/hostload`).
//! - [`netstate`]: routes, DNS, proxies, hosts overrides, listening ports, VPN tunnels, active
//!   sockets and per-process throughput (Go's `internal/netstate`).
//! - [`netproto`] and [`netcap`]: DNS, TLS ClientHello and HTTP/1.x metadata parsers, and the
//!   pcap reader and capture summary (Go's `internal/netproto`, `internal/netcap`).
//! - [`nettop`]: processes ranked by the bytes they moved over a window (Go's
//!   `internal/nettop`).
//! - [`captiveportal`]: Apple's captive-portal probe and its verdict (Go's
//!   `internal/captiveportal`), the fetch behind a [`captiveportal::Fetcher`].
//! - [`storagestate`] and [`diskusage`]: volumes, the `~/Library` footprint and log files, and the
//!   largest directories and files under a path by allocated size (Go's `internal/storagestate`,
//!   `internal/diskusage`).
//! - [`localtz`]: the local time zone, chosen as Go chooses `time.Local`.
//! - [`gosort`]: Go's unstable `sort.Slice`, for ties that must land where Go puts them.
//! - [`owner`]: who holds a port, a path, a pid or a directory tree (Go's `internal/owner`).
//! - [`orphans`]: leftover processes under worktree roots, with their recorded origins (Go's
//!   `internal/orphans`).
//! - [`idle`]: long-idle holders over a measured CPU window (Go's `internal/idle`).
//! - [`focus`]: the focused app and when each process was last focused (#864, macOS).
//! - [`spawnorigin`]: the daemon's record of where processes came from (Go's
//!   `internal/spawnorigin`).
//! - [`spawntrace`]: live process starts and exits by polling (Go's `internal/spawntrace`).
//! - [`devices`]: Android devices and emulators adb reaches, booted iOS simulators, and device
//!   processes by worktree (Go's `internal/devices`).
//! - [`fswatch`]: what keeps changing under a directory, by polling snapshots (Go's
//!   `internal/fswatch`).
//! - [`memtrace`]: one process's RSS over time and whether it is growing (Go's
//!   `internal/memtrace`).
//! - [`artifact`]: the sensitive-artifact manifest every artifact-creating command appends to
//!   (Go's `internal/artifact`), with its writes behind a seam.
//! - [`toolchain`]: installed language runtimes, JDKs, package managers and build tools (Go's
//!   `internal/toolchain`).

pub mod artifact;
pub mod cachetriage;
pub mod captiveportal;
pub mod classify;
pub(crate) mod cmdrun;
pub mod devices;
pub mod diskusage;
pub mod focus;
pub mod fswatch;
pub use spectra_base::goerr;
pub mod gosort;
pub mod helperclient;
pub mod hostcpu;
pub mod hostload;
pub mod idle;
pub mod lineage;
pub mod localtz;
pub mod memstate;
pub mod memtrace;
pub mod mkdirall;
pub mod netcap;
pub mod netdiag;
pub use spectra_netcore::netproto;
pub mod netstate;
pub mod nettop;
pub mod orphans;
pub mod owner;
pub mod powerlog;
pub mod powerreport;
pub mod pressure;
pub mod procdiag;
pub mod process;
pub mod spawnorigin;
pub mod spawntrace;
pub mod storagegrowth;
pub mod storagestate;
pub mod sysinfo;
pub mod syslimits;
pub mod sysload;
pub mod thermal;
pub mod toolchain;

/// Starts catching SIGINT (Go's `signal.Notify(ch, os.Interrupt)`): from here on Ctrl-C sets the
/// returned flag instead of ending the process. For the commands that run until interrupted.
#[cfg(unix)]
pub fn catch_sigint() -> &'static std::sync::atomic::AtomicBool {
    spectra_sys::catch_sigint()
}

/// Whether Ctrl-C arrived since a command called [`catch_sigint`]; never installs the handler.
#[cfg(unix)]
pub fn sigint_seen() -> bool {
    spectra_sys::sigint_seen()
}

#[cfg(test)]
mod testfs;
