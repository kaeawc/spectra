//! "Can this host take another job, and if not, who is using it?" (Go's `internal/hostload`): an
//! admit/hold/backoff verdict from load and available memory, plus attribution of CPU and RSS to
//! processes, families and repo worktrees.
//!
//! - [`verdict`]: the admission decision.
//! - [`collect`]: load, available memory and working directories, through the seams of a
//!   [`Host`].
//! - [`sample`] and [`tracker`]: recent CPU on Linux, over a window between two `/proc` readings.
//! - [`analyze`], [`ci`] and [`devices`]: attribution, CI runner work, booted simulators and
//!   emulators.
//! - [`cgroup`]: the slice of the host this process's cgroup allows.
//! - [`cgroupcpu`]: whether the cgroup itself is CPU-saturated or throttled at its quota.
//! - [`spotlight`]: whether each `--root` is excluded from indexing.
//! - [`report`]: the document `spectra load --json` prints.

pub mod analyze;
pub mod cgroup;
pub mod cgroupcpu;
pub mod ci;
pub mod collect;
pub mod devices;
pub mod report;
pub mod resolve;
pub mod sample;
mod size;
pub mod source;
pub mod spotlight;
pub mod tracker;
pub mod verdict;

pub use analyze::{Analysis, Cause, DirUsage, FamilyRow, ProcRow, Root, analyze, match_root, repo_root};
pub use cgroup::{Cgroup, CgroupCpuSource, effective_slice};
pub use cgroupcpu::{CgroupCpu, CgroupCpuCheck, CpuStat, CpuStatReading, CpuWindow};
pub use collect::{Host, parse_lsof_cwd, parse_mem_available, parse_proc_loadavg, parse_sysctl_loadavg, parse_vm_stat_available};
pub use devices::{DEFAULT_BOOT_WINDOW, Device, Devices, RootDevices, avd_name, collect_devices};
pub use report::{InvalidOptions, Report, ReportDeps, ReportOptions, build_report, resolve_roots};
pub use sample::{Baseline, CpuBasis, Sampler};
pub use source::{DiskAnswer, FixedLoad, HostLoad, LoadSource, RootSize, SizeAnswer};
pub use spotlight::{RootSpotlight, SpotlightProbe, SpotlightStatus, SpotlightVolume};
pub use tracker::Tracker;
pub use verdict::{Decision, Reading, Thresholds, Verdict, decide};

#[cfg(test)]
mod tests;
