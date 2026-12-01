//! A point-in-time snapshot of disk volumes and the user's `~/Library` directory (Go's
//! `internal/storagestate`). All sizing is sparse-file-aware (`st_blocks * 512`) so Docker-style
//! thin containers do not inflate the numbers.
//!
//! - [`volumes`]: `df -Pk` with fstype from `mount` (macOS); `/proc/mounts` sized by `statvfs`
//!   (Linux, `df` as the fallback);
//! - [`mounts`]: the macOS `getfsstat` table with each APFS volume's role from `diskutil`;
//! - [`snapshots`]: APFS snapshots; [`spotlight`]: `mdutil` indexing status;
//! - [`walk`], [`footprint`], [`logs`]: the `~/Library` footprint and log files, read through
//!   [`spectra_base::fs::Fs`].

pub mod footprint;
pub mod logs;
pub mod mounts;
pub mod snapshots;
pub mod spotlight;
pub mod volumes;
pub mod walk;

use jiff::tz::TimeZone;
use serde::{Deserialize, Serialize};
use spectra_base::clock::Clock;
use spectra_base::env::Env;
use spectra_base::fs::Fs;
use spectra_base::gojson::{self, GoTime};
use spectra_base::hostos::Kind;
use spectra_base::proc::{self, Cmd, Runner};

pub use footprint::{
    AREA_CORE_SIMULATOR, AREA_DERIVED_DATA, AREA_IOS_DEVICE_SUPPORT, AREA_XCODE_ARCHIVES, DirSize, Footprint, OTHER_DIR_NAME,
    collect_footprint, footprint_root,
};
pub use logs::{LogFile, collect_log_files};
pub use mounts::{DarwinMount, FixedMounts, HostMounts, MountSource};
pub use snapshots::{ApfsSnapshot, SnapshotKind};
pub use spotlight::{SpotlightStatus, SpotlightVolume};

/// A subprocess as the collectors call it (Go's `CmdRunner`): the command's stdout, or the text
/// of why it failed.
pub type RunFn<'a> = dyn Fn(&str, &[&str]) -> Result<Vec<u8>, String> + Sync + 'a;

/// The `StorageState` slice of a Spectra snapshot (Go's `State`). It reads back from that JSON,
/// a missing field at its zero value.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub volumes: Vec<Volume>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub mounts: Vec<Mount>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub spotlight: Vec<SpotlightVolume>,
    pub user_library_bytes: i64,
    pub app_caches_bytes: i64,
    /// When `user_library_bytes` and `app_caches_bytes` were measured. The footprint walk is cached
    /// far longer than the df data in the Go build, so consumers use this to judge its age.
    #[serde(skip_serializing_if = "GoTime::is_zero")]
    pub user_footprint_as_of: GoTime,
    /// A footprint served past its freshness window while a background refresh runs (long-lived
    /// callers only).
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub user_footprint_stale: bool,
    /// Directories the footprint walk could not read (TCC-protected or permission-denied); their
    /// contents are missing from the totals.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub user_footprint_skipped_dirs: i64,
    /// `user_library_bytes` split by top-level `~/Library` folder, largest first, with the tail
    /// rolled into `other`.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub user_library_top: Vec<DirSize>,
    /// Known regenerable developer areas (DerivedData, CoreSimulator, ...) under `~/Library`.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub user_library_reclaimable: Vec<DirSize>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub largest_apps: Vec<AppSize>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub log_files: Vec<LogFile>,
}

/// One mounted filesystem (Go's `Volume`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Volume {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub device: String,
    pub mount_point: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub fs_type: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub read_only: bool,
    pub total_bytes: i64,
    pub used_bytes: i64,
    pub avail_bytes: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub snapshots: Vec<ApfsSnapshot>,
}

/// One currently mounted filesystem from `getfsstat` (Go's `Mount`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Mount {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub device: String,
    pub mount_point: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub fs_type: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub flags: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub sealed: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub read_only: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub apfs_role: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub block_size: u32,
    pub capacity: Capacity,
}

/// Per-mount capacity from statfs (Go's `Capacity`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Capacity {
    pub total: u64,
    pub used: u64,
    pub available: u64,
    pub used_percent: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub inodes: u64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub inodes_free: u64,
}

/// One app bundle's on-disk footprint (Go's `AppSize`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSize {
    pub path: String,
    pub on_disk_bytes: i64,
}

impl State {
    /// Go's `ApplyFootprint`: copies `fp` into the state, marking it stale when requested.
    pub fn apply_footprint(&mut self, fp: Footprint, stale: bool) {
        self.user_library_bytes = fp.library_bytes;
        self.app_caches_bytes = fp.caches_bytes;
        self.user_footprint_skipped_dirs = fp.skipped_dirs;
        self.user_footprint_as_of = fp.as_of;
        self.user_footprint_stale = stale;
        self.user_library_top = fp.top;
        self.user_library_reclaimable = fp.reclaimable;
    }
}

/// What the collector reads (Go's `CollectOptions` seams).
pub struct Seams<'a> {
    /// [`Kind::Unknown`] means the host.
    pub os: Kind,
    pub runner: &'a dyn Runner,
    pub fs: &'a dyn Fs,
    pub env: &'a dyn Env,
    pub clock: &'a dyn Clock,
    /// Shows file times and a snapshot's name-encoded time as Go's `time.Local` does.
    pub tz: &'a TimeZone,
    pub mounts: &'a dyn MountSource,
    /// Linux `statvfs`; [`spectra_sys::kernel::NoKernel`] makes the collector run `df`.
    pub kernel: &'a dyn spectra_sys::kernel::Kernel,
}

/// Go's `CollectOptions` without the seams.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// The user's home directory; empty reads `$HOME`.
    pub home: String,
    /// The `.app` bundles to include in `largest_apps`.
    pub app_paths: Vec<String>,
    /// How many top apps to report; 0 means 10.
    pub largest_apps_n: usize,
    /// Run `diskutil` APFS snapshot collection for APFS volumes.
    pub include_snapshots: bool,
    /// Run the read-only `mdutil` Spotlight status collection.
    pub include_spotlight: bool,
    /// Leave the `~/Library` / cache walk out.
    pub skip_user_footprint: bool,
}

/// Go's `Collect`: gathers [`State`].
pub fn collect(seams: &Seams<'_>, opts: &Options) -> State {
    let home = if opts.home.is_empty() { seams.env.var("HOME").unwrap_or_default() } else { opts.home.clone() };
    let largest_n = if opts.largest_apps_n == 0 { 10 } else { opts.largest_apps_n };
    let os = seams.os.resolve();
    let run = |name: &str, args: &[&str]| -> Result<Vec<u8>, String> {
        proc::output(seams.runner, &Cmd::new(name, args.iter().copied()).bounded()).map_err(|e| e.to_string())
    };

    let mut s = State::default();
    if os != Kind::Linux
        && let Ok(raw) = seams.mounts.mounts()
    {
        s.mounts = mounts::convert_mounts(&raw, &run);
    }
    s.volumes = volumes::collect_volumes(seams.fs, seams.kernel, &run, os);
    if os != Kind::Linux {
        if opts.include_snapshots {
            snapshots::apply_apfs_snapshots(&mut s.volumes, &run, seams.tz);
        }
        if opts.include_spotlight {
            s.spotlight = spotlight::collect_spotlight(&run, &s.mounts);
        }
    }
    if !opts.skip_user_footprint {
        let now = GoTime::utc(seams.clock.now());
        s.apply_footprint(collect_footprint(seams.fs, seams.env, os, &home, now), false);
    }
    if !opts.app_paths.is_empty() {
        s.largest_apps = top_apps(seams.fs, &opts.app_paths, largest_n);
    }
    s.log_files = collect_log_files(seams.fs, seams.env, seams.tz, &home, os);
    s
}

/// The top-`n` app paths by on-disk size, largest first.
fn top_apps(fs: &dyn Fs, paths: &[String], n: usize) -> Vec<AppSize> {
    let mut sizes: Vec<AppSize> = paths
        .iter()
        .map(|p| AppSize { path: p.clone(), on_disk_bytes: walk::walk_tree(fs, p, &[]).total })
        .filter(|a| a.on_disk_bytes > 0)
        .collect();
    crate::gosort::slice(&mut sizes, |a, b| a.on_disk_bytes > b.on_disk_bytes);
    sizes.truncate(n);
    sizes
}

#[cfg(test)]
mod tests;
