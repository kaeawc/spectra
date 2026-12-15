//! The `spectra load --json` document and the build that fills it (Go's `report.go`).

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use spectra_base::clock::{Clock, Sleeper};
use spectra_base::gojson::{self, GoDuration};

use super::analyze::{self, Analysis, Cause, DirUsage, FamilyRow, ProcRow, Root};
use super::cgroup::{Cgroup, effective_slice};
use super::cgroupcpu::{self, CgroupCpu, CpuStat, CpuWindow};
use super::collect::Host;
use super::devices::{DEFAULT_BOOT_WINDOW, Devices};
use super::sample::{Baseline, Sampler};
use super::source::LoadSource;
use super::spotlight::{RootSpotlight, SpotlightProbe};
use super::verdict::{Reading, Thresholds, decide};
use crate::pressure::gopath;
use crate::process::{self, Info};

/// The `spectra load --json` document; the MCP load tool returns the same value. It reads back
/// from that JSON, a missing field, or a nil list, at its zero value.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    pub verdict: String,
    pub reason: String,
    pub exit_code: i32,
    pub load1: f64,
    pub load_limit: f64,
    pub cpus: i64,
    /// GiB; null when unreadable.
    pub available_gb: Option<f64>,
    /// GiB.
    pub min_free_gb: f64,
    /// GiB.
    pub backoff_free_gb: f64,
    /// GiB; 0 disables the disk check.
    pub min_free_disk_gb: f64,
    /// GiB; 0 disables disk backoff.
    pub backoff_free_disk_gb: f64,
    /// The directory whose volume is checked; present only when a disk threshold is set.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub disk_path: String,
    /// Free bytes on the volume of `disk_path`; present only when it could be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_free_bytes: Option<u64>,
    pub cause: Cause,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub top_cpu: Vec<ProcRow>,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub top_rss: Vec<ProcRow>,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub families: Vec<FamilyRow>,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub dirs: Vec<DirUsage>,
    pub unknown: DirUsage,
    pub devices: Devices,
    /// Per root, present only when the cause is indexing.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub spotlight: Vec<RootSpotlight>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub notes: Vec<String>,
    /// Over 0 only for basis `window`.
    pub cpu_window_ms: i64,
    /// `window`, `recent` or `lifetime`.
    pub cpu_basis: String,
    /// Host-wide busy share over the sample window, in percent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_cpu_pct: Option<f64>,
    /// The measured host CPU window; used only for the text line (and omitted from JSON).
    #[serde(skip)]
    pub host_cpu_window_ms: i64,
    pub elapsed_ms: i64,
    pub process_count: i64,
    /// Present only on Linux when a cgroup limit applies. `cpus` and `available_gb` stay the
    /// host's; the verdict uses the cgroup's available memory when it is tighter. The load limit
    /// stays host-wide, as `load1` is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<Cgroup>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_cpus: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_available_bytes: Option<u64>,
    /// The cgroup's own CPU check (cgroup v2 only); its verdict is folded into `verdict`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cgroup_cpu: Option<CgroupCpu>,
}

/// The load check's inputs (the CLI's flags).
#[derive(Clone, Debug, PartialEq)]
pub struct ReportOptions {
    pub top: i64,
    pub roots: Vec<String>,
    pub max_load_per_cpu: f64,
    pub min_free_gb: f64,
    pub backoff_free_gb: f64,
    /// The directory whose volume's free space is checked.
    pub path: String,
    /// GiB; hold when the volume of `path` has less free space.
    pub min_free_disk_gb: f64,
    /// GiB; back off when the volume of `path` has less free space.
    pub backoff_free_disk_gb: f64,
    /// The CPU measurement window; 0 uses lifetime averages.
    pub sample: GoDuration,
    pub boot_window: GoDuration,
}

impl Default for ReportOptions {
    /// The CLI flag defaults (Go's `DefaultReportOptions`).
    fn default() -> Self {
        ReportOptions {
            top: 5,
            roots: Vec::new(),
            max_load_per_cpu: 1.5,
            min_free_gb: 8.0,
            backoff_free_gb: 4.0,
            path: String::new(),
            min_free_disk_gb: 0.0,
            backoff_free_disk_gb: 0.0,
            sample: GoDuration(500_000_000),
            boot_window: DEFAULT_BOOT_WINDOW,
        }
    }
}

/// Out-of-range [`ReportOptions`] (Go's `ErrInvalidOptions`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidOptions;

impl fmt::Display for InvalidOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "invalid load options: need top >= 1, max_load_per_cpu > 0, min_free_gb and backoff_free_gb >= 0, min_free_disk_gb and backoff_free_disk_gb >= 0, path when a disk threshold is set, sample >= 0, boot_window > 0",
        )
    }
}

impl std::error::Error for InvalidOptions {}

impl ReportOptions {
    /// Rejects the option values the CLI rejects as usage errors.
    pub fn validate(&self) -> Result<(), InvalidOptions> {
        if self.top < 1
            || self.max_load_per_cpu <= 0.0
            || self.min_free_gb < 0.0
            || self.backoff_free_gb < 0.0
            || self.min_free_disk_gb < 0.0
            || self.backoff_free_disk_gb < 0.0
            || self.sample.0 < 0
            || self.boot_window.0 <= 0
            || ((self.min_free_disk_gb > 0.0 || self.backoff_free_disk_gb > 0.0) && self.path.is_empty())
        {
            return Err(InvalidOptions);
        }
        Ok(())
    }
}

type PathFn<'a> = &'a dyn Fn(&str) -> Option<String>;

/// The seams [`build_report`] uses so tests need no real host.
pub struct ReportDeps<'a> {
    pub host: Host<'a>,
    /// Host facts outside the filesystem and subprocess seams (disk free bytes, macOS CPU
    /// ticks).
    pub load: &'a dyn LoadSource,
    pub procs: &'a dyn Fn() -> Vec<Info>,
    /// Whether a path exists, for repo detection; `None` finds nothing.
    pub exists: Option<&'a dyn Fn(&str) -> bool>,
    pub clock: &'a dyn Clock,
    /// The zone times are shown in (Go's `time.Local`).
    pub tz: &'a jiff::tz::TimeZone,
    /// Waits between the two CPU readings; `None` disables sampling unless `baseline` supplies
    /// the first reading.
    pub sleeper: Option<&'a dyn Sleeper>,
    /// Supplies an earlier CPU reading (a tracker's) so sampling need not sleep.
    pub baseline: Option<&'a dyn Fn(Duration) -> Option<Baseline>>,
    /// Makes roots absolute (cwds are absolute); `None` leaves them as typed.
    pub abs: Option<PathFn<'a>>,
    /// Resolves roots; `None` means no resolution.
    pub eval_symlinks: Option<PathFn<'a>>,
    pub spotlight: SpotlightProbe<'a>,
}

/// Go's `ResolveRoots`: each non-empty root made absolute (`abs`) and symlink-resolved (`eval`),
/// keeping the spelling as given in `path`.
pub fn resolve_roots(roots: &[String], abs: Option<PathFn<'_>>, eval: Option<PathFn<'_>>) -> Vec<Root> {
    roots
        .iter()
        .filter(|r| !r.is_empty())
        .map(|r| {
            let mut matched = gopath::clean(r);
            if let Some(a) = abs.and_then(|f| f(r)) {
                matched = gopath::clean(&a);
            }
            let mut root = Root { path: r.clone(), resolved: matched.clone() };
            if let Some(res) = eval.and_then(|f| f(&matched)) {
                root.resolved = res;
            }
            root
        })
        .collect()
}

/// Go's `BuildReport`: answers "can this machine take another job, and if not, who is using it?".
/// `opts` must already be valid.
pub fn build_report(opts: &ReportOptions, deps: &ReportDeps<'_>) -> Result<Report, String> {
    let now = |c: &dyn Clock| process::in_zone(deps.tz, c.now());
    let start = deps.clock.now();
    let load1 = deps.host.load1()?;
    let mut reading = Reading { load1, cpus: deps.host.cpus as i64, ..Reading::default() };
    let mut notes = Vec::new();
    match deps.host.available() {
        Err(e) => notes.push(format!("available memory unknown: {e}")),
        Ok(avail) => {
            reading.avail_bytes = avail;
            reading.mem_known = true;
        }
    }
    let disk_check = opts.min_free_disk_gb > 0.0 || opts.backoff_free_disk_gb > 0.0;
    let mut disk_free_bytes = None;
    if disk_check {
        reading.disk_path = opts.path.clone();
        if let Ok(bytes) = deps.load.disk_free_bytes(&opts.path) {
            reading.disk_bytes = bytes;
            reading.disk_known = true;
            disk_free_bytes = Some(bytes);
        }
    }
    let cgroup = deps.host.cgroup();
    let (effective_cpus, effective_available_bytes) = effective_slice(cgroup.as_ref(), &reading);
    let host = reading.clone();
    reading.bound_by(effective_available_bytes);
    let dec = decide(
        &reading,
        &Thresholds {
            max_load_per_cpu: opts.max_load_per_cpu,
            min_free_gb: opts.min_free_gb,
            backoff_free_gb: opts.backoff_free_gb,
            min_free_disk_gb: opts.min_free_disk_gb,
            backoff_free_disk_gb: opts.backoff_free_disk_gb,
        },
    );

    let cpu_src = deps.host.cgroup_cpu_source();
    let first_stat: Cell<Option<(CpuStat, i128)>> = Cell::new(None);
    let before_sleep = || {
        if let Some(src) = &cpu_src {
            first_stat.set(deps.host.cgroup_cpu_stat(src).map(|st| (st, deps.clock.now().as_nanosecond())));
        }
    };
    // A tracker's baseline replaces the sleep, so before_sleep does not run; the first cpu.stat
    // is then the one the tracker took with that baseline. A baseline without an entry for this
    // cgroup predates its watch (a warm tracker, or an idle exit that cleared the watched set
    // after `watch_cgroup_cpu`), so it counts as no baseline and this call samples by sleeping
    // instead of judging pressure only (#1096).
    let baseline = |w: Duration| {
        let b = deps.baseline.and_then(|f| f(w))?;
        if let Some(src) = cpu_src.as_ref() {
            let r = b.cgroup_cpu.get(&src.stat_dir)?;
            first_stat.set(Some((r.stat, r.at.as_nanosecond())));
        }
        Some(b)
    };
    let load_source = deps.load;
    let cpu_ticks = || load_source.cpu_ticks();
    let sampler = Sampler {
        host: deps.host,
        collect: deps.procs,
        clock: Some(deps.clock),
        sleeper: deps.sleeper,
        baseline: deps.baseline.map(|_| &baseline as &dyn Fn(Duration) -> Option<Baseline>),
        before_sleep: Some(&before_sleep),
        cpu_ticks: Some(&cpu_ticks),
    };
    let (procs, window, basis, host_cpu) = sampler.sample(opts.sample);
    let cpu_check = cpu_src.as_ref().and_then(|src| {
        let window = first_stat.get().and_then(|(before, t0)| {
            let after = deps.host.cgroup_cpu_stat(src)?;
            Some(CpuWindow { before, after, nanos: deps.clock.now().as_nanosecond() - t0 })
        });
        cgroupcpu::measure(deps.host.cgroup_cpu_pressure(src), src.quota_cpus, window)
    });
    let (verdict, reason, cpu_escalated) = match cpu_check.as_ref() {
        Some(c) if c.verdict > dec.verdict => (c.verdict, c.reason.clone().unwrap_or_default(), true),
        _ => (dec.verdict, dec.reason, false),
    };
    let pids: Vec<i64> = procs.iter().map(|p| p.pid).collect();
    let root_list = resolve_roots(&opts.roots, deps.abs, deps.eval_symlinks);
    let cwds: BTreeMap<i64, String> = deps.host.cwds(&pids);
    let an = analyze::analyze(
        &procs,
        &cwds,
        &analyze::Options { top_n: opts.top, roots: &root_list, exists: deps.exists, now: now(deps.clock), boot_window: opts.boot_window },
    );
    let Analysis { top_cpu, top_rss, families, dirs, unknown, cause, devices } = an;
    let cause = if dec.disk && !cpu_escalated {
        let detail = if reading.disk_known {
            format!("volume of {} has {} bytes free", opts.path, reading.disk_bytes)
        } else {
            format!("volume of {} free space could not be read", opts.path)
        };
        Cause { kind: analyze::CAUSE_DISK.to_string(), detail, ..Cause::default() }
    } else {
        cause
    };
    let elapsed = process::sub_nanos(deps.clock.now().as_nanosecond(), start.as_nanosecond());
    let spotlight = root_spotlight(deps, &cause, &root_list);
    Ok(Report {
        verdict: verdict.as_str().to_string(),
        reason,
        exit_code: verdict.exit_code(),
        load1: host.load1,
        load_limit: dec.load_limit,
        cpus: host.cpus,
        available_gb: host.mem_known.then(|| host.avail_bytes as f64 / (1u64 << 30) as f64),
        min_free_gb: opts.min_free_gb,
        backoff_free_gb: opts.backoff_free_gb,
        min_free_disk_gb: opts.min_free_disk_gb,
        backoff_free_disk_gb: opts.backoff_free_disk_gb,
        disk_path: reading.disk_path,
        disk_free_bytes,
        cause,
        top_cpu,
        top_rss,
        families,
        dirs,
        unknown,
        devices,
        spotlight,
        notes,
        cpu_window_ms: window.0 / 1_000_000,
        cpu_basis: basis.as_str().to_string(),
        host_cpu_pct: host_cpu.map(|h| h.pct),
        host_cpu_window_ms: host_cpu.map_or(0, |h| h.window_ms),
        elapsed_ms: elapsed / 1_000_000,
        process_count: procs.len() as i64,
        cgroup,
        effective_cpus,
        effective_available_bytes,
        cgroup_cpu: cpu_check.map(|c| c.report),
    })
}

/// Each root's Spotlight state, only when indexing is the cause and roots were named.
fn root_spotlight(deps: &ReportDeps<'_>, cause: &Cause, roots: &[Root]) -> Vec<RootSpotlight> {
    if cause.kind != analyze::CAUSE_INDEXING || roots.is_empty() {
        return Vec::new();
    }
    // The probe's own OS defaults to the host's.
    deps.spotlight.inspect_for(roots, deps.host.os)
}
