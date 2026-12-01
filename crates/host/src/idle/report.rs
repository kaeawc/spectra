//! The document `spectra idle --json` prints (Go's `report.go`).

use std::collections::BTreeMap;
use std::io;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use spectra_base::fs::FileInfo;
use spectra_base::gojson::{self, GoTime};

use super::{BASIS_WINDOW, FindResult, Options, Root, Sample, UnderFn, Wait, find};
use crate::goerr::{path_error, quote};
use crate::hostload;
use crate::pressure::gopath;
use crate::process::Info;

/// The `spectra idle --json` document; the MCP idle tool returns the same value.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub roots: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub pids: Vec<i64>,
    pub min_age_seconds: i64,
    pub max_cpu_pct: f64,
    pub window_ms: i64,
    pub cpu_basis: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub incomplete: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub hint: String,
    pub result: FindResult,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub limitations: Vec<String>,
}

/// The caveat list every report carries.
pub const LIMITATIONS: [&str; 4] = [
    "Evidence only: nothing is signalled. A process that is legitimately waiting (a server between requests, an editor, a shell) also looks idle.",
    "CPU is summed over the process and all its descendants for one window; a descendant started during the window counts as activity.",
    "A process whose CPU could not be measured, or whose working directory could not be read, is never reported.",
    "Spectra, its ancestors and its descendants are excluded.",
];

/// The idle scan's inputs (the CLI's flags).
#[derive(Clone, Debug, PartialEq)]
pub struct ReportOptions {
    /// Directories whose processes are checked; with no pids either, empty means the current
    /// directory.
    pub roots: Vec<String>,
    pub pids: Vec<i64>,
    pub min_age: Duration,
    pub max_cpu: f64,
    pub window: Duration,
    pub timeout: Duration,
}

impl Default for ReportOptions {
    /// Go's `DefaultReportOptions`: the CLI flag defaults.
    fn default() -> Self {
        ReportOptions {
            roots: Vec::new(),
            pids: Vec::new(),
            min_age: Duration::from_secs(600),
            max_cpu: 1.0,
            window: Duration::from_secs(5),
            timeout: Duration::from_secs(60),
        }
    }
}

/// The shortest CPU sample window accepted.
pub const MIN_WINDOW: Duration = Duration::from_millis(100);

impl ReportOptions {
    /// Go's `Validate`: rejects the option values the CLI rejects as usage errors. `Err` is Go's
    /// text, which wraps `ErrInvalidOptions`.
    pub fn validate(&self) -> Result<(), String> {
        if self.max_cpu <= 0.0 || self.window < MIN_WINDOW || self.timeout <= self.window {
            return Err("invalid idle options: need min_age >= 0, max_cpu > 0, window >= 100ms, timeout > window".to_string());
        }
        if let Some(p) = self.pids.iter().find(|p| **p <= 0) {
            return Err(format!("invalid idle options: invalid pid {p}"));
        }
        Ok(())
    }
}

type PathFn<'a> = &'a dyn Fn(&str) -> Option<String>;

/// Working directories by pid, and whether some could not be read.
pub type CwdResult = Result<(BTreeMap<i64, String>, bool), String>;

/// What stating a root answers.
pub type StatFn<'a> = &'a dyn Fn(&str) -> io::Result<FileInfo>;

/// The seams [`build_report`] uses so tests need no real host.
pub struct ReportDeps<'a> {
    pub sample: &'a dyn Fn(Duration) -> Result<Sample, String>,
    /// Working directories and whether some could not be read.
    pub cwds: &'a dyn Fn(&[Info]) -> CwdResult,
    pub waits: &'a dyn Fn(&[i64]) -> BTreeMap<i64, Wait>,
    /// Matches a cwd against a root's spellings; `None` is path-only.
    pub under: Option<UnderFn<'a>>,
    /// Stats a root: `None` skips the check that it is a directory.
    pub stat: Option<StatFn<'a>>,
    pub now: &'a dyn Fn() -> GoTime,
    pub pid: i64,
    pub getwd: &'a dyn Fn() -> Result<String, String>,
    pub abs: PathFn<'a>,
    pub eval_symlinks: PathFn<'a>,
    /// The error to give up with once `--timeout` has passed, if it has.
    pub timeout_err: &'a dyn Fn() -> Option<String>,
}

/// Go's `BuildReport`: long-idle holders under `opts`. `opts` must already be valid. Nothing is
/// signalled.
pub fn build_report(opts: &ReportOptions, deps: &ReportDeps<'_>) -> Result<Report, String> {
    let mut opts = opts.clone();
    if opts.roots.is_empty() && opts.pids.is_empty() {
        opts.roots = vec![(deps.getwd)().map_err(|e| format!("current directory: {e}"))?];
    }
    check_roots(&opts.roots, deps)?;
    collect(&opts, deps)
}

/// Rejects a root that is not an existing directory: matching nothing under it would read as "no
/// idle holders".
fn check_roots(roots: &[String], deps: &ReportDeps<'_>) -> Result<(), String> {
    let Some(stat) = deps.stat else { return Ok(()) };
    for r in roots {
        let fi = stat(r).map_err(|e| format!("--root {r}: {}", path_error("stat", r, &e)))?;
        if fi.file_type != spectra_base::fs::FileType::Dir {
            return Err(format!("--root {r} is not a directory"));
        }
    }
    Ok(())
}

fn collect(opts: &ReportOptions, deps: &ReportDeps<'_>) -> Result<Report, String> {
    let s = (deps.sample)(opts.window)?;
    if s.basis != BASIS_WINDOW || s.window.is_zero() {
        return Err(format!("CPU could not be measured over a window (basis {}), so idleness is unknown", quote(&s.basis)));
    }
    if s.procs.is_empty() {
        return Err("the process list is empty (ps or /proc could not be read)".to_string());
    }
    let mut rep = Report {
        roots: opts.roots.clone(),
        pids: opts.pids.clone(),
        min_age_seconds: i64::try_from(opts.min_age.as_secs()).unwrap_or(i64::MAX),
        max_cpu_pct: opts.max_cpu,
        window_ms: i64::try_from(s.window.as_millis()).unwrap_or(i64::MAX),
        cpu_basis: s.basis.clone(),
        limitations: LIMITATIONS.iter().map(|s| s.to_string()).collect(),
        ..Report::default()
    };
    let mut cwds = BTreeMap::new();
    if !opts.roots.is_empty() {
        let (c, denied) = (deps.cwds)(&s.procs)?;
        cwds = c;
        if denied {
            rep.incomplete = true;
            rep.hint = "some processes' working directories could not be read (other users); re-run with sudo".to_string();
        }
    }
    rep.result = find(
        &s,
        &cwds,
        &Options {
            roots: resolve_roots(&opts.roots, deps),
            pids: opts.pids.clone(),
            min_age: opts.min_age,
            max_cpu_pct: opts.max_cpu,
            now: (deps.now)(),
            self_pid: deps.pid,
            under: deps.under,
        },
    );
    if !rep.result.holders.is_empty() {
        let waits = (deps.waits)(&rep.result.pids());
        rep.result.attach_waits(&waits);
    }
    if let Some(e) = (deps.timeout_err)() {
        return Err(e);
    }
    Ok(rep)
}

fn resolve_roots(roots: &[String], deps: &ReportDeps<'_>) -> Vec<Root> {
    hostload::resolve_roots(roots, Some(deps.abs), Some(deps.eval_symlinks))
        .into_iter()
        .map(|r| {
            let path = (deps.abs)(&r.path).map_or(r.path.clone(), |a| gopath::clean(&a));
            Root { path, resolved: r.resolved }
        })
        .collect()
}
