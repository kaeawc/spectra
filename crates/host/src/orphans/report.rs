//! The document `spectra orphans --json` prints (Go's `report.go`).

use std::collections::BTreeMap;
use std::io;
use std::time::Duration;

use serde::Serialize;
use spectra_base::gojson::GoTime;
use spectra_base::hostos::Kind;

use super::origin::{self, OriginSource, OriginsSource, RoleFunc};
use super::{FindResult, Group, Options, find, pids};
use crate::hostload;
use crate::lineage;
use crate::process::Info;

/// The `spectra orphans --json` document; the MCP orphans tool returns the same value.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Report {
    pub roots: Vec<String>,
    pub groups: Vec<Group>,
    pub total: i64,
    #[serde(rename = "daemon_by_design_total")]
    pub daemon_total: i64,
    #[serde(rename = "skipped_unreadable_cwd")]
    pub skipped: i64,
    pub limitations: Vec<String>,
}

impl Report {
    /// The non-daemon candidates in the report.
    pub fn pids(&self) -> Vec<i64> {
        pids(&self.groups)
    }
}

/// The caveat list every report carries.
pub const LIMITATIONS: [&str; 4] = [
    "PPID 1 is a heuristic: per-user launchd/systemd services, tools that daemonize on purpose, and anything started with nohup/disown also have PPID 1.",
    "This list is evidence, not a kill list: a candidate with descendants may be the parent of live work.",
    "Processes whose working directory cannot be read (other users) are skipped and counted.",
    "Origins come from the running daemon's spawn probe (every 5s by default, held in memory only): a process whose parent exited within one probe, or that started before the daemon, has an unknown origin.",
];

/// The CLI's `--min-age` default.
pub const DEFAULT_MIN_AGE: Duration = Duration::from_secs(60);

/// The orphans scan's inputs (the CLI's flags).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReportOptions {
    /// Directories holding worktrees; empty means the current directory.
    pub roots: Vec<String>,
    pub min_age: Duration,
    /// Skips asking the running daemon for spawn origins.
    pub no_daemon: bool,
}

type PathFn<'a> = &'a dyn Fn(&str) -> Option<String>;

/// The seams [`build_report`] uses so tests need no real host.
pub struct ReportDeps<'a> {
    /// The OS `procs` come from; [`Kind::Unknown`] is the host.
    pub os: Kind,
    /// Looks up a pid's cgroup for the Linux reparent rule; `None` reads none.
    pub cgroup: Option<lineage::CgroupFn<'a>>,
    pub procs: &'a dyn Fn() -> Vec<Info>,
    /// Must keep the Linux ` (deleted)` suffix so orphans can see removed directories.
    pub cwds: &'a dyn Fn(&[i64]) -> BTreeMap<i64, String>,
    pub stat: &'a dyn Fn(&str) -> io::Result<()>,
    pub now: &'a dyn Fn() -> GoTime,
    /// The working directory; `Err` is Go's text.
    pub getwd: &'a dyn Fn() -> Result<String, String>,
    pub pid: i64,
    pub abs: Option<PathFn<'a>>,
    pub eval_symlinks: Option<PathFn<'a>>,
    /// Asks the running daemon for recorded spawn origins; `None` means no daemon, so every
    /// origin is unknown.
    pub origins: Option<&'a dyn OriginsSource>,
    /// Classifies recorded ancestors; `None` leaves roles empty.
    pub roles: Option<RoleFunc<'a>>,
}

/// Go's `BuildReport`: leftover processes under the roots. Nothing is killed.
pub fn build_report(opts: &ReportOptions, deps: &ReportDeps<'_>) -> Result<Report, String> {
    let roots =
        if opts.roots.is_empty() { vec![(deps.getwd)().map_err(|e| format!("current directory: {e}"))?] } else { opts.roots.clone() };
    let procs = (deps.procs)();
    let pids: Vec<i64> = procs.iter().map(|p| p.pid).collect();
    let resolved = hostload::resolve_roots(&roots, deps.abs, deps.eval_symlinks);
    let cwds = (deps.cwds)(&pids);
    let mut res: FindResult = find(
        &procs,
        &cwds,
        &Options {
            os: deps.os,
            cgroup: deps.cgroup,
            roots: resolved,
            min_age: opts.min_age,
            now: (deps.now)(),
            self_pid: deps.pid,
            stat: Some(deps.stat),
        },
    );
    let mut origins = OriginSource { unavailable: origin::ORIGIN_NO_DAEMON.to_string(), ..OriginSource::default() };
    if opts.no_daemon {
        origins.unavailable = "daemon access is disabled (--no-daemon)".to_string();
    } else if let Some(src) = deps.origins
        && res.total + res.daemon_total > 0
    {
        origins = src.origins(&origin::queries(&res, &procs));
    }
    origin::attach_origins(&mut res.groups, &procs, &origins, deps.roles);
    Ok(Report {
        roots,
        groups: res.groups,
        total: res.total,
        daemon_total: res.daemon_total,
        skipped: res.skipped,
        limitations: LIMITATIONS.iter().map(|s| s.to_string()).collect(),
    })
}
