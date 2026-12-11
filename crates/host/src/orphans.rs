//! Processes left behind by deleted worktrees and finished jobs (Go's `internal/orphans`):
//! reparented to pid 1 with a working directory under a root.
//!
//! - [`find`]: the candidates in one process snapshot, grouped by worktree.
//! - [`origin`]: how each candidate started, from the daemon's recorded spawns.
//! - [`report`]: the document `spectra orphans --json` prints.

pub mod origin;
pub mod report;

use std::collections::{BTreeMap, HashMap};
use std::io::{self, ErrorKind};
use std::time::Duration;

use serde::Serialize;
use spectra_base::gojson::{self, GoDuration, GoTime};
use spectra_base::hostos::Kind;

use crate::hostload::{self, collect::DELETED_SUFFIX};
use crate::lineage;
use crate::pressure::gopath;
use crate::process::{Info, sub_nanos};

pub use origin::{Ancestor, Origin, OriginSource, OriginsSource};
pub use report::{DEFAULT_MIN_AGE, LIMITATIONS, Report, ReportDeps, ReportOptions, build_report};

/// Stats a path: `Ok` when it exists.
pub type StatFn<'a> = &'a dyn Fn(&str) -> io::Result<()>;

/// What [`find`] looks for (Go's `Options`).
pub struct Options<'a> {
    /// Picks the reparent rule ([`lineage::reparented_on`]); [`Kind::Unknown`] is the host.
    pub os: Kind,
    pub roots: Vec<hostload::Root>,
    pub min_age: Duration,
    pub now: GoTime,
    pub self_pid: i64,
    /// The error from stat-ing a path; `None` assumes every path exists. Only
    /// [`ErrorKind::NotFound`] counts as missing.
    pub stat: Option<StatFn<'a>>,
}

/// One orphan candidate (Go's `Process`).
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Process {
    pub pid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub user: String,
    pub age_seconds: i64,
    pub rss_kib: i64,
    pub cpu_pct: f64,
    pub cwd: String,
    pub cwd_missing: bool,
    pub cwd_unreadable: bool,
    pub command: String,
    pub command_line: String,
    pub descendants: i64,
    pub subtree_rss_kib: i64,
    pub daemon_by_design: bool,
    /// Set by [`origin::attach_origins`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
}

/// The candidates of one worktree. `rss_kib` sums the subtree RSS of the non-daemon candidates;
/// candidates are never each other's descendants, so nothing is counted twice.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Group {
    pub root: String,
    pub worktree: String,
    pub worktree_removed: bool,
    pub processes: Vec<Process>,
    pub rss_kib: i64,
}

/// The outcome of [`find`]. `total` counts non-daemon candidates only; `daemon_total` counts the
/// probably-intentional ones.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FindResult {
    pub groups: Vec<Group>,
    pub total: i64,
    pub daemon_total: i64,
    /// Reparented processes whose cwd could not be read.
    pub skipped: i64,
}

/// Every non-daemon candidate pid in report order (Go's `Result.PIDs`).
pub fn pids(groups: &[Group]) -> Vec<i64> {
    groups.iter().flat_map(|g| g.processes.iter().filter(|p| !p.daemon_by_design).map(|p| p.pid)).collect()
}

/// Go's `Find`: the orphan candidates in `procs`. `cwds` maps pid to working directory; a missing
/// entry counts as unreadable.
pub fn find(procs: &[Info], cwds: &BTreeMap<i64, String>, opts: &Options<'_>) -> FindResult {
    let excluded = self_and_ancestors(procs, opts.self_pid);
    let always = |_: &str| Ok(());
    let stat: &dyn Fn(&str) -> io::Result<()> = opts.stat.unwrap_or(&always);
    let exists = |p: &str| stat(p).is_ok();
    let mut res = FindResult::default();
    let mut groups: BTreeMap<(String, String), Group> = BTreeMap::new();
    let by_pid: HashMap<i64, &Info> = procs.iter().map(|p| (p.pid, p)).collect();
    let first = first_in_cgroup(procs, opts);
    for p in procs {
        if excluded.contains_key(&p.pid)
            || (lineage::reparented_on(opts.os, p, by_pid.get(&p.ppid).copied()).is_empty() && !left_in_service(p, &first, opts))
            || too_young(p, opts)
        {
            continue;
        }
        let cwd = cwds.get(&p.pid).map(String::as_str).unwrap_or("");
        if cwd.is_empty() {
            res.skipped += 1;
            continue;
        }
        let (cwd, deleted) = match cwd.strip_suffix(DELETED_SUFFIX) {
            Some(c) => (c, true),
            None => (cwd, false),
        };
        let root = hostload::match_root(cwd, &opts.roots);
        if root.is_empty() {
            continue;
        }
        let (wt, removed) = worktree_of(cwd, &exists);
        let g = groups.entry((root.clone(), wt.clone())).or_insert_with(|| Group {
            root,
            worktree: wt,
            worktree_removed: removed,
            ..Group::default()
        });
        let mut row = new_process(p, cwd, cwd_state(cwd, deleted, stat), &opts.now);
        (row.descendants, row.subtree_rss_kib) = subtree(procs, p.pid);
        let daemon = row.daemon_by_design;
        let subtree_rss = row.subtree_rss_kib;
        g.processes.push(row);
        if daemon {
            res.daemon_total += 1;
            continue;
        }
        g.rss_kib += subtree_rss;
        res.total += 1;
    }
    res.groups = sort_groups(groups);
    res
}

#[derive(Clone, Copy, Default)]
struct CwdStatus {
    missing: bool,
    unreadable: bool,
}

fn cwd_state(cwd: &str, deleted: bool, stat: &dyn Fn(&str) -> io::Result<()>) -> CwdStatus {
    if deleted {
        return CwdStatus { missing: true, unreadable: false };
    }
    match stat(cwd) {
        Ok(()) => CwdStatus::default(),
        Err(e) if e.kind() == ErrorKind::NotFound => CwdStatus { missing: true, unreadable: false },
        Err(_) => CwdStatus { missing: false, unreadable: true },
    }
}

/// Go's `worktreeOf`: the repo or worktree root for `cwd`. When an ancestor sits directly under a
/// directory named `worktrees`, has no `.git` of its own, and a `.git` exists further up, that
/// ancestor is a removed worktree and is returned instead of the main repo.
fn worktree_of(cwd: &str, exists: &dyn Fn(&str) -> bool) -> (String, bool) {
    let mut removed = String::new();
    let mut p = cwd.to_string();
    loop {
        if exists(&gopath::join(&[&p, ".git"])) {
            if !removed.is_empty() {
                return (removed, true);
            }
            return (p, false);
        }
        let parent = gopath::dir(&p);
        if parent == p {
            if !removed.is_empty() {
                return (removed, true);
            }
            return (cwd.to_string(), false);
        }
        if removed.is_empty() && gopath::base(&parent) == "worktrees" {
            removed = p.clone();
        }
        p = parent;
    }
}

fn self_and_ancestors(procs: &[Info], self_pid: i64) -> HashMap<i64, ()> {
    let mut out = HashMap::from([(self_pid, ())]);
    if let Ok(res) = lineage::build(procs, self_pid) {
        for a in &res.ancestors {
            out.insert(a.pid, ());
        }
    }
    out
}

/// Linux: a child of init inside a `.service` cgroup that is not the cgroup's earliest process.
/// The unit's main process is a child of init that started first; anything its job left behind
/// (a CI step's `nohup cmd &`, a tool run by a service-run agent) was reparented to init but
/// stays in the unit's cgroup, so [`lineage::reparented_on`] does not flag it.
fn left_in_service(p: &Info, first: &HashMap<&str, i64>, opts: &Options<'_>) -> bool {
    opts.os.resolve() == Kind::Linux
        && p.pid > 1
        && p.ppid == 1
        && lineage::under_service(&p.cgroup)
        && age(p, &opts.now) > 0
        && first.get(p.cgroup.as_str()).is_some_and(|&pid| pid != p.pid)
}

/// The earliest-started process of each cgroup (the lower pid on a tie); processes of unknown
/// age are left out, so they neither win nor lose.
fn first_in_cgroup<'a>(procs: &'a [Info], opts: &Options<'_>) -> HashMap<&'a str, i64> {
    let mut oldest: HashMap<&str, (i64, i64)> = HashMap::new();
    for p in procs.iter().filter(|p| !p.cgroup.is_empty()) {
        let a = age(p, &opts.now);
        if a <= 0 {
            continue;
        }
        let e = oldest.entry(p.cgroup.as_str()).or_insert((a, p.pid));
        if a > e.0 || (a == e.0 && p.pid < e.1) {
            *e = (a, p.pid);
        }
    }
    oldest.into_iter().map(|(cg, (_, pid))| (cg, pid)).collect()
}

/// Go's `age`: zero when the collector recorded neither a start time nor elapsed.
fn age(p: &Info, now: &GoTime) -> i64 {
    let since = |t: &GoTime| sub_nanos(now.instant.as_nanosecond(), t.instant.as_nanosecond());
    if !p.start_time.is_zero() {
        since(&p.start_time)
    } else if !p.started_at.is_zero() {
        since(&p.started_at)
    } else {
        p.elapsed.0
    }
}

/// An unknown age is never proof of youth, so it is not filtered.
fn too_young(p: &Info, opts: &Options<'_>) -> bool {
    let a = age(p, &opts.now);
    let min = i64::try_from(opts.min_age.as_nanos()).unwrap_or(i64::MAX);
    a > 0 && a < min
}

fn new_process(p: &Info, cwd: &str, st: CwdStatus, now: &GoTime) -> Process {
    let cpu = if p.cpu_pct == 0.0 { p.cpu_percent } else { p.cpu_pct };
    let line = if p.full_command_line.is_empty() { &p.command } else { &p.full_command_line };
    Process {
        pid: p.pid,
        user: p.user.clone(),
        age_seconds: age(p, now) / GoDuration::from_std(Duration::from_secs(1)).0,
        rss_kib: p.rss_kib,
        cpu_pct: cpu,
        cwd: cwd.to_string(),
        cwd_missing: st.missing,
        cwd_unreadable: st.unreadable,
        command: p.command.clone(),
        command_line: line.clone(),
        daemon_by_design: daemon_by_design(p),
        ..Process::default()
    }
}

const DAEMON_NAMES: &[&str] =
    &["tmux", "screen", "adb", "emulator", "caffeinate", "ssh-agent", "gpg-agent", "dockerd", "containerd", "colima", "syncthing"];

const DAEMON_PREFIXES: &[&str] = &["qemu-system-", "lima"];

/// Go's `daemonByDesign`: tools that detach from their parent on purpose.
fn daemon_by_design(p: &Info) -> bool {
    [p.command.as_str(), p.executable_path.as_str()]
        .into_iter()
        .any(|n| !n.is_empty() && daemon_name(&gopath::base(n.trim()).to_lowercase(), &p.full_command_line))
}

fn daemon_name(base: &str, cmdline: &str) -> bool {
    DAEMON_NAMES.contains(&base)
        || DAEMON_PREFIXES.iter().any(|pre| base.starts_with(pre))
        || (base == "java" && (cmdline.contains("GradleDaemon") || cmdline.contains("KotlinCompileDaemon")))
}

fn subtree(procs: &[Info], pid: i64) -> (i64, i64) {
    match lineage::build(procs, pid) {
        Ok(res) => (res.tree.count - 1, res.tree.subtree_rss_kib),
        Err(_) => (0, 0),
    }
}

fn sort_groups(m: BTreeMap<(String, String), Group>) -> Vec<Group> {
    let mut out: Vec<Group> = m.into_values().collect();
    for g in &mut out {
        g.processes.sort_by(|a, b| b.subtree_rss_kib.cmp(&a.subtree_rss_kib).then(a.pid.cmp(&b.pid)));
    }
    out.sort_by(|a, b| b.rss_kib.cmp(&a.rss_kib).then_with(|| a.root.cmp(&b.root)).then_with(|| a.worktree.cmp(&b.worktree)));
    out
}

#[cfg(test)]
mod tests;
