//! CI runner attribution (Go's `ci.go`): work run by a self-hosted GitHub Actions, GitLab or
//! Buildkite runner on this host, found by process name, work-tree cwd, or ancestry.

use std::collections::{BTreeMap, HashMap, HashSet};

use super::analyze::ProcRow;
use crate::pressure::gopath;
use crate::process::Info;

/// The cause kind for work run by a self-hosted CI runner on this host.
pub const CAUSE_CI_RUNNER: &str = "ci-runner";
/// The matching process family kind.
pub const FAMILY_CI_RUNNER: &str = "ci-runner";

pub const RUNNER_GITHUB_ACTIONS: &str = "GitHub Actions";
pub const RUNNER_GITLAB: &str = "GitLab";
pub const RUNNER_BUILDKITE: &str = "Buildkite";

const MAX_ANCESTOR_HOPS: usize = 64;

/// A runner's lowercased process name and its label. Its descendants are that runner's work.
const RUNNER_BINARIES: &[(&str, &str)] = &[
    ("runner.worker", RUNNER_GITHUB_ACTIONS),
    ("runner.listener", RUNNER_GITHUB_ACTIONS),
    ("gitlab-runner", RUNNER_GITLAB),
    ("buildkite-agent", RUNNER_BUILDKITE),
];

/// A process attributed to a CI runner. `repo` is the job's repository directory when a cwd
/// names it, else empty.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CiWork {
    pub runner: &'static str,
    pub repo: String,
}

fn runner_binary(name: &str) -> Option<&'static str> {
    let lower = gopath::base(name).to_lowercase();
    RUNNER_BINARIES.iter().find(|(n, _)| *n == lower).map(|(_, l)| *l)
}

fn runner_label(p: &Info) -> Option<&'static str> {
    if let Some(l) = runner_binary(&p.command) {
        return Some(l);
    }
    if p.executable_path.is_empty() { None } else { runner_binary(&p.executable_path) }
}

/// Go's `GitHubWorkRepo`: the repository directory for a cwd under a self-hosted GitHub Actions
/// work tree (`<dir starting actions-runner>/_work/`). The checkout is `_work/<repo>/<repo>`; a
/// cwd in the outer directory or a runner-internal one (`_work/_temp`, `_work/_actions`) yields
/// the outer directory or `""` respectively. The flag reports whether `cwd` is under `_work` at
/// all.
pub fn github_work_repo(cwd: &str) -> (String, bool) {
    let parts: Vec<&str> = cwd.split('/').collect();
    let mut i = 1;
    while i + 1 < parts.len() {
        if parts[i + 1] != "_work" || !parts[i].to_lowercase().starts_with("actions-runner") {
            i += 1;
            continue;
        }
        let rest = &parts[(i + 2).min(parts.len())..];
        if rest.is_empty() || rest[0].is_empty() || rest[0].starts_with('_') {
            return (String::new(), true);
        }
        let mut end = i + 3;
        if rest.len() > 1 && rest[1] == rest[0] {
            end += 1;
        }
        return (parts[..end].join("/"), true);
    }
    (String::new(), false)
}

/// Attributes `p` from its own name or cwd.
fn direct_ci(p: &Info, cwd: &str) -> Option<CiWork> {
    let (repo, under_work) = github_work_repo(cwd);
    if let Some(l) = runner_label(p) {
        return Some(CiWork { runner: l, repo });
    }
    under_work.then_some(CiWork { runner: RUNNER_GITHUB_ACTIONS, repo })
}

/// Go's `attributeCI`: pid to CI work for every process that is a runner, runs under a runner
/// work tree, or descends from either.
pub(crate) fn attribute_ci(procs: &[Info], cwds: &BTreeMap<i64, String>) -> HashMap<i64, CiWork> {
    let by_pid: HashMap<i64, &Info> = procs.iter().map(|p| (p.pid, p)).collect();
    procs.iter().filter_map(|p| ci_for(p, &by_pid, cwds).map(|w| (p.pid, w))).collect()
}

fn cwd_of(cwds: &BTreeMap<i64, String>, pid: i64) -> &str {
    cwds.get(&pid).map_or("", String::as_str)
}

/// Walks `p` and its ancestors, nearest first. The runner label comes from the nearest
/// attributable process; the repo from the nearest cwd under a work tree, so a job step's
/// checkout wins over the runner's own cwd.
fn ci_for(p: &Info, by_pid: &HashMap<i64, &Info>, cwds: &BTreeMap<i64, String>) -> Option<CiWork> {
    let mut found: Option<CiWork> = None;
    for cur in std::iter::once(p).chain(ancestors_of(p, by_pid)) {
        let Some(w) = direct_ci(cur, cwd_of(cwds, cur.pid)) else { continue };
        let f = found.get_or_insert_with(|| w.clone());
        if f.repo.is_empty() {
            f.repo = w.repo;
        }
        if !f.repo.is_empty() {
            break;
        }
    }
    found
}

/// The process start time: `started_at`, else `start_time`; zero when unknown.
pub(crate) fn start_of(p: &Info) -> spectra_base::gojson::GoTime {
    if p.started_at.is_zero() { p.start_time } else { p.started_at }
}

/// `p`'s parent chain, nearest first. It stops at a missing parent, a cycle, or a parent that
/// started after its child (PID reuse).
pub(crate) fn ancestors_of<'a>(p: &'a Info, by_pid: &HashMap<i64, &'a Info>) -> Vec<&'a Info> {
    let mut out = Vec::new();
    let mut seen = HashSet::from([p.pid]);
    let mut cur = p;
    while out.len() < MAX_ANCESTOR_HOPS {
        let Some(&parent) = by_pid.get(&cur.ppid) else { break };
        if seen.contains(&parent.pid) {
            break;
        }
        let (ps, cs) = (start_of(parent), start_of(cur));
        if !ps.is_zero() && !cs.is_zero() && ps.instant > cs.instant {
            break;
        }
        seen.insert(parent.pid);
        out.push(parent);
        cur = parent;
    }
    out
}

pub(crate) fn ci_family_name(runner: &str) -> String {
    format!("{runner} runner")
}

/// All work of one runner kind. Several runner installs often build the same repository at once,
/// and only their sum says how much of the host CI is using, so jobs are summed rather than
/// ranked apart.
pub(crate) struct CiGroup {
    pub runner: &'static str,
    pub cpu: f64,
    pub repos: BTreeMap<String, f64>,
    /// Index of the heaviest row.
    pub top: Option<usize>,
}

impl CiGroup {
    pub fn new(runner: &'static str) -> CiGroup {
        CiGroup { runner, cpu: 0.0, repos: BTreeMap::new(), top: None }
    }

    pub fn add(&mut self, rows: &[ProcRow], i: usize, repo: &str) {
        let r = &rows[i];
        self.cpu += r.cpu_pct;
        if !repo.is_empty() {
            *self.repos.entry(repo.to_string()).or_insert(0.0) += r.cpu_pct;
        }
        if self.top.is_none_or(|t| r.cpu_pct > rows[t].cpu_pct) {
            self.top = Some(i);
        }
    }

    /// The job directory using the most CPU, or `""`; ties go to the smaller name.
    pub fn heaviest_repo(&self) -> String {
        let mut best: Option<(&String, f64)> = None;
        for (repo, &cpu) in &self.repos {
            if best.is_none_or(|(b, bc)| cpu > bc || (cpu == bc && repo < b)) {
                best = Some((repo, cpu));
            }
        }
        best.map(|(r, _)| r.clone()).unwrap_or_default()
    }

    pub fn cause_detail(&self, rows: &[ProcRow]) -> String {
        let where_ = match self.repos.len() {
            0 => "on this host".to_string(),
            1 => format!("in {}", self.heaviest_repo()),
            n => format!("across {n} job directories (most in {})", self.heaviest_repo()),
        };
        let top = self.top.map(|t| &rows[t]);
        format!(
            "CI runner ({}) work {where_} leads the CPU table; top process {} (pid {})",
            self.runner,
            top.map_or("", |t| t.command.as_str()),
            top.map_or(0, |t| t.pid)
        )
    }
}
