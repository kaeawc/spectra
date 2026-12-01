//! Long-idle holders (Go's `internal/idle`): processes under a directory root (or named by pid)
//! that have been alive a while but, together with every descendant, used almost no CPU over a
//! measured window. A build-slot or lock holder doing real work shows CPU or busy children; one
//! that is stuck waiting shows neither. This is evidence only; nothing is ever signalled.
//!
//! - [`find`]: the topmost idle processes in one [`Sample`].
//! - [`sample`]: per-process CPU over a window, on macOS and Linux.
//! - [`wait`]: cheap evidence of what a process is blocked on.
//! - [`report`]: the document `spectra idle --json` prints.

pub mod report;
pub mod sample;
pub mod wait;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use spectra_base::gojson::{self, GoTime};

use crate::process::{Info, sub_nanos};

pub use report::{LIMITATIONS, MIN_WINDOW, Report, ReportDeps, ReportOptions, build_report};
pub use sample::{HostSampler, parse_cpu_time, parse_ps_times};
pub use wait::{WaitReader, is_lock_path};

/// CPU figures are deltas over [`Sample::window`]. Any other basis (a lifetime or decaying
/// average) is not evidence of idleness now.
pub const BASIS_WINDOW: &str = "window";

const MAX_CHAIN: usize = 64;
const MAX_DESCENDANTS: usize = 64;
/// Absorbs the whole-second precision of start times.
const START_TOLERANCE_NS: i64 = 1_000_000_000;
const DELETED_SUFFIX: &str = " (deleted)";

/// A directory as typed plus its symlink-resolved form; kernels report resolved working
/// directories.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Root {
    pub path: String,
    pub resolved: String,
}

/// Whether a cwd is inside any of the roots (a root's typed and resolved spellings).
pub type UnderFn<'a> = &'a dyn Fn(&str, &[String]) -> bool;

/// What [`find`] looks for (Go's `Options`).
pub struct Options<'a> {
    pub roots: Vec<Root>,
    pub pids: Vec<i64>,
    pub min_age: Duration,
    /// Summed over the process and all its descendants.
    pub max_cpu_pct: f64,
    pub now: GoTime,
    /// Excluded with its ancestors and descendants.
    pub self_pid: i64,
    /// `None` compares by path component only; the CLI passes owner's matcher, which also
    /// compares file identity on macOS.
    pub under: Option<UnderFn<'a>>,
}

/// A process table with CPU measured over a window.
#[derive(Clone, Debug, Default)]
pub struct Sample {
    pub procs: Vec<Info>,
    /// Percent of one CPU over `window` by pid. A missing pid means its CPU could not be
    /// measured, which never counts as idle.
    pub cpu: BTreeMap<i64, f64>,
    pub window: Duration,
    pub basis: String,
}

/// One ancestor in a parent chain.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Link {
    pub pid: i64,
    pub command: String,
}

/// Cheap evidence of what a process is blocked on.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Wait {
    /// Linux kernel wait channel.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub wchan: String,
    /// Open files named like locks.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub lock_files: Vec<String>,
}

/// One descendant of an idle holder.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Member {
    pub pid: i64,
    pub ppid: i64,
    pub command: String,
    pub cpu_pct: f64,
    /// Go's `omitempty` never omits a `time.Time`; the zero time prints.
    pub started: GoTime,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wait: Option<Wait>,
}

/// One idle process and its (equally idle) subtree.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Holder {
    pub pid: i64,
    pub ppid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub user: String,
    pub command: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub command_line: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub cwd: String,
    /// The root it is under, or `pid`.
    pub matched: String,
    pub started: GoTime,
    pub age_seconds: i64,
    pub cpu_pct: f64,
    pub tree_cpu_pct: f64,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub descendants: Vec<Member>,
    /// The full count when `descendants` was capped.
    pub descendants_total: i64,
    /// Nearest parent first.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub chain: Vec<Link>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wait: Option<Wait>,
}

/// The outcome of [`find`]. The counts are of in-scope processes that were not reported, by
/// reason.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FindResult {
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub holders: Vec<Holder>,
    pub checked: i64,
    #[serde(rename = "skipped_young")]
    pub young: i64,
    #[serde(rename = "skipped_busy")]
    pub busy: i64,
    #[serde(rename = "skipped_unmeasured")]
    pub unmeasured: i64,
    /// Idle processes folded into an idle ancestor's subtree.
    pub nested: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub missing_pids: Vec<i64>,
}

impl FindResult {
    /// Every reported holder and listed descendant, for wait evidence (Go's `Pids`).
    pub fn pids(&self) -> Vec<i64> {
        self.holders.iter().flat_map(|h| std::iter::once(h.pid).chain(h.descendants.iter().map(|d| d.pid))).collect()
    }

    /// Fills `wait` on holders and descendants from `waits` (Go's `AttachWaits`).
    pub fn attach_waits(&mut self, waits: &BTreeMap<i64, Wait>) {
        for h in &mut self.holders {
            h.wait = waits.get(&h.pid).cloned();
            for d in &mut h.descendants {
                d.wait = waits.get(&d.pid).cloned();
            }
        }
    }
}

enum Verdict {
    Idle,
    Young,
    Busy,
    Unmeasured,
}

struct Table<'a> {
    by_pid: HashMap<i64, &'a Info>,
    children: HashMap<i64, Vec<i64>>,
}

impl<'a> Table<'a> {
    fn new(procs: &'a [Info]) -> Table<'a> {
        let by_pid: HashMap<i64, &Info> = procs.iter().map(|p| (p.pid, p)).collect();
        let mut children: HashMap<i64, Vec<i64>> = HashMap::new();
        for p in procs.iter().filter(|p| p.ppid != p.pid) {
            children.entry(p.ppid).or_default().push(p.pid);
        }
        for c in children.values_mut() {
            c.sort_unstable();
        }
        Table { by_pid, children }
    }

    /// Every pid below `pid`, breadth first.
    fn descendants(&self, pid: i64) -> Vec<i64> {
        let mut out = Vec::new();
        let mut seen = HashSet::from([pid]);
        let mut queue = std::collections::VecDeque::from([pid]);
        while let Some(cur) = queue.pop_front() {
            for &c in self.children.get(&cur).into_iter().flatten() {
                if seen.insert(c) {
                    out.push(c);
                    queue.push_back(c);
                }
            }
        }
        out
    }

    fn chain(&self, ppid: i64) -> Vec<Link> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut pid = ppid;
        while pid > 0 && !seen.contains(&pid) && out.len() < MAX_CHAIN {
            seen.insert(pid);
            let Some(p) = self.by_pid.get(&pid) else { break };
            out.push(Link { pid, command: p.command.clone() });
            pid = p.ppid;
        }
        out
    }

    /// Spectra, its ancestors (the shell waiting on it is idle by construction) and its
    /// descendants (the tools it runs).
    fn self_family(&self, self_pid: i64) -> HashSet<i64> {
        let mut out = HashSet::new();
        if self_pid <= 0 {
            return out;
        }
        out.insert(self_pid);
        let ppid = self.by_pid.get(&self_pid).map_or(0, |p| p.ppid);
        out.extend(self.chain(ppid).into_iter().map(|l| l.pid));
        out.extend(self.descendants(self_pid));
        out
    }
}

/// Go's `Find`: the topmost idle processes in scope. Nothing is reported unless CPU was measured
/// over a window.
pub fn find(s: &Sample, cwds: &BTreeMap<i64, String>, opts: &Options<'_>) -> FindResult {
    let mut res = FindResult::default();
    let t = Table::new(&s.procs);
    res.missing_pids = opts.pids.iter().copied().filter(|pid| !t.by_pid.contains_key(pid)).collect();
    let excluded = t.self_family(opts.self_pid);
    let wanted: BTreeSet<i64> = opts.pids.iter().copied().collect();
    let mut procs: Vec<&Info> = s.procs.iter().collect();
    procs.sort_by_key(|p| p.pid);
    let mut idle = HashSet::new();
    let mut found = Vec::new();
    for p in procs {
        if excluded.contains(&p.pid) {
            continue;
        }
        let cwd = cwds.get(&p.pid).map_or("", String::as_str);
        let cwd = cwd.strip_suffix(DELETED_SUFFIX).unwrap_or(cwd);
        let matched = scope(p.pid, cwd, &wanted, opts);
        if matched.is_empty() {
            continue;
        }
        res.checked += 1;
        let (v, tree) = judge(&t, p, s, opts);
        match v {
            Verdict::Young => res.young += 1,
            Verdict::Busy => res.busy += 1,
            Verdict::Unmeasured => res.unmeasured += 1,
            Verdict::Idle => {
                idle.insert(p.pid);
                found.push(new_holder(&t, p, s, cwd, &matched, &tree, &opts.now));
            }
        }
    }
    for h in found {
        if h.chain.iter().any(|l| idle.contains(&l.pid)) {
            res.nested += 1;
            continue;
        }
        res.holders.push(h);
    }
    res
}

/// Why `p` is in scope: an explicit pid, or the root its cwd is under; empty when it is not.
fn scope(pid: i64, cwd: &str, wanted: &BTreeSet<i64>, opts: &Options<'_>) -> String {
    if wanted.contains(&pid) {
        return "pid".to_string();
    }
    if cwd.is_empty() {
        return String::new();
    }
    for r in &opts.roots {
        let mut spellings = vec![r.path.clone()];
        if !r.resolved.is_empty() && r.resolved != r.path {
            spellings.push(r.resolved.clone());
        }
        let hit = match opts.under {
            Some(under) => under(cwd, &spellings),
            None => spellings.iter().any(|s| under_path(cwd, s)),
        };
        if hit {
            return r.path.clone();
        }
    }
    String::new()
}

fn under_path(p: &str, root: &str) -> bool {
    if root == "/" {
        return p.starts_with('/');
    }
    p == root || p.strip_prefix(root).is_some_and(|rest| rest.starts_with('/'))
}

fn ns(d: Duration) -> i64 {
    i64::try_from(d.as_nanos()).unwrap_or(i64::MAX)
}

/// Decides whether `p` and its whole subtree are idle. A descendant that started during the
/// window counts as activity: a wrapper that keeps spawning short tasks is working even if no
/// single sample is busy. That is checked before CPU coverage, because a child born during the
/// window is often gone (or unmeasured) by the second reading.
fn judge(t: &Table<'_>, p: &Info, s: &Sample, opts: &Options<'_>) -> (Verdict, Vec<i64>) {
    if s.basis != BASIS_WINDOW || s.window.is_zero() {
        return (Verdict::Unmeasured, Vec::new());
    }
    if p.start_time.is_zero() {
        return (Verdict::Unmeasured, Vec::new());
    }
    let now = opts.now.instant.as_nanosecond();
    if sub_nanos(now, p.start_time.instant.as_nanosecond()) < ns(opts.min_age) {
        return (Verdict::Young, Vec::new());
    }
    let tree = t.descendants(p.pid);
    let window_start = now - i128::from(ns(s.window)) - i128::from(START_TOLERANCE_NS);
    if tree.iter().any(|pid| t.by_pid[pid].start_time.instant.as_nanosecond() > window_start) {
        return (Verdict::Busy, Vec::new());
    }
    let mut total = 0.0;
    for pid in std::iter::once(p.pid).chain(tree.iter().copied()) {
        let Some(c) = s.cpu.get(&pid) else { return (Verdict::Unmeasured, Vec::new()) };
        total += c;
    }
    if total >= opts.max_cpu_pct {
        return (Verdict::Busy, Vec::new());
    }
    (Verdict::Idle, tree)
}

fn new_holder(t: &Table<'_>, p: &Info, s: &Sample, cwd: &str, matched: &str, tree: &[i64], now: &GoTime) -> Holder {
    let cpu = |pid: i64| s.cpu.get(&pid).copied().unwrap_or(0.0);
    let mut h = Holder {
        pid: p.pid,
        ppid: p.ppid,
        user: p.user.clone(),
        command: p.command.clone(),
        command_line: p.full_command_line.clone(),
        cwd: cwd.to_string(),
        matched: matched.to_string(),
        started: p.start_time,
        age_seconds: sub_nanos(now.instant.as_nanosecond(), p.start_time.instant.as_nanosecond()) / 1_000_000_000,
        cpu_pct: cpu(p.pid),
        tree_cpu_pct: cpu(p.pid),
        chain: t.chain(p.ppid),
        descendants_total: tree.len() as i64,
        ..Holder::default()
    };
    for &pid in tree {
        let d = t.by_pid[&pid];
        h.tree_cpu_pct += cpu(pid);
        if h.descendants.len() < MAX_DESCENDANTS {
            h.descendants.push(Member {
                pid,
                ppid: d.ppid,
                command: d.command.clone(),
                cpu_pct: cpu(pid),
                started: d.start_time,
                wait: None,
            });
        }
    }
    h
}

#[cfg(test)]
mod tests;
