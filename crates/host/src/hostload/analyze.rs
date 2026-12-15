//! Attribution of host CPU and RSS to processes, families and repo worktrees (Go's
//! `analyze.go`).

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};
use spectra_base::gojson::{self, GoDuration, GoTime};

use super::ci::{CAUSE_CI_RUNNER, CiGroup, CiWork, FAMILY_CI_RUNNER, attribute_ci, ci_family_name};
use super::devices::{Devices, collect_devices};
use crate::pressure::gopath;
use crate::process::{self, Info};

/// The bucket for processes whose cwd could not be read.
pub const UNKNOWN_DIR: &str = "unknown";

/// The summed CPU of the leading group below which the host is considered to have no meaningful
/// load to attribute.
const IDLE_CPU_PCT: f64 = 10.0;

pub const CAUSE_INDEXING: &str = "indexing";
pub const CAUSE_ROOTS: &str = "roots";
pub const CAUSE_OTHER: &str = "other";
pub const CAUSE_NONE: &str = "none";
pub const CAUSE_DISK: &str = "disk";

/// A worktree root as typed, plus its symlink-resolved form (`lsof` reports resolved cwds, such
/// as `/private/tmp` for `/tmp`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Root {
    pub path: String,
    pub resolved: String,
}

/// What [`analyze`] reads besides the processes.
pub struct Options<'a> {
    /// Rows per top table; below 1 means 5.
    pub top_n: i64,
    pub roots: &'a [Root],
    /// Whether a path exists (any entry, symlinks not followed); `None` finds nothing.
    pub exists: Option<&'a dyn Fn(&str) -> bool>,
    pub now: GoTime,
    /// How recent a device start counts as a boot; 0 means [`super::devices::DEFAULT_BOOT_WINDOW`].
    pub boot_window: GoDuration,
}

/// One process in a top table.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProcRow {
    pub pid: i64,
    pub command: String,
    pub cpu_pct: f64,
    pub rss_kib: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub cwd: String,
    pub dir: String,
}

/// One process family.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FamilyRow {
    pub name: String,
    pub kind: String,
    pub members: i64,
    pub cpu_pct: f64,
    pub rss_kib: i64,
}

/// CPU and RSS summed for one directory (repo root or bare cwd).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DirUsage {
    pub dir: String,
    pub procs: i64,
    pub cpu_pct: f64,
    pub rss_kib: i64,
}

/// What leads the CPU load.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Cause {
    pub kind: String,
    pub detail: String,
    pub cpu_pct: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub root: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub worktree: String,
    /// For kind `ci-runner`: the runner (GitHub Actions, GitLab, Buildkite) ...
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub runner: String,
    /// ... and the job's repository directory.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub repo: String,
}

/// The attribution of host load.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Analysis {
    pub top_cpu: Vec<ProcRow>,
    pub top_rss: Vec<ProcRow>,
    pub families: Vec<FamilyRow>,
    pub dirs: Vec<DirUsage>,
    pub unknown: DirUsage,
    pub cause: Cause,
    pub devices: Devices,
}

/// The CPU Go's `procCPU` scores a process with.
pub(crate) fn proc_cpu(p: &Info) -> f64 {
    if p.cpu_pct != 0.0 { p.cpu_pct } else { p.cpu_percent }
}

/// Go's `Analyze`: attributes load across `procs`. `cwds` maps pid to working directory; a
/// missing or empty entry lands in the unknown bucket.
pub fn analyze(procs: &[Info], cwds: &BTreeMap<i64, String>, opts: &Options<'_>) -> Analysis {
    let n = if opts.top_n < 1 { 5 } else { opts.top_n };
    let none = |_: &str| false;
    let exists: &dyn Fn(&str) -> bool = opts.exists.unwrap_or(&none);
    let mut memo: HashMap<String, String> = HashMap::new();
    let mut rollup = |cwd: &str| -> String {
        if let Some(d) = memo.get(cwd) {
            return d.clone();
        }
        let d = repo_root(cwd, exists);
        memo.insert(cwd.to_string(), d.clone());
        d
    };

    let mut rows: Vec<ProcRow> = Vec::with_capacity(procs.len());
    let mut dirs: HashMap<String, DirUsage> = HashMap::new();
    let mut unknown = DirUsage { dir: UNKNOWN_DIR.to_string(), ..DirUsage::default() };
    for p in procs {
        let cpu = proc_cpu(p);
        let cwd = cwds.get(&p.pid).cloned().unwrap_or_default();
        let mut row = ProcRow { pid: p.pid, command: p.command.clone(), cpu_pct: cpu, rss_kib: p.rss_kib, cwd, dir: String::new() };
        if row.cwd.is_empty() {
            row.dir = UNKNOWN_DIR.to_string();
            unknown.procs += 1;
            unknown.cpu_pct += cpu;
            unknown.rss_kib = unknown.rss_kib.wrapping_add(p.rss_kib);
        } else {
            row.dir = rollup(&row.cwd);
            let u = dirs.entry(row.dir.clone()).or_insert_with(|| DirUsage { dir: row.dir.clone(), ..DirUsage::default() });
            u.procs += 1;
            u.cpu_pct += cpu;
            u.rss_kib = u.rss_kib.wrapping_add(p.rss_kib);
        }
        rows.push(row);
    }

    let by_cpu = sorted_rows(&rows, |x, y| y.cpu_pct.partial_cmp(&x.cpu_pct).unwrap_or(std::cmp::Ordering::Equal));
    let by_rss = sorted_rows(&rows, |x, y| y.rss_kib.cmp(&x.rss_kib));
    let ci = ci_outside_roots(attribute_ci(procs, cwds), cwds, opts.roots);
    Analysis {
        top_cpu: head(by_cpu, n),
        top_rss: head(by_rss, n),
        families: top_families(procs, opts.now, n, &ci),
        dirs: top_dirs(dirs, n),
        cause: classify(&rows, opts.roots, &ci),
        devices: collect_devices(procs, cwds, opts.roots, opts.now, opts.boot_window),
        unknown,
    }
}

/// A stable sort by `cmp`, ties broken by pid.
fn sorted_rows(rows: &[ProcRow], cmp: impl Fn(&ProcRow, &ProcRow) -> std::cmp::Ordering) -> Vec<ProcRow> {
    let mut out = rows.to_vec();
    out.sort_by(|a, b| cmp(a, b).then_with(|| a.pid.cmp(&b.pid)));
    out
}

fn head<T>(mut s: Vec<T>, n: i64) -> Vec<T> {
    s.truncate(usize::try_from(n).unwrap_or(usize::MAX));
    s
}

/// Drops CI attribution from processes whose cwd is under a `--root`, so a lane's own work is
/// never reported as the runner's.
fn ci_outside_roots(mut ci: HashMap<i64, CiWork>, cwds: &BTreeMap<i64, String>, roots: &[Root]) -> HashMap<i64, CiWork> {
    ci.retain(|pid, _| match_root(cwds.get(pid).map_or("", String::as_str), roots).is_empty());
    ci
}

/// Groups CI runner work into one `ci-runner` family per runner and everything else through
/// [`process::group_families`].
fn top_families(procs: &[Info], now: GoTime, n: i64, ci: &HashMap<i64, CiWork>) -> Vec<FamilyRow> {
    let mut rest: Vec<Info> = Vec::with_capacity(procs.len());
    let mut runners: BTreeMap<&'static str, FamilyRow> = BTreeMap::new();
    for p in procs {
        let Some(w) = ci.get(&p.pid) else {
            rest.push(p.clone());
            continue;
        };
        let f = runners.entry(w.runner).or_insert_with(|| FamilyRow {
            name: ci_family_name(w.runner),
            kind: FAMILY_CI_RUNNER.to_string(),
            ..FamilyRow::default()
        });
        f.members += 1;
        f.cpu_pct += proc_cpu(p);
        f.rss_kib = f.rss_kib.wrapping_add(p.rss_kib);
    }
    let mut out: Vec<FamilyRow> = process::group_families(&rest, now.instant, 1)
        .into_iter()
        .map(|f| FamilyRow { name: f.name, kind: f.kind, members: f.members, cpu_pct: f.cpu_pct, rss_kib: f.rss_kib })
        .collect();
    out.extend(runners.into_values());
    out.sort_by(|a, b| {
        if a.cpu_pct != b.cpu_pct {
            return b.cpu_pct.partial_cmp(&a.cpu_pct).unwrap_or(std::cmp::Ordering::Equal);
        }
        match (a.kind == FAMILY_CI_RUNNER, b.kind == FAMILY_CI_RUNNER) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            _ => std::cmp::Ordering::Equal,
        }
    });
    head(out, n)
}

fn top_dirs(dirs: HashMap<String, DirUsage>, n: i64) -> Vec<DirUsage> {
    let mut out: Vec<DirUsage> = dirs.into_values().collect();
    out.sort_by(|a, b| {
        b.cpu_pct
            .partial_cmp(&a.cpu_pct)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.rss_kib.cmp(&a.rss_kib))
            .then_with(|| a.dir.cmp(&b.dir))
    });
    head(out, n)
}

/// Go's `RepoRoot`: the nearest ancestor of `cwd` holding a `.git` entry (file or directory, so
/// linked worktrees match), or `cwd` itself when there is none.
pub fn repo_root(cwd: &str, exists: &dyn Fn(&str) -> bool) -> String {
    let mut p = cwd.to_string();
    loop {
        if exists(&gopath::join(&[&p, ".git"])) {
            return p;
        }
        let parent = gopath::dir(&p);
        if parent == p {
            return cwd.to_string();
        }
        p = parent;
    }
}

pub(crate) fn is_indexer(cmd: &str) -> bool {
    let c = gopath::base(cmd).to_lowercase();
    matches!(c.as_str(), "mds" | "mds_stores" | "fseventsd")
        || c.starts_with("mdworker")
        || c.starts_with("tracker-miner")
        || c.starts_with("baloo")
}

pub(crate) fn under_root(cwd: &str, root: &str) -> bool {
    cwd == root || cwd.starts_with(&format!("{}/", root.strip_suffix('/').unwrap_or(root)))
}

/// Go's `MatchRoot`: the root as the user typed it when `cwd` is under either its typed or
/// symlink-resolved form, else `""`.
pub fn match_root(cwd: &str, roots: &[Root]) -> String {
    if cwd.is_empty() {
        return String::new();
    }
    for r in roots {
        if under_root(cwd, &gopath::clean(&r.path)) || (!r.resolved.is_empty() && under_root(cwd, &gopath::clean(&r.resolved))) {
            return r.path.clone();
        }
    }
    String::new()
}

#[derive(Default)]
struct DirGroup {
    cpu: f64,
    root: String,
    /// Index of the heaviest row.
    top: Option<usize>,
}

impl DirGroup {
    fn add(&mut self, rows: &[ProcRow], i: usize, roots: &[Root]) {
        let r = &rows[i];
        self.cpu += r.cpu_pct;
        if self.root.is_empty() {
            self.root = match_root(&r.cwd, roots);
        }
        if self.top.is_none_or(|t| r.cpu_pct > rows[t].cpu_pct) {
            self.top = Some(i);
        }
    }
}

struct Candidate {
    cpu: f64,
    cause: Cause,
}

#[derive(Default)]
struct Groups {
    indexing: f64,
    indexers: Vec<String>,
    dirs: BTreeMap<String, DirGroup>,
    ci: BTreeMap<&'static str, CiGroup>,
    singles: Vec<usize>,
}

/// Go's `classify`: sums CPU per candidate group over every collected row (all indexers
/// together, each CI runner, each directory, each remaining single process) and names the
/// largest. Ties prefer indexing, then directories under a `--root`, then CI runner work, then
/// other directories, then single processes. CI attribution never covers a cwd under a
/// `--root`, so a leading lane still wins over runner work.
fn classify(rows: &[ProcRow], roots: &[Root], ci: &HashMap<i64, CiWork>) -> Cause {
    let mut g = Groups::default();
    for i in 0..rows.len() {
        g.add(rows, i, roots, ci);
    }
    let mut lead = Candidate { cpu: 0.0, cause: Cause::default() };
    for c in g.candidates(rows) {
        if c.cpu > lead.cpu {
            lead = c;
        }
    }
    if lead.cause.kind == CAUSE_CI_RUNNER
        && let Some(c) = g.root_beats_ci(rows, &lead)
    {
        lead = c;
    }
    if lead.cpu < IDLE_CPU_PCT {
        return Cause {
            kind: CAUSE_NONE.to_string(),
            cpu_pct: lead.cpu,
            detail: format!("host is idle: leading group uses under {IDLE_CPU_PCT:.0}% CPU"),
            ..Cause::default()
        };
    }
    lead.cause
}

struct RootTotal {
    cpu: f64,
    dir: String,
    heavy: f64,
    members: i64,
}

impl Groups {
    fn add(&mut self, rows: &[ProcRow], i: usize, roots: &[Root], ci: &HashMap<i64, CiWork>) {
        let r = &rows[i];
        let w = ci.get(&r.pid);
        if is_indexer(&r.command) {
            self.indexing += r.cpu_pct;
            self.indexers.push(gopath::base(&r.command));
        } else if let Some(w) = w {
            self.ci.entry(w.runner).or_insert_with(|| CiGroup::new(w.runner)).add(rows, i, &w.repo);
        } else if r.dir == UNKNOWN_DIR || r.dir == "/" {
            // A cwd of "/" says nothing about who is running; judge by process.
            self.singles.push(i);
        } else {
            self.dirs.entry(r.dir.clone()).or_default().add(rows, i, roots);
        }
    }

    fn candidates(&self, rows: &[ProcRow]) -> Vec<Candidate> {
        let mut out = vec![Candidate {
            cpu: self.indexing,
            cause: Cause {
                kind: CAUSE_INDEXING.to_string(),
                cpu_pct: self.indexing,
                detail: format!("indexing leads the CPU table ({})", self.indexers.join(", ")),
                ..Cause::default()
            },
        }];
        for rooted in [true, false] {
            for (dir, d) in &self.dirs {
                if !d.root.is_empty() == rooted {
                    out.push(Candidate { cpu: d.cpu, cause: dir_cause(dir, d, rows) });
                }
            }
            if rooted {
                out.extend(self.ci_candidates(rows));
            }
        }
        for &i in &self.singles {
            let r = &rows[i];
            out.push(Candidate {
                cpu: r.cpu_pct,
                cause: Cause {
                    kind: CAUSE_OTHER.to_string(),
                    cpu_pct: r.cpu_pct,
                    detail: format!("process {} (pid {}) leads the CPU table", r.command, r.pid),
                    ..Cause::default()
                },
            });
        }
        out
    }

    fn ci_candidates(&self, rows: &[ProcRow]) -> Vec<Candidate> {
        self.ci
            .values()
            .map(|c| Candidate {
                cpu: c.cpu,
                cause: Cause {
                    kind: CAUSE_CI_RUNNER.to_string(),
                    cpu_pct: c.cpu,
                    runner: c.runner.to_string(),
                    repo: c.heaviest_repo(),
                    detail: c.cause_detail(rows),
                    ..Cause::default()
                },
            })
            .collect()
    }

    /// Compares each `--root`'s total CPU (all its worktrees together) with the leading CI
    /// runner's total, because CI is summed across every runner install while a lane is
    /// otherwise scored per worktree. The busiest root wins when its total is at least the CI
    /// total.
    fn root_beats_ci(&self, rows: &[ProcRow], ci: &Candidate) -> Option<Candidate> {
        let mut totals: HashMap<&str, RootTotal> = HashMap::new();
        let mut order: Vec<&str> = Vec::new();
        for (dir, d) in &self.dirs {
            if d.root.is_empty() {
                continue;
            }
            let t = totals.entry(d.root.as_str()).or_insert_with(|| {
                order.push(d.root.as_str());
                RootTotal { cpu: 0.0, dir: String::new(), heavy: 0.0, members: 0 }
            });
            t.cpu += d.cpu;
            t.members += 1;
            if t.dir.is_empty() || d.cpu > t.heavy {
                t.dir = dir.clone();
                t.heavy = d.cpu;
            }
        }
        let mut best: Option<&str> = None;
        for r in &order {
            if best.is_none_or(|b| totals[r].cpu > totals[b].cpu) {
                best = Some(r);
            }
        }
        let best = best?;
        let t = &totals[best];
        if t.cpu < ci.cpu {
            return None;
        }
        let mut c = dir_cause(&t.dir, &self.dirs[&t.dir], rows);
        c.cpu_pct = t.cpu;
        c.detail = format!(
            "{} worktree(s) under {best} total {:.0}% CPU, at least the CI runner ({}) total of {:.0}%; heaviest is {}",
            t.members,
            t.cpu,
            ci.cause.runner,
            ci.cpu,
            gopath::base(&t.dir)
        );
        Some(Candidate { cpu: t.cpu, cause: c })
    }
}

fn dir_cause(dir: &str, g: &DirGroup, rows: &[ProcRow]) -> Cause {
    if !g.root.is_empty() {
        let wt = gopath::base(dir);
        return Cause {
            kind: CAUSE_ROOTS.to_string(),
            cpu_pct: g.cpu,
            root: g.root.clone(),
            detail: format!("worktree {wt} under {} leads the CPU table", g.root),
            worktree: wt,
            ..Cause::default()
        };
    }
    let top = g.top.map(|t| &rows[t]);
    Cause {
        kind: CAUSE_OTHER.to_string(),
        cpu_pct: g.cpu,
        detail: format!(
            "directory {dir} leads the CPU table; top process {} (pid {})",
            top.map_or("", |t| t.command.as_str()),
            top.map_or(0, |t| t.pid)
        ),
        ..Cause::default()
    }
}
