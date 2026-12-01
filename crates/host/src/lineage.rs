//! "Who started this process, and what did it start?" from a process snapshot (Go's
//! `internal/lineage`): the ancestor chain up to pid 1 and the descendant subtree with per-node
//! and subtree resource totals.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};
use spectra_base::fs::Fs;
use spectra_base::gojson::{self, GoTime};
use spectra_base::hostos::Kind;

use crate::process::{CollectOptions, Collector, Info};

pub const FLAG_ZOMBIE: &str = "zombie";
pub const FLAG_REPARENTED: &str = "reparented";

/// The pid is not in the snapshot (Go's `pid %d: no such process` wrapping `ErrNotFound`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotFound(pub i64);

impl fmt::Display for NotFound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "pid {}: no such process", self.0)
    }
}

impl std::error::Error for NotFound {}

/// One link of the chain, nearest first from the target (Go's `Ancestor`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Ancestor {
    pub pid: i64,
    pub ppid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub user: String,
    pub start_time: GoTime,
    pub command: String,
}

/// A process in the descendant tree with subtree totals (Go's `Node`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Node {
    pub pid: i64,
    pub ppid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub user: String,
    pub start_time: GoTime,
    pub command: String,
    pub rss_kib: i64,
    pub cpu_pct: f64,
    #[serde(skip_serializing_if = "gojson::is_empty", deserialize_with = "gojson::null_as_zero")]
    pub flags: Vec<String>,
    pub count: i64,
    pub subtree_rss_kib: i64,
    pub subtree_cpu_pct: f64,
    #[serde(skip_serializing_if = "gojson::is_empty", deserialize_with = "gojson::null_as_zero")]
    pub children: Vec<Node>,
}

/// The lineage of one process (Go's `Result`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Lineage {
    pub pid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty", deserialize_with = "gojson::null_as_zero")]
    pub flags: Vec<String>,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub ancestors: Vec<Ancestor>,
    pub tree: Node,
}

/// Go's `Collect`: snapshots the processes with `c` and builds `pid`'s lineage for the OS `c`
/// reads. What `spectra lineage --json` prints.
pub fn collect(c: &dyn Collector, opts: &CollectOptions, pid: i64) -> Result<Lineage, NotFound> {
    let cgroup = |pid: i64| c.cgroup(pid);
    build_on(c.os(), &c.collect(opts), pid, Some(&cgroup))
}

/// Go's `Build`, which flags reparenting by the macOS rule; see [`build_on`].
pub fn build(procs: &[Info], pid: i64) -> Result<Lineage, NotFound> {
    build_on(Kind::Darwin, procs, pid, None)
}

/// [`build`] with `os`'s reparent rule ([`reparented_on`]); [`Kind::Unknown`] is the host.
pub fn build_on(os: Kind, procs: &[Info], pid: i64, cgroup: Option<CgroupFn<'_>>) -> Result<Lineage, NotFound> {
    let mut by_pid: HashMap<i64, &Info> = HashMap::new();
    for p in procs {
        by_pid.insert(p.pid, p);
    }
    let mut children: BTreeMap<i64, Vec<i64>> = BTreeMap::new();
    for p in procs.iter().filter(|p| p.pid != p.ppid) {
        children.entry(p.ppid).or_default().push(p.pid);
    }
    let target = *by_pid.get(&pid).ok_or(NotFound(pid))?;
    for c in children.values_mut() {
        c.sort_unstable();
    }
    let mut seen = HashSet::new();
    Ok(Lineage {
        pid,
        flags: reparented_on(os, target, by_pid.get(&target.ppid).copied(), cgroup),
        ancestors: chain(target, &by_pid),
        tree: build_node(target, &by_pid, &children, &mut seen),
    })
}

fn chain(target: &Info, by_pid: &HashMap<i64, &Info>) -> Vec<Ancestor> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut cur = target;
    loop {
        seen.insert(cur.pid);
        out.push(Ancestor {
            pid: cur.pid,
            ppid: cur.ppid,
            user: cur.user.clone(),
            start_time: cur.start_time,
            command: cur.command.clone(),
        });
        if cur.pid == 1 || cur.ppid <= 0 || seen.contains(&cur.ppid) {
            return out;
        }
        let Some(&parent) = by_pid.get(&cur.ppid) else { return out };
        cur = parent;
    }
}

fn build_node(p: &Info, by_pid: &HashMap<i64, &Info>, children: &BTreeMap<i64, Vec<i64>>, seen: &mut HashSet<i64>) -> Node {
    seen.insert(p.pid);
    let mut n = Node {
        pid: p.pid,
        ppid: p.ppid,
        user: p.user.clone(),
        start_time: p.start_time,
        command: p.command.clone(),
        rss_kib: p.rss_kib,
        cpu_pct: p.cpu_pct,
        count: 1,
        subtree_rss_kib: p.rss_kib,
        subtree_cpu_pct: p.cpu_pct,
        ..Node::default()
    };
    if is_zombie(p) {
        n.flags.push(FLAG_ZOMBIE.to_string());
    }
    for cpid in children.get(&p.pid).into_iter().flatten() {
        if seen.contains(cpid) {
            continue;
        }
        let c = build_node(by_pid[cpid], by_pid, children, seen);
        n.count += c.count;
        n.subtree_rss_kib += c.subtree_rss_kib;
        n.subtree_cpu_pct += c.subtree_cpu_pct;
        n.children.push(c);
    }
    n
}

/// Go's `IsZombie`, inferred from the command form (the collector records no process state).
/// A procps-style `name <defunct>` whole command line with zero VSZ is direct evidence; on
/// Linux an empty cmdline shows as `[comm]`, which with zero VSZ is a zombie unless its parent
/// is pid 0 or 2 (kernel threads). macOS `(name)` is not used: ps prints it for live processes
/// whose arguments it cannot read.
pub fn is_zombie(p: &Info) -> bool {
    if p.vsize_kib != 0 {
        return false;
    }
    if is_defunct(&p.command) || is_defunct(&p.full_command_line) {
        return true;
    }
    !p.command.is_empty() && p.full_command_line == format!("[{}]", p.command) && p.ppid != 0 && p.ppid != 2
}

/// procps `name <defunct>`, and the bare `<defunct>` macOS ps prints for a zombie.
fn is_defunct(s: &str) -> bool {
    if s == "<defunct>" {
        return true;
    }
    s.strip_suffix(" <defunct>").is_some_and(|name| !name.is_empty() && !name.contains([' ', '\t']))
}

/// Go's `Reparented`, the macOS rule: a non-root process whose parent is pid 1. A heuristic:
/// per-user launchd agents also have PPID 1.
pub fn reparented(p: &Info) -> Vec<String> {
    reparented_on(Kind::Darwin, p, None, None)
}

/// Looks up a pid's cgroup path ([`read_cgroup`]); `None` when unreadable.
pub type CgroupFn<'a> = &'a dyn Fn(i64) -> Option<String>;

/// Whether `p` was reparented, by `os`'s rule; `parent` is `p.ppid`'s entry in the same
/// snapshot, when there is one, and `cgroup` looks up `p`'s cgroup (Linux only).
///
/// - macOS: [`reparented`]'s rule, unchanged.
/// - Linux: a service manager's children are mostly services it started on purpose, and those
///   sit in their own `.service` cgroup; a process that outlived its parent stays in the
///   cgroup it was started in. So a child of init (pid 1), whoever owns it, is reparented
///   unless its cgroup lies under a `.service` unit (which also keeps `systemd --user`, in
///   `user@<uid>.service/init.scope`, out), and a child of a child subreaper (`systemd
///   --user`) only when its innermost unit is a `.scope` (a session, terminal or app scope),
///   the one positive sign of adoption; an unreadable cgroup leaves the subreaper's child
///   alone.
pub fn reparented_on(os: Kind, p: &Info, parent: Option<&Info>, cgroup: Option<CgroupFn<'_>>) -> Vec<String> {
    let flagged = match os.resolve() {
        Kind::Linux => reparented_linux(p, parent, cgroup),
        _ => p.ppid == 1 && p.uid != 0,
    };
    if flagged { vec![FLAG_REPARENTED.to_string()] } else { Vec::new() }
}

fn reparented_linux(p: &Info, parent: Option<&Info>, cgroup: Option<CgroupFn<'_>>) -> bool {
    if p.pid <= 1 {
        return false;
    }
    let by_init = p.ppid == 1;
    if !by_init && !parent.is_some_and(|q| q.pid == p.ppid && is_subreaper(q)) {
        return false;
    }
    let cg = cgroup.and_then(|f| f(p.pid));
    if by_init { !under_service(cg.as_deref()) } else { unit_of(cg.as_deref()) == Unit::Scope }
}

/// A per-user service manager, which sets `PR_SET_CHILD_SUBREAPER`: `systemd --user`.
fn is_subreaper(p: &Info) -> bool {
    p.pid > 1 && p.command == "systemd" && p.full_command_line.split_whitespace().skip(1).any(|a| a == "--user")
}

/// The kind of systemd unit a cgroup path sits in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    Service,
    Scope,
    Unknown,
}

/// The innermost `.service` or `.scope` segment of a cgroup path decides: a service may nest
/// sub-cgroups, and every user-session process sits under `user@<uid>.service`.
pub fn unit_of(cgroup: Option<&str>) -> Unit {
    for seg in cgroup.unwrap_or("").rsplit('/') {
        if seg.ends_with(".service") {
            return Unit::Service;
        }
        if seg.ends_with(".scope") {
            return Unit::Scope;
        }
    }
    Unit::Unknown
}

/// Some segment of the cgroup path is a `.service` unit.
fn under_service(cgroup: Option<&str>) -> bool {
    cgroup.unwrap_or("").split('/').any(|seg| seg.ends_with(".service"))
}

/// The systemd cgroup path in `/proc/<pid>/cgroup` text: the cgroup v2 `0::` line, else the v1
/// `name=systemd` hierarchy.
pub fn parse_cgroup(text: &str) -> Option<String> {
    let mut v1 = None;
    for line in text.lines() {
        let mut f = line.splitn(3, ':');
        let (Some(id), Some(ctrl), Some(path)) = (f.next(), f.next(), f.next()) else { continue };
        if id == "0" && ctrl.is_empty() {
            return Some(path.to_string());
        }
        if ctrl == "name=systemd" {
            v1 = Some(path.to_string());
        }
    }
    v1
}

/// `<proc_root>/<pid>/cgroup` through `fs` ([`parse_cgroup`]); an empty root is `/proc`.
pub fn read_cgroup(fs: &dyn Fs, proc_root: &str, pid: i64) -> Option<String> {
    let root = if proc_root.is_empty() { "/proc" } else { proc_root.trim_end_matches('/') };
    let data = fs.read(Path::new(&format!("{root}/{pid}/cgroup"))).ok()?;
    parse_cgroup(&String::from_utf8_lossy(&data))
}

#[cfg(test)]
mod tests;
