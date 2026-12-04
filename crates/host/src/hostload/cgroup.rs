//! The slice of the host this process's cgroup allows (Go's `cgroup.go`), reported only on Linux
//! and only when a CPU quota or memory limit applies.

use std::path::Path;

use serde::{Deserialize, Serialize};
use spectra_base::fs::Fs;
use spectra_base::hostos::Kind;

use super::cgroupcpu::{CpuStat, parse_cpu_stat};
use super::collect::Host;
use super::verdict::Reading;
use crate::goerr::{parse_float, parse_uint};
use crate::pressure::{self, gopath};

/// Go's `Cgroup`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Cgroup {
    /// 1 or 2.
    pub version: i64,
    pub path: String,
    /// quota/period of the tightest `cpu.max` (v2) or `cpu.cfs_quota_us` (v1); absent when
    /// unlimited.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_quota_cpus: Option<f64>,
    /// The tightest hard limit, `memory.max` (v2) or `memory.limit_in_bytes` (v1), on the cgroup
    /// or an ancestor; absent when unlimited. Used and available are measured where that limit
    /// is set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_limit_bytes: Option<u64>,
    /// The tightest `memory.high` on the cgroup or an ancestor (v2 only); absent when `max`.
    /// The kernel throttles and reclaims above it but does not OOM-kill, so it is not a limit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_high_bytes: Option<u64>,
    /// Excludes inactive page cache, which the kernel reclaims before enforcing the limit (the
    /// same working set `docker stats` shows).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_used_bytes: Option<u64>,
    /// The limit less usage net of all page cache (`file`, or active plus inactive), which counts
    /// reclaimable cache as available the way the host's MemAvailable does.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_available_bytes: Option<u64>,
    /// The cgroup's PSI "some" avg10 percentages (v2 only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_pressure: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_pressure: Option<f64>,
}

/// Where [`Host::cgroup_cpu_source`] found the cgroup v2 CPU files.
#[derive(Clone, Debug, PartialEq)]
pub struct CgroupCpuSource {
    /// The process's own cgroup, where `cpu.pressure` is read.
    pub dir: String,
    /// Where `cpu.stat` is read: the cgroup holding the tightest quota, since `nr_periods` and
    /// `nr_throttled` count only a cgroup's own bandwidth limit and its usage is what that limit
    /// caps; the process's own cgroup when no quota applies.
    pub stat_dir: String,
    pub quota_cpus: Option<f64>,
}

const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// v1 reports "no limit" as the largest page-aligned int64, not "max".
const V1_UNLIMITED: u64 = 1 << 62;

/// The `memory.stat` keys for page cache: the total when the kernel reports one, else active plus
/// inactive.
struct FileKeys {
    total: Option<&'static str>,
    active: &'static str,
    inactive: &'static str,
}

const V2_FILE_KEYS: &FileKeys = &FileKeys { total: Some("file"), active: "active_file", inactive: "inactive_file" };
const V1_FILE_KEYS: &FileKeys = &FileKeys { total: None, active: "total_active_file", inactive: "total_inactive_file" };

impl Host<'_> {
    /// The cgroup limits of this process (or of `cgroup_pid`), or `None` when the host is not
    /// Linux, the cgroup cannot be read, or no limit applies.
    pub fn cgroup(&self) -> Option<Cgroup> {
        let data = self.proc_cgroup()?;
        let mut cg = pressure::v2_path(&data).and_then(|p| self.cgroup_v2(&p));
        if cg.is_none() {
            cg = self.cgroup_v1(&String::from_utf8_lossy(&data));
        }
        cg.filter(|cg| cg.cpu_quota_cpus.is_some() || cg.memory_limit_bytes.is_some() || cg.memory_high_bytes.is_some())
    }

    /// `/proc/<pid>/cgroup` of this process (or of `cgroup_pid`), on Linux only.
    fn proc_cgroup(&self) -> Option<Vec<u8>> {
        if self.os() != Kind::Linux {
            return None;
        }
        let who = if self.cgroup_pid > 0 { self.cgroup_pid.to_string() } else { "self".to_string() };
        self.read_file(&format!("/proc/{who}/cgroup")).ok()
    }

    /// Where the cgroup CPU check reads (#1032): the cgroup v2 directory of this process (or of
    /// `cgroup_pid`), found as [`Host::cgroup`] finds it, and the tightest quota. `None` off Linux
    /// and on cgroup v1.
    pub fn cgroup_cpu_source(&self) -> Option<CgroupCpuSource> {
        let p = pressure::v2_path(&self.proc_cgroup()?)?;
        let rel = self.v2_rel(&p)?;
        let dir = gopath::join(&[CGROUP_ROOT, &rel]);
        let (quota_cpus, stat_dir) = match self.v2_tightest_quota_at(&rel) {
            Some((cpus, at)) => (Some(cpus), at),
            None => (None, dir.clone()),
        };
        Some(CgroupCpuSource { dir, stat_dir, quota_cpus })
    }

    /// The `cpu.stat` where the quota is set, or `None` when it is missing or unparseable.
    pub fn cgroup_cpu_stat(&self, src: &CgroupCpuSource) -> Option<CpuStat> {
        read_cpu_stat(self.fs, &src.stat_dir)
    }

    /// The cgroup's `cpu.pressure` "some" avg10.
    pub fn cgroup_cpu_pressure(&self, src: &CgroupCpuSource) -> Option<f64> {
        self.psi_avg10(&format!("{}/cpu.pressure", src.dir))
    }

    /// The smallest `cpu.max` quota on `rel` or an ancestor.
    fn v2_tightest_quota(&self, rel: &str) -> Option<f64> {
        self.v2_tightest_quota_at(rel).map(|(cpus, _)| cpus)
    }

    /// The smallest `cpu.max` quota on `rel` or an ancestor, and the directory that sets it; on a
    /// tie the one nearest the leaf.
    fn v2_tightest_quota_at(&self, rel: &str) -> Option<(f64, String)> {
        let mut tightest: Option<(f64, String)> = None;
        let mut q = rel.to_string();
        loop {
            let dir = gopath::join(&[CGROUP_ROOT, &q]);
            if let Some(cpus) = self.v2_quota(&dir)
                && tightest.as_ref().is_none_or(|(c, _)| cpus < *c)
            {
                tightest = Some((cpus, dir));
            }
            if q == "/" {
                return tightest;
            }
            q = gopath::dir(&q);
        }
    }

    fn cgroup_v2(&self, p: &str) -> Option<Cgroup> {
        let rel = self.v2_rel(p)?;
        let mut cg = Cgroup { version: 2, path: p.to_string(), cpu_quota_cpus: self.v2_tightest_quota(&rel), ..Cgroup::default() };
        let mut mem_at = String::new();
        let mut q = rel.clone();
        loop {
            let dir = gopath::join(&[CGROUP_ROOT, &q]);
            if let Some(v) = self.read_uint(&format!("{dir}/memory.max"))
                && cg.memory_limit_bytes.is_none_or(|m| v < m)
            {
                cg.memory_limit_bytes = Some(v);
                mem_at = dir.clone();
            }
            if let Some(v) = self.read_uint(&format!("{dir}/memory.high"))
                && cg.memory_high_bytes.is_none_or(|m| v < m)
            {
                cg.memory_high_bytes = Some(v);
            }
            if q == "/" {
                break;
            }
            q = gopath::dir(&q);
        }
        if cg.memory_limit_bytes.is_some() {
            self.fill_memory_use(&mut cg, &format!("{mem_at}/memory.current"), &format!("{mem_at}/memory.stat"), V2_FILE_KEYS);
        }
        let dir = gopath::join(&[CGROUP_ROOT, &rel]);
        cg.cpu_pressure = self.psi_avg10(&format!("{dir}/cpu.pressure"));
        cg.memory_pressure = self.psi_avg10(&format!("{dir}/memory.pressure"));
        Some(cg)
    }

    /// `p` under the mount, or "/" when the mount is a cgroup namespace root that does not show
    /// the host path `p`.
    fn v2_rel(&self, p: &str) -> Option<String> {
        [p, "/"].into_iter().find_map(|rel| {
            self.read_file(&gopath::join(&[CGROUP_ROOT, rel, "cgroup.controllers"])).ok().map(|_| gopath::clean(&format!("/{rel}")))
        })
    }

    /// Parses `cpu.max` (`<quota> <period>` or `max <period>`).
    fn v2_quota(&self, dir: &str) -> Option<f64> {
        let data = self.read_file(&format!("{dir}/cpu.max")).ok()?;
        let text = String::from_utf8_lossy(&data);
        let f: Vec<&str> = text.split_whitespace().collect();
        if f.len() != 2 {
            return None;
        }
        quota_cpus(f[0], f[1])
    }

    /// Reads the cpu and memory controllers of a v1 (or hybrid) host: the tightest CPU quota and
    /// memory limit on the process's cgroup or an ancestor.
    fn cgroup_v1(&self, proc_cgroup: &str) -> Option<Cgroup> {
        let d = v1_dirs(proc_cgroup);
        if d.cpu_dir.is_empty() && d.mem_dir.is_empty() {
            return None;
        }
        let mut cg = Cgroup { version: 1, path: d.mem_path.clone(), ..Cgroup::default() };
        if cg.path.is_empty() {
            cg.path = d.cpu_path.clone();
        }
        if let Some(dir) = self.existing_dir(&d.cpu_dir, "cpu.cfs_period_us") {
            cg.cpu_quota_cpus = self.v1_tightest_quota(&dir);
        }
        if let Some(dir) = self.existing_dir(&d.mem_dir, "memory.limit_in_bytes")
            && let Some((v, at)) = self.v1_tightest_memory(&dir)
        {
            cg.memory_limit_bytes = Some(v);
            self.fill_memory_use(&mut cg, &format!("{at}/memory.usage_in_bytes"), &format!("{at}/memory.stat"), V1_FILE_KEYS);
        }
        Some(cg)
    }

    /// The smallest `cpu.cfs_quota_us / cpu.cfs_period_us` on `leaf` or an ancestor up to its
    /// controller mount, as [`Host::v2_tightest_quota`] walks `cpu.max`.
    fn v1_tightest_quota(&self, leaf: &str) -> Option<f64> {
        let mount = v1_mount(leaf);
        let mut tightest: Option<f64> = None;
        let mut dir = leaf.to_string();
        loop {
            let read = |f: &str| self.read_file(&format!("{dir}/{f}")).map(|b| String::from_utf8_lossy(&b).trim().to_string());
            if let (Ok(q), Ok(p)) = (read("cpu.cfs_quota_us"), read("cpu.cfs_period_us"))
                && let Some(cpus) = quota_cpus(&q, &p)
                && tightest.is_none_or(|t| cpus < t)
            {
                tightest = Some(cpus);
            }
            if dir == mount || !dir.starts_with(&mount) {
                return tightest;
            }
            dir = gopath::dir(&dir);
        }
    }

    /// The smallest `memory.limit_in_bytes` below [`V1_UNLIMITED`] on `leaf` or an ancestor up to
    /// its controller mount (a Kubernetes pod sets it on the pod's cgroup, not the container's),
    /// and the directory that sets it; on a tie the one nearest the leaf.
    fn v1_tightest_memory(&self, leaf: &str) -> Option<(u64, String)> {
        let mount = v1_mount(leaf);
        let mut tightest: Option<(u64, String)> = None;
        let mut dir = leaf.to_string();
        loop {
            if let Some(v) = self.read_uint(&format!("{dir}/memory.limit_in_bytes")).filter(|&v| v < V1_UNLIMITED)
                && tightest.as_ref().is_none_or(|(m, _)| v < *m)
            {
                tightest = Some((v, dir.clone()));
            }
            if dir == mount || !dir.starts_with(&mount) {
                return tightest;
            }
            dir = gopath::dir(&dir);
        }
    }

    /// `dir`, or its controller mount root when a container's namespaced mount hides the host
    /// path, whichever holds `probe`.
    fn existing_dir(&self, dir: &str, probe: &str) -> Option<String> {
        if dir.is_empty() {
            return None;
        }
        if self.read_file(&format!("{dir}/{probe}")).is_ok() {
            return Some(dir.to_string());
        }
        let mount = v1_mount(dir);
        (mount != dir && self.read_file(&format!("{mount}/{probe}")).is_ok()).then_some(mount)
    }

    fn fill_memory_use(&self, cg: &mut Cgroup, current_file: &str, stat_file: &str, keys: &FileKeys) {
        let Some(cur) = self.read_uint(current_file) else { return };
        let inactive = self.stat_value(stat_file, keys.inactive);
        let used = match inactive {
            Some(inactive) if inactive <= cur => cur - inactive,
            _ => cur,
        };
        // Available counts all page cache as reclaimable, active and inactive alike, as the
        // host's MemAvailable does; only the working set above stays "used".
        let file = keys.total.and_then(|k| self.stat_value(stat_file, k)).or_else(|| {
            let active = self.stat_value(stat_file, keys.active);
            (active.is_some() || inactive.is_some()).then(|| active.unwrap_or(0).saturating_add(inactive.unwrap_or(0)))
        });
        let limit = cg.memory_limit_bytes.unwrap_or(0);
        let avail = limit.saturating_sub(cur.saturating_sub(file.unwrap_or(0))).min(limit);
        cg.memory_used_bytes = Some(used);
        cg.memory_available_bytes = Some(avail);
    }

    fn stat_value(&self, file: &str, key: &str) -> Option<u64> {
        let data = self.read_file(file).ok()?;
        for line in String::from_utf8_lossy(&data).lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() == 2 && f[0] == key {
                return parse_uint(f[1]).ok();
            }
        }
        None
    }

    /// Reads a single unsigned number; "max" and unreadable files fail.
    fn read_uint(&self, file: &str) -> Option<u64> {
        let data = self.read_file(file).ok()?;
        parse_uint(String::from_utf8_lossy(&data).trim()).ok()
    }

    fn psi_avg10(&self, file: &str) -> Option<f64> {
        let data = self.read_file(file).ok()?;
        pressure::parse_resource(&data).ok().map(|r| r.some.avg10)
    }
}

/// `<dir>/cpu.stat`, or `None` when it is missing or unparseable.
pub(crate) fn read_cpu_stat(fs: &dyn Fs, dir: &str) -> Option<CpuStat> {
    parse_cpu_stat(&fs.read(Path::new(&format!("{dir}/cpu.stat"))).ok()?)
}

/// The v1 controller mount `dir` lies under: the first element below the cgroup root.
fn v1_mount(dir: &str) -> String {
    let rest = dir.strip_prefix(&format!("{CGROUP_ROOT}/")).unwrap_or(dir);
    format!("{CGROUP_ROOT}/{}", rest.split('/').next().unwrap_or(""))
}

fn quota_cpus(quota: &str, period: &str) -> Option<f64> {
    let (q, per) = (parse_float(quota).ok()?, parse_float(period).ok()?);
    (q > 0.0 && per > 0.0).then(|| q / per)
}

#[derive(Default)]
struct V1Dirs {
    cpu_dir: String,
    cpu_path: String,
    mem_dir: String,
    mem_path: String,
}

/// Maps the cpu and memory lines of `/proc/self/cgroup` (`<id>:<controllers>:<path>`) to their
/// directories under the mount.
fn v1_dirs(proc_cgroup: &str) -> V1Dirs {
    let mut d = V1Dirs::default();
    for line in proc_cgroup.split('\n') {
        let parts: Vec<&str> = line.trim().splitn(3, ':').collect();
        // A path above the cgroup namespace root (`/..`) would clean onto a different cgroup.
        if parts.len() != 3 || parts[1].is_empty() || pressure::escapes_root(&format!("/{}", parts[2])) {
            continue;
        }
        for c in parts[1].split(',') {
            let dir = gopath::join(&[CGROUP_ROOT, parts[1], parts[2]]);
            match c {
                "cpu" => (d.cpu_dir, d.cpu_path) = (dir, parts[2].to_string()),
                "memory" => (d.mem_dir, d.mem_path) = (dir, parts[2].to_string()),
                _ => {}
            }
        }
    }
    d
}

/// Go's `effectiveSlice`: min(host, cgroup) for CPUs and available memory, each `None` when no
/// cgroup limit applies to it or the host figure is unknown.
pub fn effective_slice(cg: Option<&Cgroup>, r: &Reading) -> (Option<f64>, Option<u64>) {
    let Some(cg) = cg else { return (None, None) };
    let cpus = cg.cpu_quota_cpus.map(|q| (r.cpus as f64).min(q));
    let avail = cg.memory_available_bytes.filter(|_| r.mem_known).map(|a| r.avail_bytes.min(a));
    (cpus, avail)
}
