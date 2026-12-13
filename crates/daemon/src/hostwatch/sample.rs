//! The host sampler (Go's `sample.go`, `sample_platform.go` and `sample_linux_impl.go`): one
//! reading of load, memory, limits, disk, thermal state and process kinds per tick.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use spectra_base::clock::Clock;
use spectra_base::fs::Fs;
use spectra_base::gojson::GoTime;
use spectra_base::hostos::Kind;
use spectra_base::logger::{Logger, Value};
use spectra_base::proc::{self, CancelToken, Cmd, Runner};
use spectra_host::hostcpu;
use spectra_host::pressure::gopath;

use super::classify::classify;
use super::model::{LimitUsage, ProcStat, Sample, SpawnState, usage};
use super::platform::HostSys;
use super::proctable;
use crate::metrics;

/// How many of the busiest processes a sample keeps.
const TOP_CPU_COUNT: usize = 5;
/// How many java processes a sample reads the arguments of.
const MAX_JAVA_ARGUMENTS: usize = 64;

/// Gives the sampler the latest spawn probe (Go's `Collector.Spawn`).
pub type SpawnSource = Arc<dyn Fn() -> Option<SpawnState> + Send + Sync>;

/// Takes host samples (Go's `Sampler`).
pub trait Sampler: Send + Sync {
    /// One reading, or the reason there is none (a cancelled context, say).
    fn collect(&self, cancel: &CancelToken) -> Result<Sample, String>;

    /// Hands the sampler the spawn probe's latest state, for the process-limit counts. A sampler
    /// that has its own source ignores it.
    fn set_spawn_source(&self, _source: SpawnSource) {}
}

type LoadFn = Arc<dyn Fn() -> Result<[f64; 3], String> + Send + Sync>;
type MemoryFn = Arc<dyn Fn() -> Result<(String, f64, f64), String> + Send + Sync>;
type LimitsFn = Arc<dyn Fn(i64) -> Option<BTreeMap<String, LimitUsage>> + Send + Sync>;
type DiskFn = Arc<dyn Fn() -> Result<f64, String> + Send + Sync>;
type ThermalFn = Arc<dyn Fn(&CancelToken) -> Result<bool, String> + Send + Sync>;
type CpuTimeFn = Arc<dyn Fn() -> Result<i64, String> + Send + Sync>;

/// Replaces one platform reading of a [`Collector`] (Go's `Collector.Load`, `Memory`, `Limits`,
/// `Disk`, `Thermal`, `CPUTime` and `NCPU` fields), so a test or a recorded case feeds the
/// sampler without a host.
#[derive(Clone, Default)]
pub struct Overrides {
    pub load: Option<LoadFn>,
    pub memory: Option<MemoryFn>,
    /// Given the process count.
    pub limits: Option<LimitsFn>,
    pub disk: Option<DiskFn>,
    pub thermal: Option<ThermalFn>,
    pub cpu_time: Option<CpuTimeFn>,
    pub ncpu: Option<Arc<dyn Fn() -> usize + Send + Sync>>,
}

struct SelfCpu {
    at: Option<GoTime>,
    cpu: i64,
}

/// The real sampler (Go's `Collector`): `ps` (macOS) or `/proc` (Linux) for the processes, `/proc`
/// or sysctl for the rest.
pub struct Collector {
    pub os: Kind,
    pub runner: Arc<dyn Runner>,
    pub clock: Arc<dyn Clock>,
    pub fs: Arc<dyn Fs>,
    pub sys: Arc<dyn HostSys>,
    pub metrics: Option<Arc<metrics::Collector>>,
    pub logger: Arc<dyn Logger>,
    pub overrides: Overrides,
    spawn: Mutex<Option<SpawnSource>>,
    last: Mutex<SelfCpu>,
    host_cpu: Mutex<hostcpu::Sampler>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Collector {
    pub fn new(
        os: Kind,
        runner: Arc<dyn Runner>,
        clock: Arc<dyn Clock>,
        fs: Arc<dyn Fs>,
        sys: Arc<dyn HostSys>,
        logger: Arc<dyn Logger>,
    ) -> Collector {
        Collector {
            os,
            runner,
            clock,
            fs,
            sys,
            metrics: None,
            logger,
            overrides: Overrides::default(),
            spawn: Mutex::new(None),
            last: Mutex::new(SelfCpu { at: None, cpu: 0 }),
            host_cpu: Mutex::new(hostcpu::Sampler::default()),
        }
    }

    /// With some platform readings replaced.
    pub fn with_overrides(mut self, overrides: Overrides) -> Collector {
        self.overrides = overrides;
        self
    }

    /// With the per-process ring buffers the sampler feeds.
    pub fn with_metrics(mut self, m: Arc<metrics::Collector>) -> Collector {
        self.metrics = Some(m);
        self
    }

    fn cmd(&self, args: &[&str], cancel: &CancelToken) -> Cmd {
        Cmd::new("ps", args.iter().copied()).cancel(cancel.clone())
    }

    fn collect_ps(&self, kind: Kind, cancel: &CancelToken, s: &mut Sample) -> Result<i64, String> {
        if kind == Kind::Linux {
            return self.collect_proc(s);
        }
        let out = proc::output(self.runner.as_ref(), &self.cmd(&["-Ao", "pid=,ppid=,rss=,%cpu=,comm="], cancel))
            .map_err(|e| format!("hostwatch ps: {e}"))?;
        let java = self.java_arguments(&out, cancel);
        Ok(parse_processes(&out, &java, s, self.metrics.as_deref()))
    }

    /// The Linux process sample from one walk of `/proc`, with the same rows `ps -eo` gave.
    fn collect_proc(&self, s: &mut Sample) -> Result<i64, String> {
        let walk = proctable::walk(self.fs.as_ref(), s.at.instant, self.sys.page_size()).map_err(|e| format!("hostwatch proc: {e}"))?;
        let java: BTreeMap<i64, String> = walk
            .rows
            .iter()
            .filter(|r| is_java(&r.comm))
            .take(MAX_JAVA_ARGUMENTS)
            .filter_map(|r| proctable::cmdline(self.fs.as_ref(), r.pid).map(|a| (r.pid, a)))
            .collect();
        let rows: Vec<PsRow> =
            walk.rows.into_iter().map(|r| PsRow { pid: r.pid, rss_kib: r.rss_kib, cpu_pct: r.cpu_pct, command: r.comm }).collect();
        Ok(fold_processes(&rows, &java, s, self.metrics.as_deref()))
    }

    fn java_arguments(&self, out: &[u8], cancel: &CancelToken) -> BTreeMap<i64, String> {
        let text = String::from_utf8_lossy(out);
        let mut pids: Vec<&str> = Vec::new();
        for line in text.split('\n') {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 5 || !is_java(&f[4..].join(" ")) {
                continue;
            }
            if f[0].parse::<i64>().is_ok_and(|p| p > 0) {
                pids.push(f[0]);
            }
            if pids.len() == MAX_JAVA_ARGUMENTS {
                break;
            }
        }
        if pids.is_empty() {
            return BTreeMap::new();
        }
        let list = pids.join(",");
        let argv = match proc::output(self.runner.as_ref(), &self.cmd(&["-o", "pid=,args=", "-p", &list], cancel)) {
            Ok(a) => a,
            Err(e) => {
                self.logger.debug("watch java arguments unavailable", &[("error", Value::from(format!("hostwatch java ps: {e}")))]);
                return BTreeMap::new();
            }
        };
        let mut result = BTreeMap::new();
        for line in String::from_utf8_lossy(&argv).split('\n') {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 2 {
                continue;
            }
            if let Ok(pid) = f[0].parse::<i64>() {
                // Go slices `line[len(f[0]):]`, which for a right-aligned pid keeps its last
                // digits; the arguments are only searched for substrings, so it makes no
                // difference, and the bytes stay the same.
                result.insert(pid, line.get(f[0].len()..).unwrap_or("").trim().to_string());
            }
        }
        result
    }

    fn collect_load_memory(&self, kind: Kind, s: &mut Sample) {
        let load = match &self.overrides.load {
            Some(f) => f(),
            None if kind == Kind::Darwin => self.sys.darwin_load(),
            None => self.linux_load(),
        };
        if let Ok(v) = load {
            (s.load1, s.load5, s.load15) = (v[0], v[1], v[2]);
        }
        let mem = match &self.overrides.memory {
            Some(f) => f(),
            None if kind == Kind::Darwin => self.sys.darwin_memory(),
            None => self.linux_memory(),
        };
        if let Ok((pressure, swap, free)) = mem {
            (s.memory_pressure, s.swap_used_mb, s.mem_free_pct) = (pressure, swap, free);
        }
    }

    fn read(&self, path: &str) -> Result<String, String> {
        self.fs.read(Path::new(path)).map(|b| String::from_utf8_lossy(&b).into_owned()).map_err(|e| e.to_string())
    }

    fn linux_load(&self) -> Result<[f64; 3], String> {
        let text = self.read("/proc/loadavg")?;
        let f: Vec<&str> = text.split_whitespace().collect();
        if f.len() < 3 {
            return Err("invalid syntax".to_string());
        }
        let mut v = [0.0; 3];
        for (i, slot) in v.iter_mut().enumerate() {
            *slot = f[i].parse::<f64>().map_err(|e| e.to_string())?;
        }
        Ok(v)
    }

    fn linux_memory(&self) -> Result<(String, f64, f64), String> {
        let text = self.read("/proc/meminfo")?;
        let mut m: BTreeMap<&str, f64> = BTreeMap::new();
        for line in text.split('\n') {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() >= 2 {
                m.insert(f[0].strip_suffix(':').unwrap_or(f[0]), f[1].parse::<f64>().unwrap_or(0.0));
            }
        }
        let get = |k: &str| m.get(k).copied().unwrap_or(0.0);
        if get("MemTotal") <= 0.0 {
            return Err("invalid syntax".to_string());
        }
        let free = 100.0 * get("MemAvailable") / get("MemTotal");
        let p = if free < 5.0 {
            "critical"
        } else if free < 15.0 {
            "warn"
        } else {
            "normal"
        };
        Ok((p.to_string(), (get("SwapTotal") - get("SwapFree")) / 1024.0, free))
    }

    fn linux_limits(&self, procs: i64, uid_count: i64) -> BTreeMap<String, LimitUsage> {
        let get = |path: &str| -> i64 {
            self.read(path).ok().and_then(|t| t.split_whitespace().next().and_then(|f| f.parse::<i64>().ok())).unwrap_or(0)
        };
        let mut m = BTreeMap::new();
        m.insert("pty".to_string(), usage(get("/proc/sys/kernel/pty/nr"), get("/proc/sys/kernel/pty/max")));
        m.insert("files".to_string(), usage(get("/proc/sys/fs/file-nr"), get("/proc/sys/fs/file-max")));
        m.insert("procs".to_string(), usage(procs, get("/proc/sys/kernel/pid_max")));
        m.insert("procs_per_uid".to_string(), usage(uid_count, self.sys.nproc_limit().unwrap_or(0)));
        m
    }

    fn collect_resources(&self, kind: Kind, cancel: &CancelToken, count: i64, s: &mut Sample) {
        let mut uid_count = 0;
        let spawn = lock(&self.spawn).clone();
        if let Some(state) = spawn.and_then(|f| f()) {
            uid_count = state.procs_uid;
            s.spawn = Some(state);
        }
        s.limits = match &self.overrides.limits {
            Some(f) => f(count),
            None if kind == Kind::Darwin => self.sys.darwin_limits(count, uid_count),
            None => Some(self.linux_limits(count, uid_count)),
        };
        let path = if kind == Kind::Darwin { "/System/Volumes/Data" } else { "/" };
        let disk = match &self.overrides.disk {
            Some(f) => f(),
            None => self.sys.avail_gb(path),
        };
        if let Ok(v) = disk {
            s.data_free_gb = v;
            if self.overrides.disk.is_none() {
                s.data_free_pct = self.sys.avail_pct(path).ok();
            }
        }
        let thermal = match &self.overrides.thermal {
            Some(f) => f(cancel),
            None if kind == Kind::Darwin => self.darwin_thermal(cancel),
            None => Ok(false),
        };
        if let Ok(v) = thermal {
            s.thermal_throttled = v;
        }
    }

    /// Go's `darwinThermal`: `CPU_Speed_Limit` below 100 in `pmset -g therm`.
    fn darwin_thermal(&self, cancel: &CancelToken) -> Result<bool, String> {
        let cmd = Cmd::new("pmset", ["-g", "therm"]).cancel(cancel.clone());
        let out = proc::output(self.runner.as_ref(), &cmd).map_err(|e| e.to_string())?;
        Ok(thermal_throttled(&String::from_utf8_lossy(&out)))
    }

    fn collect_self(&self, s: &mut Sample) {
        let cpu = match &self.overrides.cpu_time {
            Some(f) => f(),
            None => self.sys.self_cpu_nanos(),
        };
        let Ok(cpu) = cpu else { return };
        let mut last = lock(&self.last);
        if let Some(at) = last.at
            && s.at.instant > at.instant
            && cpu >= last.cpu
        {
            let elapsed = s.at.instant.as_nanosecond() - at.instant.as_nanosecond();
            s.self_cpu_pct = 100.0 * (cpu - last.cpu) as f64 / elapsed as f64;
        }
        *last = SelfCpu { at: Some(s.at), cpu };
    }

    /// The host's busy share since the previous sample, from the kernel's tick counters.
    fn collect_host_cpu(&self, kind: Kind, s: &mut Sample) {
        let mut sampler = lock(&self.host_cpu);
        let cpu = match kind {
            Kind::Darwin => sampler.observe(self.sys.darwin_cpu_ticks()),
            _ => sampler.sample(kind, self.fs.as_ref()),
        };
        s.host_cpu_pct = cpu.map(|c| 100.0 * c.busy());
    }
}

impl Sampler for Collector {
    fn collect(&self, cancel: &CancelToken) -> Result<Sample, String> {
        let kind = self.os.resolve();
        let mut s = Sample {
            at: GoTime::utc(self.clock.now()),
            ncpu: i64::try_from(self.overrides.ncpu.as_ref().map_or_else(|| self.sys.ncpu(), |f| f())).unwrap_or(i64::MAX),
            memory_pressure: "unknown".to_string(),
            data_free_gb: -1.0,
            limits: Some(BTreeMap::new()),
            kinds: Some(BTreeMap::new()),
            ..Sample::default()
        };
        let count = match self.collect_ps(kind, cancel, &mut s) {
            Ok(n) => n,
            Err(e) => {
                if cancel.is_cancelled() {
                    return Err("context canceled".to_string());
                }
                self.logger.warn("watch process sample unavailable", &[("error", Value::from(e))]);
                0
            }
        };
        if cancel.is_cancelled() {
            return Err("context canceled".to_string());
        }
        self.collect_load_memory(kind, &mut s);
        self.collect_resources(kind, cancel, count, &mut s);
        self.collect_self(&mut s);
        self.collect_host_cpu(kind, &mut s);
        if cancel.is_cancelled() {
            return Err("context canceled".to_string());
        }
        Ok(s)
    }

    fn set_spawn_source(&self, source: SpawnSource) {
        let mut spawn = lock(&self.spawn);
        if spawn.is_none() {
            *spawn = Some(source);
        }
    }
}

/// Whether `pmset -g therm` reports a CPU speed limit below 100 (macOS).
pub(super) fn thermal_throttled(out: &str) -> bool {
    for line in out.split('\n') {
        if line.contains("CPU_Speed_Limit")
            && let Some((_, value)) = line.split_once('=')
            && let Ok(n) = value.trim().parse::<i64>()
        {
            return n < 100;
        }
    }
    false
}

/// One process of a sample: pid, resident KiB, `%cpu` and the command name.
pub(super) struct PsRow {
    pid: i64,
    rss_kib: i64,
    cpu_pct: f64,
    command: String,
}

fn is_java(command: &str) -> bool {
    gopath::base(command).to_lowercase() == "java"
}

/// Folds `ps -o pid=,ppid=,rss=,%cpu=,comm=` output into `s`' kinds and top processes, feeding
/// `m` as it goes; returns the process count (Go's `parseProcesses`).
pub(super) fn parse_processes(out: &[u8], java_args: &BTreeMap<i64, String>, s: &mut Sample, m: Option<&metrics::Collector>) -> i64 {
    let mut rows = Vec::new();
    for line in String::from_utf8_lossy(out).split('\n') {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 5 {
            continue;
        }
        let (Ok(pid), Ok(rss_kib), Ok(cpu_pct)) = (f[0].parse::<i64>(), f[2].parse::<i64>(), f[3].replace(',', ".").parse::<f64>()) else {
            continue;
        };
        rows.push(PsRow { pid, rss_kib, cpu_pct, command: f[4..].join(" ") });
    }
    fold_processes(&rows, java_args, s, m)
}

/// Folds process rows into `s`' kinds and top processes, feeding `m` as it goes; returns the
/// process count.
fn fold_processes(rows: &[PsRow], java_args: &BTreeMap<i64, String>, s: &mut Sample, m: Option<&metrics::Collector>) -> i64 {
    let mut top: Vec<ProcStat> = Vec::with_capacity(TOP_CPU_COUNT);
    let mut count = 0;
    let kinds = s.kinds.get_or_insert_with(BTreeMap::new);
    for r in rows.iter().filter(|r| r.pid > 0) {
        count += 1;
        let (pid, rss, cpu) = (r.pid, r.rss_kib, r.cpu_pct);
        let kind = classify(&r.command, java_args.get(&pid).map_or("", String::as_str));
        let k = kinds.entry(kind.to_string()).or_default();
        k.count += 1;
        k.cpu_pct += cpu;
        k.rss_mb += rss as f64 / 1024.0;
        insert_top(&mut top, ProcStat { pid, name: gopath::base(&r.command), cpu_pct: cpu, rss_mb: rss as f64 / 1024.0 }, TOP_CPU_COUNT);
        if let Some(m) = m {
            m.add(metrics::Sample { taken_at: s.at, pid, rss_kib: rss, cpu_pct: cpu, vsize_kib: 0 });
        }
    }
    // Go encodes the empty list as null, not [].
    s.top_cpu = if top.is_empty() { None } else { Some(top) };
    count
}

/// Keeps `top` sorted by CPU, highest first, and at most `n` long (Go's `insertTop`).
fn insert_top(top: &mut Vec<ProcStat>, p: ProcStat, n: usize) {
    let mut i = top.len();
    while i > 0 && top[i - 1].cpu_pct < p.cpu_pct {
        i -= 1;
    }
    if i >= n {
        return;
    }
    top.insert(i, p);
    top.truncate(n);
}
