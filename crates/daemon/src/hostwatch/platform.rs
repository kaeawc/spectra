//! What a host sample reads that is neither a file nor a command (Go's `sample_darwin.go`,
//! `sample_memory_darwin.go` and the syscalls of `sample.go` and `spawn_*.go`): sysctls, `statfs`,
//! `getrusage` and `getrlimit`, behind [`HostSys`] so recorded cases replay them.

use std::collections::BTreeMap;

use spectra_host::hostcpu::{self, Ticks};

use super::model::LimitUsage;
#[cfg(target_os = "macos")]
use super::model::usage;

/// The syscall-backed readings of the sampler. The real one is [`RealSys`]; a recorded case
/// replays a [`FixedSys`].
pub trait HostSys: Send + Sync {
    /// The logical CPU count (Go's `runtime.NumCPU`).
    fn ncpu(&self) -> usize;
    /// `vm.loadavg` (macOS).
    fn darwin_load(&self) -> Result<[f64; 3], String>;
    /// The memory pressure word, swap in MB and free percent (macOS), as Go's `collectDarwinMemory`.
    fn darwin_memory(&self) -> Result<(String, f64, f64), String>;
    /// The kernel limits of macOS: open files, processes, processes per uid and ptys.
    fn darwin_limits(&self, procs: i64, uid_procs: i64) -> Option<BTreeMap<String, LimitUsage>>;
    /// This process's finite `RLIMIT_NPROC` soft limit (zero when unlimited), `None` when it cannot
    /// be read.
    fn nproc_limit(&self) -> Option<i64>;
    /// The gigabytes available to this user on the filesystem holding `path`.
    fn avail_gb(&self, path: &str) -> Result<f64, String>;
    /// The percent of the filesystem holding `path` still available to this user: available over
    /// total blocks. A recorded host has none.
    fn avail_pct(&self, _path: &str) -> Result<f64, String> {
        Err("no recorded disk size".to_string())
    }
    /// The CPU time this process has used, in nanoseconds.
    fn self_cpu_nanos(&self) -> Result<i64, String>;
    /// Every process of a macOS host (Go's `kern.proc.all`).
    fn darwin_processes(&self) -> Result<Vec<SysProc>, String>;
    /// The raw `kern.procargs2` buffer of `pid` (macOS).
    fn darwin_procargs2(&self, pid: i64) -> Result<Vec<u8>, String>;
    /// The working directory of `pid` (macOS `PROC_PIDVNODEPATHINFO`); empty when it has none.
    fn darwin_cwd(&self, pid: i64) -> Result<String, String>;
    /// `kern.maxprocperuid` and `kern.maxproc` (macOS); zero when unreadable.
    fn darwin_proc_limits(&self) -> (i64, i64);
    /// The host's `HOST_CPU_LOAD_INFO` ticks (macOS). A recorded host has none unless given.
    fn darwin_cpu_ticks(&self) -> Option<Ticks> {
        None
    }
    /// The memory page size in bytes, the unit of the `rss` field of `/proc/<pid>/stat` (Linux).
    /// A recorded host uses 4096.
    fn page_size(&self) -> u64 {
        4096
    }
}

/// One row of a macOS process list. A process whose details could not be read (`known` false)
/// still counts: only its pid is real.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SysProc {
    pub pid: i64,
    pub ppid: i64,
    pub uid: i64,
    pub comm: String,
    pub start_sec: i64,
    pub start_usec: i64,
    pub known: bool,
}

/// Available blocks over total blocks, `None` for an empty filesystem. Blocks reserved for root
/// count against it, so a disk only root can still write to reads as nearly full.
pub fn avail_pct_of(avail: u64, total: u64) -> Option<f64> {
    (total > 0).then(|| 100.0 * avail as f64 / total as f64)
}

/// Go's `finiteLimit`: unlimited and absurd limits are zero.
pub fn finite_limit(v: u64) -> i64 {
    if v == u64::MAX { 0 } else { i64::try_from(v).unwrap_or(0) }
}

/// The live host.
#[derive(Clone, Copy, Debug, Default)]
pub struct RealSys;

impl HostSys for RealSys {
    fn ncpu(&self) -> usize {
        spectra_sys::num_cpus()
    }

    fn page_size(&self) -> u64 {
        spectra_sys::page_size()
    }

    #[cfg(target_os = "macos")]
    fn darwin_load(&self) -> Result<[f64; 3], String> {
        let raw = spectra_sys::darwin::sysctl_raw("vm.loadavg").map_err(|e| e.to_string())?;
        parse_vm_loadavg(&raw)
    }

    #[cfg(not(target_os = "macos"))]
    fn darwin_load(&self) -> Result<[f64; 3], String> {
        Err(UNAVAILABLE.to_string())
    }

    #[cfg(target_os = "macos")]
    fn darwin_memory(&self) -> Result<(String, f64, f64), String> {
        use spectra_base::clock::SystemClock;
        use spectra_base::fs::OsFs;
        use spectra_host::memstate::{self, HostMemory};
        let source = HostMemory;
        let opts = memstate::Options {
            os: spectra_base::hostos::Kind::Darwin,
            fs: &OsFs,
            clock: &SystemClock,
            source: &source,
            proc_root: String::new(),
            page_size: 0,
        };
        let ms = memstate::collect(&opts).map_err(|e| e.to_string())?;
        Ok(darwin_pressure(ms.pressure_level.as_str(), ms.swap.used_bytes, ms.pressure_free_percent))
    }

    #[cfg(not(target_os = "macos"))]
    fn darwin_memory(&self) -> Result<(String, f64, f64), String> {
        Err(UNAVAILABLE.to_string())
    }

    #[cfg(target_os = "macos")]
    fn darwin_cpu_ticks(&self) -> Option<Ticks> {
        spectra_sys::darwin::host_cpu_load_ticks().ok().map(hostcpu::from_mach)
    }

    #[cfg(target_os = "macos")]
    fn darwin_limits(&self, procs: i64, uid_procs: i64) -> Option<BTreeMap<String, LimitUsage>> {
        let get = |k: &str| i64::from(spectra_sys::darwin::sysctl_u32(k).unwrap_or(0));
        let mut m = BTreeMap::new();
        m.insert("files".to_string(), usage(get("kern.num_files"), get("kern.maxfiles")));
        m.insert("procs".to_string(), usage(procs, get("kern.maxproc")));
        m.insert("procs_per_uid".to_string(), usage(uid_procs, get("kern.maxprocperuid")));
        m.insert("pty".to_string(), usage(0, get("kern.tty.ptmx_max")));
        Some(m)
    }

    #[cfg(not(target_os = "macos"))]
    fn darwin_limits(&self, _procs: i64, _uid_procs: i64) -> Option<BTreeMap<String, LimitUsage>> {
        None
    }

    fn nproc_limit(&self) -> Option<i64> {
        spectra_sys::nproc_rlimit().ok().map(|(cur, _)| finite_limit(cur))
    }

    fn avail_gb(&self, path: &str) -> Result<f64, String> {
        let st = spectra_sys::statfs_space(path).map_err(|e| e.to_string())?;
        Ok(st.avail as f64 * st.bsize as f64 / 1e9)
    }

    fn avail_pct(&self, path: &str) -> Result<f64, String> {
        let st = spectra_sys::statfs_space(path).map_err(|e| e.to_string())?;
        avail_pct_of(st.avail, st.total).ok_or_else(|| format!("{path}: empty filesystem"))
    }

    fn self_cpu_nanos(&self) -> Result<i64, String> {
        spectra_sys::self_cpu_nanos().map_err(|e| e.to_string())
    }

    #[cfg(target_os = "macos")]
    fn darwin_processes(&self) -> Result<Vec<SysProc>, String> {
        let rows = spectra_sys::darwin::list_processes().map_err(|e| e.to_string())?;
        Ok(rows
            .into_iter()
            .map(|r| SysProc {
                pid: i64::from(r.pid),
                ppid: i64::from(r.ppid),
                uid: if r.known { i64::from(r.uid) } else { -1 },
                comm: r.comm,
                start_sec: r.start_sec,
                start_usec: r.start_usec,
                known: r.known,
            })
            .collect())
    }

    #[cfg(not(target_os = "macos"))]
    fn darwin_processes(&self) -> Result<Vec<SysProc>, String> {
        Err(UNAVAILABLE.to_string())
    }

    #[cfg(target_os = "macos")]
    fn darwin_procargs2(&self, pid: i64) -> Result<Vec<u8>, String> {
        let pid = i32::try_from(pid).map_err(|_| "pid out of range".to_string())?;
        spectra_sys::darwin::procargs2(pid).map_err(|e| e.to_string())
    }

    #[cfg(not(target_os = "macos"))]
    fn darwin_procargs2(&self, _pid: i64) -> Result<Vec<u8>, String> {
        Err(UNAVAILABLE.to_string())
    }

    #[cfg(target_os = "macos")]
    fn darwin_cwd(&self, pid: i64) -> Result<String, String> {
        let pid = i32::try_from(pid).map_err(|_| "pid out of range".to_string())?;
        spectra_sys::darwin::proc_cwd(pid).map_err(|e| e.to_string())
    }

    #[cfg(not(target_os = "macos"))]
    fn darwin_cwd(&self, _pid: i64) -> Result<String, String> {
        Err(UNAVAILABLE.to_string())
    }

    #[cfg(target_os = "macos")]
    fn darwin_proc_limits(&self) -> (i64, i64) {
        let get = |k: &str| i64::from(spectra_sys::darwin::sysctl_u32(k).unwrap_or(0));
        (get("kern.maxprocperuid"), get("kern.maxproc"))
    }

    #[cfg(not(target_os = "macos"))]
    fn darwin_proc_limits(&self) -> (i64, i64) {
        (0, 0)
    }
}

/// Go's `errDarwinUnavailable`.
#[cfg(not(target_os = "macos"))]
const UNAVAILABLE: &str = "darwin collector unavailable";

/// Go's `darwinLoad` decode of the `vm.loadavg` sysctl: three 32-bit fixed-point loads, then the
/// scale (`fscale`) as a 32-bit value, or as a 64-bit one where the struct is padded to 24 bytes.
#[cfg(any(test, target_os = "macos"))]
pub(super) fn parse_vm_loadavg(raw: &[u8]) -> Result<[f64; 3], String> {
    if raw.len() < 16 {
        return Err("short vm.loadavg".to_string());
    }
    let u32_at = |i: usize| u32::from_ne_bytes([raw[i], raw[i + 1], raw[i + 2], raw[i + 3]]);
    let mut scale = f64::from(u32_at(12));
    if raw.len() >= 24 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&raw[16..24]);
        scale = u64::from_ne_bytes(b) as f64;
    }
    if scale <= 0.0 {
        return Err("invalid vm.loadavg scale".to_string());
    }
    Ok([f64::from(u32_at(0)) / scale, f64::from(u32_at(4)) / scale, f64::from(u32_at(8)) / scale])
}

/// Go's `collectDarwinMemory` after the collection: `warning` is `warn`, swap is megabytes.
#[cfg(any(test, target_os = "macos"))]
pub(super) fn darwin_pressure(level: &str, swap_used_bytes: u64, free_percent: f64) -> (String, f64, f64) {
    let p = level.to_lowercase();
    (if p == "warning" { "warn".to_string() } else { p }, swap_used_bytes as f64 / 1e6, free_percent)
}

/// A recorded host: every reading answered from fixed values.
#[derive(Clone, Debug, Default)]
pub struct FixedSys {
    pub ncpu: usize,
    pub darwin_load: Option<[f64; 3]>,
    pub darwin_memory: Option<(String, f64, f64)>,
    pub darwin_limits: Option<BTreeMap<String, LimitUsage>>,
    pub nproc_limit: Option<i64>,
    pub avail_gb: Option<f64>,
    pub darwin_processes: Option<Vec<SysProc>>,
    /// `kern.procargs2` buffers by pid.
    pub darwin_procargs2: BTreeMap<i64, Vec<u8>>,
    /// Working directories by pid.
    pub darwin_cwds: BTreeMap<i64, String>,
    pub darwin_proc_limits: (i64, i64),
    /// Successive readings of this process's CPU time; the last repeats.
    pub cpu_nanos: std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<i64>>>,
    /// Successive `HOST_CPU_LOAD_INFO` readings, as Mach's user, system, idle and nice ticks;
    /// the last repeats, and none reads `None`.
    pub darwin_cpu_ticks: std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<[u32; 4]>>>,
}

impl HostSys for FixedSys {
    fn ncpu(&self) -> usize {
        self.ncpu
    }

    fn darwin_load(&self) -> Result<[f64; 3], String> {
        self.darwin_load.ok_or_else(|| "no recorded load".to_string())
    }

    fn darwin_memory(&self) -> Result<(String, f64, f64), String> {
        self.darwin_memory.clone().ok_or_else(|| "no recorded memory".to_string())
    }

    fn darwin_limits(&self, _procs: i64, _uid_procs: i64) -> Option<BTreeMap<String, LimitUsage>> {
        self.darwin_limits.clone()
    }

    fn nproc_limit(&self) -> Option<i64> {
        self.nproc_limit
    }

    fn avail_gb(&self, _path: &str) -> Result<f64, String> {
        self.avail_gb.ok_or_else(|| "no recorded disk".to_string())
    }

    fn self_cpu_nanos(&self) -> Result<i64, String> {
        let mut q = self.cpu_nanos.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        match q.len() {
            0 => Err("no recorded cpu time".to_string()),
            1 => Ok(q[0]),
            _ => Ok(q.pop_front().unwrap_or(0)),
        }
    }

    fn darwin_cpu_ticks(&self) -> Option<Ticks> {
        let mut q = self.darwin_cpu_ticks.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let t = if q.len() > 1 { q.pop_front() } else { q.front().copied() };
        t.map(hostcpu::from_mach)
    }

    fn darwin_processes(&self) -> Result<Vec<SysProc>, String> {
        self.darwin_processes.clone().ok_or_else(|| "no recorded processes".to_string())
    }

    fn darwin_procargs2(&self, pid: i64) -> Result<Vec<u8>, String> {
        self.darwin_procargs2.get(&pid).cloned().ok_or_else(|| "no such process".to_string())
    }

    fn darwin_cwd(&self, pid: i64) -> Result<String, String> {
        self.darwin_cwds.get(&pid).cloned().ok_or_else(|| "no such process".to_string())
    }

    fn darwin_proc_limits(&self) -> (i64, i64) {
        self.darwin_proc_limits
    }
}
