//! Everything the collectors read from the machine (Go's `collect.go`): load, available memory
//! and working directories, from `/proc` through [`Fs`] on Linux and from `sysctl`, `vm_stat`
//! and `lsof` through a [`Runner`] on macOS.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use spectra_base::fs::Fs;
use spectra_base::hostos::Kind;
use spectra_base::proc::{self, Cmd, Runner};

use crate::goerr::{self, parse_float, parse_int, parse_uint, quote};
use crate::memstate;

/// How long one of the tools below may run.
pub const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);

/// What Linux appends to the cwd link of a removed directory.
pub const DELETED_SUFFIX: &str = " (deleted)";

/// The seams over everything the collectors read from the machine (Go's `Host`).
#[derive(Clone, Copy)]
pub struct Host<'a> {
    /// [`Kind::Unknown`] means the host.
    pub os: Kind,
    pub runner: &'a dyn Runner,
    pub fs: &'a dyn Fs,
    /// The logical CPU count.
    pub cpus: usize,
    /// Whose cgroup [`Host::cgroup`] reads; 0 is this process. The daemon sets it to its caller,
    /// which can sit in a different cgroup.
    pub cgroup_pid: i64,
}

impl Host<'_> {
    pub(crate) fn os(&self) -> Kind {
        self.os.resolve()
    }

    pub(crate) fn read_file(&self, path: &str) -> Result<Vec<u8>, std::io::Error> {
        self.fs.read(Path::new(path))
    }

    /// The 1-minute load average.
    pub fn load1(&self) -> Result<f64, String> {
        if self.os() == Kind::Linux {
            let data = self
                .read_file("/proc/loadavg")
                .map_err(|e| format!("read /proc/loadavg: {}", goerr::path_error("open", "/proc/loadavg", &e)))?;
            return parse_proc_loadavg(&String::from_utf8_lossy(&data));
        }
        let out = self.run("sysctl", &["-n", "vm.loadavg"])?;
        parse_sysctl_loadavg(&String::from_utf8_lossy(&out))
    }

    /// Memory available to a new job, in bytes.
    pub fn available(&self) -> Result<u64, String> {
        if self.os() == Kind::Linux {
            let data = self
                .read_file("/proc/meminfo")
                .map_err(|e| format!("read /proc/meminfo: {}", goerr::path_error("open", "/proc/meminfo", &e)))?;
            return parse_mem_available(&String::from_utf8_lossy(&data));
        }
        let out = self.run("vm_stat", &[])?;
        parse_vm_stat_available(&String::from_utf8_lossy(&out))
    }

    /// The working directory of as many of `pids` as are readable. macOS issues one `lsof` for
    /// the whole host; Linux reads the `/proc/<pid>/cwd` link.
    pub fn cwds(&self, pids: &[i64]) -> BTreeMap<i64, String> {
        let mut out = self.cwds_raw(pids);
        for d in out.values_mut() {
            if let Some(s) = d.strip_suffix(DELETED_SUFFIX) {
                *d = s.to_string();
            }
        }
        out
    }

    /// [`Host::cwds`] except that a Linux cwd link keeps its [`DELETED_SUFFIX`], so a caller can
    /// tell a removed directory from a recreated one at the same path.
    pub fn cwds_raw(&self, pids: &[i64]) -> BTreeMap<i64, String> {
        if self.os() == Kind::Linux {
            let mut out = BTreeMap::new();
            for pid in pids {
                if let Ok(d) = self.fs.read_link(Path::new(&format!("/proc/{pid}/cwd")))
                    && let Some(d) = d.to_str().filter(|d| !d.is_empty())
                {
                    out.insert(*pid, d.to_string());
                }
            }
            return out;
        }
        // lsof exits 1 when some pids are unreadable but still prints the rest.
        match self.runner.run(&Cmd::new("lsof", ["-a", "-d", "cwd", "-Fpn"]).timeout(COMMAND_TIMEOUT)) {
            Ok(res) => parse_lsof_cwd(&String::from_utf8_lossy(&res.stdout)),
            Err(_) => BTreeMap::new(),
        }
    }

    fn run(&self, name: &str, args: &[&str]) -> Result<Vec<u8>, String> {
        proc::output(self.runner, &Cmd::new(name, args.iter().copied()).timeout(COMMAND_TIMEOUT)).map_err(|e| format!("{name}: {e}"))
    }
}

/// Go's `ParseProcLoadavg`: the first field of `/proc/loadavg`.
pub fn parse_proc_loadavg(s: &str) -> Result<f64, String> {
    let Some(first) = s.split_whitespace().next() else { return Err("empty loadavg".to_string()) };
    parse_float(first).map_err(|e| format!("parse loadavg {}: {e}", quote(first)))
}

/// Go's `ParseSysctlLoadavg`: the first number of `sysctl -n vm.loadavg` output such as
/// `{ 1.23 4.56 7.89 }`.
pub fn parse_sysctl_loadavg(s: &str) -> Result<f64, String> {
    let trimmed = s.trim().trim_matches(['{', '}']);
    let Some(first) = trimmed.split_whitespace().next() else { return Err("empty vm.loadavg".to_string()) };
    parse_float(first).map_err(|e| format!("parse vm.loadavg {}: {e}", quote(first)))
}

/// Go's `ParseMemAvailable`: `MemAvailable` from `/proc/meminfo`, in bytes.
pub fn parse_mem_available(s: &str) -> Result<u64, String> {
    for line in s.lines() {
        let Some(rest) = line.strip_prefix("MemAvailable:") else { continue };
        let Some(first) = rest.split_whitespace().next() else { break };
        let kb = parse_uint(first).map_err(|e| format!("parse MemAvailable {}: {e}", quote(first)))?;
        return Ok(kb.wrapping_mul(1024));
    }
    Err("MemAvailable not found in /proc/meminfo".to_string())
}

/// The first `page size of <digits> bytes` in `s`: Go's `page size of (\d+) bytes`.
fn page_size_text(s: &str) -> Option<&str> {
    const PREFIX: &str = "page size of ";
    let mut from = 0;
    while let Some(i) = s[from..].find(PREFIX) {
        let start = from + i + PREFIX.len();
        let digits = s[start..].bytes().take_while(u8::is_ascii_digit).count();
        if digits > 0 && s[start + digits..].starts_with(" bytes") {
            return Some(&s[start..start + digits]);
        }
        from += i + 1;
    }
    None
}

/// Go's `ParseVMStatAvailable`: free + inactive + speculative bytes from `vm_stat` output, with
/// the page size from its header line.
pub fn parse_vm_stat_available(s: &str) -> Result<u64, String> {
    let Some(text) = page_size_text(s) else { return Err("vm_stat header has no page size".to_string()) };
    let page = match parse_uint(text) {
        Ok(p) if p != 0 => p,
        _ => return Err(format!("bad vm_stat page size {}", quote(text))),
    };
    let ms = memstate::parse_vm_stat(s, page, 0);
    Ok(ms.free.wrapping_add(ms.inactive).wrapping_add(ms.speculative))
}

/// Go's `ParseLsofCwd`: `lsof -a -d cwd -Fpn` output, `p<pid>` lines each followed by `n<path>`.
/// Entries without a path are dropped.
pub fn parse_lsof_cwd(s: &str) -> BTreeMap<i64, String> {
    let mut out = BTreeMap::new();
    let mut pid = 0i64;
    for line in s.split('\n') {
        if line.len() < 2 || !line.is_char_boundary(1) {
            continue;
        }
        match line.as_bytes()[0] {
            b'p' => pid = parse_int(&line[1..]).unwrap_or(0),
            b'n' if pid > 0 => {
                out.entry(pid).or_insert_with(|| line[1..].to_string());
            }
            _ => {}
        }
    }
    out
}
