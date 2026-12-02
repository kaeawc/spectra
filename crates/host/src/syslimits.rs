//! Kernel resource limits against current usage: pty slots, open files, processes and processes
//! per user (Go's `internal/syslimits`). macOS asks the tools (`sysctl kern.*`, `lsof`, `ps`) and
//! reports what fails as partial failures; Linux reads `/proc/sys` (and `ps` for process counts).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use spectra_base::clock::Clock;
use spectra_base::fs::Fs;
use spectra_base::gojson::{self, GoTime};
use spectra_base::hostos::Kind;
use spectra_base::proc::Runner;

use crate::cmdrun::bounded;
use crate::goerr::{NumErrorKind, parse_int};
use crate::process::Info;

/// Where the live host's identity comes from, so recorded cases replay without it. The real one
/// is [`HostSystem`]; [`FixedSystem`] answers from a recording.
pub trait SystemSource: Send + Sync {
    /// The invoking user's uid (Go's `os.Getuid()`).
    fn uid(&self) -> i64;
    /// The effective uid (Go's `os.Geteuid()`); the uid unless a source knows better.
    fn euid(&self) -> i64 {
        self.uid()
    }
    /// This process's pid (Go's `os.Getpid()`); 0 unless a source knows better.
    fn pid(&self) -> i64 {
        0
    }
    /// The soft `RLIMIT_NPROC` (the per-user process limit on Linux); `None` when unknown or
    /// unlimited.
    fn nproc_limit(&self) -> Option<i64> {
        None
    }
}

/// The live host.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostSystem;

impl SystemSource for HostSystem {
    fn uid(&self) -> i64 {
        #[cfg(unix)]
        {
            spectra_sys::uid()
        }
        #[cfg(not(unix))]
        {
            0
        }
    }

    fn euid(&self) -> i64 {
        #[cfg(unix)]
        {
            spectra_sys::euid()
        }
        #[cfg(not(unix))]
        {
            0
        }
    }

    fn pid(&self) -> i64 {
        i64::from(std::process::id())
    }

    fn nproc_limit(&self) -> Option<i64> {
        #[cfg(unix)]
        {
            let (cur, _) = spectra_sys::nproc_rlimit().ok()?;
            i64::try_from(cur).ok().filter(|v| *v > 0 && *v < i64::MAX)
        }
        #[cfg(not(unix))]
        {
            None
        }
    }
}

/// A recorded identity with an effective uid and a pid, for the commands that exclude themselves
/// from what they report.
#[derive(Clone, Copy, Debug, Default)]
pub struct FixedIdentity {
    pub uid: i64,
    pub euid: i64,
    pub pid: i64,
}

impl SystemSource for FixedIdentity {
    fn uid(&self) -> i64 {
        self.uid
    }

    fn euid(&self) -> i64 {
        self.euid
    }

    fn pid(&self) -> i64 {
        self.pid
    }
}

/// A recorded identity.
#[derive(Clone, Copy, Debug, Default)]
pub struct FixedSystem {
    pub uid: i64,
}

impl SystemSource for FixedSystem {
    fn uid(&self) -> i64 {
        self.uid
    }
}

/// What collection runs against.
#[derive(Clone, Copy)]
pub struct Options<'a> {
    /// Runs `sysctl`, `lsof` and `ps`.
    pub runner: &'a dyn Runner,
    pub clock: &'a dyn Clock,
    /// The user `ps -u` counts processes for.
    pub uid: i64,
    /// Selects the macOS tools or the Linux `/proc/sys` reads; the zero value is the host.
    pub os: Kind,
    /// Where Linux reads `/proc/sys` from.
    pub fs: &'a dyn Fs,
    /// `RLIMIT_NPROC` for [`Kind::Linux`]'s per-user limit, from [`SystemSource::nproc_limit`].
    pub nproc_limit: Option<i64>,
}

/// The kernel resource-limit snapshot (Go's `SystemLimits`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemLimits {
    pub pty: ResourceUsage,
    pub files: ResourceUsage,
    #[serde(rename = "max_files_per_proc")]
    pub files_per_proc: i64,
    pub procs: ResourceUsage,
    pub procs_per_uid: ResourceUsage,
    pub collected_at: GoTime,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub partial_failures: Vec<String>,
}

/// One current-vs-limit measurement (Go's `ResourceUsage`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ResourceUsage {
    pub limit: i64,
    pub current: i64,
    pub pct: f64,
    pub warn: bool,
    pub critical: bool,
}

/// One process contributing to a saturated resource (Go's `TopHolder`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TopHolder {
    pub pid: i64,
    pub count: i64,
    pub command: String,
}

/// Per-resource process attribution (Go's `TopHolders`); a map, so its keys print sorted.
pub type TopHolders = BTreeMap<String, Vec<TopHolder>>;

/// Go's `Collect`: best-effort, with each failed reading named in `partial_failures`, in the
/// order Go reads them: `lsof`, the two `ps` counts, then the sysctls.
pub fn collect(opts: &Options<'_>) -> SystemLimits {
    if opts.os.resolve() == Kind::Linux {
        return collect_linux(opts);
    }
    let run = opts.runner;
    let mut failures: Vec<String> = Vec::new();
    let (pty_current, ok) = current_ptys(run);
    if !ok {
        failures.push("lsof:pty".into());
    }
    let (proc_current, ok) = process_count(run, &["-A"]);
    if !ok {
        failures.push("ps:procs".into());
    }
    let uid = opts.uid.to_string();
    let (proc_uid_current, ok) = process_count(run, &["-u", &uid]);
    if !ok {
        failures.push("ps:procs_per_uid".into());
    }
    let mut int_val = |key: &str| {
        let (v, ok) = sysctl_int(run, key);
        if !ok {
            failures.push(key.to_string());
        }
        v
    };
    let pty = usage(pty_current, int_val("kern.tty.ptmx_max"));
    let files = usage(int_val("kern.num_files"), int_val("kern.maxfiles"));
    let files_per_proc = int_val("kern.maxfilesperproc");
    let procs = usage(proc_current, int_val("kern.maxproc"));
    let procs_per_uid = usage(proc_uid_current, int_val("kern.maxprocperuid"));
    SystemLimits {
        pty,
        files,
        files_per_proc,
        procs,
        procs_per_uid,
        collected_at: GoTime::utc(opts.clock.now()),
        partial_failures: failures,
    }
}

/// Linux: limits from `/proc/sys`, task counts from `/proc/<pid>/status` (`ps` when `/proc` is
/// unlistable). A pty or file reading that fails is
/// named by its path in `partial_failures`.
fn collect_linux(opts: &Options<'_>) -> SystemLimits {
    let mut failures: Vec<String> = Vec::new();
    let (proc_current, proc_uid_current) = linux_task_counts(opts.fs, opts.uid).unwrap_or_else(|| {
        let (all, ok) = process_count(opts.runner, &["-A"]);
        if !ok {
            failures.push("ps:procs".into());
        }
        let uid = opts.uid.to_string();
        let (mine, ok) = process_count(opts.runner, &["-u", &uid]);
        if !ok {
            failures.push("ps:procs_per_uid".into());
        }
        (all, mine)
    });
    let mut read = |path: &str, field: usize| {
        let v = proc_sys_int(opts.fs, path, field);
        if v.is_none() {
            failures.push(path.to_string());
        }
        v.unwrap_or(0)
    };
    let pty = usage(read("/proc/sys/kernel/pty/nr", 0), read("/proc/sys/kernel/pty/max", 0));
    let files = usage(read("/proc/sys/fs/file-nr", 0), read("/proc/sys/fs/file-max", 0));
    let procs = usage(proc_current, read("/proc/sys/kernel/pid_max", 0));
    let procs_per_uid = usage(proc_uid_current, opts.nproc_limit.unwrap_or(0));
    SystemLimits {
        pty,
        files,
        files_per_proc: 0,
        procs,
        procs_per_uid,
        collected_at: GoTime::utc(opts.clock.now()),
        partial_failures: failures,
    }
}

/// Tasks (threads) system-wide and those owned by real uid `uid`: pid_max and `RLIMIT_NPROC` are
/// charged per task, and `RLIMIT_NPROC` by real uid. `None` when `/proc` lists no pids, so the
/// caller falls back to `ps`.
fn linux_task_counts(fs: &dyn Fs, uid: i64) -> Option<(i64, i64)> {
    let entries = fs.read_dir(std::path::Path::new("/proc")).ok()?;
    let (mut all, mut mine) = (0i64, 0i64);
    let mut pids = entries.iter().filter(|e| !e.name.is_empty() && e.name.bytes().all(|b| b.is_ascii_digit())).peekable();
    pids.peek()?; // a real /proc always lists a pid
    for e in pids {
        let Ok(status) = fs.read_to_string(&std::path::Path::new("/proc").join(&e.name).join("status")) else {
            continue; // exited between the listing and the read
        };
        let Some((real_uid, threads)) = parse_status(&status) else { continue };
        all += threads;
        if real_uid == uid {
            mine += threads;
        }
    }
    Some((all, mine))
}

/// The real uid (first field of `Uid:`) and `Threads:` of a `/proc/<pid>/status`; a missing
/// `Threads:` line counts as one task.
fn parse_status(status: &str) -> Option<(i64, i64)> {
    let field = |key: &str| status.lines().find_map(|l| l.strip_prefix(key)).and_then(|v| v.split_whitespace().next()?.parse::<i64>().ok());
    Some((field("Uid:")?, field("Threads:").unwrap_or(1)))
}

/// The `field`th whitespace-separated integer of a `/proc/sys` file.
fn proc_sys_int(fs: &dyn Fs, path: &str, field: usize) -> Option<i64> {
    let text = fs.read_to_string(std::path::Path::new(path)).ok()?;
    text.split_whitespace().nth(field)?.parse().ok()
}

/// Go's `sysctlInt`: the value is whatever `strconv.Atoi` returned even when it reported an
/// error (a range error carries the clamped limit), and `false` says it did.
fn sysctl_int(run: &dyn Runner, key: &str) -> (i64, bool) {
    let (out, err) = bounded(run, "sysctl", &["-n", key]);
    if err.is_some() {
        return (0, false);
    }
    match parse_int(String::from_utf8_lossy(&out).trim()) {
        Ok(v) => (v, true),
        Err(e) => (if e.kind == NumErrorKind::Range { e.value } else { 0 }, false),
    }
}

/// Go's `currentPTYs`: descriptors on a pty in `lsof`'s listing. A failed `lsof` that printed
/// something still counts.
fn current_ptys(run: &dyn Runner) -> (i64, bool) {
    let (out, err) = bounded(run, "lsof", &["-n", "-P", "-d", "^txt"]);
    if err.is_some() && out.is_empty() {
        return (0, false);
    }
    let mut count = 0;
    for line in String::from_utf8_lossy(&out).split('\n') {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 9 {
            continue;
        }
        if !fields[3].starts_with(|c: char| c.is_ascii_digit()) {
            continue;
        }
        if is_pty_path(&fields[8..].join(" ")) {
            count += 1;
        }
    }
    (count, true)
}

fn process_count(run: &dyn Runner, selector: &[&str]) -> (i64, bool) {
    let mut args: Vec<&str> = selector.to_vec();
    args.extend(["-o", "pid="]);
    let (out, err) = bounded(run, "ps", &args);
    if err.is_some() {
        return (0, false);
    }
    let count = String::from_utf8_lossy(&out).split('\n').filter(|l| !l.trim().is_empty()).count();
    (i64::try_from(count).unwrap_or(i64::MAX), true)
}

/// Go's `usage`: more than 80% warns, more than 95% is critical.
pub fn usage(current: i64, limit: i64) -> ResourceUsage {
    let mut u = ResourceUsage { limit, current, ..ResourceUsage::default() };
    if limit > 0 {
        u.pct = (current as f64 / limit as f64) * 100.0;
    }
    u.warn = u.pct > 80.0;
    u.critical = u.pct > 95.0;
    u
}

impl SystemLimits {
    /// Go's `AnyCritical`.
    pub fn any_critical(&self) -> bool {
        self.pty.critical || self.files.critical || self.procs.critical || self.procs_per_uid.critical
    }
}

/// Go's `TopHoldersOf`: `procs`, a deep process table, ranked by what each holds of the
/// saturated resources; `uid` is the user whose processes count against `procs_per_uid`.
pub fn top_holders_of(procs: &[Info], limit: usize, uid: i64) -> TopHolders {
    let limit = if limit == 0 { 10 } else { limit };
    let mut out = TopHolders::new();
    out.insert("pty".into(), top_by(procs, limit, |p| p.fd_breakdown.map_or(0, |b| b.pty)));
    out.insert("files".into(), top_by(procs, limit, |p| p.open_fds));
    out.insert("procs".into(), top_by_children(procs, limit, -1));
    out.insert("procs_per_uid".into(), top_by_children(procs, limit, uid));
    out
}

fn top_by(procs: &[Info], limit: usize, count: impl Fn(&Info) -> i64) -> Vec<TopHolder> {
    let mut rows: Vec<TopHolder> = procs
        .iter()
        .filter_map(|p| {
            let c = count(p);
            (c > 0).then(|| TopHolder { pid: p.pid, count: c, command: p.command.clone() })
        })
        .collect();
    finish(&mut rows, limit);
    rows
}

fn top_by_children(procs: &[Info], limit: usize, uid: i64) -> Vec<TopHolder> {
    let names: std::collections::HashMap<i64, &str> = procs.iter().map(|p| (p.pid, p.command.as_str())).collect();
    let mut parents: BTreeMap<i64, TopHolder> = BTreeMap::new();
    for p in procs {
        if uid >= 0 && p.uid != uid {
            continue;
        }
        if p.ppid <= 0 {
            continue;
        }
        let h = parents.entry(p.ppid).or_insert_with(|| TopHolder { pid: p.ppid, count: 0, command: String::new() });
        h.count += 1;
        h.command = names.get(&p.ppid).copied().unwrap_or("").to_string();
    }
    let mut rows: Vec<TopHolder> = parents
        .into_values()
        .map(|mut h| {
            if h.command.is_empty() {
                h.command = format!("pid {}", h.pid);
            }
            h
        })
        .collect();
    finish(&mut rows, limit);
    rows
}

/// Count descending, then pid ascending (a total order), cut to `limit`.
fn finish(rows: &mut Vec<TopHolder>, limit: usize) {
    rows.sort_by(|a, b| b.count.cmp(&a.count).then(a.pid.cmp(&b.pid)));
    rows.truncate(limit);
}

fn is_pty_path(name: &str) -> bool {
    name.starts_with("/dev/ttys") || name.starts_with("/dev/pty") || name == "/dev/ptmx"
}

#[cfg(test)]
mod tests;
