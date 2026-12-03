//! Discovering every running JVM, or inspecting one pid (Go's `collect.go`).

use std::collections::BTreeMap;
use std::time::Duration;

use spectra_base::env::Env;
use spectra_base::fs::Fs;
use spectra_base::hostos::Kind;
use spectra_base::proc::Runner;
use spectra_host::pressure::gopath;
use spectra_host::toolchain::JdkInstall;

use super::procscan::{self, ToolPaths, ToolRunner};
use super::static_cache::{DEFAULT_STATIC_CACHE, StaticCache, collect_static, process_start_times};
use super::{Info, capability, jcmd, jdk_gone, jps, jstat, nmt, pid_arg};

/// What collection reads the host through.
#[derive(Clone, Copy)]
pub struct Seams<'a> {
    /// [`Kind::Unknown`] means the host; Linux adds the deleted-executable check.
    pub os: Kind,
    /// Runs `jps`, `jcmd`, `jstat` and `ps`.
    pub runner: &'a dyn Runner,
    /// Probes `java.home/bin/java` and, on Linux, `/proc/<pid>/exe`; lists `/proc` when jps is
    /// missing.
    pub fs: &'a dyn Fs,
    /// `JAVA_HOME`, where a `/proc`-discovered JVM's `jcmd` is looked for.
    pub env: &'a dyn Env,
}

/// Go's `CollectOptions` without its seams.
#[derive(Clone, Debug, Default)]
pub struct CollectOptions<'a> {
    /// The installed JDKs each JVM's `java.home` is attributed to.
    pub jdks: Vec<JdkInstall>,
    /// Static facts kept across calls; `None` means [`DEFAULT_STATIC_CACHE`].
    pub static_cache: Option<&'a StaticCache>,
    /// pid → process start time; `None` is resolved with one `ps` call. A pid without a start
    /// time is never cached.
    pub start_times: Option<BTreeMap<i64, String>>,
    /// Opts in to one `jcmd VM.native_memory summary` per JVM that runs with
    /// `-XX:NativeMemoryTracking` on. Off by default: ordinary collection (inspect, snapshot,
    /// MCP) must not attach to JVMs for it; only the history samplers set it (`spectra rules`,
    /// the live rules of MCP, the daemon's JVM history).
    pub sample_nmt: bool,
    /// Bounds each NMT sample; `None` means [`nmt::DEFAULT_SAMPLE_TIMEOUT`].
    pub nmt_timeout: Option<Duration>,
}

impl CollectOptions<'_> {
    fn cache(&self) -> &StaticCache {
        self.static_cache.unwrap_or(&DEFAULT_STATIC_CACHE)
    }
}

/// Go's `CollectAll`: every running JVM, in pid order; empty when no discovery could run. A
/// per-process failure is absorbed.
pub fn collect_all(s: &Seams<'_>, opts: &CollectOptions<'_>) -> Vec<Info> {
    collect_all_status(s, opts).0
}

/// Go's `CollectAllStatus`: [`collect_all`] plus whether discovery ran, so an empty result can be
/// told apart from discovery that could not run. Each JVM is read on its own thread, as Go's
/// goroutines do.
///
/// `jps -l` lists the JVMs. On Linux, when jps is missing or fails (a JRE-only install), `/proc`
/// is scanned instead ([`procscan::discover`]) and each JVM's `jcmd`/`jstat` come from its own
/// `bin` or `$JAVA_HOME/bin` before `$PATH`, where [`procscan::Trust`] allows it. Wherever jps
/// runs, nothing about collection changes.
pub fn collect_all_status(s: &Seams<'_>, opts: &CollectOptions<'_>) -> (Vec<Info>, bool) {
    let (infos, available, _) = collect_all_status_tools(s, opts);
    (infos, available)
}

/// [`collect_all_status`] plus the JDK tools resolved for each pid, so a later probe of the same
/// JVM (the daemon's NMT sample) runs `jcmd` the way collection did. Only `/proc`-discovered
/// JVMs get an entry; a pid without one keeps the plain `$PATH` tool names.
pub fn collect_all_status_tools(s: &Seams<'_>, opts: &CollectOptions<'_>) -> (Vec<Info>, bool, BTreeMap<i64, ToolPaths>) {
    let (pids, available) = discover(s);
    if pids.is_empty() {
        return (Vec::new(), available, BTreeMap::new());
    }
    let tool_map: BTreeMap<i64, ToolPaths> =
        pids.iter().filter(|(_, (_, t))| *t != ToolPaths::default()).map(|(pid, (_, t))| (*pid, t.clone())).collect();
    let mut opts = opts.clone();
    if opts.start_times.is_none() {
        let list: Vec<i64> = pids.keys().copied().collect();
        opts.start_times = process_start_times(s.runner, &list);
        // Unknown start times must not wipe the cache.
        if let Some(live) = &opts.start_times {
            opts.cache().prune(live);
        }
    }
    let infos = std::thread::scope(|scope| {
        let opts = &opts;
        let handles: Vec<_> = pids
            .iter()
            .map(|(pid, (main, tools))| {
                scope.spawn(move || {
                    let runner = ToolRunner { inner: s.runner, tools };
                    collect_one(&Seams { runner: &runner, ..*s }, *pid, main, opts)
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    (infos, available, tool_map)
}

/// pid → (main class, the JDK tools to run for it), and whether discovery ran. jps-discovered
/// JVMs keep plain `$PATH` tool names.
fn discover(s: &Seams<'_>) -> (BTreeMap<i64, (String, ToolPaths)>, bool) {
    let (pids, available) = jps::discover_pids(s.runner);
    if available || s.os.resolve() != Kind::Linux {
        return (pids.into_iter().map(|(pid, main)| (pid, (main, ToolPaths::default()))).collect(), available);
    }
    match procscan::discover(s.fs) {
        Some(found) => {
            let euid = procscan::self_euid(s.fs);
            let pids = found
                .into_iter()
                .map(|(pid, j)| {
                    let tools = ToolPaths::resolve(s.fs, s.env, &j.exe_dir, procscan::Trust::of(euid, j.uid));
                    (pid, (j.main_class, tools))
                })
                .collect();
            (pids, true)
        }
        None => (BTreeMap::new(), false),
    }
}

/// Why `jcmd <pid> VM.version` failed, as far as its error and output tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unreachable {
    /// jcmd itself is not installed or not on `PATH`.
    NoJcmd,
    /// jcmd reported no such process.
    NoProcess,
    /// The process exists but jcmd could not attach: not a JVM, another user's, or attach off.
    NoAttach,
}

impl std::fmt::Display for Unreachable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Unreachable::NoJcmd => "jcmd unavailable: install a JDK or put its bin directory on PATH",
            Unreachable::NoProcess => "process not found",
            Unreachable::NoAttach => "jcmd could not attach: not a JVM, owned by another user, or attach disabled",
        })
    }
}

fn unreachable_of(runner: &dyn Runner, pid: i64) -> Result<(), Unreachable> {
    match runner.run(&spectra_base::proc::Cmd::new("jcmd", [pid_arg(pid), "VM.version".to_string()])) {
        Ok(out) if out.exit_code == 0 => Ok(()),
        Ok(out) if [&out.stdout, &out.stderr].iter().any(|b| String::from_utf8_lossy(b).contains("No such process")) => {
            Err(Unreachable::NoProcess)
        }
        Ok(_) => Err(Unreachable::NoAttach),
        Err(spectra_base::proc::RunError::Spawn { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound || source.to_string().contains("executable file not found") =>
        {
            Err(Unreachable::NoJcmd)
        }
        Err(_) => Err(Unreachable::NoAttach),
    }
}

/// Go's `InspectPID`: one pid without jps; `None` when `jcmd <pid> VM.version` fails (no jcmd,
/// or no such process).
pub fn inspect_pid(s: &Seams<'_>, pid: i64, opts: &CollectOptions<'_>) -> Option<Info> {
    inspect_pid_why(s, pid, opts).ok()
}

/// [`inspect_pid`], with why the pid could not be inspected.
pub fn inspect_pid_why(s: &Seams<'_>, pid: i64, opts: &CollectOptions<'_>) -> Result<Info, Unreachable> {
    unreachable_of(s.runner, pid)?;
    let mut opts = opts.clone();
    if opts.start_times.is_none() {
        opts.start_times = process_start_times(s.runner, &[pid]);
    }
    Ok(collect_one(s, pid, "", &opts))
}

/// Go's `AttributeJDKs`: installed-JDK identity on already-collected JVMs.
pub fn attribute_jdks(infos: &mut [Info], jdks: &[JdkInstall]) {
    for info in infos {
        attribute_jdk(info, jdks);
    }
}

/// Go's `collectOne`. NMT is sampled only when the caller opted in and the JVM runs with it on;
/// it is never enabled.
fn collect_one(s: &Seams<'_>, pid: i64, main: &str, opts: &CollectOptions<'_>) -> Info {
    let mut info = Info { pid, main_class: main.to_string(), ..Info::default() };
    let start = opts.start_times.as_ref().and_then(|m| m.get(&pid)).map_or("", String::as_str);
    let facts = collect_static(pid, start, s.runner, opts.cache());
    if let Some(props) = &facts.sys_props {
        info.java_home = props.get("java.home").cloned().unwrap_or_default();
        info.jdk_vendor = props.get("java.vendor").cloned().unwrap_or_default();
        info.jdk_version = props.get("java.version").cloned().unwrap_or_default();
        info.sys_props = props.clone();
    }
    info.posture = capability::virtual_thread_era(&info.jdk_version);
    info.diagnostics = capability::diagnostics_matrix(&info.jdk_version);
    info.vm_flags = facts.vm_flags;
    info.vm_args = facts.vm_args;
    info.thread_count = jcmd::collect_thread_count(pid, s.runner);
    info.gc = jstat::collect_gc_stats(pid, s.runner).ok();
    info.classes = jstat::collect_class_stats(pid, s.runner).ok();
    if opts.sample_nmt
        && nmt::enabled_in_args(&info.vm_args)
        && let Ok(Some(cats)) = nmt::collect_committed(pid, s.runner, opts.nmt_timeout)
    {
        info.nmt_committed_kib = cats;
    }
    attribute_jdk(&mut info, &opts.jdks);
    jdk_gone::detect_jdk_gone(&mut info, s.os, s.fs);
    info
}

fn attribute_jdk(info: &mut Info, jdks: &[JdkInstall]) {
    if info.java_home.is_empty() || jdks.is_empty() {
        return;
    }
    let java_home = gopath::clean(&info.java_home);
    if let Some(install) = jdks.iter().find(|j| !j.path.is_empty() && gopath::clean(&j.path) == java_home) {
        info.jdk_install_id = install.install_id.clone();
        info.jdk_source = install.source.clone();
        info.jdk_path = install.path.clone();
    }
}
