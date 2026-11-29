//! Snapshot assembly (Go's `snapshot.Build`, `snapshot.go`, `io.go`, `runtime_telemetry.go`).
//!
//! The collectors themselves live in other crates and read the machine through the CLI's seams,
//! so [`build`] takes them as a [`Collectors`]: the CLI wires each to its port with Go's options,
//! and tests hand in fakes.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;

use jiff::tz::TimeZone;
use spectra_base::clock::Clock;
use spectra_base::fs::Fs;
use spectra_base::gojson::GoTime;
use spectra_base::hostos::Kind;
use spectra_base::idgen::IdGen;
use spectra_host::netstate::State as NetState;
use spectra_host::process::Info as ProcessInfo;
use spectra_host::storagestate::State as StorageState;
use spectra_host::sysinfo::fdlimit::FdLimit;
use spectra_host::sysinfo::power::PowerState;
use spectra_host::syslimits::SystemLimits;
use spectra_host::toolchain::{JdkInstall, Toolchains};
use spectra_jvm::jvm::Info as JvmInfo;
use spectra_jvm::telemetry::{Process as TelemetryProcess, RUNTIME_JVM};
use spectra_jvm::threadinspect::Snapshot as ThreadSnapshot;
use spectra_macos::detect::Result as DetectResult;
use spectra_macos::detect::gopath;
use spectra_macos::services::LaunchInventory;
use spectra_macos::updates::LogResult;

use super::jvmdata::{collect_gc_log_reports, collect_heap_dumps, collect_jvm_deadlocks, collect_oom_reports};
use super::{HostInfo, KIND_LIVE, Snapshot};

/// The warning Go records when `jps` could not run.
pub const JPS_WARNING: &str = "jvm: jps not found in PATH — JVM discovery unavailable; JVM findings may be incomplete";

/// The collectors a snapshot runs (Go's per-collector `Options` fields and defaults). Each is
/// best-effort: a failure leaves its part of the snapshot at the zero value.
pub trait Collectors: Sync {
    /// Go's `HostCollector.CollectHost`.
    fn host(&self, spectra_version: &str) -> HostInfo;
    /// Go's `detectWithCache` for one bundle.
    fn detect(&self, app_path: &str) -> Result<DetectResult, String>;
    /// Go's `collectToolchainCached`.
    fn toolchains(&self) -> Toolchains;
    /// Go's `sysinfo.CollectPower`.
    fn power(&self) -> PowerState;
    /// Go's `syslimits.Collect`.
    fn system_limits(&self) -> SystemLimits;
    /// Go's `sysinfo.CollectSysctls`.
    fn sysctls(&self) -> BTreeMap<String, String>;
    /// Go's `sysinfo.CollectFDLimit`.
    fn fd_limit(&self) -> FdLimit;
    /// Go's `netstate.Collect`.
    fn network(&self) -> NetState;
    /// Go's `collectStorageCached`.
    fn storage(&self) -> StorageState;
    /// Go's `services.List`.
    fn services(&self) -> Result<LaunchInventory, String>;
    /// Go's `collectUpdates`: the install log plus the install history.
    fn updates(&self) -> LogResult;
    /// Go's `process.CollectAll` with `BundlePaths` defaulted to the snapshot's app paths.
    fn processes(&self, bundle_paths: &[String]) -> Vec<ProcessInfo>;
    /// Go's `jvm.CollectAllStatus`: the JVMs, and whether `jps` ran.
    fn jvms(&self) -> (Vec<JvmInfo>, bool);
    /// Go's `jvm.TelemetryForInfo`.
    fn jvm_telemetry(&self, info: &JvmInfo) -> TelemetryProcess;
    /// Go's `RuntimeTelemetryCollectors`: telemetry from other runtimes.
    fn runtime_telemetry(&self) -> Vec<TelemetryProcess> {
        Vec::new()
    }
    /// Go's `ThreadCapturer.CaptureThreads` (`jcmd <pid> Thread.print`, parsed).
    fn thread_dump(&self, pid: i64) -> Result<ThreadSnapshot, String>;
}

/// Go's `snapshot.Options` without the collectors.
pub struct BuildOptions<'a> {
    pub spectra_version: String,
    /// [`Kind::Unknown`] means the host; app auto-discovery runs only on macOS.
    pub os: Kind,
    /// `/Applications` discovery, and the JVM log files and heap dumps.
    pub fs: &'a dyn Fs,
    /// Go's `time.Local`, for heap-dump modification times.
    pub tz: &'a TimeZone,
    /// Stamps the snapshot and derives the default ID.
    pub clock: &'a dyn Clock,
    /// Overrides the `snap-YYYYMMDDTHHMMSSZ-NNNN` ID.
    pub ids: Option<&'a dyn IdGen>,
    /// The bundles to inspect; empty scans `/Applications` and `/Applications/Utilities`.
    pub app_paths: Vec<String>,
    pub skip_apps: bool,
    pub skip_processes: bool,
    pub skip_storage: bool,
    pub skip_services: bool,
    pub skip_updates: bool,
    pub skip_jvms: bool,
    /// JVMs to take a thread dump of for the deadlock check; none by default.
    pub thread_dump_pids: Vec<i64>,
}

impl<'a> BuildOptions<'a> {
    /// Go's zero `Options` on these seams.
    pub fn new(fs: &'a dyn Fs, tz: &'a TimeZone, clock: &'a dyn Clock) -> Self {
        BuildOptions {
            spectra_version: String::new(),
            os: Kind::Unknown,
            fs,
            tz,
            clock,
            ids: None,
            app_paths: Vec::new(),
            skip_apps: false,
            skip_processes: false,
            skip_storage: false,
            skip_services: false,
            skip_updates: false,
            skip_jvms: false,
            thread_dump_pids: Vec::new(),
        }
    }
}

/// Go's `Build`: runs every collector concurrently and composes their results. Failures are
/// absorbed: a partial snapshot is valid.
pub fn build(opts: &BuildOptions<'_>, c: &dyn Collectors) -> Snapshot {
    let taken_at = GoTime::utc(opts.clock.now());
    let mut s = Snapshot { id: new_id_with(taken_at, opts.ids), taken_at, kind: KIND_LIVE.to_string(), ..Snapshot::default() };
    let app_paths = snapshot_app_paths(opts);
    let warnings = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        let s = &mut s;
        let (app_paths, warnings) = (&app_paths, &warnings);
        let host = scope.spawn(|| c.host(&opts.spectra_version));
        let apps = (!opts.skip_apps).then(|| scope.spawn(|| collect_apps(app_paths, c)));
        let toolchains = scope.spawn(|| c.toolchains());
        let power = scope.spawn(|| c.power());
        let limits = scope.spawn(|| c.system_limits());
        let sysctls = scope.spawn(|| c.sysctls());
        let fd_limit = scope.spawn(|| c.fd_limit());
        let network = scope.spawn(|| c.network());
        let storage = (!opts.skip_storage).then(|| scope.spawn(|| c.storage()));
        let services = (!opts.skip_services).then(|| scope.spawn(|| c.services().ok()));
        let updates = (!opts.skip_updates).then(|| scope.spawn(|| c.updates()));
        let processes = (!opts.skip_processes).then(|| scope.spawn(|| c.processes(app_paths)));
        let jvms = (!opts.skip_jvms).then(|| {
            scope.spawn(move || {
                let (infos, available) = c.jvms();
                if !available {
                    warnings.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(JPS_WARNING.to_string());
                }
                infos
            })
        });
        let runtime = scope.spawn(|| c.runtime_telemetry());

        s.host = join(host);
        s.host_facts = s.host.facts.clone();
        s.apps = apps.and_then(join);
        s.toolchains = join(toolchains);
        s.power = join(power);
        s.system_limits = limits.join().unwrap_or_else(|_| super::zero_system_limits());
        s.sysctls = join(sysctls);
        s.fd_limit = join(fd_limit);
        s.network = join(network);
        if let Some(h) = storage {
            s.storage = join(h);
        }
        if let Some(Some(inv)) = services.map(join) {
            s.services = inv;
        }
        if let Some(h) = updates {
            s.updates = join(h);
        }
        if let Some(h) = processes {
            s.processes = join(h);
        }
        if let Some(h) = jvms {
            s.jvms = join(h);
        }
        s.runtime_telemetry = join(runtime);
    });
    s.warnings = warnings.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner);
    spectra_jvm::jvm::attribute_jdks(&mut s.jvms, &s.toolchains.jdks);
    finalize_jvm_data(&mut s, opts, c);
    attach_jvm_deadlocks(&mut s, opts, c);
    attribute_runtime_jdks(&mut s.runtime_telemetry, &s.toolchains.jdks);
    s
}

/// A collector thread's result; a panicking collector counts as a failed one.
fn join<T: Default>(h: std::thread::ScopedJoinHandle<'_, T>) -> T {
    h.join().unwrap_or_default()
}

/// Go's `finalizeJVMData`: runtime telemetry, then the OOM, GC-log and heap-dump scans, which
/// need the processes too and are skipped with them.
pub fn finalize_jvm_data(s: &mut Snapshot, opts: &BuildOptions<'_>, c: &dyn Collectors) {
    if opts.skip_jvms {
        return;
    }
    s.runtime_telemetry.extend(s.jvms.iter().map(|j| c.jvm_telemetry(j)));
    if opts.skip_processes {
        return;
    }
    s.oom_reports = collect_oom_reports(opts.fs, &s.jvms, &s.processes);
    s.gc_log_reports = collect_gc_log_reports(opts.fs, &s.jvms, &s.processes);
    s.heap_dumps = collect_heap_dumps(opts.fs, opts.tz, &s.jvms, &s.processes);
}

/// Go's `attachJVMDeadlocks`: thread dumps only for the pids the caller named.
fn attach_jvm_deadlocks(s: &mut Snapshot, opts: &BuildOptions<'_>, c: &dyn Collectors) {
    if opts.thread_dump_pids.is_empty() {
        return;
    }
    let (reports, warnings) = collect_jvm_deadlocks(&opts.thread_dump_pids, &s.jvms, &|pid| c.thread_dump(pid));
    s.jvm_deadlocks = reports;
    s.warnings.extend(warnings);
}

/// Go's `attributeRuntimeJDKs`: a JVM telemetry record whose `java_home` is an installed JDK
/// gets that install's id, source and path.
pub fn attribute_runtime_jdks(processes: &mut [TelemetryProcess], jdks: &[JdkInstall]) {
    if jdks.is_empty() {
        return;
    }
    for p in processes.iter_mut().filter(|p| p.runtime == RUNTIME_JVM) {
        let identity = &mut p.identity;
        let java_home = identity.get("java_home").cloned().unwrap_or_default();
        if java_home.is_empty() || identity.get("jdk_install_id").is_some_and(|v| !v.is_empty()) {
            continue;
        }
        let java_home = gopath::clean(&java_home);
        if let Some(install) = jdks.iter().find(|i| !i.path.is_empty() && gopath::clean(&i.path) == java_home) {
            identity.insert("jdk_install_id".to_string(), install.install_id.clone());
            identity.insert("jdk_source".to_string(), install.source.clone());
            identity.insert("jdk_path".to_string(), install.path.clone());
        }
    }
}

/// Go's `snapshotAppPaths`: the explicit paths sorted, else (macOS only) the bundles under
/// `/Applications` and `/Applications/Utilities`, sorted.
pub fn snapshot_app_paths(opts: &BuildOptions<'_>) -> Vec<String> {
    if !opts.app_paths.is_empty() {
        let mut paths = opts.app_paths.clone();
        paths.sort();
        return paths;
    }
    if opts.skip_apps || opts.os.resolve() != Kind::Darwin {
        return Vec::new();
    }
    let mut paths = scan_apps(opts.fs, "/Applications");
    paths.extend(scan_apps(opts.fs, "/Applications/Utilities"));
    paths.sort();
    paths
}

/// Go's `collectApps`: detection over `paths` (already sorted) on one worker per CPU, failures
/// dropped, path order kept. `None` (Go's nil) when there is nothing to inspect.
pub fn collect_apps(paths: &[String], c: &dyn Collectors) -> Option<Vec<DetectResult>> {
    if paths.is_empty() {
        return None;
    }
    let workers = std::thread::available_parallelism().map_or(1, usize::from).clamp(1, paths.len());
    let next = std::sync::atomic::AtomicUsize::new(0);
    let mut done: Vec<(usize, DetectResult)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    let mut out = Vec::new();
                    loop {
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let Some(path) = paths.get(i) else { break };
                        if let Ok(r) = c.detect(path) {
                            out.push((i, r));
                        }
                    }
                    out
                })
            })
            .collect();
        handles.into_iter().flat_map(|h| h.join().unwrap_or_default()).collect()
    });
    done.sort_by_key(|(i, _)| *i);
    Some(done.into_iter().map(|(_, r)| r).collect())
}

/// Go's `scanApps`: the `.app` bundles directly under `dir`.
pub fn scan_apps(fs: &dyn Fs, dir: &str) -> Vec<String> {
    let Ok(entries) = fs.read_dir(Path::new(dir)) else { return Vec::new() };
    entries.into_iter().filter(|e| e.name.ends_with(".app")).map(|e| gopath::join(&[dir, &e.name])).collect()
}

/// Go's `newIDWith`: the generator's next ID, else `snap-YYYYMMDDTHHMMSSZ-NNNN` (UTC) whose
/// suffix is the last four digits of the microseconds.
pub fn new_id_with(now: GoTime, ids: Option<&dyn IdGen>) -> String {
    if let Some(ids) = ids {
        return ids.next();
    }
    let dt = jiff::tz::Offset::UTC.to_datetime(now.instant);
    let micros = dt.subsec_nanosecond() / 1000;
    format!(
        "snap-{:04}{:02}{:02}T{:02}{:02}{:02}Z-{:04}",
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
        micros % 10_000
    )
}

#[cfg(test)]
mod tests;
