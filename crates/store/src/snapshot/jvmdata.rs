//! The JVM findings drawn from a snapshot's JVMs and processes (Go's `oom.go`, `gclog.go`,
//! `heapdump.go` and `deadlock.go`). Every I/O error is absorbed: partial snapshots are valid.

use std::collections::{BTreeMap, BTreeSet};

use jiff::tz::TimeZone;
use spectra_base::fs::Fs;
use spectra_host::process::Info as ProcessInfo;
use spectra_jvm::jvm::Info as JvmInfo;
use spectra_jvm::threadinspect::Snapshot as ThreadSnapshot;
use spectra_jvm::{gclog, heapdump, oom};

use super::{GcLogReport, HeapDump, JvmDeadlockReport, OomReport};

/// Go's OOM scan bounds: a 1 MiB tail of at most 20 files per process.
pub const OOM_MAX_FILES_PER_PROC: usize = 20;
pub const OOM_MAX_BYTES_PER_FILE: i64 = 1 << 20;
/// Go's GC-log scan bounds, mirroring the OOM scan.
pub const GC_LOG_MAX_FILES_PER_PROC: usize = 20;
pub const GC_LOG_MAX_BYTES_PER_FILE: i64 = 1 << 20;

/// Each JVM's process by pid, for the ones that have discovered log files.
fn log_files_by_pid(procs: &[ProcessInfo]) -> BTreeMap<i64, &ProcessInfo> {
    // Go's map keeps the last process of a repeated pid.
    procs.iter().map(|p| (p.pid, p)).collect()
}

/// Go's `collectOOMReports`: `OutOfMemoryError`s in each running JVM's deep-mode log files.
pub fn collect_oom_reports(fs: &dyn Fs, jvms: &[JvmInfo], procs: &[ProcessInfo]) -> Vec<OomReport> {
    if jvms.is_empty() || procs.is_empty() {
        return Vec::new();
    }
    let by_pid = log_files_by_pid(procs);
    let mut reports = Vec::new();
    for j in jvms {
        let Some(p) = by_pid.get(&j.pid).filter(|p| !p.log_files.is_empty()) else { continue };
        for path in p.log_files.iter().take(OOM_MAX_FILES_PER_PROC) {
            let Ok(events) = oom::scan_file(fs, path, OOM_MAX_BYTES_PER_FILE) else { continue };
            if events.is_empty() {
                continue;
            }
            reports.push(OomReport { pid: j.pid, main_class: j.main_class.clone(), log_path: path.clone(), events });
        }
    }
    reports
}

/// Go's `collectGCLogReports`: each running JVM's GC logs among its log files, merged.
pub fn collect_gc_log_reports(fs: &dyn Fs, jvms: &[JvmInfo], procs: &[ProcessInfo]) -> Vec<GcLogReport> {
    if jvms.is_empty() || procs.is_empty() {
        return Vec::new();
    }
    let by_pid = log_files_by_pid(procs);
    jvms.iter()
        .filter_map(|j| {
            let p = by_pid.get(&j.pid).filter(|p| !p.log_files.is_empty())?;
            gc_log_report_for(fs, j, &p.log_files)
        })
        .collect()
}

fn gc_log_report_for(fs: &dyn Fs, j: &JvmInfo, files: &[String]) -> Option<GcLogReport> {
    let mut r = GcLogReport { pid: j.pid, main_class: j.main_class.clone(), ..GcLogReport::default() };
    for path in files.iter().take(GC_LOG_MAX_FILES_PER_PROC) {
        let Ok(s) = gclog::parse_file_tail(fs, path, GC_LOG_MAX_BYTES_PER_FILE) else { continue };
        if s.pauses == 0 {
            continue;
        }
        r.log_paths.push(path.clone());
        r.summary = gclog::merge(&r.summary, &s);
    }
    (!r.log_paths.is_empty()).then_some(r)
}

/// Go's `collectHeapDumps`: `.hprof` files in each JVM's `-XX:HeapDumpPath`, else its working
/// directory (deep-mode cwd, then `user.dir`). A path several JVMs share is reported once,
/// preferring the JVM its `java_pid<PID>.hprof` name names.
pub fn collect_heap_dumps(fs: &dyn Fs, tz: &TimeZone, jvms: &[JvmInfo], procs: &[ProcessInfo]) -> Vec<HeapDump> {
    let cwd_by_pid: BTreeMap<i64, &str> = procs.iter().map(|p| (p.pid, p.cwd.as_str())).collect();
    let mut out: Vec<HeapDump> = Vec::new();
    let mut index: BTreeMap<String, usize> = BTreeMap::new();
    for j in jvms {
        let mut req = heapdump::Request {
            pid: j.pid,
            heap_dump_path: heapdump::heap_dump_path_from_args(&j.vm_args),
            working_dir: cwd_by_pid.get(&j.pid).map_or_else(String::new, |c| (*c).to_string()),
        };
        if req.working_dir.is_empty() {
            req.working_dir = j.sys_props.get("user.dir").cloned().unwrap_or_default();
        }
        for dump in heapdump::find(fs, &req, tz) {
            let hd = HeapDump { pid: j.pid, main_class: j.main_class.clone(), dump };
            if let Some(&i) = index.get(&hd.dump.path) {
                if hd.dump.dump_pid == j.pid {
                    out[i] = hd;
                }
                continue;
            }
            index.insert(hd.dump.path.clone(), out.len());
            out.push(hd);
        }
    }
    out
}

/// Go's `collectJVMDeadlocks`: one thread dump per named, positive, distinct pid, in order; a
/// failed dump becomes a warning.
pub fn collect_jvm_deadlocks(
    pids: &[i64],
    jvms: &[JvmInfo],
    capture: &dyn Fn(i64) -> Result<ThreadSnapshot, String>,
) -> (Vec<JvmDeadlockReport>, Vec<String>) {
    let main_class: BTreeMap<i64, &str> = jvms.iter().map(|j| (j.pid, j.main_class.as_str())).collect();
    let (mut reports, mut warnings) = (Vec::new(), Vec::new());
    let mut seen = BTreeSet::new();
    for &pid in pids {
        if pid <= 0 || !seen.insert(pid) {
            continue;
        }
        match capture(pid) {
            Ok(dump) => reports.push(JvmDeadlockReport {
                pid,
                main_class: main_class.get(&pid).map_or_else(String::new, |m| (*m).to_string()),
                captured_at: dump.captured_at,
                cycles: dump.deadlocks,
            }),
            Err(e) => warnings.push(format!("jvm: thread dump for PID {pid} failed: {e}; deadlock check skipped")),
        }
    }
    (reports, warnings)
}
