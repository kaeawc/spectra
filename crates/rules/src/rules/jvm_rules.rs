//! The JVM rules (Go's `catalog.go` JVM rules, `gc_log.go` and `jvm_deadlock.go`).

use std::collections::{BTreeSet, HashSet};

use spectra_host::process::Info as ProcessInfo;
use spectra_jvm::jvm::Info;
use spectra_jvm::threadinspect::DeadlockCycle;
use spectra_store::snapshot::{GcLogReport, HeapDump, JvmDeadlockReport, Snapshot};

use super::catalog::{parse_major, parse_xmx_mb};
use super::gofmt::{fixed, format_bytes, quote, rfc3339_utc};
use super::history::{has_trend_for, rising_old_gen_for};
use super::jvm_facts::facts_for;
use super::predicates::{
    METASPACE_NEAR_LIMIT_PCT, compressed_class_ceiling_pct, full_gc_burst, metaspace_ceiling_pct, old_gen_high, old_gen_used_pct,
    tight_heap_by_design,
};
use super::profile::{AppProfile, builtin_profiles, has_tag, match_profile};
use super::tags;
use super::types::{Finding, Rule, Severity};

pub(crate) use super::nmt_growth::jvm_native_memory_growth;

pub(crate) fn finding(rule_id: &str, severity: Severity, subject: String, message: String, fix: String) -> Finding {
    Finding { rule_id: rule_id.to_string(), severity, message, fix, subject }
}

fn pid_subject(j: &Info) -> String {
    format!("PID {} ({})", j.pid, j.main_class)
}

/// Go's `ruleJVMEOLVersion`: a running JVM on a JDK major past public support.
pub(crate) fn jvm_eol_version() -> Rule {
    const EOL_NON_LTS: [i64; 13] = [9, 10, 12, 13, 14, 15, 16, 18, 19, 20, 22, 23, 24];
    Rule::new("jvm-eol-version", Severity::Medium, |s: &Snapshot| {
        let mut out = Vec::new();
        for j in &s.jvms {
            if j.jdk_version.is_empty() {
                continue;
            }
            let major = parse_major(&j.jdk_version);
            if major == 0 {
                continue;
            }
            if major < 8 || EOL_NON_LTS.contains(&major) {
                out.push(finding(
                    "jvm-eol-version",
                    Severity::Medium,
                    pid_subject(j),
                    format!("JDK {} (major {major}) is past public support.", j.jdk_version),
                    "Upgrade to JDK 21 LTS or JDK 17 LTS. Run `spectra jvm` to see all running JVMs.".into(),
                ));
            }
        }
        out
    })
}

/// Go's `ruleJVMHeapVsSystemRAM`: `-Xmx` over 60% of RAM, demoted for large-heap IDEs.
pub(crate) fn jvm_heap_vs_system_ram() -> Rule {
    Rule::new("jvm-heap-vs-system", Severity::High, |s: &Snapshot| {
        let ram_mb = s.host.ram_bytes / (1024 * 1024);
        let Ok(ram_mb) = i64::try_from(ram_mb) else { return Vec::new() };
        if ram_mb == 0 {
            return Vec::new();
        }
        let profiles = builtin_profiles();
        let mut out = Vec::new();
        for j in &s.jvms {
            if j.vm_args.is_empty() {
                continue;
            }
            let xmx_mb = parse_xmx_mb(&j.vm_args);
            if xmx_mb <= 0 {
                continue;
            }
            let pct = xmx_mb.wrapping_mul(100) / ram_mb;
            if pct <= 60 {
                continue;
            }
            let (severity, message) = if has_tag(match_profile(j, &profiles), tags::LARGE_HEAP_EXPECTED) {
                (
                    Severity::Medium,
                    format!("-Xmx{xmx_mb}MiB is {pct}% of system RAM ({ram_mb}MiB). High but expected for this app; ensure swap headroom."),
                )
            } else {
                (Severity::High, format!("-Xmx{xmx_mb}MiB is {pct}% of system RAM ({ram_mb}MiB). Swap thrashing likely under GC pressure."))
            };
            out.push(finding(
                "jvm-heap-vs-system",
                severity,
                pid_subject(j),
                message,
                "Reduce -Xmx, or if this is intentional ensure sufficient swap headroom.".into(),
            ));
        }
        out
    })
}

/// Go's `ruleJVMGCPressure`: old gen nearly full, or full GC that has cost real time, unless the
/// heap is tight by design, a profile expects it, or the history shows a flat trend.
pub(crate) fn jvm_gc_pressure() -> Rule {
    Rule::new("jvm-gc-pressure", Severity::Medium, |s: &Snapshot| {
        let profiles = builtin_profiles();
        let mut out = Vec::new();
        for j in &s.jvms {
            let Some(gc) = &j.gc else { continue };
            let args = facts_for(j);
            let profile = match_profile(j, &profiles);
            let suppressed = tight_heap_by_design(&args) || has_tag(profile, tags::TIGHT_HEAP_EXPECTED);
            let mut level_fires = old_gen_high(j) && !suppressed;
            if level_fires && has_trend_for(&s.jvm_history, j.pid) && !rising_old_gen_for(&s.jvm_history, j.pid) {
                level_fires = false;
            }
            if level_fires {
                out.push(finding(
                    "jvm-gc-pressure",
                    Severity::Medium,
                    pid_subject(j),
                    format!("Old generation is {}% full; allocation pressure may trigger frequent full GC.", fixed(old_gen_used_pct(j), 0)),
                    "Inspect heap histogram/JFR allocation events and reduce live-set size or adjust heap sizing.".into(),
                ));
                continue;
            }
            if full_gc_burst(j) && !suppressed {
                out.push(finding(
                    "jvm-gc-pressure",
                    Severity::Medium,
                    pid_subject(j),
                    format!("{} full GCs have consumed {}s; check for old-gen pressure or promotion failures.", gc.fgc, fixed(gc.fgct, 1)),
                    "Capture a JFR recording or heap histogram to identify allocation hot spots and retained objects.".into(),
                ));
            }
        }
        out
    })
}

/// Go's `ruleJVMMetaspacePressure`: used class metadata near a configured ceiling.
pub(crate) fn jvm_metaspace_pressure() -> Rule {
    Rule::new("jvm-metaspace-pressure", Severity::Medium, |s: &Snapshot| {
        let mut out = Vec::new();
        for j in &s.jvms {
            let f = facts_for(j);
            let subject = pid_subject(j);
            if let Some(pct) = metaspace_ceiling_pct(j, &f).filter(|p| *p >= METASPACE_NEAR_LIMIT_PCT) {
                out.push(finding(
                    "jvm-metaspace-pressure",
                    Severity::Medium,
                    format!("{subject} (Metaspace)"),
                    format!(
                        "Metaspace is {}% of the -XX:MaxMetaspaceSize ceiling ({}MiB); approaching OutOfMemoryError: Metaspace.",
                        fixed(pct, 0),
                        f.max_metaspace_size_bytes / (1024 * 1024)
                    ),
                    "Raise -XX:MaxMetaspaceSize, or investigate a classloader leak (loaded-class count rising after workload quiescence)."
                        .into(),
                ));
            }
            if let Some(pct) = compressed_class_ceiling_pct(j, &f).filter(|p| *p >= METASPACE_NEAR_LIMIT_PCT) {
                out.push(finding(
                    "jvm-metaspace-pressure",
                    Severity::Medium,
                    format!("{subject} (Compressed class space)"),
                    format!(
                        "Compressed class space is {}% of the -XX:CompressedClassSpaceSize ceiling ({}MiB); approaching OutOfMemoryError: Compressed class space.",
                        fixed(pct, 0),
                        f.compressed_class_space_size_bytes / (1024 * 1024)
                    ),
                    "Raise -XX:CompressedClassSpaceSize, or investigate a classloader leak.".into(),
                ));
            }
        }
        out
    })
}

/// Go's `ruleJVMOOMDumpDisabled`: a tuned service JVM without `-XX:+HeapDumpOnOutOfMemoryError`.
pub(crate) fn jvm_oom_dump_disabled() -> Rule {
    Rule::new("jvm-oom-dump-disabled", Severity::Low, |s: &Snapshot| {
        let profiles = builtin_profiles();
        let mut out = Vec::new();
        for j in &s.jvms {
            let f = facts_for(j);
            if f.heap_dump_on_oom || f.xmx_bytes <= 0 {
                continue;
            }
            let profile = match_profile(j, &profiles);
            if has_tag(profile, tags::LAUNCHER) || has_tag(profile, tags::IDE) || has_tag(profile, tags::BUILD_TOOL_DAEMON) {
                continue;
            }
            out.push(finding(
                "jvm-oom-dump-disabled",
                Severity::Low,
                pid_subject(j),
                "No -XX:+HeapDumpOnOutOfMemoryError: an OutOfMemoryError will terminate this JVM with no heap dump for post-mortem analysis."
                    .into(),
                "Add -XX:+HeapDumpOnOutOfMemoryError -XX:HeapDumpPath=<dir> so an OOM writes a heap dump automatically.".into(),
            ));
        }
        out
    })
}

const NATIVE_EXCESS_FLOOR_KIB: i64 = 1024 * 1024;
const NATIVE_EXCESS_RATIO: f64 = 2.0;

/// Go's `ruleJVMRSSExceedsHeap`: resident memory far beyond the committed heap and metadata.
pub(crate) fn jvm_rss_exceeds_heap() -> Rule {
    Rule::new("jvm-rss-exceeds-heap", Severity::Low, |s: &Snapshot| {
        let mut out = Vec::new();
        for j in &s.jvms {
            let Some(gc) = &j.gc else { continue };
            // Go's int64(float64) conversion truncates toward zero.
            let committed_kib = (gc.oc + gc.ec + gc.s0c + gc.s1c + gc.mc + gc.ccsc) as i64;
            if committed_kib <= 0 {
                continue;
            }
            let Some(proc) = process_by_pid(&s.processes, j.pid) else { continue };
            if proc.rss_kib <= 0 {
                continue;
            }
            let excess_kib = proc.rss_kib - committed_kib;
            if excess_kib < NATIVE_EXCESS_FLOOR_KIB {
                continue;
            }
            if (proc.rss_kib as f64) < committed_kib as f64 * NATIVE_EXCESS_RATIO {
                continue;
            }
            out.push(finding(
                "jvm-rss-exceeds-heap",
                Severity::Low,
                pid_subject(j),
                format!(
                    "Resident set is {} MiB, {}x the JVM's committed heap+metadata ({} MiB); ~{} MiB is off-heap/native.",
                    proc.rss_kib / 1024,
                    fixed(proc.rss_kib as f64 / committed_kib as f64, 1),
                    committed_kib / 1024,
                    excess_kib / 1024
                ),
                "Attribute native memory with `jcmd <pid> VM.native_memory summary` (needs -XX:NativeMemoryTracking=summary); check direct byte buffers, thread-stack count, and JNI/native libraries.".into(),
            ));
        }
        out
    })
}

pub(crate) fn process_by_pid(procs: &[ProcessInfo], pid: i64) -> Option<&ProcessInfo> {
    procs.iter().find(|p| p.pid == pid)
}

const SERIAL_GC_LARGE_HEAP_MIN_XMX_BYTES: i64 = 2 * 1024 * 1024 * 1024;
const SERIAL_GC_MIN_CORES: i64 = 2;

/// Go's `ruleJVMGCAlgorithm`: Epsilon, or SerialGC on a large multi-core heap.
pub(crate) fn jvm_gc_algorithm() -> Rule {
    Rule::new("jvm-gc-algorithm", Severity::Medium, |s: &Snapshot| {
        let cores = s.host.cpu_cores;
        let mut out = Vec::new();
        for j in &s.jvms {
            let f = facts_for(j);
            match f.gc_algorithm.as_str() {
                "Epsilon" => out.push(finding(
                    "jvm-gc-algorithm",
                    Severity::Medium,
                    pid_subject(j),
                    "Epsilon (no-op) GC never reclaims memory; the JVM will OutOfMemoryError once the heap fills.".into(),
                    "Use a real collector (G1/Parallel/Z) unless this process is a deliberate short-lived allocation benchmark.".into(),
                )),
                "Serial" if f.xmx_bytes >= SERIAL_GC_LARGE_HEAP_MIN_XMX_BYTES && cores >= SERIAL_GC_MIN_CORES => out.push(finding(
                    "jvm-gc-algorithm",
                    Severity::Medium,
                    pid_subject(j),
                    format!(
                        "SerialGC with a {} MiB heap on {cores} cores causes long stop-the-world pauses; SerialGC is single-threaded.",
                        f.xmx_bytes / (1024 * 1024)
                    ),
                    "Switch to G1 (-XX:+UseG1GC) or Parallel (-XX:+UseParallelGC) for a multi-core, large-heap workload.".into(),
                )),
                _ => {}
            }
        }
        out
    })
}

/// Go's `ruleJVMOOMDetected`: one finding per (PID, OOM variant) recorded in a JVM's logs.
pub(crate) fn jvm_oom_detected() -> Rule {
    Rule::new("jvm-oom-detected", Severity::High, |s: &Snapshot| {
        let mut out = Vec::new();
        for r in &s.oom_reports {
            let mut seen = HashSet::new();
            for ev in &r.events {
                if !seen.insert(ev.variant) {
                    continue;
                }
                out.push(finding(
                    "jvm-oom-detected",
                    Severity::High,
                    format!("PID {} ({}) {}", r.pid, r.main_class, ev.variant.as_str()),
                    format!("OutOfMemoryError ({}) recorded in {}.", ev.variant.human(), r.log_path),
                    ev.variant.remediation().to_string(),
                ));
            }
        }
        out
    })
}

/// Go's `ruleJVMHeapDumpFound`: each `.hprof` attributed to a running JVM.
pub(crate) fn jvm_heap_dump_found() -> Rule {
    Rule::new("jvm-heap-dump-found", Severity::Medium, |s: &Snapshot| {
        let live: HashSet<i64> = s.jvms.iter().map(|j| j.pid).collect();
        s.heap_dumps
            .iter()
            .map(|d| {
                finding(
                    "jvm-heap-dump-found",
                    Severity::Medium,
                    format!("PID {} ({}) {}", d.pid, d.main_class, d.dump.path),
                    heap_dump_message(d, &live),
                    format!(
                        "Analyze it with `spectra jvm heap-hprof {}` to find the retained live set, then delete or archive it to reclaim {}.",
                        d.dump.path,
                        format_bytes(d.dump.size_bytes)
                    ),
                )
            })
            .collect()
    })
}

fn heap_dump_message(d: &HeapDump, live: &HashSet<i64>) -> String {
    let dump = &d.dump;
    let what = format!("Heap dump {} ({}, modified {})", dump.path, format_bytes(dump.size_bytes), rfc3339_utc(&dump.mod_time));
    if dump.dump_pid == d.pid {
        format!("{what} was written by this JVM: it already hit an OutOfMemoryError and is still running.")
    } else if dump.dump_pid != 0 && !live.contains(&dump.dump_pid) {
        format!(
            "{what} was left by an earlier JVM (PID {}, no longer running), likely an OutOfMemoryError before a restart.",
            dump.dump_pid
        )
    } else if dump.dump_pid != 0 {
        format!("{what} was written by another running JVM (PID {}), likely after an OutOfMemoryError there.", dump.dump_pid)
    } else if dump.source == spectra_jvm::heapdump::SOURCE_HEAP_DUMP_PATH {
        format!(
            "{what} found in this JVM's -XX:HeapDumpPath; the name does not match java_pid<PID>.hprof, so it may be a manual dump rather than an OutOfMemoryError."
        )
    } else {
        format!("{what} found in this JVM's working directory.")
    }
}

/// Go's `ruleJVMDeadlock`: each Java-level lock cycle in a captured thread dump.
pub(crate) fn jvm_deadlock() -> Rule {
    Rule::new("jvm-deadlock", Severity::High, |s: &Snapshot| {
        let mut out = Vec::new();
        for r in &s.jvm_deadlocks {
            for c in &r.cycles {
                out.push(finding(
                    "jvm-deadlock",
                    Severity::High,
                    deadlock_subject(r, c),
                    deadlock_message(c),
                    format!(
                        "Capture `spectra jvm thread-dump {}` for the full stacks, then acquire these locks in one consistent order (or use tryLock with a timeout); the deadlocked threads will not recover without a restart.",
                        r.pid
                    ),
                ));
            }
        }
        out
    })
}

fn deadlock_subject(r: &JvmDeadlockReport, c: &DeadlockCycle) -> String {
    let mut threads = c.threads.clone();
    threads.sort();
    let mut subject = format!("PID {}", r.pid);
    if !r.main_class.is_empty() {
        subject.push_str(&format!(" ({})", r.main_class));
    }
    format!("{subject} deadlock: {}", threads.join(", "))
}

fn deadlock_message(c: &DeadlockCycle) -> String {
    let head = format!("Java-level deadlock between {} threads: ", c.threads.len());
    if c.waits.is_empty() {
        let mut msg = head + &c.threads.iter().map(|t| quote(t)).collect::<Vec<_>>().join(" -> ");
        if !c.locks.is_empty() {
            msg.push_str(&format!(" (locks: {})", c.locks.join(", ")));
        }
        return msg + ".";
    }
    let edges: Vec<String> = c
        .waits
        .iter()
        .map(|w| {
            let mut edge = format!("{} waits for", quote(&w.thread));
            if w.lock.is_empty() {
                edge.push_str(" a lock");
            } else {
                edge.push_str(&format!(" {}", w.lock));
            }
            if !w.held_by.is_empty() {
                edge.push_str(&format!(" held by {}", quote(&w.held_by)));
            }
            edge
        })
        .collect();
    format!("{head}{}.", edges.join("; "))
}

const GC_LOG_MAX_PAUSE_MS: f64 = 500.0;
const GC_LOG_TOTAL_PAUSE_MS: f64 = 10_000.0;

/// Go's `ruleJVMGCLogPressure`: Full GCs, evacuation failures or long pauses in a GC log.
pub(crate) fn jvm_gc_log_pressure() -> Rule {
    Rule::new("jvm-gc-log-pressure", Severity::Medium, |s: &Snapshot| {
        let mut out = Vec::new();
        for r in &s.gc_log_reports {
            let reasons = gc_log_pressure_reasons(r);
            if reasons.is_empty() {
                continue;
            }
            out.push(finding(
                "jvm-gc-log-pressure",
                Severity::Medium,
                format!("PID {} ({})", r.pid, r.main_class),
                format!("GC log {} shows {}.", r.log_paths.join(", "), reasons.join("; ")),
                gc_log_pressure_fix(r),
            ));
        }
        out
    })
}

fn gc_log_pressure_reasons(r: &GcLogReport) -> Vec<String> {
    let s = &r.summary;
    let mut reasons = Vec::new();
    if s.full_gc_count > 0 {
        reasons.push(format!("{} Full GC pause(s)", s.full_gc_count));
    }
    if s.evacuation_failures > 0 {
        reasons.push(format!("{} evacuation failure(s) (to-space exhausted)", s.evacuation_failures));
    }
    if s.max_pause_ms >= GC_LOG_MAX_PAUSE_MS {
        reasons.push(format!("a {}ms max pause (>= {}ms)", fixed(s.max_pause_ms, 0), fixed(GC_LOG_MAX_PAUSE_MS, 0)));
    }
    if s.total_pause_ms >= GC_LOG_TOTAL_PAUSE_MS {
        reasons.push(format!("{}s total pause across {} pauses", fixed(s.total_pause_ms / 1000.0, 1), s.pauses));
    }
    reasons
}

fn gc_log_pressure_fix(r: &GcLogReport) -> String {
    let s = &r.summary;
    let explicit_only = s.full_gc_count > 0 && s.full_gc_count == s.system_full_gc_count;
    const EVAC: &str = "Evacuation failures mean the heap ran out of space to copy live objects: raise -Xmx or G1ReservePercent, and reduce the live set (heap histogram / JFR allocation profiling).";
    const EXPLICIT: &str = "All Full GCs were triggered by System.gc(); remove the explicit calls or add -XX:+DisableExplicitGC (or -XX:+ExplicitGCInvokesConcurrent for G1).";
    match (explicit_only, s.evacuation_failures > 0) {
        (true, true) => format!("{EXPLICIT} Separately, e{}", &EVAC[1..]),
        (true, false) => EXPLICIT.to_string(),
        (false, true) => EVAC.to_string(),
        (false, false) => "Inspect the GC log's longest pauses and causes (`spectra jvm gc-log <file>`); reduce the live set or allocation rate, or size the heap / pause-time goal (-XX:MaxGCPauseMillis) for the workload.".to_string(),
    }
}

/// Go's `ruleJVMGCLoggingDisabled`: GC-pressure symptoms on a JVM with no GC logging.
pub(crate) fn jvm_gc_logging_disabled() -> Rule {
    Rule::new("jvm-gc-logging-disabled", Severity::Low, |s: &Snapshot| {
        let profiles = builtin_profiles();
        let logged: BTreeSet<i64> = s.gc_log_reports.iter().map(|r| r.pid).collect();
        let mut out = Vec::new();
        for j in &s.jvms {
            if logged.contains(&j.pid) || !gc_logging_worth_recommending(j, &profiles) {
                continue;
            }
            let fgc = j.gc.as_ref().map_or(0, |gc| gc.fgc);
            out.push(finding(
                "jvm-gc-logging-disabled",
                Severity::Low,
                pid_subject(j),
                format!(
                    "JVM shows GC pressure (old gen {}% full, {fgc} full GCs) but has no GC logging configured; per-pause evidence is being lost.",
                    fixed(old_gen_used_pct(j), 0)
                ),
                "Add -Xlog:gc*:file=<dir>/gc.log:time,uptime,level,tags:filecount=5,filesize=20m (JDK 9+) or -Xloggc:<file> -XX:+PrintGCDetails (JDK 8); logging is cheap and makes GC pauses diagnosable.".into(),
            ));
        }
        out
    })
}

fn gc_logging_worth_recommending(j: &Info, profiles: &[AppProfile]) -> bool {
    if j.gc.is_none() || j.vm_args.is_empty() {
        return false;
    }
    if !old_gen_high(j) && !full_gc_burst(j) {
        return false;
    }
    let f = facts_for(j);
    if f.gc_logging || tight_heap_by_design(&f) {
        return false;
    }
    !has_tag(match_profile(j, profiles), tags::TIGHT_HEAP_EXPECTED)
}
