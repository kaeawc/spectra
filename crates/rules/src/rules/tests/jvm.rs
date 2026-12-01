//! Ports of `gc_algorithm_test.go`, `gc_log_test.go`, `heap_dump_test.go`, `jvm_deadlock_test.go`,
//! `metaspace_test.go`, `oom_detected_test.go`, `oom_dump_test.go`, `rss_heap_test.go`,
//! `nmt_growth_test.go` and `nmt_only_test.go`.

use std::collections::BTreeMap;

use serde::de::DeserializeOwned;
use serde_json::json;
use spectra_base::gojson::GoTime;
use spectra_jvm::gclog::Summary;
use spectra_jvm::jvm::Info;
use spectra_store::snapshot::{GcLogReport, JvmSample, Snapshot};

use super::{builtin, run, snap};
use crate::rules::nmt_growth::jvm_native_memory_growth_with;
use crate::rules::{NmtGrowthConfig, Severity, builtins, parse_vm_args};

fn de<T: DeserializeOwned>(v: serde_json::Value) -> T {
    serde_json::from_value(v).expect("json")
}

/// Go's `baseSnap`.
fn base() -> Snapshot {
    snap(json!({"id": "snap-test", "kind": "live", "host": {"hostname": "test-mac", "ram_bytes": 16u64 << 30}}))
}

fn with_jvms(cores: i64, jvms: serde_json::Value) -> Snapshot {
    let mut s = base();
    s.host.cpu_cores = cores;
    s.jvms = de(jvms);
    s
}

// --- gc_algorithm_test.go ---

#[test]
fn jvm_gc_algorithm_epsilon_fires() {
    let s = with_jvms(8, json!([{"pid": 10, "main_class": "bench.App", "vm_args": "-XX:+UseEpsilonGC -Xmx512m"}]));
    let f = run("jvm-gc-algorithm", &s);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].message.contains("Epsilon"), "{}", f[0].message);
}

#[test]
fn jvm_gc_algorithm_serial_large_heap_fires() {
    let s = with_jvms(8, json!([{"pid": 10, "main_class": "svc.App", "vm_args": "-XX:+UseSerialGC -Xmx4g"}]));
    let f = run("jvm-gc-algorithm", &s);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].severity == Severity::Medium && f[0].message.contains("SerialGC"), "{:?}", f[0]);
}

#[test]
fn jvm_gc_algorithm_serial_small_heap_no_fire() {
    let s = with_jvms(8, json!([{"pid": 10, "vm_args": "-XX:+UseSerialGC -Xmx256m"}]));
    assert!(run("jvm-gc-algorithm", &s).is_empty());
}

#[test]
fn jvm_gc_algorithm_serial_large_heap_single_core_no_fire() {
    let s = with_jvms(1, json!([{"pid": 10, "vm_args": "-XX:+UseSerialGC -Xmx4g"}]));
    assert!(run("jvm-gc-algorithm", &s).is_empty());
}

#[test]
fn jvm_gc_algorithm_g1_no_fire() {
    let s = with_jvms(8, json!([{"pid": 10, "vm_args": "-XX:+UseG1GC -Xmx8g"}]));
    assert!(run("jvm-gc-algorithm", &s).is_empty());
}

// --- gc_log_test.go ---

fn gc_log_snap(sum: Summary) -> Snapshot {
    let mut s = base();
    s.gc_log_reports =
        vec![GcLogReport { pid: 10, main_class: "svc.App".into(), log_paths: vec!["/var/log/svc/gc.log".into()], summary: sum }];
    s
}

fn summary(v: serde_json::Value) -> Summary {
    de(v)
}

#[test]
fn jvm_gc_log_pressure_fires() {
    let cases = [
        ("full gc", json!({"pauses": 3, "full_gc_count": 1, "max_pause_ms": 50}), "Full GC"),
        ("evac failure", json!({"pauses": 3, "evacuation_failures": 2, "max_pause_ms": 50}), "evacuation failure"),
        ("max pause", json!({"pauses": 3, "max_pause_ms": 750}), "max pause"),
        ("total pause", json!({"pauses": 400, "max_pause_ms": 40, "total_pause_ms": 12000}), "total pause"),
        ("system.gc full", json!({"pauses": 1, "full_gc_count": 1, "system_gc_count": 1, "system_full_gc_count": 1}), "Full GC"),
    ];
    for (name, sum, want) in cases {
        let f = run("jvm-gc-log-pressure", &gc_log_snap(summary(sum)));
        assert_eq!(f.len(), 1, "{name}: {f:?}");
        let f = &f[0];
        assert!(f.rule_id == "jvm-gc-log-pressure" && f.severity == Severity::Medium && f.subject == "PID 10 (svc.App)", "{name}: {f:?}");
        assert!(f.message.contains(want) && f.message.contains("/var/log/svc/gc.log"), "{name}: {}", f.message);
    }
}

#[test]
fn jvm_gc_log_pressure_system_gc_fix() {
    let f = run(
        "jvm-gc-log-pressure",
        &gc_log_snap(summary(json!({"pauses": 1, "full_gc_count": 1, "system_gc_count": 1, "system_full_gc_count": 1}))),
    );
    assert!(f.len() == 1 && f[0].fix.contains("DisableExplicitGC"), "{f:?}");
}

#[test]
fn jvm_gc_log_pressure_young_system_gc_not_explicit_only() {
    let log = "[1.0s][info][gc] GC(0) Pause Full (Allocation Failure) 900M->800M(1024M) 700.000ms\n\
               [2.0s][info][gc] GC(1) Pause Young (System.gc()) 100M->50M(1024M) 5.000ms\n";
    let sum = spectra_jvm::gclog::parse(log.as_bytes());
    assert!(sum.system_gc_count == 1 && sum.system_full_gc_count == 0, "{sum:?}");
    let f = run("jvm-gc-log-pressure", &gc_log_snap(sum));
    assert!(f.len() == 1 && !f[0].fix.contains("DisableExplicitGC"), "{f:?}");
}

#[test]
fn jvm_gc_log_pressure_system_gc_and_evacuation_both_mentioned() {
    let f = run(
        "jvm-gc-log-pressure",
        &gc_log_snap(summary(
            json!({"pauses": 2, "full_gc_count": 1, "system_gc_count": 1, "system_full_gc_count": 1, "evacuation_failures": 1}),
        )),
    );
    assert!(f.len() == 1 && f[0].fix.contains("DisableExplicitGC") && f[0].fix.contains("vacuation failures"), "{f:?}");
}

#[test]
fn jvm_gc_log_pressure_no_fire_on_healthy_log() {
    let healthy = summary(json!({"pauses": 200, "young_gc_count": 200, "total_pause_ms": 900, "max_pause_ms": 12}));
    assert!(run("jvm-gc-log-pressure", &gc_log_snap(healthy)).is_empty());
    assert!(run("jvm-gc-log-pressure", &base()).is_empty());
}

fn pressured_jvm(vm_args: &str) -> Info {
    de(json!({"pid": 10, "main_class": "com.acme.Server", "vm_args": vm_args, "gc": {"oc": 1000, "ou": 960, "fgc": 2}}))
}

#[test]
fn jvm_gc_logging_disabled_fires() {
    let mut s = base();
    s.jvms = vec![pressured_jvm("-Xmx2g -XX:+UseG1GC")];
    let f = run("jvm-gc-logging-disabled", &s);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].rule_id == "jvm-gc-logging-disabled" && f[0].severity == Severity::Low, "{:?}", f[0]);
    assert!(f[0].fix.contains("-Xlog:gc"), "{}", f[0].fix);
}

#[test]
fn jvm_gc_logging_disabled_fires_on_full_gc_burst() {
    let mut j = pressured_jvm("-Xmx2g");
    j.gc = Some(de(json!({"oc": 1000, "ou": 100, "fgc": 5, "fgct": 1.0})));
    let mut s = base();
    s.jvms = vec![j];
    assert_eq!(run("jvm-gc-logging-disabled", &s).len(), 1);
}

#[test]
fn jvm_gc_logging_disabled_no_fire() {
    let mut calm = pressured_jvm("-Xmx2g");
    calm.gc = Some(de(json!({"oc": 1000, "ou": 300})));
    let mut no_gc = pressured_jvm("-Xmx2g");
    no_gc.gc = None;
    let found = vec![GcLogReport { pid: 10, ..GcLogReport::default() }];
    let cases: Vec<(&str, Info, Vec<GcLogReport>)> = vec![
        ("unified xlog", pressured_jvm("-Xmx2g -Xlog:gc*:file=/tmp/gc.log"), vec![]),
        ("verbose gc", pressured_jvm("-Xmx2g -verbose:gc"), vec![]),
        ("legacy loggc", pressured_jvm("-Xmx2g -Xloggc:/tmp/gc.log -XX:+PrintGCDetails"), vec![]),
        ("no symptoms", calm, vec![]),
        ("no jstat", no_gc, vec![]),
        ("unknown args", pressured_jvm(""), vec![]),
        ("tight by design", pressured_jvm("-Xmx2g -XX:MaxHeapFreeRatio=10"), vec![]),
        ("gc log was found", pressured_jvm("-Xmx2g"), found),
    ];
    for (name, j, reports) in cases {
        let mut s = base();
        s.jvms = vec![j];
        s.gc_log_reports = reports;
        assert!(run("jvm-gc-logging-disabled", &s).is_empty(), "{name}");
    }
}

#[test]
fn enables_gc_logging() {
    // Go tests the private enablesGCLogging; one token through ParseVMArgs is the same check.
    let cases = [
        ("-Xlog", true),
        ("-Xlog:gc", true),
        ("-Xlog:gc*", true),
        ("-Xlog:gc*=debug:file=gc.log", true),
        ("-Xlog:safepoint,gc+heap=info:stdout", true),
        ("-Xlog:all=info", true),
        ("-verbose:gc", true),
        ("-XX:+PrintGC", true),
        ("-XX:+PrintGCDetails", true),
        ("-Xloggc:/tmp/gc.log", true),
        ("-Xlog:safepoint", false),
        ("-Xlog:disable", false),
        ("-Xlog:gc=off", false),
        ("-XX:-PrintGC", false),
        ("-Xmx1g", false),
    ];
    for (tok, want) in cases {
        assert_eq!(parse_vm_args(tok).gc_logging, want, "{tok}");
    }
    assert!(parse_vm_args("-Xmx1g -Xlog:gc:stdout").gc_logging);
}

// --- heap_dump_test.go ---

fn heap_dump_snap(dumps: serde_json::Value) -> Snapshot {
    let mut s = base();
    s.jvms = de(json!([{"pid": 10, "main_class": "svc.App"}]));
    s.heap_dumps = de(dumps);
    s
}

#[test]
fn jvm_heap_dump_found_links_dump_to_pid() {
    let s = heap_dump_snap(json!([{"pid": 10, "main_class": "svc.App", "path": "/dumps/java_pid10.hprof", "size_bytes": 3i64 << 30,
        "mod_time": "2026-10-01T12:00:00Z", "source": "heap_dump_path", "dump_pid": 10}]));
    let f = run("jvm-heap-dump-found", &s);
    assert_eq!(f.len(), 1, "{f:?}");
    let f = &f[0];
    assert!(f.rule_id == "jvm-heap-dump-found" && f.severity == Severity::Medium, "{f:?}");
    assert!(f.subject.contains("PID 10") && f.subject.contains("/dumps/java_pid10.hprof"), "{}", f.subject);
    for want in ["3.0 GiB", "2026-10-01T12:00:00Z", "written by this JVM"] {
        assert!(f.message.contains(want), "{} missing {want}", f.message);
    }
    assert!(f.fix.contains("spectra jvm heap-hprof /dumps/java_pid10.hprof"), "{}", f.fix);
}

#[test]
fn jvm_heap_dump_found_earlier_process() {
    let s = heap_dump_snap(json!([{"pid": 10, "path": "/srv/java_pid7.hprof", "source": "working_dir", "dump_pid": 7}]));
    let f = run("jvm-heap-dump-found", &s);
    assert!(f.len() == 1 && f[0].message.contains("earlier JVM (PID 7, no longer running)"), "{f:?}");
}

#[test]
fn jvm_heap_dump_found_custom_name() {
    let s = heap_dump_snap(json!([{"pid": 10, "path": "/dumps/oom.hprof", "source": "heap_dump_path"}]));
    let f = run("jvm-heap-dump-found", &s);
    assert!(f.len() == 1 && f[0].message.contains("-XX:HeapDumpPath"), "{f:?}");
}

#[test]
fn jvm_heap_dump_found_no_dumps() {
    assert!(run("jvm-heap-dump-found", &heap_dump_snap(json!([]))).is_empty());
}

#[test]
fn jvm_heap_dump_found_custom_name_does_not_claim_oom() {
    for src in ["heap_dump_path", "working_dir"] {
        let s = heap_dump_snap(json!([{"pid": 10, "path": "/dumps/manual.hprof", "source": src}]));
        let f = run("jvm-heap-dump-found", &s);
        assert!(
            f.len() == 1 && f[0].message.contains("found in") && !f[0].message.contains("suggesting an earlier OutOfMemoryError"),
            "{src}: {f:?}"
        );
    }
}

// --- jvm_deadlock_test.go ---

#[test]
fn jvm_deadlock_fires_per_cycle() {
    let mut s = base();
    s.jvm_deadlocks = de(json!([{"pid": 10, "main_class": "svc.App", "captured_at": "2026-10-01T12:00:00Z", "cycles": [
        {"threads": ["worker-2", "worker-1"], "locks": ["<0x2> (a java.lang.Object)", "<0x1> (a java.lang.Object)"], "waits": [
            {"thread": "worker-2", "lock": "<0x2> (a java.lang.Object)", "held_by": "worker-1"},
            {"thread": "worker-1", "lock": "<0x1> (a java.lang.Object)", "held_by": "worker-2"}]},
        {"threads": ["pool-1", "pool-2"]}]}]));
    let f = run("jvm-deadlock", &s);
    assert_eq!(f.len(), 2, "{f:?}");
    assert!(f[0].rule_id == "jvm-deadlock" && f[0].severity == Severity::High, "{:?}", f[0]);
    assert_eq!(f[0].subject, "PID 10 (svc.App) deadlock: worker-1, worker-2");
    let want = r#""worker-2" waits for <0x2> (a java.lang.Object) held by "worker-1"; "worker-1" waits for <0x1> (a java.lang.Object) held by "worker-2""#;
    assert!(f[0].message.contains(want), "{}", f[0].message);
    assert!(f[0].fix.contains("spectra jvm thread-dump 10"), "{}", f[0].fix);
    assert!(f[1].message.contains(r#""pool-1" -> "pool-2""#), "{}", f[1].message);
    assert_ne!(f[0].subject, f[1].subject);
}

#[test]
fn jvm_deadlock_no_fire_without_cycles() {
    let mut s = base();
    assert!(run("jvm-deadlock", &s).is_empty());
    s.jvm_deadlocks = de(json!([{"pid": 10, "main_class": "svc.App"}]));
    assert!(run("jvm-deadlock", &s).is_empty());
}

#[test]
fn jvm_deadlock_in_v1_catalog() {
    assert_eq!(builtin("jvm-deadlock").severity, Severity::High);
}

// --- metaspace_test.go ---

#[test]
fn jvm_metaspace_pressure_fires_near_max_metaspace_size() {
    let s = with_jvms(
        0,
        json!([{"pid": 10, "main_class": "leak.App", "vm_args": "-XX:MaxMetaspaceSize=256m", "gc": {"mc": 245000, "mu": 240000}}]),
    );
    let f = run("jvm-metaspace-pressure", &s);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].rule_id == "jvm-metaspace-pressure" && f[0].severity == Severity::Medium, "{:?}", f[0]);
    assert!(f[0].message.contains("MaxMetaspaceSize"), "{}", f[0].message);
}

#[test]
fn jvm_metaspace_pressure_no_fire_when_ceiling_unset() {
    let s = with_jvms(0, json!([{"pid": 10, "vm_args": "-Xmx1g", "gc": {"mc": 250000, "mu": 249000}}]));
    assert!(run("jvm-metaspace-pressure", &s).is_empty());
}

#[test]
fn jvm_metaspace_pressure_no_fire_below_threshold() {
    let s = with_jvms(0, json!([{"pid": 10, "vm_args": "-XX:MaxMetaspaceSize=256m", "gc": {"mc": 210000, "mu": 200000}}]));
    assert!(run("jvm-metaspace-pressure", &s).is_empty());
}

#[test]
fn jvm_metaspace_pressure_fires_for_compressed_class_space() {
    let s = with_jvms(
        0,
        json!([{"pid": 10, "main_class": "ccs.App", "vm_args": "-XX:CompressedClassSpaceSize=64m", "gc": {"ccsc": 62000, "ccsu": 61000}}]),
    );
    let f = run("jvm-metaspace-pressure", &s);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].message.contains("Compressed class space"), "{}", f[0].message);
}

#[test]
fn jvm_metaspace_pressure_both_ceilings_distinct_identities() {
    let s = with_jvms(
        0,
        json!([{"pid": 10, "main_class": "both.App", "vm_args": "-XX:MaxMetaspaceSize=256m -XX:CompressedClassSpaceSize=64m",
            "gc": {"mc": 245000, "mu": 240000, "ccsc": 62000, "ccsu": 61000}}]),
    );
    let f = run("jvm-metaspace-pressure", &s);
    assert_eq!(f.len(), 2, "{f:?}");
    assert_ne!(f[0].subject, f[1].subject);
    for x in &f {
        assert!(x.subject.contains("Metaspace") || x.subject.contains("Compressed class space"), "{}", x.subject);
    }
}

#[test]
fn parse_vm_args_metaspace_ceilings() {
    let f = parse_vm_args("-XX:MaxMetaspaceSize=512m -XX:CompressedClassSpaceSize=128m");
    assert_eq!(f.max_metaspace_size_bytes, 512 * 1024 * 1024);
    assert_eq!(f.compressed_class_space_size_bytes, 128 * 1024 * 1024);
    let empty = parse_vm_args("-Xmx1g");
    assert!(empty.max_metaspace_size_bytes == 0 && empty.compressed_class_space_size_bytes == 0, "{empty:?}");
}

// --- oom_detected_test.go ---

#[test]
fn jvm_oom_detected_fires_per_variant() {
    let mut s = base();
    s.oom_reports = de(json!([{"pid": 10, "main_class": "svc.App", "log_path": "/tmp/app.log", "events": [
        {"variant": "java_heap_space", "line_no": 2},
        {"variant": "java_heap_space", "line_no": 40},
        {"variant": "metaspace", "line_no": 88}]}]));
    let f = run("jvm-oom-detected", &s);
    assert_eq!(f.len(), 2, "{f:?}");
    for x in &f {
        assert!(x.rule_id == "jvm-oom-detected" && x.severity == Severity::High, "{x:?}");
        assert!(x.message.contains("/tmp/app.log"), "{}", x.message);
    }
    assert_ne!(f[0].subject, f[1].subject);
}

#[test]
fn jvm_oom_detected_no_fire_when_empty() {
    assert!(run("jvm-oom-detected", &base()).is_empty());
}

// --- oom_dump_test.go ---

#[test]
fn jvm_oom_dump_disabled_fires_for_tuned_service() {
    let s = with_jvms(0, json!([{"pid": 10, "main_class": "com.acme.Server", "vm_args": "-Xmx512m"}]));
    let f = run("jvm-oom-dump-disabled", &s);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].rule_id == "jvm-oom-dump-disabled" && f[0].severity == Severity::Low, "{:?}", f[0]);
}

#[test]
fn jvm_oom_dump_disabled_no_fire_when_enabled() {
    let s = with_jvms(0, json!([{"pid": 10, "main_class": "com.acme.Server", "vm_args": "-Xmx512m -XX:+HeapDumpOnOutOfMemoryError"}]));
    assert!(run("jvm-oom-dump-disabled", &s).is_empty());
}

#[test]
fn jvm_oom_dump_disabled_no_fire_without_xmx() {
    let s = with_jvms(0, json!([{"pid": 10, "main_class": "com.acme.OneShot", "vm_args": "-Dfoo=bar"}]));
    assert!(run("jvm-oom-dump-disabled", &s).is_empty());
}

#[test]
fn jvm_oom_dump_disabled_no_fire_for_dev_tooling() {
    let s = with_jvms(0, json!([{"pid": 10, "main_class": "org.gradle.launcher.daemon.bootstrap.GradleDaemon", "vm_args": "-Xmx2g"}]));
    assert!(run("jvm-oom-dump-disabled", &s).is_empty());
}

// --- rss_heap_test.go ---

fn rss_snap(jvm: serde_json::Value, procs: serde_json::Value) -> Snapshot {
    let mut s = base();
    s.jvms = de(jvm);
    s.processes = de(procs);
    s
}

#[test]
fn jvm_rss_exceeds_heap_fires_on_native_excess() {
    let s = rss_snap(json!([{"pid": 10, "main_class": "svc.App", "gc": {"oc": 200000}}]), json!([{"pid": 10, "rss_kib": 1300000}]));
    let f = run("jvm-rss-exceeds-heap", &s);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].rule_id == "jvm-rss-exceeds-heap" && f[0].severity == Severity::Low, "{:?}", f[0]);
    assert!(f[0].message.contains("off-heap/native"), "{}", f[0].message);
}

#[test]
fn jvm_rss_exceeds_heap_no_fire_when_rss_near_heap() {
    let s = rss_snap(json!([{"pid": 10, "gc": {"oc": 200000}}]), json!([{"pid": 10, "rss_kib": 250000}]));
    assert!(run("jvm-rss-exceeds-heap", &s).is_empty());
}

#[test]
fn jvm_rss_exceeds_heap_no_fire_for_large_heap_under_ratio() {
    let s = rss_snap(json!([{"pid": 10, "gc": {"oc": 4000000}}]), json!([{"pid": 10, "rss_kib": 5200000}]));
    assert!(run("jvm-rss-exceeds-heap", &s).is_empty());
}

#[test]
fn jvm_rss_exceeds_heap_no_fire_when_no_process_match() {
    let s = rss_snap(json!([{"pid": 10, "gc": {"oc": 200000}}]), json!([{"pid": 99, "rss_kib": 1300000}]));
    assert!(run("jvm-rss-exceeds-heap", &s).is_empty());
}

#[test]
fn jvm_rss_exceeds_heap_no_fire_without_gc() {
    let s = rss_snap(json!([{"pid": 10}]), json!([{"pid": 10, "rss_kib": 1300000}]));
    assert!(run("jvm-rss-exceeds-heap", &s).is_empty());
}

// --- nmt_growth_test.go ---

const NMT_ARGS: &str = "-Xmx2g -XX:NativeMemoryTracking=summary";
const MIB: i64 = 1024;

fn nmt_base() -> jiff::Timestamp {
    "2026-06-01T12:00:00Z".parse().expect("timestamp")
}

fn at(base: jiff::Timestamp, minutes: i64) -> GoTime {
    GoTime::utc(base.checked_add(jiff::SignedDuration::from_mins(minutes)).expect("time"))
}

fn long_ago() -> GoTime {
    at(nmt_base(), -24 * 60)
}

/// Go's `nmtSnap`: one JVM and one sample per series entry, five minutes apart.
fn nmt_snap(args: &str, proc_start: GoTime, series: &[(&str, Vec<i64>)]) -> Snapshot {
    let mut s = base();
    s.jvms = de(json!([{"pid": 77, "main_class": "leaky.App", "vm_args": args}]));
    let n = series.first().map_or(0, |(_, v)| v.len());
    for i in 0..n {
        let cats: BTreeMap<String, i64> = series.iter().map(|(name, v)| ((*name).to_string(), v[i])).collect();
        s.jvm_history.push(JvmSample {
            pid: 77,
            proc_start,
            at: at(nmt_base(), 5 * i as i64),
            nmt_committed_kib: cats,
            ..JvmSample::default()
        });
    }
    s
}

fn steady(start_mib: i64, step_mib: i64, n: usize) -> Vec<i64> {
    (0..n).map(|i| (start_mib + i as i64 * step_mib) * MIB).collect()
}

fn nmt(s: &Snapshot) -> Vec<crate::rules::Finding> {
    run("jvm-native-memory-growth", s)
}

#[test]
fn nmt_growth_fires_on_steady_growth() {
    let s = nmt_snap(NMT_ARGS, long_ago(), &[("Internal", steady(100, 20, 5)), ("Thread", steady(50, 0, 5))]);
    let f = nmt(&s);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].rule_id == "jvm-native-memory-growth" && f[0].subject.contains("Internal"), "{:?}", f[0]);
    assert_eq!(f[0].subject, "PID 77 NMT Internal");
    for want in ["leaky.App", "Internal", "80 MiB", "20m0s", "5 samples"] {
        assert!(f[0].message.contains(want), "{} missing {want}", f[0].message);
    }
    for want in ["spectra jvm nmt baseline 77", "spectra jvm nmt diff 77"] {
        assert!(f[0].fix.contains(want), "{} missing {want}", f[0].fix);
    }
}

#[test]
fn nmt_growth_quiet_when_latest_sample_has_no_nmt() {
    let mut s = nmt_snap(NMT_ARGS, long_ago(), &[("Internal", steady(100, 20, 5))]);
    assert_eq!(nmt(&s).len(), 1, "precondition");
    s.jvm_history.push(JvmSample { pid: 77, proc_start: long_ago(), at: at(nmt_base(), 25), ..JvmSample::default() });
    assert!(nmt(&s).is_empty());
}

#[test]
fn nmt_growth_one_finding_per_category() {
    let s =
        nmt_snap(NMT_ARGS, long_ago(), &[("Internal", steady(100, 20, 5)), ("Other", steady(100, 30, 5)), ("Thread", steady(100, 25, 5))]);
    assert_eq!(nmt(&s).len(), 3);
}

#[test]
fn nmt_growth_quiet_cases() {
    let jitter = vec![100 * MIB, 140 * MIB, 90 * MIB, 150 * MIB, 100 * MIB];
    let mut short = nmt_snap(NMT_ARGS, long_ago(), &[("Internal", steady(100, 100, 4))]);
    for (i, sm) in short.jvm_history.iter_mut().enumerate() {
        sm.at = at(nmt_base(), i as i64);
    }
    let cases = vec![
        ("flat", nmt_snap(NMT_ARGS, long_ago(), &[("Internal", steady(100, 0, 6))])),
        ("noisy", nmt_snap(NMT_ARGS, long_ago(), &[("Internal", jitter)])),
        ("small absolute", nmt_snap(NMT_ARGS, long_ago(), &[("Internal", steady(10, 5, 5))])),
        ("small relative", nmt_snap(NMT_ARGS, long_ago(), &[("Internal", steady(2000, 10, 5))])),
        ("too few samples", nmt_snap(NMT_ARGS, long_ago(), &[("Internal", steady(100, 100, 3))])),
        ("nmt off", nmt_snap("-Xmx2g", long_ago(), &[("Internal", steady(100, 20, 5))])),
        ("nmt off flag", nmt_snap("-XX:NativeMemoryTracking=off", long_ago(), &[("Internal", steady(100, 20, 5))])),
        ("java heap only", nmt_snap(NMT_ARGS, long_ago(), &[("Java Heap", steady(100, 100, 5))])),
        ("no history", nmt_snap(NMT_ARGS, long_ago(), &[])),
        ("short span", short),
    ];
    for (name, s) in cases {
        assert!(nmt(&s).is_empty(), "{name}: {:?}", nmt(&s));
    }
}

#[test]
fn nmt_growth_tolerates_small_dips() {
    let series = vec![100 * MIB, 140 * MIB, 135 * MIB, 170 * MIB, 200 * MIB];
    let s = nmt_snap(NMT_ARGS, long_ago(), &[("Other", series)]);
    assert_eq!(nmt(&s).len(), 1);
}

#[test]
fn nmt_growth_warmup_categories() {
    let grow = [("Class", steady(100, 40, 5)), ("Code", steady(100, 40, 5)), ("Compiler", steady(100, 40, 5))];
    let young = nmt_snap(NMT_ARGS, at(nmt_base(), -5), &grow);
    assert!(nmt(&young).is_empty(), "young process");
    let unknown = nmt_snap(NMT_ARGS, GoTime::zero(), &grow);
    assert!(nmt(&unknown).is_empty(), "unknown start");
    let old = nmt_snap(NMT_ARGS, long_ago(), &grow);
    assert_eq!(nmt(&old).len(), 3, "settled process");
    let mid = nmt_snap(NMT_ARGS, at(nmt_base(), -10), &grow);
    assert!(nmt(&mid).is_empty(), "mid-window settle");
}

#[test]
fn nmt_growth_young_process_still_flags_non_warmup() {
    let s = nmt_snap(NMT_ARGS, at(nmt_base(), -5), &[("Internal", steady(100, 20, 5))]);
    assert_eq!(nmt(&s).len(), 1);
}

#[test]
fn nmt_growth_configurable() {
    let s = nmt_snap(NMT_ARGS, long_ago(), &[("Internal", steady(100, 5, 5))]);
    assert!(nmt(&s).is_empty(), "defaults should be quiet");
    let cfg = NmtGrowthConfig { min_growth_kib: 10 * MIB, min_growth_pct: 10.0, ..NmtGrowthConfig::default() };
    assert_eq!(jvm_native_memory_growth_with(cfg).matches(&s).len(), 1);
}

#[test]
fn jvm_native_memory_growth_in_v1_catalog() {
    assert!(builtins(&super::empty_seams()).iter().any(|r| r.id == "jvm-native-memory-growth"));
}

// --- nmt_only_test.go ---

#[test]
fn nmt_growth_fires_from_nmt_only_samples() {
    let mut s = nmt_snap(NMT_ARGS, long_ago(), &[("Internal", steady(100, 20, 5))]);
    for sm in &mut s.jvm_history {
        sm.nmt_only = true;
    }
    assert_eq!(nmt(&s).len(), 1);
}
