//! Ports of `history_test.go`, `jvm_facts_test.go`, `predicates_test.go`,
//! `projection_jvm_test.go` and `projection_test.go`.

use std::collections::BTreeMap;

use serde_json::json;
use spectra_base::gojson::GoTime;
use spectra_jvm::jvm::Info;
use spectra_store::snapshot::{FdSample, JvmSample, Snapshot};

use super::snap;
use crate::rules::data::Data;
use crate::rules::jvm_facts::parse_size_suffix;
use crate::rules::{
    full_gc_burst, has_fd_trend_for, has_trend_for, old_gen_high, old_gen_used_pct, parse_vm_args, rising_fds_for, rising_old_gen_for,
    snapshot_activation, tight_heap_by_design, tight_metaspace_by_design,
};

fn now() -> jiff::Timestamp {
    super::test_now()
}

fn minutes_ago(i: i64) -> GoTime {
    GoTime::utc(now().checked_add(jiff::SignedDuration::from_mins(i)).expect("time"))
}

// --- history_test.go ---

/// Go's `samples`: n samples for one pid, old-gen interpolated from start to end.
fn samples(pid: i64, n: usize, start: f64, end: f64) -> Vec<JvmSample> {
    let step = if n > 1 { (end - start) / (n - 1) as f64 } else { 0.0 };
    (0..n)
        .map(|i| JvmSample { pid, at: minutes_ago(i as i64 - n as i64), old_gen_pct: start + step * i as f64, ..JvmSample::default() })
        .collect()
}

#[test]
fn rising_old_gen_for_no_history() {
    assert!(!rising_old_gen_for(&[], 10));
}

#[test]
fn rising_old_gen_for_too_few_samples() {
    assert!(!rising_old_gen_for(&samples(10, 2, 50.0, 95.0), 10));
}

#[test]
fn rising_old_gen_for_rising_trend() {
    assert!(rising_old_gen_for(&samples(10, 5, 70.0, 95.0), 10));
}

#[test]
fn rising_old_gen_for_flat_trend() {
    assert!(!rising_old_gen_for(&samples(10, 5, 95.0, 96.0), 10));
}

#[test]
fn rising_old_gen_for_falling_trend() {
    assert!(!rising_old_gen_for(&samples(10, 5, 95.0, 70.0), 10));
}

#[test]
fn rising_old_gen_for_other_pid() {
    assert!(!rising_old_gen_for(&samples(10, 5, 70.0, 95.0), 99));
}

#[test]
fn has_trend_for_sample_counts() {
    assert!(!has_trend_for(&[], 10));
    assert!(!has_trend_for(&samples(10, 2, 50.0, 60.0), 10));
    assert!(has_trend_for(&samples(10, 3, 50.0, 60.0), 10));
}

fn fd_samples(pid: i64, counts: &[i64]) -> Vec<FdSample> {
    let n = counts.len() as i64;
    counts.iter().enumerate().map(|(i, c)| FdSample { pid, at: minutes_ago(i as i64 - n), open_fds: *c, ..FdSample::default() }).collect()
}

#[test]
fn rising_fds_for_no_history() {
    assert!(!rising_fds_for(&[], 10));
}

#[test]
fn rising_fds_for_too_few_samples() {
    assert!(!rising_fds_for(&fd_samples(10, &[100, 500]), 10));
}

#[test]
fn rising_fds_for_rising_trend() {
    assert!(rising_fds_for(&fd_samples(10, &[100, 150, 220]), 10));
}

#[test]
fn rising_fds_for_flat_trend() {
    assert!(!rising_fds_for(&fd_samples(10, &[200, 200, 200]), 10));
}

#[test]
fn rising_fds_for_non_monotonic_not_rising() {
    assert!(!rising_fds_for(&fd_samples(10, &[100, 90, 130]), 10));
}

#[test]
fn rising_fds_for_falling_trend() {
    assert!(!rising_fds_for(&fd_samples(10, &[300, 200, 100]), 10));
}

#[test]
fn rising_fds_for_other_pid() {
    assert!(!rising_fds_for(&fd_samples(10, &[100, 150, 220]), 99));
}

#[test]
fn has_fd_trend_for_sample_counts() {
    assert!(!has_fd_trend_for(&[], 10));
    assert!(!has_fd_trend_for(&fd_samples(10, &[100, 200]), 10));
    assert!(has_fd_trend_for(&fd_samples(10, &[100, 150, 200]), 10));
}

// --- jvm_facts_test.go ---

#[test]
fn parse_vm_args_empty() {
    let f = parse_vm_args("");
    assert!(f.xmx_bytes == 0 && f.xms_bytes == 0, "{f:?}");
    assert!(f.max_heap_free_ratio == -1 && f.min_heap_free_ratio == -1, "{f:?}");
    assert!(f.gc_algorithm.is_empty() && !f.nmt_enabled && !f.heap_dump_on_oom, "{f:?}");
}

#[test]
fn parse_vm_args_jetbrains_toolbox() {
    let args = "-Xmx190m -Xms8m -Xss384k -XX:+UnlockExperimentalVMOptions \
        -XX:+CreateCoredumpOnCrash -XX:MetaspaceSize=16m -XX:MinMetaspaceFreeRatio=10 \
        -XX:MaxMetaspaceFreeRatio=10 -XX:+UseCompressedOops -XX:+UseCompressedClassPointers \
        -XX:+UseSerialGC -XX:MinHeapFreeRatio=10 -XX:MaxHeapFreeRatio=10 \
        -XX:-ShrinkHeapInSteps -XX:+HeapDumpOnOutOfMemoryError";
    let f = parse_vm_args(args);
    assert_eq!(f.xmx_bytes, 190 * 1024 * 1024);
    assert_eq!(f.xms_bytes, 8 * 1024 * 1024);
    assert_eq!((f.min_heap_free_ratio, f.max_heap_free_ratio), (10, 10));
    assert_eq!((f.min_metaspace_free_ratio, f.max_metaspace_free_ratio), (10, 10));
    assert_eq!(f.gc_algorithm, "Serial");
    assert!(f.heap_dump_on_oom);
    assert!(!f.nmt_enabled);
}

#[test]
fn parse_vm_args_g_algorithms() {
    for (input, want) in [
        ("-XX:+UseG1GC", "G1"),
        ("-XX:+UseZGC", "Z"),
        ("-XX:+UseParallelGC", "Parallel"),
        ("-XX:+UseShenandoahGC", "Shenandoah"),
        ("-XX:+UseEpsilonGC", "Epsilon"),
    ] {
        assert_eq!(parse_vm_args(input).gc_algorithm, want, "{input}");
    }
}

#[test]
fn parse_vm_args_nmt() {
    assert!(parse_vm_args("-XX:NativeMemoryTracking=summary").nmt_enabled);
    assert!(parse_vm_args("-XX:NativeMemoryTracking=detail").nmt_enabled);
    assert!(!parse_vm_args("-XX:NativeMemoryTracking=off").nmt_enabled);
}

#[test]
fn parse_size_suffix_units() {
    for (input, want) in [
        ("190m", 190 * 1024 * 1024),
        ("2g", 2 * 1024 * 1024 * 1024),
        ("512K", 512 * 1024),
        ("4G", 4 * 1024 * 1024 * 1024),
        ("1024", 1024),
        ("", 0),
    ] {
        assert_eq!(parse_size_suffix(input), want, "{input}");
    }
}

#[test]
fn vm_args_facts_xmx_mb() {
    assert_eq!(parse_vm_args("-Xmx2g").xmx_mb(), 2048);
    assert_eq!(parse_vm_args("").xmx_mb(), 0);
}

// --- predicates_test.go ---

fn gc_jvm(gc: serde_json::Value) -> Info {
    serde_json::from_value(json!({"gc": gc})).expect("jvm")
}

#[test]
fn old_gen_used_pct_cases() {
    let cases = [
        ("nil GC", Info::default(), 0.0),
        ("zero capacity", gc_jvm(json!({"oc": 0, "ou": 100})), 0.0),
        ("half full", gc_jvm(json!({"oc": 1000, "ou": 500})), 50.0),
        ("96 percent", gc_jvm(json!({"oc": 1000, "ou": 960})), 96.0),
    ];
    for (name, j, want) in cases {
        assert_eq!(old_gen_used_pct(&j), want, "{name}");
    }
}

#[test]
fn old_gen_high_threshold() {
    assert!(old_gen_high(&gc_jvm(json!({"oc": 1000, "ou": 925}))));
    assert!(!old_gen_high(&gc_jvm(json!({"oc": 1000, "ou": 800}))));
}

#[test]
fn tight_heap_by_design_ratios() {
    assert!(tight_heap_by_design(&parse_vm_args("-XX:MaxHeapFreeRatio=10")));
    assert!(tight_heap_by_design(&parse_vm_args("-XX:MaxHeapFreeRatio=20")));
    assert!(!tight_heap_by_design(&parse_vm_args("-XX:MaxHeapFreeRatio=70")));
    assert!(!tight_heap_by_design(&parse_vm_args("")));
}

#[test]
fn tight_metaspace_by_design_ratios() {
    assert!(tight_metaspace_by_design(&parse_vm_args("-XX:MaxMetaspaceFreeRatio=10")));
    assert!(!tight_metaspace_by_design(&parse_vm_args("")));
}

#[test]
fn full_gc_burst_thresholds() {
    assert!(!full_gc_burst(&Info::default()));
    assert!(!full_gc_burst(&gc_jvm(json!({"fgc": 4, "fgct": 2.0}))));
    assert!(full_gc_burst(&gc_jvm(json!({"fgc": 7, "fgct": 1.8}))));
    assert!(!full_gc_burst(&gc_jvm(json!({"fgc": 7, "fgct": 0.5}))));
}

// --- projection_jvm_test.go ---

fn map(d: &Data) -> &BTreeMap<String, Data> {
    match d {
        Data::Map(m, _) => m,
        other => panic!("not a map: {other:?}"),
    }
}

/// The projected `jvms[0]`.
fn first_jvm(s: &Snapshot) -> BTreeMap<String, Data> {
    let act = snapshot_activation(s);
    match act.get("jvms") {
        Some(Data::List(items, _)) if items.len() == 1 => map(&items[0]).clone(),
        other => panic!("jvms projection = {other:?}"),
    }
}

fn jvm_snap(jvms: serde_json::Value) -> Snapshot {
    snap(json!({"jvms": jvms}))
}

#[test]
fn snapshot_activation_projects_jvm_gc_count() {
    let j = first_jvm(&jvm_snap(json!([{"pid": 100, "gc": {"ygc": 12, "fgc": 3, "oc": 1000, "ou": 900}}])));
    assert_eq!(j["gc_count"], Data::Int64(15));
    let gc = map(&j["gc"]);
    assert_eq!(gc["fgc"], Data::Int64(3));
    assert_eq!(gc["oc"], Data::Double(1000.0));
}

#[test]
fn snapshot_activation_jvm_without_gc() {
    let j = first_jvm(&jvm_snap(json!([{"pid": 101}])));
    assert_eq!(j["gc_count"], Data::Int64(0));
    assert_eq!(j["gc"], Data::Null);
}

#[test]
fn snapshot_activation_projects_gc_derived_fields() {
    let j = first_jvm(&jvm_snap(json!([{"pid": 100, "gc": {"s0c": 64, "s1c": 64, "s0u": 10, "s1u": 0, "ec": 512, "eu": 480,
        "oc": 1000, "ou": 950, "mc": 200, "mu": 180, "ccsc": 40, "ccsu": 30, "ygc": 12, "fgc": 3, "fgct": 4.5}}])));
    let gc = map(&j["gc"]);
    for k in ["s0c", "s1c", "s0u", "s1u", "ccsc", "ccsu"] {
        assert!(gc.contains_key(k), "gc projection missing {k}");
    }
    assert_eq!(gc["old_gen_used_pct"], Data::Double(95.0));
    assert_eq!(gc["metaspace_used_pct"], Data::Double(90.0));
    assert_eq!(gc["full_gc_count"], Data::Int64(3));
    assert_eq!(gc["full_gc_time_s"], Data::Double(4.5));
    assert_eq!(gc["young_gc_count"], Data::Int64(12));
}

#[test]
fn snapshot_activation_gc_derived_zero_division() {
    let j = first_jvm(&jvm_snap(json!([{"pid": 1, "gc": {"oc": 0, "ou": 5, "mc": 0, "mu": 5}}])));
    let gc = map(&j["gc"]);
    assert_eq!(gc["old_gen_used_pct"], Data::Double(0.0));
    assert_eq!(gc["metaspace_used_pct"], Data::Double(0.0));
}

#[test]
fn snapshot_activation_projects_classes() {
    let j = first_jvm(&jvm_snap(
        json!([{"pid": 100, "classes": {"loaded": 4200, "unloaded": 12, "loaded_kib": 8192, "class_load_time": 1.25}}]),
    ));
    let cls = map(&j["classes"]);
    assert_eq!(cls["loaded"], Data::Int64(4200));
    assert_eq!(cls["unloaded"], Data::Int64(12));
    let none = first_jvm(&jvm_snap(json!([{"pid": 2}])));
    assert_eq!(none["classes"], Data::Null);
}

#[test]
fn snapshot_activation_projects_history() {
    let mut s = jvm_snap(json!([{"pid": 100}]));
    s.jvm_history = vec![
        JvmSample { pid: 100, old_gen_pct: 80.0, fgc: 1, heap_mb: 512, ..JvmSample::default() },
        JvmSample { pid: 100, old_gen_pct: 88.0, fgc: 2, heap_mb: 512, ..JvmSample::default() },
        JvmSample { pid: 100, old_gen_pct: 96.0, fgc: 4, heap_mb: 512, ..JvmSample::default() },
        JvmSample { pid: 999, old_gen_pct: 10.0, ..JvmSample::default() },
    ];
    let j = first_jvm(&s);
    let h = map(&j["history"]);
    assert_eq!(h["sample_count"], Data::Int(3));
    assert_eq!(h["rising_old_gen"], Data::Bool(true));
    assert_eq!(h["old_gen_pct_last"], Data::Double(96.0));
    assert_eq!(h["fgc_last"], Data::Int64(4));

    let none = first_jvm(&jvm_snap(json!([{"pid": 7}])));
    let nh = map(&none["history"]);
    assert_eq!(nh["sample_count"], Data::Int(0));
    assert_eq!(nh["rising_old_gen"], Data::Bool(false));
}

#[test]
fn snapshot_activation_boundary_keys() {
    let act = snapshot_activation(&Snapshot::default());
    for key in ["snapshot", "host", "apps", "processes", "jvms", "toolchains", "network", "storage", "power", "sysctls", "fd_limit"] {
        assert!(act.contains_key(key), "projection missing boundary key {key}");
    }
}

// --- projection_test.go ---

fn fd_limit(s: &Snapshot) -> BTreeMap<String, Data> {
    map(snapshot_activation(s).get("fd_limit").expect("fd_limit key missing")).clone()
}

#[test]
fn snapshot_activation_fd_limit() {
    let fd = fd_limit(&snap(json!({"fd_limit": {"soft": 256, "hard_unlimited": true}})));
    assert_eq!(fd["soft"], Data::Int(256));
    assert_eq!(fd["hard"], Data::Int(0));
    assert_eq!(fd["hard_unlimited"], Data::Bool(true));
}

#[test]
fn snapshot_activation_fd_limit_both_numeric() {
    let fd = fd_limit(&snap(json!({"fd_limit": {"soft": 10240, "hard": 12288}})));
    assert_eq!(fd["soft"], Data::Int(10240));
    assert_eq!(fd["hard"], Data::Int(12288));
    assert_eq!(fd["hard_unlimited"], Data::Bool(false));
}
