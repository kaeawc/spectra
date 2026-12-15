//! Port of `internal/rules/rules_test.go`.

use std::sync::Arc;

use serde_json::{Value, json};
use spectra_base::fs::{Fs, OsFs, RootedFs};
use spectra_host::storagestate::{AREA_CORE_SIMULATOR, AREA_DERIVED_DATA, AREA_XCODE_ARCHIVES};
use spectra_intel::Dataset;
use spectra_store::snapshot::Snapshot;

use super::{builtin, empty_seams, fixture_dir, run, seams_with, snap};
use crate::rules::catalog::{parse_major, parse_xmx_mb};
use crate::rules::memstate::memory_facts_for;
use crate::rules::storage::{footprint_age, staged_major_update_findings};
use crate::rules::{Finding, Severity, builtins, evaluate};

const GIB: u64 = 1 << 30;

/// Recursively merges `patch` into `base`.
fn merge(base: &mut Value, patch: Value) {
    match (base, patch) {
        (Value::Object(b), Value::Object(p)) => {
            for (k, v) in p {
                merge(b.entry(k).or_insert(Value::Null), v);
            }
        }
        (b, p) => *b = p,
    }
}

/// Go's `baseSnap` with `patch` merged in.
fn base(patch: Value) -> Snapshot {
    let mut v = json!({"id": "snap-test", "kind": "live", "host": {"hostname": "test-mac", "ram_bytes": 16 * GIB}});
    merge(&mut v, patch);
    snap(v)
}

fn ts(s: &str) -> jiff::Timestamp {
    s.parse().expect("timestamp")
}

#[test]
fn parse_major_cases() {
    for (input, want) in [("21.0.6", 21), ("17.0.10", 17), ("11.0.22", 11), ("1.8.0_402", 8), ("1.11.0", 11), ("9.0.4", 9), ("bad", 0)] {
        assert_eq!(parse_major(input), want, "{input}");
    }
}

#[test]
fn parse_xmx_mb_cases() {
    for (args, want) in [("-Xmx4g -Xms256m", 4096), ("-Xmx2048m", 2048), ("-Xmx512m", 512), ("-Xmx1G", 1024), ("-Xms256m", 0), ("", 0)] {
        assert_eq!(parse_xmx_mb(args), want, "{args}");
    }
}

#[test]
fn jvm_eol_version_fires() {
    let s = base(json!({"jvms": [
        {"pid": 100, "main_class": "com.example.App", "jdk_version": "11.0.22"},
        {"pid": 200, "main_class": "com.old.App", "jdk_version": "1.8.0_402"},
        {"pid": 300, "main_class": "com.ancient.App", "jdk_version": "9.0.4"},
        {"pid": 400, "main_class": "com.jdk7.App", "jdk_version": "7.0.80"}
    ]}));
    assert_eq!(run("jvm-eol-version", &s).len(), 2);
}

#[test]
fn jvm_eol_version_no_fire() {
    let s = base(
        json!({"jvms": [{"pid": 1, "jdk_version": "21.0.6"}, {"pid": 2, "jdk_version": "17.0.10"}, {"pid": 3, "jdk_version": "11.0.22"}]}),
    );
    assert!(run("jvm-eol-version", &s).is_empty());
}

#[test]
fn jvm_heap_vs_system_fires() {
    let s = base(
        json!({"jvms": [{"pid": 1, "main_class": "big.App", "vm_args": "-Xmx12g"}, {"pid": 2, "main_class": "ok.App", "vm_args": "-Xmx4g"}]}),
    );
    let f = run("jvm-heap-vs-system", &s);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].severity, Severity::High);
}

#[test]
fn jvm_heap_vs_system_no_fire() {
    let s = base(json!({"jvms": [{"pid": 1, "vm_args": "-Xmx2g"}]}));
    assert!(run("jvm-heap-vs-system", &s).is_empty());
}

#[test]
fn jvm_heap_vs_system_demoted_for_ide() {
    let s = base(json!({"jvms": [{"pid": 2222, "main_class": "com.intellij.idea.Main", "vm_args": "-Xmx12g"}]}));
    let f = run("jvm-heap-vs-system", &s);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].severity, Severity::Medium);
    assert!(f[0].message.contains("expected for this app"), "{}", f[0].message);
}

#[test]
fn memory_facts_for_fractions() {
    let s = base(json!({"host": {"uptime_seconds": 36 * 3600, "memory": {
        "physical_bytes": 1000, "compressor_occupied": 300, "swap": {"used_bytes": 125}, "pressure_level": "Warning"}}}));
    let got = memory_facts_for(&s);
    assert_eq!(got.compressor_occupied_fraction, 0.3);
    assert_eq!(got.swap_used_fraction, 0.125);
    assert_eq!(got.pressure_level, "Warning");
    assert_eq!(got.uptime_hours, 36.0);
}

#[test]
fn memory_compressor_excess_fires() {
    let s = base(json!({"host": {"uptime_seconds": 25 * 3600, "memory": {"physical_bytes": 100, "compressor_occupied": 26}}}));
    let f = run("memory.compressor_excess", &s);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule_id, "memory.compressor_excess");
    assert!(f[0].fix.contains("spectra memory"));
}

#[test]
fn memory_swap_excess_fires() {
    let s = base(json!({"host": {"memory": {"physical_bytes": 100, "swap": {"used_bytes": 11}}}}));
    let f = run("memory.swap_excess", &s);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule_id, "memory.swap_excess");
    assert!(f[0].message.contains("11%"), "{}", f[0].message);
}

#[test]
fn memory_sustained_pressure_fires() {
    let s = base(json!({"host": {"uptime_seconds": 2 * 3600, "memory": {"pressure_level": "Warning"}}}));
    let f = run("memory.sustained_pressure", &s);
    assert!(f.len() == 1 && f[0].severity == Severity::Info, "{f:?}");
    let s = base(json!({"host": {"uptime_seconds": 10, "memory": {"pressure_level": "Critical"}}}));
    let f = run("memory.sustained_pressure", &s);
    assert!(f.len() == 1 && f[0].severity == Severity::Medium, "{f:?}");
}

#[test]
fn memory_rules_no_false_positive_on_fresh_boot() {
    let ram = 128 * GIB;
    let s = base(json!({"host": {"ram_bytes": ram, "uptime_seconds": 4 * 3600, "memory": {
        "physical_bytes": ram, "compressor_occupied": 10 * GIB, "swap": {"used_bytes": 0}, "pressure_level": "Normal"}}}));
    for id in ["memory.compressor_excess", "memory.swap_excess", "memory.sustained_pressure"] {
        assert!(run(id, &s).is_empty(), "{id} fired");
    }
}

fn gc_jvm(pid: i64, main_class: &str, vm_args: &str, gc: Value) -> Value {
    json!({"pid": pid, "main_class": main_class, "vm_args": vm_args, "gc": gc})
}

#[test]
fn jvm_gc_pressure_fires_for_old_gen_occupancy() {
    let s = base(
        json!({"jvms": [gc_jvm(10, "hot.App", "", json!({"oc": 1000, "ou": 925})), gc_jvm(11, "ok.App", "", json!({"oc": 1000, "ou": 500}))]}),
    );
    let f = run("jvm-gc-pressure", &s);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule_id, "jvm-gc-pressure");
}

#[test]
fn jvm_gc_pressure_fires_for_full_gc_time() {
    let s = base(json!({"jvms": [gc_jvm(10, "fullgc.App", "", json!({"fgc": 7, "fgct": 1.8}))]}));
    let f = run("jvm-gc-pressure", &s);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].severity, Severity::Medium);
}

#[test]
fn jvm_gc_pressure_no_fire() {
    let s = base(json!({"jvms": [gc_jvm(10, "", "", json!({"oc": 1000, "ou": 700, "fgc": 4, "fgct": 0.9})), {"pid": 11}]}));
    assert!(run("jvm-gc-pressure", &s).is_empty());
}

#[test]
fn jvm_gc_pressure_suppressed_for_tight_heap_by_design() {
    let s = base(json!({"jvms": [gc_jvm(1127, "JetBrains Toolbox",
        "-Xmx190m -XX:+UseSerialGC -XX:MinHeapFreeRatio=10 -XX:MaxHeapFreeRatio=10", json!({"oc": 67648, "ou": 64650}))]}));
    assert!(run("jvm-gc-pressure", &s).is_empty());
}

#[test]
fn jvm_gc_pressure_fires_when_not_tight_by_design() {
    let s = base(json!({"jvms": [gc_jvm(2000, "real.App", "-Xmx2g -XX:+UseG1GC", json!({"oc": 67648, "ou": 64650}))]}));
    assert_eq!(run("jvm-gc-pressure", &s).len(), 1);
}

fn history(pid: i64, pcts: impl Iterator<Item = f64>) -> Value {
    Value::Array(pcts.enumerate().map(|(i, p)| json!({"pid": pid, "at": format!("2026-11-01T11:5{i}:00Z"), "old_gen_pct": p})).collect())
}

#[test]
fn jvm_gc_pressure_suppressed_by_flat_trend() {
    let s = base(json!({
        "jvms": [gc_jvm(2001, "steady.App", "-Xmx2g -XX:+UseG1GC", json!({"oc": 1000, "ou": 950}))],
        "jvm_history": history(2001, (0..5).map(|i| 94.0 + f64::from(i) * 0.2)),
    }));
    assert!(run("jvm-gc-pressure", &s).is_empty());
}

#[test]
fn jvm_gc_pressure_full_gc_burst_suppressed_for_tight_heap() {
    let s = base(json!({"jvms": [{"pid": 1127, "java_home": "/Applications/JetBrains Toolbox.app/Contents/jre/Contents/Home",
        "vm_args": "-Xmx190m -XX:+UseSerialGC -XX:MaxHeapFreeRatio=10", "gc": {"oc": 1000, "ou": 600, "fgc": 166, "fgct": 10.1}}]}));
    assert!(run("jvm-gc-pressure", &s).is_empty());
}

#[test]
fn jvm_gc_pressure_suppressed_by_profile_tag() {
    let s = base(json!({"jvms": [{"pid": 1127, "main_class": "JetBrains Toolbox",
        "java_home": "/Applications/JetBrains Toolbox.app/Contents/jre/Contents/Home",
        "vm_args": "-Xmx190m -XX:+UseSerialGC", "gc": {"oc": 67648, "ou": 64650}}]}));
    assert!(run("jvm-gc-pressure", &s).is_empty());
}

#[test]
fn jvm_gc_pressure_suppressed_for_gradle_daemon() {
    let s = base(
        json!({"jvms": [gc_jvm(9001, "org.gradle.launcher.daemon.bootstrap.GradleDaemon", "-Xmx512m", json!({"oc": 1000, "ou": 950}))]}),
    );
    assert!(run("jvm-gc-pressure", &s).is_empty());
}

#[test]
fn jvm_gc_pressure_fires_on_rising_trend() {
    let s = base(json!({
        "jvms": [gc_jvm(2002, "leaky.App", "-Xmx2g -XX:+UseG1GC", json!({"oc": 1000, "ou": 950}))],
        "jvm_history": history(2002, (0..5).map(|i| 70.0 + f64::from(i) * 6.0)),
    }));
    assert_eq!(run("jvm-gc-pressure", &s).len(), 1);
}

#[test]
fn jdk_drift_fires() {
    let s = base(json!({"toolchains": {"jdks": [
        {"version_major": 21, "vendor": "Eclipse Adoptium", "source": "brew"},
        {"version_major": 21, "vendor": "Azul Zulu", "source": "sdkman"},
        {"version_major": 17, "vendor": "Oracle", "source": "manual"}]}}));
    let f = run("jdk-major-version-drift", &s);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].subject, "JDK 21 (2 installs)");
}

#[test]
fn jdk_drift_no_fire() {
    let s = base(
        json!({"toolchains": {"jdks": [{"version_major": 21, "vendor": "Eclipse Adoptium"}, {"version_major": 17, "vendor": "Eclipse Adoptium"}]}}),
    );
    assert!(run("jdk-major-version-drift", &s).is_empty());
}

const TEMURIN: &str = "/Library/Java/JavaVirtualMachines/temurin-21.jdk/Contents/Home";

#[test]
fn java_home_mismatch_fires() {
    let s = base(json!({"toolchains": {"env": {"java_home": "/nonexistent/path/jdk"}, "jdks": [{"path": TEMURIN}]}}));
    assert_eq!(run("java-home-mismatch", &s).len(), 1);
}

#[test]
fn java_home_mismatch_no_fire() {
    let s = base(json!({"toolchains": {"env": {"java_home": TEMURIN}, "jdks": [{"path": TEMURIN}]}}));
    assert!(run("java-home-mismatch", &s).is_empty());
}

#[test]
fn java_home_missing_env() {
    assert!(run("java-home-mismatch", &base(json!({}))).is_empty());
}

#[test]
fn storage_footprint_fires_on_reclaimable_areas() {
    let s = base(json!({"taken_at": "2026-11-21T15:00:00Z", "storage": {
        "user_library_bytes": 500 * GIB, "app_caches_bytes": 12 * GIB, "user_footprint_as_of": "2026-11-21T12:00:00Z",
        "user_library_reclaimable": [
            {"name": AREA_DERIVED_DATA, "bytes": 40 * GIB},
            {"name": AREA_CORE_SIMULATOR, "bytes": 15 * GIB},
            {"name": AREA_XCODE_ARCHIVES, "bytes": 90 * GIB}]}}));
    let f = run("library-storage-footprint", &s);
    assert_eq!(f.len(), 1);
    let f = &f[0];
    assert_eq!(f.severity, Severity::Low);
    for want in ["52.0 GiB", "DerivedData 40.0 GiB", "~/Library/Caches 12.0 GiB", "Measured 3h ago"] {
        assert!(f.message.contains(want), "{} missing {want}", f.message);
    }
    assert!(!f.message.contains("CoreSimulator") && !f.message.contains("Archives"), "{}", f.message);
    assert!(f.message.find("DerivedData") < f.message.find("Caches"), "{}", f.message);
    assert!(f.fix.contains("spectra storage cache-triage") && f.fix.contains("DerivedData"), "{}", f.fix);
}

#[test]
fn storage_footprint_no_fire_for_large_library_alone() {
    let s = base(json!({"storage": {"user_library_bytes": 500 * GIB, "app_caches_bytes": 9 * GIB}}));
    assert!(run("library-storage-footprint", &s).is_empty());
}

#[test]
fn storage_footprint_skips_caches_on_linux() {
    let s = base(json!({"storage": {"user_library_bytes": 0, "app_caches_bytes": 40 * GIB}}));
    assert!(run("library-storage-footprint", &s).is_empty());
}

#[test]
fn footprint_age_wording() {
    for (as_of, want) in [
        ("2026-11-21T14:59:50Z", "Measured just now"),
        ("2026-11-21T14:35:00Z", "Measured 25m ago"),
        ("2026-11-21T10:00:00Z", "Measured 5h ago"),
        ("2026-11-18T15:00:00Z", "Measured 3d ago"),
    ] {
        let s = base(json!({"taken_at": "2026-11-21T15:00:00Z", "storage": {"user_footprint_as_of": as_of}}));
        assert_eq!(footprint_age(&s), want, "{as_of}");
    }
    assert_eq!(footprint_age(&base(json!({}))), "");
}

fn msu(created_at: Option<&str>) -> Value {
    let mut v = json!({"name": "com.apple.os.update-MSUPrepareUpdate", "kind": "msu_prepare"});
    if let Some(at) = created_at {
        v["created_at"] = json!(at);
    }
    v
}

const JUNE_1: &str = "2026-06-01T12:00:00Z";

#[test]
fn storage_staged_major_update_fires_without_latest_backup() {
    let s =
        base(json!({"storage": {"volumes": [{"mount_point": "/", "fs_type": "apfs", "snapshots": [msu(Some("2026-05-24T12:00:00Z"))]}]}}));
    let f = staged_major_update_findings(&s, ts(JUNE_1));
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule_id, "storage.staged_major_update");
    assert!(f[0].fix.contains("spectra storage --snapshots"));
}

#[test]
fn storage_staged_major_update_no_fire_with_latest_backup() {
    let s = base(json!({
        "host": {"time_machine": {"destinations": [{"name": "Backup", "last_backup": "2026-06-01T10:00:00Z"}]}},
        "storage": {"volumes": [{"mount_point": "/", "snapshots": [msu(Some("2026-05-24T12:00:00Z"))]}]},
    }));
    assert!(staged_major_update_findings(&s, ts(JUNE_1)).is_empty());
}

#[test]
fn storage_staged_major_update_no_fire_for_fresh_or_undated_snapshot() {
    let s = base(json!({"storage": {"volumes": [{"mount_point": "/", "snapshots": [msu(Some("2026-05-30T12:00:00Z")), msu(None)]}]}}));
    assert!(staged_major_update_findings(&s, ts(JUNE_1)).is_empty());
}

fn mount(point: &str, role: &str, used: f64) -> Value {
    json!({"storage": {"mounts": [{"mount_point": point, "apfs_role": role, "capacity": {"used_percent": used}}]}})
}

#[test]
fn storage_data_volume_near_full_fires() {
    let f = run("storage.data_volume_near_full", &base(mount("/System/Volumes/Data", "data", 95.0)));
    assert_eq!(f.len(), 1);
    assert_eq!((f[0].rule_id.as_str(), f[0].severity), ("storage.data_volume_near_full", Severity::Medium));
}

#[test]
fn storage_system_volume_near_full_fires() {
    let f = run("storage.system_volume_near_full", &base(mount("/", "system", 96.0)));
    assert_eq!(f.len(), 1);
    assert_eq!((f[0].rule_id.as_str(), f[0].severity), ("storage.system_volume_near_full", Severity::High));
}

#[test]
fn storage_capacity_rules_skip_simulator() {
    let s = base(mount("/Library/Developer/CoreSimulator/Volumes/iOS", "simulator", 98.0));
    assert!(run("storage.data_volume_near_full", &s).is_empty());
    assert!(run("storage.system_volume_near_full", &s).is_empty());
}

fn spotlight(status: &str, uptime_hours: i64) -> Snapshot {
    base(json!({
        "host": {"uptime_seconds": uptime_hours * 3600},
        "storage": {"spotlight": [{"mount_point": "/System/Volumes/Data", "status": status}]},
        "processes": [{"pid": 42, "command": "mds_stores", "rss_kib": 2 * 1024 * 1024}],
    }))
}

#[test]
fn spotlight_large_resident_indexer_fires() {
    let f = run("spotlight.large_resident_indexer", &spotlight("enabled", 7));
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule_id, "spotlight.large_resident_indexer");
    assert!(f[0].fix.contains("spectra storage --spotlight"));
}

#[test]
fn spotlight_large_resident_indexer_no_fire_when_disabled_or_fresh_boot() {
    assert!(run("spotlight.large_resident_indexer", &spotlight("disabled", 7)).is_empty());
    assert!(run("spotlight.large_resident_indexer", &spotlight("enabled", 2)).is_empty());
}

#[test]
fn backup_destinationless_scheduler_leak_incident_fixture() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/incident-2026-05-fseventsd.json");
    let s: Snapshot = serde_json::from_str(&OsFs.read_to_string(&path).expect("incident fixture")).expect("decode");
    let f = run("backup.destinationless_scheduler_leak", &s);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].severity, Severity::High);
    assert!(f[0].message.contains("2.4 GiB") && f[0].fix.contains("sudo killall -HUP fseventsd"), "{:?}", f[0]);
}

fn backup_leak(patch: Value) -> Snapshot {
    let mut v = json!({
        "host": {"uptime_seconds": 24 * 3600},
        "services": {"jobs": [{"label": "com.apple.backupd-auto", "domain": "system",
            "plist_path": "/System/Library/LaunchDaemons/com.apple.backupd-auto.plist"}]},
        "storage": {"volumes": [{"mount_point": "/", "snapshots": [{"name": "com.apple.os.update-MSUPrepareUpdate", "kind": "msu_prepare"}]}]},
        "processes": [{"pid": 88, "command": "fseventsd", "rss_kib": 2_500_000}],
    });
    merge(&mut v, patch);
    base(v)
}

#[test]
fn backup_destinationless_scheduler_leak_requires_all_facts() {
    for (name, patch) in [
        ("has destination", json!({"host": {"time_machine": {"destinations": [{"name": "Backup"}]}}})),
        ("scheduler missing", json!({"services": {"jobs": []}})),
        ("snapshot missing", json!({"storage": {"volumes": [{"mount_point": "/", "snapshots": []}]}})),
    ] {
        assert!(run("backup.destinationless_scheduler_leak", &backup_leak(patch)).is_empty(), "{name}");
    }
}

#[test]
fn backup_destinationless_scheduler_leak_medium_below_two_gib() {
    let s = backup_leak(json!({"processes": [{"pid": 88, "command": "fseventsd", "rss_kib": 1500 * 1024}]}));
    let f = run("backup.destinationless_scheduler_leak", &s);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].severity, Severity::Medium);
}

const PREPARED: &str = "SUOSUBackgroundDownloadEvaluator: <SUOSUMajorProduct: MSU_UPDATE_25F71_patch_26.5_major>(Title:macOS Tahoe 26.5 Version:26.5, Identifier:(null), Size:123, Deferred:0) is already prepared";

#[test]
fn updates_stale_major_prepared_fires() {
    let s = base(json!({"taken_at": JUNE_1, "updates": {"entries": [{"timestamp": "2026-05-01T12:00:00Z", "message": PREPARED}]}}));
    let f = run("updates.stale_major_prepared", &s);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule_id, "updates.stale_major_prepared");
    assert!(f[0].message.contains("macOS Tahoe 26.5"), "{}", f[0].message);
}

#[test]
fn updates_stale_major_prepared_no_fire_after_transition() {
    let s = base(json!({"taken_at": JUNE_1, "updates": {"entries": [
        {"timestamp": "2026-05-01T12:00:00Z", "message": "SUOSUBackgroundDownloadEvaluator: <SUOSUMajorProduct: MSU_UPDATE_25F71_patch_26.5_major>(Title:macOS Tahoe 26.5 Version:26.5, Identifier:(null), Deferred:0) is already prepared"},
        {"timestamp": "2026-05-30T12:00:00Z", "message": "Current: SUMacControllerDescriptor(UUID:7B97 SU:macOS Tahoe 26.5 25F71 (Customer)(SU) SFR:macOS Tahoe 26.5 25F71 (Customer) BRAIN:25F71)"}]}}));
    assert!(run("updates.stale_major_prepared", &s).is_empty());
}

fn apps(list: Value) -> Snapshot {
    base(json!({ "apps": list }))
}

#[test]
fn app_no_hardened_runtime_fires() {
    let f = run("app-no-hardened-runtime", &apps(json!([{"Path": "/Applications/Signed.app", "TeamID": "TEAMID123"}])));
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule_id, "app-no-hardened-runtime");
}

#[test]
fn app_no_hardened_runtime_mas_excluded() {
    let s = apps(json!([{"Path": "/Applications/MASApp.app", "TeamID": "TEAMID123", "MASReceipt": true}]));
    assert!(run("app-no-hardened-runtime", &s).is_empty());
}

#[test]
fn app_no_hardened_runtime_unsigned_excluded() {
    assert!(run("app-no-hardened-runtime", &apps(json!([{"Path": "/Applications/Unsigned.app", "TeamID": ""}]))).is_empty());
}

#[test]
fn app_no_hardened_runtime_already_hardened() {
    let s = apps(json!([{"Path": "/Applications/Good.app", "TeamID": "TEAMID123", "HardenedRuntime": true}]));
    assert!(run("app-no-hardened-runtime", &s).is_empty());
}

#[test]
fn app_unsigned_fires() {
    assert_eq!(run("app-unsigned", &apps(json!([{"Path": "/Applications/NoSig.app", "TeamID": ""}]))).len(), 1);
}

#[test]
fn app_unsigned_no_fire() {
    assert!(run("app-unsigned", &apps(json!([{"Path": "/Applications/Signed.app", "TeamID": "TEAMID123"}]))).is_empty());
}

/// login-item-dangling over the cross-check tree, where `/work/app/settings.gradle` and
/// `/opt/jdk21` exist.
fn login_items(app_path: &str, plist: &str, label: &str) -> Vec<Finding> {
    let fs: Arc<dyn Fs> = Arc::new(RootedFs::new(fixture_dir().join("tree")));
    let rule = builtins(&seams_with(fs)).into_iter().find(|r| r.id == "login-item-dangling").expect("rule");
    rule.matches(&apps(json!([{"Path": app_path, "LoginItems": [{"Path": plist, "Label": label, "Scope": "system"}]}])))
}

#[test]
fn login_item_dangling_fires() {
    let f = login_items("/work/DeadApp.app", "/work/app/settings.gradle", "com.dead.app");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule_id, "login-item-dangling");
}

#[test]
fn login_item_dangling_app_exists() {
    assert!(login_items("/opt/jdk21", "/work/app/settings.gradle", "com.alive.app").is_empty());
}

#[test]
fn permission_mismatch_fires() {
    let s = apps(json!([{"Path": "/Applications/Sneaky.app", "TeamID": "TEAM1", "GrantedPermissions": ["Camera", "Microphone"],
        "PrivacyDescriptions": {"NSCameraUsageDescription": "Used for video calls"}}]));
    let f = run("permission-mismatch", &s);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule_id, "permission-mismatch");
}

#[test]
fn permission_mismatch_both_declared() {
    let s = apps(json!([{"Path": "/Applications/GoodApp.app", "TeamID": "TEAM1", "GrantedPermissions": ["Camera", "Microphone"],
        "PrivacyDescriptions": {"NSCameraUsageDescription": "Video calls", "NSMicrophoneUsageDescription": "Audio calls"}}]));
    assert!(run("permission-mismatch", &s).is_empty());
}

#[test]
fn permission_mismatch_unknown_service_ignored() {
    let s =
        apps(json!([{"Path": "/Applications/FDA.app", "TeamID": "TEAM1", "GrantedPermissions": ["SystemPolicyAllFiles", "Accessibility"],
        "PrivacyDescriptions": {}}]));
    assert!(run("permission-mismatch", &s).is_empty());
}

#[test]
fn permission_mismatch_no_granted_permissions() {
    assert!(run("permission-mismatch", &apps(json!([{"Path": "/Applications/Plain.app", "TeamID": "TEAM1"}]))).is_empty());
}

fn sized(path: &str, actual: u64, apparent: u64) -> Snapshot {
    apps(json!([{"Path": path, "BundleSizeBytes": actual, "ApparentSizeBytes": apparent}]))
}

#[test]
fn sparse_file_inflation_fires() {
    let f = run("sparse-file-inflation", &sized("/Applications/Docker.app", 5 * GIB, 60 * GIB));
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule_id, "sparse-file-inflation");
}

#[test]
fn sparse_file_inflation_below_threshold() {
    assert!(run("sparse-file-inflation", &sized("/Applications/BigApp.app", 10 * GIB, 15 * GIB)).is_empty());
}

#[test]
fn sparse_file_inflation_small_bundle() {
    assert!(run("sparse-file-inflation", &sized("/Applications/Tiny.app", 100 * 1024, 100 * GIB)).is_empty());
}

#[test]
fn evaluate_sort_order() {
    let s = base(json!({
        "jvms": [{"pid": 1, "main_class": "big", "vm_args": "-Xmx12g"}, {"pid": 2, "main_class": "old", "jdk_version": "9.0.4"}],
        "storage": {"app_caches_bytes": 12 * GIB},
    }));
    let f = evaluate(&s, &builtins(&empty_seams()));
    assert!(f.len() >= 3, "{f:?}");
    assert_eq!(f[0].severity, Severity::High);
}

fn gatekeeper(app: Value) -> Vec<Finding> {
    run("app-gatekeeper-rejected", &apps(app))
}

#[test]
fn gatekeeper_rejected_fires() {
    let f = gatekeeper(json!([{"Path": "/Applications/BadApp.app", "GatekeeperStatus": "rejected", "TeamID": "ABC123"}]));
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule_id, "app-gatekeeper-rejected");
    assert_eq!(f[0].severity, Severity::High);
}

#[test]
fn gatekeeper_rejected_no_fire_accepted() {
    assert!(gatekeeper(json!([{"Path": "/Applications/GoodApp.app", "GatekeeperStatus": "accepted"}])).is_empty());
}

#[test]
fn gatekeeper_rejected_no_fire_unknown() {
    assert!(gatekeeper(json!([{"Path": "/Applications/UnknownApp.app", "GatekeeperStatus": ""}])).is_empty());
}

#[test]
fn gatekeeper_rejected_no_fire_on_inference() {
    let f = gatekeeper(json!([
        {"Path": "/Applications/Inferred.app", "GatekeeperLikely": "accepted", "GatekeeperLikelySource": "Notarized Developer ID", "GatekeeperMethod": "signature"},
        {"Path": "/Applications/Unknown.app"},
        {"Path": "/Applications/Slow.app", "GatekeeperError": "timeout"}]));
    assert!(f.is_empty());
}

#[test]
fn app_many_trackers_fires() {
    // Each host is a distinct Advertisement tracker in the embedded dataset:
    // Braze, Flurry, Twitter MoPub, ComScore and AppLovin.
    let s = apps(json!([{"Path": "/Applications/Tracked.app", "NetworkEndpoints":
        ["appboy.com", "flurry.com", "mopub.com", "comscore.com", "applovin.com"]}]));
    let f = run("app-many-trackers", &s);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule_id, "app-many-trackers");
    assert_eq!(f[0].severity, Severity::Info);
    assert_eq!(f[0].subject, "Tracked");
    assert!(f[0].message.contains("Tracked"), "{}", f[0].message);
    assert!(f[0].message.contains("5 Advertisement"), "{}", f[0].message);
    for want in ["Braze", "Flurry", "Twitter MoPub", "ComScore", "AppLovin"] {
        assert!(f[0].message.contains(want), "{} missing {want}", f[0].message);
    }
    assert!(f[0].message.contains(Dataset::embedded().version()), "{}", f[0].message);
    assert!(f[0].fix.contains("privacy settings"), "{}", f[0].fix);
}

#[test]
fn app_many_trackers_no_fire_below_threshold() {
    let s = apps(json!([{"Path": "/Applications/Quiet.app", "NetworkEndpoints":
        ["appboy.com", "flurry.com", "mopub.com"]}]));
    assert!(run("app-many-trackers", &s).is_empty());
}

#[test]
fn app_many_trackers_no_fire_without_endpoints() {
    assert!(run("app-many-trackers", &apps(json!([{"Path": "/Applications/Plain.app"}]))).is_empty());
    let s = apps(json!([{"Path": "/Applications/Empty.app", "NetworkEndpoints": []}]));
    assert!(run("app-many-trackers", &s).is_empty());
}

fn brew(formulae: Value) -> Snapshot {
    base(json!({"toolchains": {"brew": {"formulae": formulae}}}))
}

#[test]
fn brew_deprecated_formula_fires() {
    let s = brew(json!([{"name": "wget", "version": "1.21.4"}, {"name": "ossp-uuid", "version": "1.6.2", "deprecated": true}]));
    let f = run("brew-deprecated-formula", &s);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule_id, "brew-deprecated-formula");
    assert_eq!(f[0].subject, "ossp-uuid");
}

#[test]
fn brew_deprecated_formula_no_fire() {
    assert!(run("brew-deprecated-formula", &brew(json!([{"name": "git", "version": "2.44.0"}]))).is_empty());
}

#[test]
fn brew_stale_pinned_fires() {
    let s = brew(json!([{"name": "node@18", "version": "18.20.4", "pinned": true}, {"name": "python@3.12", "version": "3.12.3"}]));
    let f = run("brew-stale-pinned", &s);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule_id, "brew-stale-pinned");
    assert_eq!(f[0].subject, "node@18");
}

#[test]
fn brew_stale_pinned_no_fire() {
    assert!(run("brew-stale-pinned", &brew(json!([{"name": "wget", "version": "1.21.4"}]))).is_empty());
}

#[test]
fn brew_stale_pinned_multiple() {
    let s = brew(json!([{"name": "node@18", "version": "18.20.4", "pinned": true}, {"name": "maven", "version": "3.9.6", "pinned": true}]));
    assert_eq!(run("brew-stale-pinned", &s).len(), 2);
}

#[test]
fn v1_catalog_contains_expected_rules() {
    let catalog = builtins(&empty_seams());
    assert_eq!(catalog.len(), 43);
    for want in [
        "brew-deprecated-formula",
        "brew-stale-pinned",
        "memory.compressor_excess",
        "memory.swap_excess",
        "memory.sustained_pressure",
        "storage.staged_major_update",
        "storage.data_volume_near_full",
        "storage.system_volume_near_full",
        "spotlight.large_resident_indexer",
        "backup.destinationless_scheduler_leak",
        "updates.stale_major_prepared",
        "process-memory-hog",
        "jvm-gc-log-pressure",
        "jvm-gc-logging-disabled",
        "jvm-heap-dump-found",
        "jvm-deadlock",
        "build-daemon-jdk-gone",
        "jvm-native-memory-growth",
        "network.proxy_configured",
        "network.hosts_override",
        "app-many-trackers",
    ] {
        assert!(catalog.iter().any(|r| r.id == want), "V1 catalog missing {want}");
    }
    let _ = builtin("jvm-eol-version");
}

fn runtimes(patch: Value) -> Vec<Finding> {
    run("path-shadows-active-runtime", &base(json!({ "toolchains": patch })))
}

#[test]
fn path_shadows_active_runtime_fires() {
    let f = runtimes(json!({"node": [
        {"version": "v18.20.4", "source": "nvm", "path": "/home/user/.nvm/versions/node/v18.20.4/bin/node"},
        {"version": "system", "source": "system", "path": "/usr/bin/node", "active": true}]}));
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule_id, "path-shadows-active-runtime");
    assert_eq!(f[0].subject, "node");
}

#[test]
fn path_shadows_active_runtime_no_fire_manager_active() {
    let f = runtimes(json!({"node": [
        {"version": "v18.20.4", "source": "nvm", "path": "/home/user/.nvm/versions/node/v18.20.4/bin/node", "active": true},
        {"version": "system", "source": "system", "path": "/usr/bin/node"}]}));
    assert!(f.is_empty());
}

#[test]
fn path_shadows_active_runtime_no_fire_only_system() {
    assert!(runtimes(json!({"node": [{"version": "system", "source": "system", "path": "/usr/bin/node", "active": true}]})).is_empty());
}

#[test]
fn path_shadows_active_runtime_multiple_languages() {
    let f = runtimes(json!({
        "python": [{"version": "3.12.3", "source": "pyenv"}, {"version": "system", "source": "brew", "active": true}],
        "go": [{"version": "1.22.3", "source": "goenv"}, {"version": "system", "source": "brew", "active": true}]}));
    assert_eq!(f.len(), 2);
    let subjects: Vec<&str> = f.iter().map(|f| f.subject.as_str()).collect();
    assert!(subjects.contains(&"python") && subjects.contains(&"go"), "{subjects:?}");
}
