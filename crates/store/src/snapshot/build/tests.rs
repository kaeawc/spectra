//! Go's `snapshot_test.go`, `degradation_test.go` and `deadlock_test.go`. Go's `Build` tests run
//! the real collectors with fixture runners; here the orchestration runs over fake
//! [`Collectors`], and the collectors' own tests live in their crates.

use std::sync::Mutex;

use jiff::tz::TimeZone;
use spectra_base::clock::FakeClock;
use spectra_base::idgen::Sequence;
use spectra_host::memstate::MemoryState;
use spectra_jvm::jvm::threads::parse_thread_dump;
use spectra_macos::timemachine::TimeMachineState;

use super::*;
use crate::snapshot::testfs::MapFs;
use crate::snapshot::{HostFacts, zero_system_limits};

const DEADLOCK_DUMP: &str = r#"Full thread dump OpenJDK 64-Bit Server VM:

"worker-1" #12 prio=5 tid=0xc nid=0x10c waiting for monitor entry [0x0]
   java.lang.Thread.State: BLOCKED (on object monitor)

"worker-2" #13 prio=5 tid=0xd nid=0x10d waiting for monitor entry [0x0]
   java.lang.Thread.State: BLOCKED (on object monitor)

Found one Java-level deadlock:
=============================
"worker-1":
  waiting to lock monitor 0x1 (object 0x0000000700000001, a java.lang.Object),
  which is held by "worker-2"
"worker-2":
  waiting to lock monitor 0x2 (object 0x0000000700000002, a java.lang.Object),
  which is held by "worker-1"

Java stack information for the threads listed above:
===================================================

Found 1 deadlock.
"#;

const HEALTHY_DUMP: &str = r#"Full thread dump OpenJDK 64-Bit Server VM:

"main" #1 prio=5 tid=0x1 nid=0x101 runnable [0x0]
   java.lang.Thread.State: RUNNABLE
"#;

/// Collectors that answer from fields and record what they were asked.
#[derive(Default)]
struct Fake {
    host: HostInfo,
    jps_available: bool,
    jvms: Vec<JvmInfo>,
    processes: Vec<ProcessInfo>,
    runtime: Vec<TelemetryProcess>,
    jdks: Vec<JdkInstall>,
    /// pid → thread dump text.
    dumps: BTreeMap<i64, &'static str>,
    dumped: Mutex<Vec<i64>>,
    bundle_paths: Mutex<Vec<String>>,
    detected: Mutex<Vec<String>>,
}

impl Collectors for Fake {
    fn host(&self, spectra_version: &str) -> HostInfo {
        HostInfo { spectra_version: spectra_version.to_string(), ..self.host.clone() }
    }
    fn detect(&self, app_path: &str) -> Result<DetectResult, String> {
        self.detected.lock().expect("lock").push(app_path.to_string());
        if app_path.contains("__skip__") {
            return Err("not a bundle".to_string());
        }
        Ok(DetectResult { path: app_path.to_string(), ..DetectResult::default() })
    }
    fn toolchains(&self) -> Toolchains {
        Toolchains { jdks: self.jdks.clone(), ..Toolchains::default() }
    }
    fn power(&self) -> PowerState {
        PowerState::default()
    }
    fn system_limits(&self) -> SystemLimits {
        zero_system_limits()
    }
    fn sysctls(&self) -> BTreeMap<String, String> {
        BTreeMap::new()
    }
    fn fd_limit(&self) -> FdLimit {
        FdLimit::default()
    }
    fn network(&self) -> NetState {
        NetState::default()
    }
    fn storage(&self) -> StorageState {
        StorageState::default()
    }
    fn services(&self) -> Result<LaunchInventory, String> {
        Err("unsupported".to_string())
    }
    fn updates(&self) -> LogResult {
        LogResult::default()
    }
    fn processes(&self, bundle_paths: &[String]) -> Vec<ProcessInfo> {
        *self.bundle_paths.lock().expect("lock") = bundle_paths.to_vec();
        self.processes.clone()
    }
    fn jvms(&self) -> (Vec<JvmInfo>, bool) {
        (self.jvms.clone(), self.jps_available)
    }
    fn jvm_telemetry(&self, info: &JvmInfo) -> TelemetryProcess {
        let identity = BTreeMap::from([("java_home".to_string(), info.java_home.clone())]);
        TelemetryProcess { runtime: RUNTIME_JVM.to_string(), pid: info.pid, identity, ..TelemetryProcess::default() }
    }
    fn runtime_telemetry(&self) -> Vec<TelemetryProcess> {
        self.runtime.clone()
    }
    fn thread_dump(&self, pid: i64) -> Result<ThreadSnapshot, String> {
        self.dumped.lock().expect("lock").push(pid);
        let at = GoTime::parse_rfc3339("2026-01-02T03:04:05Z").expect("at");
        self.dumps.get(&pid).map(|d| parse_thread_dump(d, at)).ok_or_else(|| "jcmd: no such process".to_string())
    }
}

struct Seams {
    fs: MapFs,
    tz: TimeZone,
    clock: FakeClock,
}

fn seams() -> Seams {
    Seams { fs: MapFs::default(), tz: TimeZone::UTC, clock: FakeClock::new("2026-05-07T12:34:56.123456789Z".parse().expect("ts")) }
}

impl Seams {
    fn opts(&self) -> BuildOptions<'_> {
        BuildOptions {
            spectra_version: "test".to_string(),
            os: Kind::Darwin,
            skip_apps: true,
            skip_processes: true,
            skip_storage: true,
            skip_jvms: true,
            ..BuildOptions::new(&self.fs, &self.tz, &self.clock)
        }
    }
}

#[test]
fn build_host_only() {
    let s = seams();
    let opts = BuildOptions { app_paths: vec!["/dev/null/__skip__".to_string()], skip_apps: false, ..s.opts() };
    let fake = Fake { host: HostInfo { os_name: "macOS".to_string(), ..HostInfo::default() }, ..Fake::default() };
    let snap = build(&opts, &fake);
    assert!(snap.id.starts_with("snap-"), "{}", snap.id);
    assert_eq!(snap.kind, KIND_LIVE);
    assert_eq!(snap.taken_at.to_string(), "2026-05-07T12:34:56.123456789Z");
    assert_eq!(snap.host.os_name, "macOS");
    assert_eq!(snap.host.spectra_version, "test");
    // The one path fails detection: an empty, non-nil list.
    assert_eq!(snap.apps, Some(Vec::new()));
}

#[test]
fn new_id_format() {
    let at = GoTime::parse_rfc3339("2026-05-07T12:34:56.123456789Z").expect("at");
    assert_eq!(new_id_with(at, None), "snap-20260507T123456Z-3456");
    let at = GoTime::parse_rfc3339("2026-11-23T10:00:00Z").expect("at");
    assert_eq!(new_id_with(at, None), "snap-20261123T100000Z-0000");
    let id = new_id_with(at, None);
    let parts: Vec<&str> = id.split('-').collect();
    assert_eq!(parts.len(), 3);
    assert!(parts[1].ends_with('Z') && parts[1].len() == 16);
    assert_eq!(parts[2].len(), 4);
}

#[test]
fn build_uses_injected_clock_and_id_generator() {
    let s = seams();
    let ids = Sequence::new("snap-test");
    let snap = build(&BuildOptions { ids: Some(&ids), ..s.opts() }, &Fake::default());
    assert_eq!(snap.id, "snap-test-1");
    assert_eq!(snap.taken_at.instant, s.clock.now());
}

#[test]
fn scan_apps_reads_dir() {
    let fs = MapFs::new([("/d/Foo.app/x", ""), ("/d/Bar.app/x", ""), ("/d/ignore.txt", "")]);
    assert_eq!(scan_apps(&fs, "/d"), ["/d/Bar.app", "/d/Foo.app"]);
}

#[test]
fn app_auto_discovery_is_macos_only_and_sorted() {
    let fs = MapFs::new([("/Applications/Zed.app/x", ""), ("/Applications/Utilities/Disk.app/x", ""), ("/Applications/Alpha.app/x", "")]);
    let (tz, clock) = (TimeZone::UTC, FakeClock::new(jiff::Timestamp::UNIX_EPOCH));
    let darwin = BuildOptions { os: Kind::Darwin, ..BuildOptions::new(&fs, &tz, &clock) };
    assert_eq!(snapshot_app_paths(&darwin), ["/Applications/Alpha.app", "/Applications/Utilities/Disk.app", "/Applications/Zed.app"]);
    let linux = BuildOptions { os: Kind::Linux, ..BuildOptions::new(&fs, &tz, &clock) };
    assert!(snapshot_app_paths(&linux).is_empty());
    let explicit =
        BuildOptions { os: Kind::Linux, app_paths: vec!["/b.app".into(), "/a.app".into()], ..BuildOptions::new(&fs, &tz, &clock) };
    assert_eq!(snapshot_app_paths(&explicit), ["/a.app", "/b.app"]);
}

#[test]
fn collect_apps_keeps_path_order() {
    let fake = Fake::default();
    let paths: Vec<String> = (0..20).map(|i| format!("/A/{i:02}.app")).collect();
    let got = collect_apps(&paths, &fake).expect("apps");
    assert_eq!(got.iter().map(|r| r.path.clone()).collect::<Vec<_>>(), paths);
    assert_eq!(collect_apps(&[], &fake), None);
}

#[test]
fn build_skip_apps_produces_no_apps() {
    let s = seams();
    let fake = Fake { host: HostInfo { hostname: "h".into(), ..HostInfo::default() }, ..Fake::default() };
    let snap = build(&s.opts(), &fake);
    assert!(!snap.id.is_empty());
    assert_eq!(snap.host.hostname, "h");
    assert_eq!(snap.apps, None);
    assert!(fake.detected.lock().expect("lock").is_empty());
}

#[test]
fn build_uses_injected_host_collector() {
    let collected = GoTime::parse_rfc3339("2026-05-28T13:38:24Z").expect("at");
    let host = HostInfo {
        hostname: "fake-host".into(),
        machine_uuid: "FAKE-UUID".into(),
        os_name: "macOS".into(),
        facts: HostFacts {
            hostname: "fake-host".into(),
            os_product_name: "macOS".into(),
            os_product_version: "15.6.1".into(),
            boot_uuid: "BOOT-UUID".into(),
            ..HostFacts::default()
        },
        memory: MemoryState { physical_bytes: 1024, collected_at: collected, ..MemoryState::default() },
        time_machine: Some(TimeMachineState { scheduler_loaded: true, collected_at: collected, ..TimeMachineState::default() }),
        ..HostInfo::default()
    };
    let s = seams();
    let snap = build(&s.opts(), &Fake { host, ..Fake::default() });
    assert_eq!(snap.host.hostname, "fake-host");
    assert_eq!(snap.host.machine_uuid, "FAKE-UUID");
    let data = String::from_utf8(spectra_base::gojson::to_vec(&snap).expect("json")).expect("utf8");
    for want in [r#""physical_bytes":1024"#, r#""scheduler_loaded":true"#, r#""host_facts""#, r#""boot_uuid":"BOOT-UUID""#] {
        assert!(data.contains(want), "missing {want}: {data}");
    }
}

#[test]
fn build_includes_runtime_telemetry_collectors() {
    let s = seams();
    let runtime = vec![TelemetryProcess { runtime: "python".into(), pid: 812, ..TelemetryProcess::default() }];
    let snap = build(&s.opts(), &Fake { runtime, ..Fake::default() });
    assert_eq!(snap.runtime_telemetry.len(), 1);
    assert_eq!((snap.runtime_telemetry[0].runtime.as_str(), snap.runtime_telemetry[0].pid), ("python", 812));
}

#[test]
fn build_passes_app_paths_to_the_process_collector() {
    let s = seams();
    let opts = BuildOptions { app_paths: vec!["/Applications/Foo.app".into()], skip_processes: false, ..s.opts() };
    let fake = Fake { processes: vec![ProcessInfo { pid: 412, ..ProcessInfo::default() }], ..Fake::default() };
    let snap = build(&opts, &fake);
    assert_eq!(snap.processes.len(), 1);
    assert_eq!(*fake.bundle_paths.lock().expect("lock"), ["/Applications/Foo.app"]);
}

fn jvm_opts(s: &Seams) -> BuildOptions<'_> {
    BuildOptions { skip_jvms: false, skip_services: true, skip_updates: true, ..s.opts() }
}

#[test]
fn build_warns_when_jps_unavailable() {
    let s = seams();
    let snap = build(&jvm_opts(&s), &Fake { jps_available: false, ..Fake::default() });
    assert_eq!(snap.warnings, [JPS_WARNING]);
}

#[test]
fn build_no_warn_when_jps_available_or_jvms_skipped() {
    let s = seams();
    assert!(build(&jvm_opts(&s), &Fake { jps_available: true, ..Fake::default() }).warnings.is_empty());
    assert!(build(&s.opts(), &Fake::default()).warnings.is_empty());
}

#[test]
fn build_attributes_jdks_and_runtime_telemetry() {
    let s = seams();
    let jdk = JdkInstall { install_id: "temurin-21".into(), path: "/jdk/21".into(), source: "system".into(), ..JdkInstall::default() };
    let fake = Fake {
        jps_available: true,
        jvms: vec![JvmInfo { pid: 7, java_home: "/jdk/21/".into(), ..JvmInfo::default() }],
        jdks: vec![jdk],
        ..Fake::default()
    };
    let snap = build(&jvm_opts(&s), &fake);
    assert_eq!(snap.runtime_telemetry.len(), 1);
    let id = &snap.runtime_telemetry[0].identity;
    assert_eq!(id.get("jdk_install_id").map(String::as_str), Some("temurin-21"));
    assert_eq!(id.get("jdk_source").map(String::as_str), Some("system"));
    assert_eq!(id.get("jdk_path").map(String::as_str), Some("/jdk/21"));
}

#[test]
fn collect_jvm_deadlocks_only_named_pids() {
    let fake = Fake { dumps: BTreeMap::from([(10, DEADLOCK_DUMP), (20, HEALTHY_DUMP)]), ..Fake::default() };
    let jvms = vec![JvmInfo { pid: 10, main_class: "svc.App".into(), ..JvmInfo::default() }, JvmInfo { pid: 20, ..JvmInfo::default() }];
    let (reports, warnings) = collect_jvm_deadlocks(&[10, 20, 10, 0, 99], &jvms, &|pid| fake.thread_dump(pid));
    assert_eq!(*fake.dumped.lock().expect("lock"), [10, 20, 99]);
    assert_eq!(reports.len(), 2);
    assert_eq!((reports[0].pid, reports[0].main_class.as_str()), (10, "svc.App"));
    assert_eq!(reports[0].captured_at.to_string(), "2026-01-02T03:04:05Z");
    assert_eq!(reports[0].cycles.len(), 1);
    assert_eq!(reports[0].cycles[0].threads, ["worker-1", "worker-2"]);
    assert!(reports[1].pid == 20 && reports[1].cycles.is_empty());
    assert_eq!(warnings, ["jvm: thread dump for PID 99 failed: jcmd: no such process; deadlock check skipped"]);
}

#[test]
fn build_captures_thread_dumps_only_when_requested() {
    let s = seams();
    let fake = Fake { dumps: BTreeMap::from([(10, DEADLOCK_DUMP)]), ..Fake::default() };
    let opts = BuildOptions { skip_services: true, skip_updates: true, ..s.opts() };
    let snap = build(&opts, &fake);
    assert!(snap.jvm_deadlocks.is_empty() && fake.dumped.lock().expect("lock").is_empty());
    let snap = build(&BuildOptions { thread_dump_pids: vec![10], ..opts }, &fake);
    assert_eq!(snap.jvm_deadlocks.len(), 1);
    assert_eq!(snap.jvm_deadlocks[0].cycles.len(), 1);
}
