//! Go's `oom_test.go`, `gclog_test.go`, `heapdump_test.go`, `footprint_cache_test.go`,
//! `footprint_policy_test.go` and `detect_cache_test.go`.
#![allow(clippy::disallowed_methods)] // reason: tests create fixture files in temp dirs

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use jiff::Timestamp;
use jiff::tz::TimeZone;
use spectra_base::clock::{Clock, FakeClock};
use spectra_base::env::MapEnv;
use spectra_base::fs::{Fs, OsFs};
use spectra_base::gojson::GoTime;
use spectra_base::hostos::Kind;
use spectra_base::proc::{FakeRunner, match_exact};
use spectra_host::process::Info as ProcessInfo;
use spectra_host::storagestate::{Footprint, State as StorageState};
use spectra_jvm::jvm::Info as JvmInfo;

use super::cached::{StorageKey, collect_storage_cached};
use super::detect_cache::{DetectCache, detect_cache_key, detect_with_cache};
use super::footprint_cache::{FootprintCache, FootprintPolicy, footprint_cache_key};
use super::jvmdata::*;
use crate::cache::{AsyncWriter, ShardedStore, TtlStore};

static DIRS: AtomicUsize = AtomicUsize::new(0);

fn temp_dir() -> PathBuf {
    let n = DIRS.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("spectra-snapshot-test-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn write(path: &Path, body: &[u8]) -> String {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
    std::fs::File::create(path).and_then(|mut f| f.write_all(body)).expect("write");
    path.to_string_lossy().into_owned()
}

fn jvm(pid: i64) -> JvmInfo {
    JvmInfo { pid, ..JvmInfo::default() }
}

fn proc_with_logs(pid: i64, logs: &[String]) -> ProcessInfo {
    ProcessInfo { pid, log_files: logs.to_vec(), ..ProcessInfo::default() }
}

// ---- oom_test.go ----

#[test]
fn oom_reports_find_event_in_log() {
    let dir = temp_dir();
    let log = write(&dir.join("app.log"), b"ok\njava.lang.OutOfMemoryError: Java heap space\n");
    let jvms = [JvmInfo { pid: 10, main_class: "svc.App".into(), ..JvmInfo::default() }];
    let reports = collect_oom_reports(&OsFs, &jvms, &[proc_with_logs(10, std::slice::from_ref(&log))]);
    assert_eq!(reports.len(), 1);
    assert_eq!((reports[0].pid, reports[0].log_path.as_str()), (10, log.as_str()));
    assert_eq!(reports[0].events.len(), 1);
    assert_eq!(reports[0].events[0].variant, spectra_jvm::oom::Variant::HeapSpace);
}

#[test]
fn oom_reports_empty_without_logs_or_match() {
    assert!(collect_oom_reports(&OsFs, &[jvm(10)], &[ProcessInfo { pid: 10, ..ProcessInfo::default() }]).is_empty());
    assert!(collect_oom_reports(&OsFs, &[jvm(10)], &[proc_with_logs(99, &["/whatever".into()])]).is_empty());
}

#[test]
fn oom_reports_skip_unreadable_and_clean_logs() {
    let dir = temp_dir();
    let clean = write(&dir.join("clean.log"), b"nothing to see\n");
    let missing = dir.join("gone.log").to_string_lossy().into_owned();
    assert!(collect_oom_reports(&OsFs, &[jvm(10)], &[proc_with_logs(10, &[missing, clean])]).is_empty());
}

// ---- gclog_test.go ----

const YOUNG: &[u8] = b"[0.1s][info][gc] GC(0) Pause Young (Normal) (G1 Evacuation Pause) 25M->5M(256M) 4.0ms\n";

#[test]
fn gc_log_reports_discover_and_merge() {
    let dir = temp_dir();
    let app = write(&dir.join("app.log"), b"INFO started\nGC(1) Pause mentioned without a duration\n");
    let cur = write(&dir.join("gc.log"), b"[1.0s][info][gc] GC(5) Pause Full (Allocation Failure) 200M->190M(256M) 800.0ms\n");
    let old = write(&dir.join("gc.log.0"), YOUNG);
    let missing = dir.join("gone.log").to_string_lossy().into_owned();
    let jvms = [JvmInfo { pid: 10, main_class: "svc.App".into(), ..JvmInfo::default() }];
    let reports = collect_gc_log_reports(&OsFs, &jvms, &[proc_with_logs(10, &[app, missing, cur.clone(), old.clone()])]);
    assert_eq!(reports.len(), 1);
    let r = &reports[0];
    assert_eq!((r.pid, r.main_class.as_str()), (10, "svc.App"));
    assert_eq!(r.log_paths, [cur, old]);
    assert_eq!((r.summary.pauses, r.summary.full_gc_count), (2, 1));
    assert!((r.summary.max_pause_ms - 800.0).abs() < 1e-9);
}

#[test]
fn gc_log_reports_none_without_gc_logs_or_match() {
    let dir = temp_dir();
    let app = write(&dir.join("app.log"), b"nothing to see\n");
    assert!(collect_gc_log_reports(&OsFs, &[jvm(10)], &[proc_with_logs(10, &[app])]).is_empty());
    assert!(collect_gc_log_reports(&OsFs, &[jvm(10)], &[ProcessInfo { pid: 10, ..ProcessInfo::default() }]).is_empty());
    assert!(collect_gc_log_reports(&OsFs, &[jvm(10)], &[proc_with_logs(99, &["/x".into()])]).is_empty());
}

#[test]
fn gc_log_reports_bound_file_count() {
    let dir = temp_dir();
    let files: Vec<String> = (0..GC_LOG_MAX_FILES_PER_PROC + 5).map(|i| write(&dir.join(format!("gc.log.{i}")), YOUNG)).collect();
    let reports = collect_gc_log_reports(&OsFs, &[jvm(10)], &[proc_with_logs(10, &files)]);
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].log_paths.len(), GC_LOG_MAX_FILES_PER_PROC);
}

// ---- heapdump_test.go ----

fn touch(path: &Path) -> String {
    write(path, b"JAVA PROFILE 1.0.2")
}

#[test]
fn heap_dumps_from_heap_dump_path() {
    let dir = temp_dir();
    touch(&dir.join("java_pid10.hprof"));
    let vm_args = format!("-XX:+HeapDumpOnOutOfMemoryError -XX:HeapDumpPath={}", dir.display());
    let jvms = [JvmInfo { pid: 10, main_class: "svc.App".into(), vm_args, ..JvmInfo::default() }];
    let got = collect_heap_dumps(&OsFs, &TimeZone::UTC, &jvms, &[]);
    assert_eq!(got.len(), 1);
    assert_eq!((got[0].pid, got[0].main_class.as_str(), got[0].dump.dump_pid), (10, "svc.App", 10));
}

#[test]
fn heap_dumps_prefer_process_cwd_over_user_dir() {
    let (cwd, user_dir) = (temp_dir(), temp_dir());
    let want = touch(&cwd.join("java_pid10.hprof"));
    touch(&user_dir.join("java_pid11.hprof"));
    let sys_props = [("user.dir".to_string(), user_dir.to_string_lossy().into_owned())].into();
    let jvms = [JvmInfo { pid: 10, sys_props, ..JvmInfo::default() }];
    let procs = [ProcessInfo { pid: 10, cwd: cwd.to_string_lossy().into_owned(), ..ProcessInfo::default() }];
    let got = collect_heap_dumps(&OsFs, &TimeZone::UTC, &jvms, &procs);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].dump.path, want);
}

#[test]
fn heap_dumps_fall_back_to_user_dir() {
    let user_dir = temp_dir();
    touch(&user_dir.join("java_pid10.hprof"));
    let sys_props = [("user.dir".to_string(), user_dir.to_string_lossy().into_owned())].into();
    let got = collect_heap_dumps(&OsFs, &TimeZone::UTC, &[JvmInfo { pid: 10, sys_props, ..JvmInfo::default() }], &[]);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].dump.source, spectra_jvm::heapdump::SOURCE_WORKING_DIR);
}

#[test]
fn heap_dumps_shared_dir_attributes_by_pid() {
    let dir = temp_dir();
    touch(&dir.join("java_pid20.hprof"));
    let args = format!("-XX:HeapDumpPath={}", dir.display());
    let jvms = [
        JvmInfo { pid: 10, main_class: "a.A".into(), vm_args: args.clone(), ..JvmInfo::default() },
        JvmInfo { pid: 20, main_class: "b.B".into(), vm_args: args, ..JvmInfo::default() },
    ];
    let got = collect_heap_dumps(&OsFs, &TimeZone::UTC, &jvms, &[]);
    assert_eq!(got.len(), 1);
    assert_eq!((got[0].pid, got[0].main_class.as_str()), (20, "b.B"));
    assert!(collect_heap_dumps(&OsFs, &TimeZone::UTC, &[], &[]).is_empty());
}

#[test]
fn finalize_jvm_data_heap_dumps_respect_skip_processes() {
    use super::build::{BuildOptions, finalize_jvm_data};
    let dir = temp_dir();
    touch(&dir.join("java_pid10.hprof"));
    let jvms = vec![JvmInfo { pid: 10, vm_args: format!("-XX:HeapDumpPath={}", dir.display()), ..JvmInfo::default() }];
    let (tz, clock) = (TimeZone::UTC, FakeClock::new(Timestamp::UNIX_EPOCH));
    let fake = NoCollectors;
    for skip in [true, false] {
        let mut s = super::Snapshot { jvms: jvms.clone(), ..super::Snapshot::default() };
        let opts = BuildOptions { skip_processes: skip, ..BuildOptions::new(&OsFs, &tz, &clock) };
        finalize_jvm_data(&mut s, &opts, &fake);
        assert_eq!(s.heap_dumps.len(), usize::from(!skip), "skip_processes={skip}");
    }
}

/// Collectors nothing is asked of but JVM telemetry.
struct NoCollectors;

impl super::Collectors for NoCollectors {
    fn host(&self, _: &str) -> super::HostInfo {
        super::HostInfo::default()
    }
    fn detect(&self, _: &str) -> Result<spectra_macos::detect::Result, String> {
        Err("none".into())
    }
    fn toolchains(&self) -> spectra_host::toolchain::Toolchains {
        Default::default()
    }
    fn power(&self) -> spectra_host::sysinfo::power::PowerState {
        Default::default()
    }
    fn system_limits(&self) -> spectra_host::syslimits::SystemLimits {
        super::zero_system_limits()
    }
    fn sysctls(&self) -> std::collections::BTreeMap<String, String> {
        Default::default()
    }
    fn fd_limit(&self) -> spectra_host::sysinfo::fdlimit::FdLimit {
        Default::default()
    }
    fn network(&self) -> spectra_host::netstate::State {
        Default::default()
    }
    fn storage(&self) -> StorageState {
        Default::default()
    }
    fn services(&self) -> Result<spectra_macos::services::LaunchInventory, String> {
        Err("none".into())
    }
    fn updates(&self) -> spectra_macos::updates::LogResult {
        Default::default()
    }
    fn processes(&self, _: &[String]) -> Vec<ProcessInfo> {
        Vec::new()
    }
    fn jvms(&self) -> (Vec<JvmInfo>, bool) {
        (Vec::new(), true)
    }
    fn jvm_telemetry(&self, info: &JvmInfo) -> spectra_jvm::telemetry::Process {
        spectra_jvm::telemetry::Process { pid: info.pid, ..Default::default() }
    }
    fn thread_dump(&self, _: i64) -> Result<spectra_jvm::threadinspect::Snapshot, String> {
        Err("none".into())
    }
}

// ---- footprint_cache_test.go and footprint_policy_test.go ----

const T0: &str = "2026-11-21T12:00:00Z";

/// Go's `countingWalk`: each walk returns `n * 1000` library bytes; `gate`, while closed,
/// holds walks.
#[derive(Default)]
struct CountingWalk {
    calls: AtomicI64,
    gate: Mutex<bool>,
    open: Condvar,
}

impl CountingWalk {
    fn gated() -> Arc<CountingWalk> {
        Arc::new(CountingWalk { gate: Mutex::new(true), ..CountingWalk::default() })
    }

    fn release(&self) {
        *self.gate.lock().expect("lock") = false;
        self.open.notify_all();
    }

    fn collect(self: &Arc<Self>) -> Arc<super::footprint_cache::CollectFn> {
        let me = Arc::clone(self);
        Arc::new(move |_, _, now| {
            let n = me.calls.fetch_add(1, Ordering::SeqCst) + 1;
            let mut closed = me.gate.lock().expect("lock");
            while *closed {
                closed = me.open.wait(closed).expect("wait");
            }
            Footprint { library_bytes: n * 1000, caches_bytes: n, as_of: now, ..Footprint::default() }
        })
    }

    fn calls(&self) -> i64 {
        self.calls.load(Ordering::SeqCst)
    }
}

fn t0() -> Timestamp {
    T0.parse().expect("t0")
}

fn ttl(clock: &Arc<FakeClock>) -> Arc<TtlStore> {
    let t = TtlStore::new(Arc::new(ShardedStore::new(&temp_dir(), "storage", Arc::new(OsFs))), None);
    t.set_clock(Arc::clone(clock) as Arc<dyn Clock>);
    Arc::new(t)
}

fn fp_cache(store: Option<Arc<TtlStore>>, clock: &Arc<FakeClock>, walk: &Arc<CountingWalk>) -> Arc<FootprintCache> {
    Arc::new(FootprintCache::new(store, Arc::clone(clock) as Arc<dyn Clock>, Arc::new(MapEnv::default()), walk.collect()))
}

fn wait_idle(c: &FootprintCache) {
    for _ in 0..5000 {
        if c.in_flight() == 0 {
            return;
        }
        std::thread::yield_now();
        std::thread::park_timeout(Duration::from_millis(1));
    }
    panic!("background footprint refresh did not finish");
}

#[test]
fn footprint_one_shot_walks_on_miss_then_serves_fresh() {
    let clock = Arc::new(FakeClock::new(t0()));
    let walk = Arc::new(CountingWalk::default());
    let store = ttl(&clock);
    let c = fp_cache(Some(Arc::clone(&store)), &clock, &walk);
    let (fp, stale) = c.footprint(Kind::Darwin, "/home/a", FootprintPolicy::FreshOnly);
    assert!(!stale && fp.library_bytes == 1000 && fp.as_of.instant == t0());
    clock.advance(Duration::from_secs(9 * 60));
    assert_eq!(c.footprint(Kind::Darwin, "/home/a", FootprintPolicy::FreshOnly).0.library_bytes, 1000);
    let other = fp_cache(Some(Arc::clone(&store)), &clock, &walk);
    assert_eq!(other.footprint(Kind::Darwin, "/home/a", FootprintPolicy::FreshOnly).0.library_bytes, 1000, "persisted entry reused");
    clock.advance(Duration::from_secs(2 * 60));
    let (fp, stale) = other.footprint(Kind::Darwin, "/home/a", FootprintPolicy::FreshOnly);
    assert!(!stale && fp.library_bytes == 2000);
    assert_eq!(walk.calls(), 2);
}

#[test]
fn footprint_serves_stale_and_refreshes_once() {
    let clock = Arc::new(FakeClock::new(t0()));
    let walk = Arc::new(CountingWalk::default());
    let c = fp_cache(None, &clock, &walk);
    c.footprint(Kind::Darwin, "/h", FootprintPolicy::ServeStale);
    clock.advance(Duration::from_secs(3600));
    *walk.gate.lock().expect("lock") = true;
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                let (fp, stale) = c.footprint(Kind::Darwin, "/h", FootprintPolicy::ServeStale);
                assert!(stale && fp.library_bytes == 1000);
            });
        }
    });
    walk.release();
    wait_idle(&c);
    assert_eq!(walk.calls(), 2, "single-flight refresh");
    let (fp, stale) = c.footprint(Kind::Darwin, "/h", FootprintPolicy::ServeStale);
    assert!(!stale && fp.library_bytes == 2000);
    assert_eq!(fp.as_of.instant, clock.now());
}

#[test]
fn footprint_too_stale_walks_in_foreground() {
    let clock = Arc::new(FakeClock::new(t0()));
    let walk = Arc::new(CountingWalk::default());
    let c = fp_cache(None, &clock, &walk);
    c.footprint(Kind::Darwin, "/h", FootprintPolicy::ServeStale);
    clock.advance(Duration::from_secs(25 * 3600));
    let (fp, stale) = c.footprint(Kind::Darwin, "/h", FootprintPolicy::ServeStale);
    assert!(!stale && fp.library_bytes == 2000);
}

#[test]
fn footprint_concurrent_misses_share_one_walk() {
    let clock = Arc::new(FakeClock::new(t0()));
    let walk = CountingWalk::gated();
    let c = fp_cache(None, &clock, &walk);
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| c.footprint(Kind::Darwin, "/h", FootprintPolicy::FreshOnly));
        }
        while walk.calls() == 0 {
            std::thread::yield_now();
        }
        std::thread::park_timeout(Duration::from_millis(20));
        walk.release();
    });
    assert_eq!(walk.calls(), 1);
}

#[test]
fn footprint_start_reuses_fresh_result_from_racing_caller() {
    let clock = Arc::new(FakeClock::new(t0()));
    let walk = Arc::new(CountingWalk::default());
    let c = fp_cache(None, &clock, &walk);
    let key = footprint_cache_key(Kind::Darwin, "/Users/user", &MapEnv::default());
    c.seed(&key, Footprint { library_bytes: 42, as_of: GoTime::utc(clock.now()), ..Footprint::default() });
    assert_eq!(c.start_for_test(&key, Kind::Darwin, "/Users/user", false).library_bytes, 42);
    assert_eq!(walk.calls(), 0);
    c.start_for_test(&key, Kind::Darwin, "/Users/user", true);
    assert_eq!(walk.calls(), 1, "a forced start walks");
}

#[test]
fn footprint_refresh_stores_for_later_reads() {
    let clock = Arc::new(FakeClock::new(t0()));
    let walk = Arc::new(CountingWalk::default());
    let store = ttl(&clock);
    fp_cache(Some(Arc::clone(&store)), &clock, &walk).footprint(Kind::Darwin, "/h", FootprintPolicy::FreshOnly);
    clock.advance(Duration::from_secs(60));
    assert_eq!(fp_cache(Some(Arc::clone(&store)), &clock, &walk).refresh(Kind::Darwin, "/h").library_bytes, 2000);
    let later = fp_cache(Some(store), &clock, &walk);
    assert_eq!(later.footprint(Kind::Darwin, "/h", FootprintPolicy::FreshOnly).0.library_bytes, 2000);
    assert_eq!(walk.calls(), 2);
}

#[test]
fn footprint_accept_stale_no_refresh() {
    let clock = Arc::new(FakeClock::new(t0()));
    let walk = Arc::new(CountingWalk::default());
    let c = fp_cache(None, &clock, &walk);
    c.footprint(Kind::Darwin, "/h", FootprintPolicy::FreshOnly);
    clock.advance(Duration::from_secs(3 * 3600));
    let (fp, stale) = c.footprint(Kind::Darwin, "/h", FootprintPolicy::AcceptStale);
    assert!(stale && fp.library_bytes == 1000);
    wait_idle(&c);
    assert_eq!(walk.calls(), 1, "AcceptStale must not refresh");
    clock.advance(Duration::from_secs(22 * 3600));
    let (fp, stale) = c.footprint(Kind::Darwin, "/h", FootprintPolicy::AcceptStale);
    assert!(!stale && fp.library_bytes == 2000);
}

#[test]
fn footprint_fresh_only_ignores_stale_entry() {
    let clock = Arc::new(FakeClock::new(t0()));
    let walk = Arc::new(CountingWalk::default());
    let c = fp_cache(None, &clock, &walk);
    c.footprint(Kind::Darwin, "/h", FootprintPolicy::ServeStale);
    clock.advance(Duration::from_secs(3600));
    let (fp, stale) = c.footprint(Kind::Darwin, "/h", FootprintPolicy::FreshOnly);
    assert!(!stale && fp.as_of.instant == clock.now());
}

#[test]
fn footprint_key_includes_xdg_cache_home() {
    let env = |v: &str| MapEnv([("XDG_CACHE_HOME".to_string(), v.to_string())].into());
    assert_ne!(footprint_cache_key(Kind::Linux, "/home/u", &env("/a")), footprint_cache_key(Kind::Linux, "/home/u", &env("/b")));
}

#[test]
fn footprint_round_trips_through_go_json() {
    let fp = Footprint { library_bytes: 5, caches_bytes: 2, as_of: GoTime::utc(t0()), ..Footprint::default() };
    let blob = super::footprint_cache::encode_footprint(&fp);
    assert_eq!(String::from_utf8_lossy(&blob), r#"{"library_bytes":5,"caches_bytes":2,"as_of":"2026-11-21T12:00:00Z"}"#);
    assert_eq!(super::footprint_cache::decode_footprint(&blob), Some(fp));
}

#[test]
fn collect_storage_footprint_ttl_independent_of_df() {
    let clock = Arc::new(FakeClock::new(t0()));
    let store = ttl(&clock);
    let walk = Arc::new(CountingWalk::default());
    let fpc = fp_cache(Some(Arc::clone(&store)), &clock, &walk);
    let df_calls = AtomicI64::new(0);
    let live = |skip_footprint: bool| {
        assert!(skip_footprint, "the footprint comes from the cache");
        df_calls.fetch_add(1, Ordering::SeqCst);
        StorageState { volumes: vec![Default::default()], ..StorageState::default() }
    };
    let key = StorageKey { os: Kind::Darwin, home: "/h".into(), ..StorageKey::default() };
    let s = collect_storage_cached(&key, &live, Some(&store), Some(&fpc), FootprintPolicy::FreshOnly);
    assert!(s.user_library_bytes == 1000 && s.user_footprint_as_of.instant == t0() && s.volumes.len() == 1);
    clock.advance(Duration::from_secs(60));
    let s = collect_storage_cached(&key, &live, Some(&store), Some(&fpc), FootprintPolicy::FreshOnly);
    assert_eq!(df_calls.load(Ordering::SeqCst), 2, "30s TTL");
    assert!(walk.calls() == 1 && s.user_library_bytes == 1000);
    let json = String::from_utf8(spectra_base::gojson::to_vec(&s).expect("json")).expect("utf8");
    assert!(json.contains(r#""user_footprint_as_of":"2026-11-21T12:00:00Z""#), "{json}");
    assert!(!json.contains("user_footprint_stale"));
}

#[test]
fn collect_storage_no_caches_is_live() {
    let key = StorageKey::default();
    let s = collect_storage_cached(
        &key,
        &|skip| StorageState { user_footprint_stale: skip, ..StorageState::default() },
        None,
        None,
        FootprintPolicy::FreshOnly,
    );
    assert!(!s.user_footprint_stale, "a live collection walks the footprint");
}

// ---- detect_cache_test.go ----

fn make_bundle(dir: &Path, name: &str, exe: &str) -> String {
    let app = dir.join(format!("{name}.app"));
    write(
        &app.join("Contents/Info.plist"),
        format!("<plist><dict><key>CFBundleExecutable</key><string>{exe}</string></dict></plist>").as_bytes(),
    );
    write(&app.join("Contents/MacOS").join(exe), b"fakebinary");
    app.to_string_lossy().into_owned()
}

fn plutil(app: &str, exe: &str) -> FakeRunner {
    let r = FakeRunner::new();
    let plist = format!("{app}/Contents/Info.plist");
    r.on_stdout(match_exact("plutil", &["-extract", "CFBundleExecutable", "raw", "-o", "-", &plist]), format!("{exe}\n"));
    r
}

#[test]
fn detect_cache_key_covers_plist_and_executable() {
    let dir = temp_dir();
    let app = make_bundle(&dir, "TestApp", "TestApp");
    let runner = plutil(&app, "TestApp");
    let k1 = detect_cache_key(&OsFs, &runner, &app).expect("key");
    assert_eq!(k1.len(), 32);
    assert_eq!(detect_cache_key(&OsFs, &runner, "/nonexistent/path/Foo.app"), None);
    write(Path::new(&format!("{app}/Contents/Info.plist")), b"<!-- updated -->");
    let k2 = detect_cache_key(&OsFs, &runner, &app).expect("key");
    assert_ne!(k1, k2, "a changed plist changes the key");
    write(Path::new(&format!("{app}/Contents/MacOS/TestApp")), b"rebuilt");
    assert_ne!(k2, detect_cache_key(&OsFs, &runner, &app).expect("key"), "a changed executable changes the key");
}

#[test]
fn detect_cache_key_matches_go_layout() {
    let dir = temp_dir();
    let app = make_bundle(&dir, "K", "K");
    let plist = OsFs.read(Path::new(&format!("{app}/Contents/Info.plist"))).expect("plist");
    let want = crate::cache::key(&[b"detect-v2\0", &plist, b"fakebinary"]);
    assert_eq!(detect_cache_key(&OsFs, &plutil(&app, "K"), &app), Some(want));
}

fn live_result(app: &str) -> spectra_macos::detect::Result {
    spectra_macos::detect::Result { path: app.to_string(), bundle_id: "com.test.app".into(), ..Default::default() }
}

#[test]
fn detect_with_cache_without_store_calls_live_detect() {
    let calls = AtomicUsize::new(0);
    let r = detect_with_cache("/x.app", None, &|| {
        calls.fetch_add(1, Ordering::SeqCst);
        Ok(live_result("/x.app"))
    });
    assert_eq!(r.expect("detect").bundle_id, "com.test.app");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn detect_with_cache_stores_on_miss_and_still_detects_live() {
    let dir = temp_dir();
    let app = make_bundle(&dir, "TestApp", "TestApp");
    let runner = plutil(&app, "TestApp");
    let store = ShardedStore::new(&temp_dir(), "detect", Arc::new(OsFs));
    let cache = DetectCache { store: &store, writer: None, fs: &OsFs, runner: &runner };
    let calls = AtomicUsize::new(0);
    let detect = || {
        calls.fetch_add(1, Ordering::SeqCst);
        Ok(live_result(&app))
    };
    detect_with_cache(&app, Some(&cache), &detect).expect("first");
    let key = detect_cache_key(&OsFs, &runner, &app).expect("key");
    let blob = store.get(&key).expect("get").expect("stored");
    assert!(String::from_utf8_lossy(&blob).contains(r#""BundleID":"com.test.app""#));
    // This build cannot decode a stored result, so a second lookup walks live again.
    detect_with_cache(&app, Some(&cache), &detect).expect("second");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn detect_with_cache_uses_async_writer() {
    let dir = temp_dir();
    let app = make_bundle(&dir, "TestApp", "TestApp");
    let runner = plutil(&app, "TestApp");
    let store = Arc::new(ShardedStore::new(&temp_dir(), "detect", Arc::new(OsFs)));
    let writer = AsyncWriter::new(Arc::clone(&store), 4, 1);
    let cache = DetectCache { store: &store, writer: Some(&writer), fs: &OsFs, runner: &runner };
    detect_with_cache(&app, Some(&cache), &|| Ok(live_result(&app))).expect("detect");
    writer.close();
    assert_eq!(writer.counters().completed.load(Ordering::SeqCst), 1);
    assert!(store.has(&detect_cache_key(&OsFs, &runner, &app).expect("key")));
}

#[test]
fn detect_with_cache_never_persists_a_spctl_verdict() {
    let dir = temp_dir();
    let app = make_bundle(&dir, "TestApp", "TestApp");
    let runner = plutil(&app, "TestApp");
    let store = ShardedStore::new(&temp_dir(), "detect", Arc::new(OsFs));
    let cache = DetectCache { store: &store, writer: None, fs: &OsFs, runner: &runner };
    let mut r = live_result(&app);
    r.gatekeeper_status = "rejected".into();
    let got = detect_with_cache(&app, Some(&cache), &|| Ok(r.clone())).expect("detect");
    assert_eq!(got.gatekeeper_status, "rejected", "the caller still sees the verdict");
    let stored = store.get(&detect_cache_key(&OsFs, &runner, &app).expect("key")).expect("get").expect("stored");
    let want = spectra_base::gojson::to_vec(&spectra_macos::detect::without_gatekeeper_assessment(r)).expect("json");
    assert_eq!(stored, want);
}
