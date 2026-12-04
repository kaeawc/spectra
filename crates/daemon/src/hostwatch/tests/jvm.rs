//! The JVM history sampler (Go's `jvmsampler_test.go`).

#![allow(clippy::disallowed_methods)] // real threads and waits

use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use spectra_base::clock::FakeClock;
use spectra_base::gojson::GoTime;
use spectra_base::hostos::Kind;
use spectra_base::logger::{Capture, Level};
use spectra_base::proc::{CancelToken, FakeRunner, Output, match_exact};
use spectra_jvm::jvm::GcStats;
use spectra_store::snapshot::Snapshot;
use spectra_store::store::Db;

use super::at;
use super::common::{ConstCollector, FnFs, TestStore, script_host, test_db, wait_for};
use crate::hostwatch::{Config, JvmHistoryStore, JvmSource, Service, ServiceOptions, SourceError, StoreError, StoreResult, new_jvm_source};
use crate::stop::Stop;

const NMT_ARGS: &str = "-Xmx2g -XX:NativeMemoryTracking=summary";

fn t0() -> GoTime {
    at(0)
}

struct Fixture {
    svc: Arc<Service>,
    db: Arc<Db>,
    log: Arc<Capture>,
    clk: Arc<FakeClock>,
    calls: Arc<AtomicI32>,
    state: Arc<Mutex<State>>,
    hist: Arc<Mutex<Vec<spectra_store::snapshot::JvmHistory>>>,
    _dir: crate::testutil::ShortDir,
}

struct State {
    internal_kib: i64,
    err: Option<SourceError>,
    jvms: usize,
}

/// Records what the store hands back after each pass.
struct PersistRecorder {
    db: Arc<Db>,
    hist: Arc<Mutex<Vec<spectra_store::snapshot::JvmHistory>>>,
}

impl JvmHistoryStore for PersistRecorder {
    fn attach_jvm_history(&self, snap: &mut Snapshot) -> StoreResult<()> {
        let r = self.db.attach_jvm_history(snap).map_err(StoreError::from);
        self.hist.lock().expect("lock").push(snap.jvm_history.clone());
        r
    }
}

fn fixture(mutate: impl FnOnce(&mut Config)) -> Fixture {
    let (db, dir) = test_db();
    let log = Arc::new(Capture::new(Level::Debug));
    let clk = Arc::new(FakeClock::new(t0().instant));
    let calls = Arc::new(AtomicI32::new(0));
    let state = Arc::new(Mutex::new(State { internal_kib: 100 * 1024, err: None, jvms: 1 }));
    let hist = Arc::new(Mutex::new(Vec::new()));
    let mut cfg = Config::default();
    cfg.jvm_history.enabled = true;
    mutate(&mut cfg);
    let (c2, s2, clk2) = (Arc::clone(&calls), Arc::clone(&state), Arc::clone(&clk));
    let source: JvmSource = Arc::new(move |_cancel: &CancelToken| {
        use spectra_base::clock::Clock;
        let n = c2.fetch_add(1, Ordering::SeqCst) + 1;
        let st = s2.lock().expect("lock");
        if let Some(e) = &st.err {
            return Err(e.clone());
        }
        let mut snap = Snapshot { taken_at: GoTime::utc(clk2.now()), ..Snapshot::default() };
        for i in 0..st.jvms {
            let pid = 77 + i64::try_from(i).expect("small");
            snap.jvms.push(spectra_jvm::jvm::Info {
                pid,
                main_class: "leaky.App".into(),
                vm_args: NMT_ARGS.into(),
                gc: Some(GcStats { oc: 1000.0, ou: 400.0 + f64::from(n) * 50.0, ..GcStats::default() }),
                nmt_committed_kib: [("Internal".to_string(), st.internal_kib)].into_iter().collect(),
                ..spectra_jvm::jvm::Info::default()
            });
            snap.processes.push(spectra_host::process::Info { pid, start_time: at(-24 * 3600), ..spectra_host::process::Info::default() });
        }
        Ok(snap)
    });
    let svc = Service::new(ServiceOptions {
        store: Some(TestStore::new(Arc::clone(&db))),
        config: Some(cfg),
        logger: Some(log.clone()),
        clock: Some(clk.clone()),
        collector: Some(Arc::new(ConstCollector)),
        jvm_history: Some(Arc::new(PersistRecorder { db: Arc::clone(&db), hist: Arc::clone(&hist) })),
        jvm_source: Some(source),
        ..ServiceOptions::default()
    });
    Fixture { svc, db, log, clk, calls, state, hist, _dir: dir }
}

impl Fixture {
    fn tick(&self) {
        self.svc.tick_jvm(&Stop::new()).expect("tick_jvm");
    }

    fn count(&self, level: Level) -> usize {
        self.log.filter_level(level).len()
    }

    fn samples(&self, pid: i64) -> usize {
        self.db.get_recent_jvm_samples(pid, at(-24 * 3600), 0).expect("samples").len()
    }
}

// Go: TestJVMSamplerDisabledByDefault.
#[test]
fn the_sampler_is_off_with_the_default_config() {
    let (db, _dir) = test_db();
    let called = Arc::new(AtomicBool::new(false));
    let c = Arc::clone(&called);
    let svc = Service::new(ServiceOptions {
        store: Some(TestStore::new(db)),
        collector: Some(Arc::new(ConstCollector)),
        jvm_source: Some(Arc::new(move |_| {
            c.store(true, Ordering::SeqCst);
            Ok(Snapshot::default())
        })),
        ..ServiceOptions::default()
    });
    assert!(!svc.jvm_enabled_for_test(), "sampler must be off with the default config");
    assert!(svc.tick_jvm(&Stop::new()).is_ok() && !called.load(Ordering::SeqCst));
    let stop = Stop::new();
    let f = svc.start_jvm_sampler_for_test(&stop);
    assert!(f.is_none(), "nothing to stop");
}

// Go: TestJVMSamplerWritesSamplePerTick.
#[test]
fn each_pass_writes_one_sample_per_jvm() {
    let f = fixture(|_| {});
    f.state.lock().expect("lock").jvms = 2;
    for _ in 0..3 {
        f.tick();
        f.clk.advance(Duration::from_secs(300));
    }
    for pid in [77, 78] {
        assert_eq!(f.samples(pid), 3, "pid {pid} samples");
    }
    assert_eq!(f.calls.load(Ordering::SeqCst), 3);
}

// Go: TestJVMSamplerSkipsWhenNoJVMs.
#[test]
fn a_pass_with_no_jvms_is_a_quiet_no_op() {
    let f = fixture(|_| {});
    f.state.lock().expect("lock").jvms = 0;
    f.tick();
    assert!(f.calls.load(Ordering::SeqCst) == 1 && f.hist.lock().expect("lock").is_empty() && f.count(Level::Warn) == 0);
}

// Go: TestJVMSamplerBudgetAbandonsStuckSource.
#[test]
fn the_time_budget_abandons_a_stuck_source() {
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let rx = Mutex::new(rx);
    let (db, _dir) = test_db();
    let mut cfg = Config::default();
    cfg.jvm_history.enabled = true;
    cfg.jvm_history.timeout = spectra_base::gojson::GoDuration(50_000_000);
    let svc = Service::new(ServiceOptions {
        store: Some(TestStore::new(Arc::clone(&db))),
        config: Some(cfg),
        collector: Some(Arc::new(ConstCollector)),
        jvm_history: Some(Arc::new(PersistRecorder { db, hist: Arc::default() })),
        jvm_source: Some(Arc::new(move |_| {
            let _ = rx.lock().expect("lock").recv();
            Ok(Snapshot::default())
        })),
        ..ServiceOptions::default()
    });
    let started = std::time::Instant::now();
    let err = svc.tick_jvm(&Stop::new()).expect_err("a stuck source fails the pass");
    assert!(started.elapsed() < Duration::from_secs(5), "pass ignored its time budget");
    assert!(err.contains("exceeded") && err.contains("deadline exceeded"), "budget error should name the budget: {err}");
    drop(tx);
}

// Go: TestJVMSamplerParentCancelIsNotAFailure.
#[test]
fn a_cancelled_parent_is_not_a_failure() {
    let f = fixture(|_| {});
    f.state.lock().expect("lock").err = Some(SourceError::Other("boom".into()));
    let stop = Stop::new();
    stop.stop();
    for _ in 0..6 {
        assert_eq!(f.svc.tick_jvm(&stop), Err("context canceled".to_string()));
    }
    assert!(f.svc.jvm_failures_for_test() == 0 && f.count(Level::Warn) == 0, "shutdown counted as failure");
}

// Go: TestJVMSamplerFailureLoggingIsRateLimited.
#[test]
fn failures_log_at_the_third_sixth_and_ninth_and_stretch_the_cadence() {
    let f = fixture(|_| {});
    f.state.lock().expect("lock").err = Some(SourceError::Other("collect failed".into()));
    let base = Duration::from_secs(300);
    for i in 1..=9 {
        assert!(f.svc.tick_jvm(&Stop::new()).is_err(), "pass {i}");
        let want = if i >= 3 { base * 4 } else { base };
        assert_eq!(f.svc.jvm_next_interval_for_test(), want, "pass {i} next interval");
    }
    assert_eq!(f.count(Level::Warn), 3, "warn only on the 3rd, 6th and 9th consecutive failure");
    assert!(f.count(Level::Debug) >= 6, "intermediate failures should log at debug, got {}", f.count(Level::Debug));
    f.state.lock().expect("lock").err = None;
    f.tick();
    assert!(f.log.has_message("recovered") && f.svc.jvm_next_interval_for_test() == base, "recovery must log and restore the cadence");
}

// Go: TestJVMSamplerPersistFailureCounts.
#[test]
fn a_persist_failure_counts_as_a_failure() {
    struct Failing;
    impl JvmHistoryStore for Failing {
        fn attach_jvm_history(&self, _: &mut Snapshot) -> StoreResult<()> {
            Err(StoreError::new("disk full"))
        }
    }
    let f = fixture(|_| {});
    f.svc.set_jvm_history_for_test(Arc::new(Failing));
    let err = f.svc.tick_jvm(&Stop::new()).expect_err("persist failure");
    assert!(err.contains("disk full"), "{err}");
    assert_eq!(f.svc.jvm_failures_for_test(), 1);
}

// Go: TestJVMSamplerLoopStopsOnCancel.
#[test]
fn the_loop_samples_repeatedly_and_stops_on_cancel() {
    let f = fixture(|c| {
        c.jvm_history.interval = spectra_base::gojson::GoDuration(5_000_000);
        c.jvm_history.timeout = spectra_base::gojson::GoDuration(5_000_000);
    });
    // The first pass waits `min(10s, interval)`; the interval is tiny here, so passes follow fast.
    let parent = Stop::new();
    let stop = f.svc.start_jvm_sampler_for_test(&parent).expect("sampler");
    assert!(wait_for(Duration::from_secs(5), || f.calls.load(Ordering::SeqCst) >= 3), "loop never sampled repeatedly");
    stop();
    let n = f.calls.load(Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(60));
    assert_eq!(f.calls.load(Ordering::SeqCst), n, "sampler kept running after stop");
    assert!(!f.log.has_message("still running after shutdown"), "sampler did not exit promptly");
}

// Go: TestJVMSamplerRunStartsAndStopsWithService.
#[test]
fn run_starts_and_stops_the_sampler_with_the_service() {
    let f = fixture(|c| {
        c.jvm_history.interval = spectra_base::gojson::GoDuration(5_000_000);
        c.jvm_history.timeout = spectra_base::gojson::GoDuration(5_000_000);
    });
    let stop = Stop::new();
    let (tx, rx) = std::sync::mpsc::channel();
    let (svc, s) = (Arc::clone(&f.svc), stop.clone());
    std::thread::spawn(move || {
        let _ = tx.send(svc.run(&s));
    });
    assert!(wait_for(Duration::from_secs(5), || f.calls.load(Ordering::SeqCst) >= 2), "Run never started the sampler");
    stop.stop();
    rx.recv_timeout(Duration::from_secs(10)).expect("Run did not return after cancel").expect("run");
}

// Go: TestJVMSamplerSurvivesPrune.
#[test]
fn fresh_samples_survive_the_prune() {
    let f = fixture(|_| {});
    let now = jiff::Timestamp::now(); // the store prunes against the real clock
    f.clk.set(now.checked_sub(jiff::SignedDuration::from_secs(10 * 24 * 3600)).expect("in range"));
    f.tick(); // older than the 7-day retention
    f.clk.set(now);
    f.tick();
    f.db.prune_jvm_samples(7).expect("prune");
    let got = f.db.get_recent_jvm_samples(77, at(-24 * 3600), 0).expect("samples");
    assert!(
        got.len() == 1 && got[0].at.instant >= now.checked_sub(jiff::SignedDuration::from_secs(60)).expect("in range"),
        "after prune: {got:?}"
    );
}

fn jvm_runner(nmt_calls: Arc<Mutex<Vec<String>>>, jps_fails: bool) -> Arc<FakeRunner> {
    let r = Arc::new(FakeRunner::new());
    if jps_fails {
        r.on_error(match_exact("jps", &[]), "not found");
    }
    let out = |s: &str| Output { stdout: s.as_bytes().to_vec(), ..Output::default() };
    r.on(match_exact("jps", &["-l"]), out("41 plain.App\n42 nmt.App\n"));
    r.on(match_exact("jps", &[]), out("41 plain.App\n42 nmt.App\n"));
    r.on(match_exact("jcmd", &["41", "VM.command_line"]), out("VM Arguments:\njvm_args: -Xmx1g\n"));
    r.on(match_exact("jcmd", &["42", "VM.command_line"]), out(&format!("VM Arguments:\njvm_args: {NMT_ARGS}\n")));
    let _ = nmt_calls;
    r
}

// Go: TestNewJVMSourceSamplesNMTOnlyForOptedInJVMs and TestNewJVMSourceReportsMissingJPS.
#[test]
fn the_real_source_samples_nmt_only_for_opted_in_jvms_and_reports_a_missing_jps() {
    use spectra_base::proc::{Cmd, RunError, Runner};
    struct Jvm {
        nmt: Mutex<Vec<String>>,
        jps_fails: bool,
    }
    impl Runner for Jvm {
        fn run(&self, cmd: &Cmd) -> Result<Output, RunError> {
            let out = |s: &str| Ok(Output { stdout: s.as_bytes().to_vec(), ..Output::default() });
            match (cmd.name.as_str(), cmd.args.as_slice()) {
                ("jps", _) if self.jps_fails => Err(RunError::Unmatched { cmd: "not found".into() }),
                ("jps", _) => out("41 plain.App\n42 nmt.App\n"),
                ("jcmd", [pid, c]) if c == "VM.command_line" && pid == "42" => out(&format!("VM Arguments:\njvm_args: {NMT_ARGS}\n")),
                ("jcmd", [_, c]) if c == "VM.command_line" => out("VM Arguments:\njvm_args: -Xmx1g\n"),
                ("jcmd", [pid, c, _]) if c == "VM.native_memory" => {
                    self.nmt.lock().expect("lock").push(pid.clone());
                    out("Total: reserved=1KB, committed=1KB\n-                     Internal (reserved=1KB, committed=2048KB)\n")
                }
                _ => Ok(Output { exit_code: 1, ..Output::default() }),
            }
        }
    }
    let _ = jvm_runner;
    let runner = Arc::new(Jvm { nmt: Mutex::new(Vec::new()), jps_fails: false });
    let host = script_host(Kind::Linux, runner.clone(), Arc::new(FnFs(Box::new(|_| Err(std::io::ErrorKind::NotFound.into())))));
    let clk = Arc::new(FakeClock::new(t0().instant));
    let src = new_jvm_source(host, clk);
    let snap = src(&CancelToken::new()).expect("a snapshot");
    assert_eq!(snap.jvms.len(), 2, "{:?}", snap.jvms);
    assert_eq!(snap.taken_at, t0());
    assert_eq!(*runner.nmt.lock().expect("lock"), ["42"], "NMT probed only for the NMT-enabled pid");
    let nmt_jvm = snap.jvms.iter().find(|j| j.pid == 42).expect("pid 42");
    assert_eq!(nmt_jvm.nmt_committed_kib.get("Internal"), Some(&2048));
    let missing = Arc::new(Jvm { nmt: Mutex::new(Vec::new()), jps_fails: true });
    let host = script_host(Kind::Linux, missing, Arc::new(FnFs(Box::new(|_| Err(std::io::ErrorKind::NotFound.into())))));
    assert_eq!(new_jvm_source(host, Arc::new(FakeClock::new(t0().instant)))(&CancelToken::new()).err(), Some(SourceError::JpsUnavailable));
}

/// A Linux host with no jps whose one JVM (pid 42, uid 1000 as is this process) may have its
/// `jcmd` only in its own `bin` dir.
struct ProcFs {
    jcmd_beside_java: bool,
}

impl spectra_base::fs::Fs for ProcFs {
    fn read(&self, p: &std::path::Path) -> std::io::Result<Vec<u8>> {
        match p.to_str().unwrap_or_default() {
            "/proc/self/status" | "/proc/42/status" => Ok(b"Uid:\t1000\t1000\t1000\t1000\n".to_vec()),
            "/proc/42/cmdline" => Ok(b"java\0nmt.App\0".to_vec()),
            _ => Err(std::io::ErrorKind::NotFound.into()),
        }
    }
    fn read_dir(&self, p: &std::path::Path) -> std::io::Result<Vec<spectra_base::fs::DirEntry>> {
        if p.to_str() != Some("/proc") {
            return Err(std::io::ErrorKind::NotFound.into());
        }
        Ok(vec![spectra_base::fs::DirEntry { name: "42".into(), file_type: spectra_base::fs::FileType::Dir }])
    }
    fn metadata(&self, p: &std::path::Path) -> std::io::Result<spectra_base::fs::FileInfo> {
        if self.jcmd_beside_java && p.to_str() == Some("/opt/jre/bin/jcmd") {
            return Ok(spectra_base::fs::FileInfo {
                file_type: spectra_base::fs::FileType::File,
                len: 0,
                mode: 0o755,
                modified: None,
                dev: 0,
                ino: 0,
                ctime: None,
                nlink: 1,
                uid: 1000,
                blocks: 0,
            });
        }
        Err(std::io::ErrorKind::NotFound.into())
    }
    fn symlink_metadata(&self, p: &std::path::Path) -> std::io::Result<spectra_base::fs::FileInfo> {
        self.metadata(p)
    }
    fn read_link(&self, p: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
        match p.to_str() {
            Some("/proc/42/exe") => Ok("/opt/jre/bin/java".into()),
            _ => Err(std::io::ErrorKind::NotFound.into()),
        }
    }
}

/// jps is missing; `jcmd` answers by bare name or by absolute path, and every name it was run
/// as is recorded.
struct RecordingJcmd(Mutex<Vec<String>>);

impl spectra_base::proc::Runner for RecordingJcmd {
    fn run(&self, cmd: &spectra_base::proc::Cmd) -> Result<Output, spectra_base::proc::RunError> {
        let out = |s: &str| Ok(Output { stdout: s.as_bytes().to_vec(), ..Output::default() });
        if cmd.name == "jps" {
            return Err(spectra_base::proc::RunError::Unmatched { cmd: "not found".into() });
        }
        if cmd.name.ends_with("jcmd") {
            match cmd.args.as_slice() {
                [_, c] if c == "VM.command_line" => return out(&format!("VM Arguments:\njvm_args: {NMT_ARGS}\n")),
                [_, c, _] if c == "VM.native_memory" => {
                    self.0.lock().expect("lock").push(cmd.name.clone());
                    return out("Total: reserved=1KB, committed=1KB\n-                     Internal (reserved=1KB, committed=2048KB)\n");
                }
                _ => {}
            }
        }
        Ok(Output { exit_code: 1, ..Output::default() })
    }
}

// Issue #1037: a JRE-only host has no jcmd on $PATH, so NMT must use the one beside the JVM.
#[test]
fn the_nmt_sample_runs_the_jcmd_found_beside_a_proc_discovered_jvm() {
    let sample = |jcmd_beside_java: bool| {
        let runner = Arc::new(RecordingJcmd(Mutex::new(Vec::new())));
        let host = script_host(Kind::Linux, runner.clone(), Arc::new(ProcFs { jcmd_beside_java }));
        let snap = new_jvm_source(host, Arc::new(FakeClock::new(t0().instant)))(&CancelToken::new()).expect("a snapshot");
        let committed = snap.jvms.iter().find(|j| j.pid == 42).and_then(|j| j.nmt_committed_kib.get("Internal").copied());
        let names = runner.0.lock().expect("lock").clone();
        (names, committed)
    };
    let (names, committed) = sample(true);
    assert_eq!(names, ["/opt/jre/bin/jcmd"]);
    assert_eq!(committed, Some(2048));
    // No jcmd beside the exe: the bare name stays, as before.
    let (names, committed) = sample(false);
    assert_eq!(names, ["jcmd"]);
    assert_eq!(committed, Some(2048));
}

#[test]
fn nmt_is_enabled_by_the_last_flag_occurrence() {
    use crate::hostwatch::nmt_enabled_in_args as on;
    assert!(on("-Xmx1g -XX:NativeMemoryTracking=summary") && on("-XX:NativeMemoryTracking=detail"));
    assert!(!on("-Xmx1g") && !on("-XX:NativeMemoryTracking=off") && !on("-XX:NativeMemoryTracking=summary -XX:NativeMemoryTracking=off"));
    assert!(on("-XX:NativeMemoryTracking=off -XX:NativeMemoryTracking=summary"));
}

// Go: TestJVMSamplerNoJDKWarnsOnce.
#[test]
fn a_host_without_a_jdk_warns_once_and_recovery_logs_at_info() {
    let f = fixture(|_| {});
    f.state.lock().expect("lock").err = Some(SourceError::JpsUnavailable);
    let base = Duration::from_secs(300);
    for _ in 0..12 {
        let err = f.svc.tick_jvm(&Stop::new()).expect_err("jps unavailable");
        assert!(err.contains("jps unavailable"), "{err}");
    }
    assert_eq!(f.count(Level::Warn), 1, "exactly 1 warning for a host without jps");
    assert_eq!(f.svc.jvm_next_interval_for_test(), base * 4, "backoff must still apply");
    f.state.lock().expect("lock").err = None;
    f.tick();
    assert!(f.count(Level::Info) == 1 && f.log.has_message("recovered"), "recovery must log at info");
    // A later outage is announced again.
    f.state.lock().expect("lock").err = Some(SourceError::JpsUnavailable);
    let _ = f.svc.tick_jvm(&Stop::new());
    assert_eq!(f.count(Level::Warn), 2, "a fresh warning after recovery");
}

// Go: TestJVMSamplerRunWaitsForPersistBeforeReturning.
#[test]
fn run_waits_for_a_persist_in_flight_before_returning() {
    struct Slow {
        started: Mutex<Option<std::sync::mpsc::Sender<()>>>,
        done: Arc<AtomicBool>,
    }
    impl JvmHistoryStore for Slow {
        // Ignores the stop request, like a store stuck on SQLite busy.
        fn attach_jvm_history(&self, _: &mut Snapshot) -> StoreResult<()> {
            if let Some(tx) = self.started.lock().expect("lock").take() {
                let _ = tx.send(());
            }
            std::thread::sleep(Duration::from_millis(2500)); // longer than the old 2s shutdown cap
            self.done.store(true, Ordering::SeqCst);
            Ok(())
        }
    }
    let f = fixture(|c| {
        c.jvm_history.interval = spectra_base::gojson::GoDuration(5_000_000);
        c.jvm_history.timeout = spectra_base::gojson::GoDuration(5_000_000);
    });
    let (tx, started) = std::sync::mpsc::channel();
    let done = Arc::new(AtomicBool::new(false));
    f.svc.set_jvm_history_for_test(Arc::new(Slow { started: Mutex::new(Some(tx)), done: Arc::clone(&done) }));
    let stop = Stop::new();
    let (rtx, rrx) = std::sync::mpsc::channel();
    let (svc, s) = (Arc::clone(&f.svc), stop.clone());
    std::thread::spawn(move || {
        let _ = rtx.send(svc.run(&s));
    });
    started.recv_timeout(Duration::from_secs(5)).expect("persist never started");
    stop.stop();
    rrx.recv_timeout(Duration::from_secs(10)).expect("Run did not return").expect("run");
    assert!(done.load(Ordering::SeqCst), "Run returned while a store write was still in flight");
}

// Go: TestJVMSamplerBuildsHistoryForTrendRules.
#[test]
fn stored_history_makes_the_native_memory_growth_rule_fire() {
    use spectra_base::clock::Clock;
    let f = fixture(|_| {});
    for i in 0..5 {
        f.state.lock().expect("lock").internal_kib = (100 + 20 * i) * 1024;
        f.tick();
        f.clk.advance(Duration::from_secs(300));
    }
    let latest = f.hist.lock().expect("lock").last().cloned().expect("a recorded history");
    assert!(spectra_rules::rules::has_trend_for(&latest, 77), "history too short for a trend: {} samples", latest.len());
    let snap = Snapshot {
        taken_at: GoTime::utc(f.clk.now()),
        jvms: vec![spectra_jvm::jvm::Info {
            pid: 77,
            main_class: "leaky.App".into(),
            vm_args: NMT_ARGS.into(),
            ..spectra_jvm::jvm::Info::default()
        }],
        jvm_history: latest,
        ..Snapshot::default()
    };
    // An empty in-memory filesystem and the fixture's clock: only the snapshot decides the result.
    let seams = spectra_rules::rules::Seams {
        fs: Arc::new(FnFs(Box::new(|_: &str| Err(std::io::ErrorKind::NotFound.into())))),
        home: String::new(),
        clock: f.clk.clone(),
    };
    let findings = spectra_rules::rules::evaluate(&snap, &spectra_rules::rules::builtins(&seams));
    assert!(
        findings.iter().any(|x| x.rule_id == "jvm-native-memory-growth" && x.subject.contains("Internal")),
        "no native-memory-growth finding on Internal: {findings:?}"
    );
}
