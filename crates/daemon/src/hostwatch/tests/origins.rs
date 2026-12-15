//! Spawn origins, boot time and the platform readings (Go's `origins_test.go`, `btime_test.go`,
//! `procargs_test.go` and the pure parts of `sample_*.go`).

#![allow(clippy::disallowed_methods)] // real threads

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use spectra_base::clock::FakeClock;
use spectra_base::gojson::GoTime;
use spectra_base::hostos::Kind;
use spectra_base::logger::{Capture, Level};
use spectra_base::proc::CancelToken;
use spectra_host::spawnorigin::{self, Query};

use super::common::{ConstCollector, FakeSpawnBackend, TestStore, test_db};
use crate::hostwatch::{DarwinBackend, FixedSys, LinuxBackend, Service, ServiceOptions, SpawnBackend, SpawnProcess, join_proc_args2};

fn t0() -> Timestamp {
    "2026-11-20T09:00:00Z".parse().expect("timestamp")
}

fn plus(t: Timestamp, ms: i64) -> GoTime {
    GoTime::utc(t.checked_add(SignedDuration::from_millis(ms)).expect("in range"))
}

// Go: TestOriginRecordedWhenParentExitsWhileDaemonRuns.
#[test]
fn an_origin_is_recorded_when_the_parent_exits_while_the_daemon_runs() {
    let (db, _dir) = test_db();
    let clk = Arc::new(FakeClock::new(t0()));
    let b = Arc::new(FakeSpawnBackend { uid_limit: 1000, total_limit: 10000, reads_cwds: true, ..FakeSpawnBackend::default() });
    b.set_argv(100, "claude");
    b.set_argv(200, "/bin/zsh -c ./gradlew run");
    b.cwds.lock().expect("lock").extend([(100, "/w/lane-7".to_string()), (200, "/w/lane-7/app".to_string())]);
    let svc = Service::new(ServiceOptions {
        store: Some(TestStore::new(db)),
        spawn_backend: Some(b.clone()),
        uid: Some(501),
        clock: Some(clk.clone()),
        collector: Some(Arc::new(ConstCollector)),
        ..ServiceOptions::default()
    });
    let agent = SpawnProcess { pid: 100, ppid: 1, uid: 501, comm: "claude".into(), start: plus(t0(), -3_600_000) };
    let shell = SpawnProcess { pid: 200, ppid: 100, uid: 501, comm: "zsh".into(), start: plus(t0(), -60_000) };
    let mut server = SpawnProcess { pid: 300, ppid: 200, uid: 501, comm: "java".into(), start: plus(t0(), 2_400) };
    let tick = |rows: Vec<SpawnProcess>| {
        b.set(rows);
        svc.tick_spawn(&CancelToken::new()).expect("probe");
        clk.advance(Duration::from_secs(5));
    };
    tick(vec![agent.clone(), shell.clone()]);
    tick(vec![agent.clone(), shell, server.clone()]);
    server.ppid = 1;
    tick(vec![agent, server]); // the shell exited; the server is an orphan now

    let queries = [
        Query { pid: 300, start_time: plus(t0(), 2_000) },     // ps lstart resolution
        Query { pid: 300, start_time: plus(t0(), 3_600_000) }, // a later owner of pid 300
    ];
    let mut resp = svc.origins(&queries);
    resp.resolve();
    let a = &resp.answers[0];
    assert!(a.found && a.record.as_ref().is_some_and(|r| r.ppid == 200) && a.chain.len() == 2, "answer = {a:?}");
    let parent = &a.chain[0];
    assert!(
        parent.argv == "/bin/zsh -c ./gradlew run" && parent.cwd == "/w/lane-7/app" && parent.exited_at == plus(t0(), 10_000),
        "parent = {parent:?}"
    );
    let g = &a.chain[1];
    assert!(g.comm == "claude" && g.cwd == "/w/lane-7" && g.exited_at.is_zero(), "grandparent = {g:?}");
    assert!(!resp.answers[1].found, "pid reuse matched: {:?}", resp.answers[1]);
    assert_eq!(resp.recording_since, GoTime::utc(t0()));
    svc.stop_spawn_persister();
}

// Go: TestOriginsRPCRejectsTooMany.
#[test]
fn the_origins_method_refuses_an_oversized_request() {
    use crate::server::Server;
    let (db, dir) = test_db();
    let svc = Service::new(ServiceOptions {
        store: Some(TestStore::new(db)),
        spawn_backend: Some(Arc::new(FakeSpawnBackend::default())),
        uid: Some(501),
        collector: Some(Arc::new(ConstCollector)),
        ..ServiceOptions::default()
    });
    let server = Server::new(super::common::RunningServer::options(&dir));
    crate::hostwatch::register_methods(&server, &svc);
    let mut running = super::common::RunningServer::start(dir, &server);
    let client = running.client();
    let big = serde_json::json!({"processes": vec![serde_json::json!({"pid": 1, "start_time": "2026-01-01T00:00:00Z"}); spawnorigin::MAX_QUERIES + 1]});
    let err = client
        .call::<_, serde_json::Value>("process.origins", Some(&big), Duration::from_secs(10))
        .expect_err("oversized request accepted");
    assert!(err.to_string().contains("at most 4096 processes per call"), "{err}");
    let ok = client
        .call::<_, serde_json::Value>("process.origins", Some(&serde_json::json!({"processes": []})), Duration::from_secs(10))
        .expect("empty request");
    assert!(ok["answers"].is_null() || ok["answers"].as_array().is_some(), "{ok}");
    running.stop().expect("clean stop");
}

// Go: TestOriginStoreBoundedInService.
#[test]
fn the_origin_store_is_bounded_in_the_service() {
    let (db, _dir) = test_db();
    let clk = Arc::new(FakeClock::new(t0()));
    let b = FakeSpawnBackend::new(1000, 10000);
    let svc = Service::new(ServiceOptions {
        store: Some(TestStore::new(db)),
        spawn_backend: Some(b.clone()),
        uid: Some(501),
        clock: Some(clk.clone()),
        origin_max_records: 8,
        collector: Some(Arc::new(ConstCollector)),
        ..ServiceOptions::default()
    });
    use spectra_base::clock::Clock;
    for i in 0..10 {
        let rows: Vec<SpawnProcess> = (0..5)
            .map(|j| SpawnProcess { pid: 1000 + i * 5 + j, ppid: 1, uid: 501, comm: "x".into(), start: GoTime::utc(clk.now()) })
            .collect();
        b.set(rows);
        svc.tick_spawn(&CancelToken::new()).expect("probe");
        clk.advance(Duration::from_secs(5));
    }
    assert!(svc.origin_len_for_test() <= 8, "origin store holds {} records, bound 8", svc.origin_len_for_test());
    svc.stop_spawn_persister();
}

// Go: TestLinuxStart.
#[test]
fn a_linux_start_time_is_boot_time_plus_ticks() {
    let btime = Timestamp::from_second(1_700_000_000).expect("timestamp");
    // "S ppid pgrp session tty tpgid flags minflt cminflt majflt cmajflt utime stime cutime cstime priority nice threads itrealvalue starttime"
    let fields: Vec<&str> = "S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 12345".split_whitespace().collect();
    let got = super::super::spawn::linux_start(&fields, Some(btime));
    assert_eq!(got, plus(btime, 123_450));
    assert!(
        super::super::spawn::linux_start(&fields[..10], Some(btime)).is_zero() && super::super::spawn::linux_start(&fields, None).is_zero()
    );
}

// Go: TestBootTimeRetriesUntilReadable.
#[test]
fn the_boot_time_is_read_until_it_succeeds_then_kept() {
    let calls = Arc::new(Mutex::new(0));
    let log = Arc::new(Capture::new(Level::Debug));
    let c = Arc::clone(&calls);
    let bt = super::super::spawn::BootTimer::new(
        Box::new(move || {
            let mut n = c.lock().expect("lock");
            *n += 1;
            if *n < 3 { Err("transient".to_string()) } else { Ok("cpu 1\nbtime 1700000000\n".to_string()) }
        }),
        log.clone(),
    );
    for _ in 0..2 {
        assert!(bt.get().is_none(), "expected none while reads fail");
    }
    assert_eq!(log.filter_level(Level::Warn).len(), 1, "warned once");
    assert_eq!(bt.get(), Some(Timestamp::from_second(1_700_000_000).expect("timestamp")));
    bt.get();
    assert_eq!(*calls.lock().expect("lock"), 3, "reads after success");
}

fn proc_args2(argc: i32, exe: &str, pad: usize, args: &[&str], env: &[&str]) -> Vec<u8> {
    let mut b = argc.to_ne_bytes().to_vec();
    b.extend(exe.as_bytes());
    b.extend(vec![0; 1 + pad]);
    for a in args.iter().chain(env) {
        b.extend(a.as_bytes());
        b.push(0);
    }
    b
}

// Go: TestJoinProcArgs2.
#[test]
fn procargs2_joins_the_arguments_with_spaces() {
    let cases: Vec<(&str, Vec<u8>, &str, bool)> = vec![
        ("basic", proc_args2(3, "/bin/zsh", 3, &["zsh", "-c", "ls"], &["A=1"]), "zsh -c ls", false),
        ("argc zero", proc_args2(0, "/bin/x", 0, &[], &[]), "", false),
        ("short", vec![1, 0], "", true),
        ("no exe terminator", [1_i32.to_ne_bytes().as_slice(), b"abc"].concat(), "", true),
        ("argc beyond data", proc_args2(5, "/bin/x", 0, &["a", "b"], &[]), "a b", false),
        ("empty arg", proc_args2(3, "/bin/x", 0, &["a", "", "b"], &[]), "a  b", false),
    ];
    for (name, raw, want, want_err) in cases {
        let got = join_proc_args2(&raw);
        assert_eq!(got.is_err(), want_err, "{name}: {got:?}");
        if !want_err {
            assert_eq!(got.expect("joined"), want, "{name}");
        }
    }
}

#[test]
fn the_linux_backend_lists_processes_from_proc() {
    let (stat, status) = (
        "321 (svc one) S 7 321 321 0 -1 0 0 0 0 0 10 5 0 0 20 0 4 0 1000 500000 64 0 0 0 0 0 0 0 0\n",
        "Name:\tsvc\nUid:\t501\t501\t501\t501\n",
    );
    let dir = crate::testutil::ShortDir::new();
    let root = std::path::PathBuf::from(dir.str());
    std::fs::create_dir_all(root.join("proc/321")).expect("mkdir");
    std::fs::create_dir_all(root.join("proc/self")).expect("mkdir");
    std::fs::write(root.join("proc/stat"), "cpu 1\nbtime 1600000000\n").expect("write");
    std::fs::write(root.join("proc/321/stat"), stat).expect("write");
    std::fs::write(root.join("proc/321/status"), status).expect("write");
    std::fs::write(root.join("proc/321/cmdline"), b"svc\0--flag\0").expect("write");
    std::os::unix::fs::symlink("/work/dir (deleted)", root.join("proc/321/cwd")).expect("symlink");
    let sys = FixedSys { ..FixedSys::default() };
    let backend = LinuxBackend::new(Arc::new(spectra_base::fs::RootedFs::new(&root)), Arc::new(sys), Arc::new(Capture::new(Level::Debug)));
    let rows = backend.list().expect("list");
    assert_eq!(rows.len(), 1, "{rows:?}");
    let p = &rows[0];
    assert!(p.pid == 321 && p.ppid == 7 && p.uid == 501 && p.comm == "svc one", "{p:?}");
    assert_eq!(
        p.start,
        GoTime::utc(
            Timestamp::from_second(1_600_000_000).expect("timestamp").checked_add(SignedDuration::from_secs(10)).expect("in range")
        )
    );
    assert_eq!(backend.argv(321).expect("argv"), "svc --flag");
    assert_eq!(backend.cwds(&CancelToken::new(), &[321, 999]).expect("cwds").get(&321).map(String::as_str), Some("/work/dir (deleted)"));
    assert!(backend.argv(999).is_err());
}

#[test]
fn the_darwin_backend_lists_processes_and_reads_argv_through_the_sys_seam() {
    use crate::hostwatch::SysProc;
    let sys = FixedSys {
        darwin_processes: Some(vec![
            SysProc { pid: 10, ppid: 1, uid: 501, comm: "zsh".into(), start_sec: 1_700_000_000, start_usec: 250_000, known: true },
            SysProc { pid: 11, uid: -1, ..SysProc::default() },
        ]),
        darwin_procargs2: BTreeMap::from([(10, proc_args2(2, "/bin/zsh", 1, &["zsh", "-l"], &["A=1"]))]),
        darwin_proc_limits: (2666, 8000),
        darwin_cwds: BTreeMap::from([(10, "/Users/jane/My App".to_string()), (12, String::new())]),
        ..FixedSys::default()
    };
    let backend = DarwinBackend::new(Arc::new(sys));
    let rows = backend.list().expect("list");
    assert_eq!(rows.len(), 2);
    assert!(rows[0].comm == "zsh" && rows[0].uid == 501, "{:?}", rows[0]);
    assert_eq!(rows[0].start, GoTime::utc(Timestamp::new(1_700_000_000, 250_000_000).expect("timestamp")));
    assert!(rows[1].start.is_zero() && rows[1].uid == -1, "a process with unreadable details still counts: {:?}", rows[1]);
    assert_eq!(backend.argv(10).expect("argv"), "zsh -l");
    assert!(backend.argv(11).is_err());
    assert_eq!(backend.limits(), (2666, 8000));
    let cwds = backend.cwds(&CancelToken::new(), &[10, 11, 12]).expect("cwds");
    assert_eq!(cwds, BTreeMap::from([(10, "/Users/jane/My App".to_string())]), "gone and empty cwds are left out");
    let cancelled = CancelToken::new();
    cancelled.cancel();
    assert_eq!(backend.cwds(&cancelled, &[10]), Some(BTreeMap::new()));
    assert_eq!(backend.detail_min_age(), crate::hostwatch::spawn::DARWIN_DETAIL_MIN_AGE);
}

/// A storeless service probing `b`, with the spawn config `details`; no probe here fires an alert.
fn origin_service(b: &Arc<FakeSpawnBackend>, clk: &Arc<FakeClock>, details: bool) -> Arc<Service> {
    let mut config = crate::hostwatch::Config::default();
    config.spawn.details = details;
    Service::new(ServiceOptions {
        spawn_backend: Some(b.clone()),
        uid: Some(501),
        clock: Some(clk.clone()),
        collector: Some(Arc::new(ConstCollector)),
        config: Some(config),
        ..ServiceOptions::default()
    })
}

#[test]
fn a_parent_younger_than_the_detail_age_is_read_on_a_later_probe() {
    let clk = Arc::new(FakeClock::new(t0()));
    let b = Arc::new(FakeSpawnBackend {
        reads_cwds: true,
        detail_min_age: Duration::from_secs(2),
        uid_limit: 1000,
        total_limit: 10000,
        ..FakeSpawnBackend::default()
    });
    b.set_argv(100, "make -j8");
    b.set_argv(200, "cargo test");
    b.cwds.lock().expect("lock").extend([(100, "/w/old".to_string()), (200, "/w/young".to_string())]);
    let svc = origin_service(&b, &clk, true);
    let old = SpawnProcess { pid: 100, ppid: 1, uid: 501, comm: "make".into(), start: plus(t0(), -60_000) };
    let young = SpawnProcess { pid: 200, ppid: 100, uid: 501, comm: "cargo".into(), start: plus(t0(), -500) };
    let child = SpawnProcess { pid: 300, ppid: 200, uid: 501, comm: "rustc".into(), start: plus(t0(), -100) };
    b.set(vec![old.clone(), young.clone(), child.clone()]);
    svc.tick_spawn(&CancelToken::new()).expect("probe");
    assert_eq!(*b.cwd_batches.lock().expect("lock"), [vec![100]], "the half-second-old parent was read");
    let answer = |pid, start| {
        let mut r = svc.origins(&[Query { pid, start_time: start }]);
        r.resolve();
        r.answers.remove(0).record.expect("record")
    };
    assert!(answer(200, young.start).cwd.is_empty() && answer(200, young.start).argv.is_empty());

    clk.advance(Duration::from_secs(5));
    svc.tick_spawn(&CancelToken::new()).expect("probe");
    assert_eq!(*b.cwd_batches.lock().expect("lock"), [vec![100], vec![200]], "the young parent was kept pending, then read");
    let r = answer(200, young.start);
    assert!(r.cwd == "/w/young" && r.argv == "cargo test", "{r:?}");
    svc.stop_spawn_persister();
}

#[test]
fn a_parent_born_during_the_list_is_read_on_the_first_probe_without_a_detail_age() {
    let clk = Arc::new(FakeClock::new(t0()));
    let b = Arc::new(FakeSpawnBackend {
        reads_cwds: true,
        detail_min_age: Duration::ZERO,
        uid_limit: 1000,
        total_limit: 10000,
        ..FakeSpawnBackend::default()
    });
    b.set_argv(200, "cargo test");
    b.cwds.lock().expect("lock").insert(200, "/w/fresh".to_string());
    let svc = origin_service(&b, &clk, true);
    // Born after the probe's `started` timestamp, during the list call.
    let parent_start = plus(t0(), 500);
    let parent = SpawnProcess { pid: 200, ppid: 1, uid: 501, comm: "cargo".into(), start: parent_start };
    let child = SpawnProcess { pid: 300, ppid: 200, uid: 501, comm: "rustc".into(), start: plus(t0(), 700) };
    b.set(vec![parent, child]);
    svc.tick_spawn(&CancelToken::new()).expect("probe");
    assert_eq!(*b.cwd_batches.lock().expect("lock"), [vec![200]], "the parent born during the list was read");
    let mut resp = svc.origins(&[Query { pid: 200, start_time: parent_start }]);
    resp.resolve();
    let r = resp.answers.remove(0).record.expect("record");
    assert!(r.cwd == "/w/fresh" && r.argv == "cargo test", "{r:?}");
    svc.stop_spawn_persister();
}

#[test]
fn spawn_details_off_reads_no_argv_or_cwd_for_spawn_alert_parents() {
    let clk = Arc::new(FakeClock::new(t0()));
    let b = Arc::new(FakeSpawnBackend { reads_cwds: true, uid_limit: 10, total_limit: 1000, ..FakeSpawnBackend::default() });
    b.set_argv(10, "make -j8");
    b.cwds.lock().expect("lock").insert(10, "/w/app".to_string());
    let svc = origin_service(&b, &clk, false);
    let mut rows = vec![SpawnProcess { pid: 10, ppid: 1, uid: 501, comm: "make".into(), start: plus(t0(), -60_000) }];
    rows.extend((0..7).map(|i| SpawnProcess { pid: 100 + i, ppid: 10, uid: 501, comm: "cc".into(), start: plus(t0(), -10_000) }));
    b.set(rows);
    svc.tick_spawn(&CancelToken::new()).expect("probe");
    let (sample, alerts) = svc.current();
    assert!(alerts.iter().any(|a| a.key == "procs.uid"), "no spawn alert condition fired: {alerts:?}");
    assert_eq!(b.argv_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(b.cwd_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    let state = sample.spawn.expect("spawn state");
    assert!(state.top_parents.iter().all(|p| p.argv.is_empty()), "top-parent argv read with details off: {:?}", state.top_parents);
    svc.stop_spawn_persister();
}

#[test]
fn spawn_details_off_reads_no_argv_or_cwd() {
    let clk = Arc::new(FakeClock::new(t0()));
    let b = Arc::new(FakeSpawnBackend { reads_cwds: true, uid_limit: 1000, total_limit: 10000, ..FakeSpawnBackend::default() });
    let svc = origin_service(&b, &clk, false);
    let parent = SpawnProcess { pid: 100, ppid: 1, uid: 501, comm: "make".into(), start: plus(t0(), -60_000) };
    let child = SpawnProcess { pid: 101, ppid: 100, uid: 501, comm: "cc".into(), start: plus(t0(), -10_000) };
    b.set(vec![parent, child]);
    svc.tick_spawn(&CancelToken::new()).expect("probe");
    clk.advance(Duration::from_secs(5));
    svc.tick_spawn(&CancelToken::new()).expect("probe");
    assert_eq!(b.cwd_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(b.argv_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    svc.stop_spawn_persister();
}

#[test]
fn the_platform_readings_parse_like_go() {
    use super::super::platform::{darwin_pressure, parse_vm_loadavg};
    use super::super::sample::thermal_throttled;
    // vm.loadavg: three fixed-point loads, then fscale (32-bit at offset 12, or 64-bit at 16).
    let mut raw = Vec::new();
    for v in [2560_u32, 1280, 640] {
        raw.extend(v.to_ne_bytes());
    }
    raw.extend(2048_u32.to_ne_bytes());
    assert_eq!(parse_vm_loadavg(&raw), Ok([1.25, 0.625, 0.3125]));
    assert!(parse_vm_loadavg(&raw[..8]).is_err());
    assert!(parse_vm_loadavg(&[0; 16]).is_err(), "a zero scale is invalid");
    let mut wide = raw[..12].to_vec();
    wide.extend([0_u8; 4]);
    wide.extend(4096_u64.to_ne_bytes());
    assert_eq!(parse_vm_loadavg(&wide), Ok([0.625, 0.3125, 0.15625]));
    assert_eq!(darwin_pressure("Warning", 3_000_000, 42.0), ("warn".to_string(), 3.0, 42.0));
    assert_eq!(darwin_pressure("Normal", 0, 90.0).0, "normal");
    assert!(thermal_throttled("CPU_Scheduler_Limit = 100\nCPU_Speed_Limit = 80\n") && !thermal_throttled("CPU_Speed_Limit = 100\n"));
    assert!(!thermal_throttled("no throttling info\n") && !thermal_throttled("CPU_Speed_Limit = fast\n"));
}

#[test]
fn the_linux_collector_reads_loadavg_meminfo_and_limits_from_proc() {
    use super::super::sample::{Collector, Sampler};
    use spectra_base::proc::FakeRunner;
    let dir = crate::testutil::ShortDir::new();
    let root = std::path::PathBuf::from(dir.str());
    for d in ["proc/sys/kernel/pty", "proc/sys/fs"] {
        std::fs::create_dir_all(root.join(d)).expect("mkdir");
    }
    std::fs::write(root.join("proc/loadavg"), "0.50 1.25 2.00 1/200 999\n").expect("write");
    std::fs::write(
        root.join("proc/meminfo"),
        "MemTotal:       1000 kB\nMemAvailable:    100 kB\nSwapTotal:      4096 kB\nSwapFree:       1024 kB\n",
    )
    .expect("write");
    std::fs::write(root.join("proc/sys/kernel/pty/nr"), "5\n").expect("write");
    std::fs::write(root.join("proc/sys/kernel/pty/max"), "4096\n").expect("write");
    std::fs::write(root.join("proc/sys/fs/file-nr"), "1000\t0\t9000\n").expect("write");
    std::fs::write(root.join("proc/sys/fs/file-max"), "100000\n").expect("write");
    std::fs::write(root.join("proc/sys/kernel/pid_max"), "32768\n").expect("write");
    std::fs::write(root.join("proc/stat"), "cpu  100 0 100 800 0 0 0 0 0 0\nbtime 1\n").expect("write");
    for (pid, line) in [(1, "1 (init) S 0"), (2, "2 (kthreadd) S 1")] {
        std::fs::create_dir_all(root.join(format!("proc/{pid}"))).expect("mkdir");
        let rest = " 0 0 0 -1 0 0 0 0 0 10 5 0 0 20 0 1 0 100 0 512 0\n";
        std::fs::write(root.join(format!("proc/{pid}/stat")), format!("{line}{rest}")).expect("write");
    }
    // No `ps` rule: the Linux collector must not run it.
    let runner = Arc::new(FakeRunner::new());
    let sys = FixedSys {
        ncpu: 4,
        nproc_limit: Some(2000),
        avail_gb: Some(12.5),
        cpu_nanos: Arc::new(Mutex::new([1_000_000_000_i64].into())),
        ..FixedSys::default()
    };
    let c = Collector::new(
        Kind::Linux,
        runner.clone(),
        Arc::new(FakeClock::new(t0())),
        Arc::new(spectra_base::fs::RootedFs::new(&root)),
        Arc::new(sys),
        Arc::new(Capture::new(Level::Debug)),
    );
    let s = c.collect(&CancelToken::new()).expect("collect");
    assert!(runner.calls().is_empty(), "{:?}", runner.calls());
    assert_eq!((s.load1, s.load5, s.load15), (0.5, 1.25, 2.0));
    assert_eq!((s.memory_pressure.as_str(), s.swap_used_mb, s.mem_free_pct), ("warn", 3.0, 10.0));
    let limits = s.limits.expect("limits");
    assert_eq!(limits["pty"].limit, 4096);
    assert_eq!((limits["files"].current, limits["files"].limit), (1000, 100000));
    assert_eq!((limits["procs"].current, limits["procs"].limit), (2, 32768));
    assert_eq!(limits["procs_per_uid"].limit, 2000);
    assert_eq!(s.data_free_gb, 12.5);
    assert_eq!(s.ncpu, 4);
    assert!(!s.thermal_throttled, "Linux has no thermal probe");
    assert_eq!(s.host_cpu_pct, None, "the first sample has no window");
    // 100 more busy ticks out of 400: a quarter of the host.
    std::fs::write(root.join("proc/stat"), "cpu  150 0 150 1100 0 0 0 0 0 0\nbtime 1\n").expect("write");
    let s = c.collect(&CancelToken::new()).expect("collect");
    assert_eq!(s.host_cpu_pct, Some(25.0));
}
