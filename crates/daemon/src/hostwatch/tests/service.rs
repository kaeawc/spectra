#![allow(clippy::disallowed_methods)] // real threads, waits and sockets

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use spectra_base::clock::FakeClock;
use spectra_base::fs::RootedFs;
use spectra_base::gojson;
use spectra_base::hostos::Kind;
use spectra_base::logger::{Capture, Level};
use spectra_base::proc::{CancelToken, FakeRunner, Output, match_exact};

use super::at;
use super::common::{ConstCollector, RunningServer, SequenceCollector, SlowCollector, TestStore, base_sample, test_db, wait_for};
use crate::hostwatch::{Collector, FixedSys, KindStat, LimitUsage, Sample, Sampler, Service, ServiceOptions, SpawnState, register_methods};
use crate::metrics;
use crate::server::Server;
use crate::stop::{Stop, Timer};
use spectra_base::proc::CancelToken as Token;

fn capture() -> Arc<Capture> {
    Arc::new(Capture::new(Level::Debug))
}

fn opts(store: Arc<TestStore>, collector: Arc<dyn Sampler>) -> ServiceOptions {
    ServiceOptions { store: Some(store), collector: Some(collector), ..ServiceOptions::default() }
}

fn fixed_collector(kind: Kind, runner: Arc<FakeRunner>, logger: Arc<Capture>) -> Collector {
    let sys = FixedSys { ncpu: 8, avail_gb: Some(100.0), cpu_nanos: Default::default(), ..FixedSys::default() };
    let c = Collector::new(
        kind,
        runner,
        Arc::new(FakeClock::new("2026-01-01T00:00:00Z".parse().expect("timestamp"))),
        Arc::new(RootedFs::new("/nonexistent-root")),
        Arc::new(sys),
        logger,
    );
    c.with_overrides(crate::hostwatch::Overrides {
        load: Some(Arc::new(|| Ok([1.0, 2.0, 3.0]))),
        memory: Some(Arc::new(|| Ok(("normal".to_string(), 0.0, 50.0)))),
        limits: Some(Arc::new(|_| Some(BTreeMap::new()))),
        disk: Some(Arc::new(|| Ok(100.0))),
        thermal: Some(Arc::new(|_| Ok(false))),
        cpu_time: Some(Arc::new(|| Ok(0))),
        ncpu: Some(Arc::new(|| 8)),
    })
}

// Go: TestCurrentRPCHasOnlyNestedSpawn.
#[test]
fn the_current_answer_nests_spawn_only_inside_the_sample() {
    let (db, _dir) = test_db();
    let svc = Service::new(opts(TestStore::new(db), Arc::new(ConstCollector)));
    svc.set_current_for_test(Sample { spawn: Some(SpawnState { procs_total: 7, ..SpawnState::default() }), ..Sample::default() });
    let result = super::super::rpc::current_rpc(&svc).expect("current");
    let v: serde_json::Value = serde_json::from_str(result.get()).expect("json");
    assert!(v.get("spawn").is_none(), "duplicated top-level spawn: {v}");
    assert_eq!(v["sample"]["spawn"]["procs_total"], 7, "{v}");
    assert_eq!(v["active_alerts"], serde_json::json!([]));
    // The zero sample before the first tick keeps Go's nil maps and list: null, not {} or [].
    let empty = Service::new(opts(TestStore::new(test_db().0), Arc::new(ConstCollector)));
    let r = super::super::rpc::current_rpc(&empty).expect("current");
    assert!(r.get().contains("\"limits\":null,\"data_free_gb\":0") && r.get().contains("\"kinds\":null,\"top_cpu\":null"), "{}", r.get());
}

// Go: TestCollectorSinglePSAndProcessMetrics (macOS: Linux reads /proc, see tests/proctable.rs).
#[test]
fn the_collector_runs_ps_once_and_feeds_the_metrics() {
    let m = Arc::new(metrics::Collector::new());
    let runner = Arc::new(FakeRunner::new());
    runner.on(
        match_exact("ps", &["-Ao", "pid=,ppid=,rss=,%cpu=,comm="]),
        Output { stdout: b"42 1 1024 95.0 /usr/bin/gradle\n43 1 2048 5.0 node\n".to_vec(), ..Output::default() },
    );
    let c = fixed_collector(Kind::Darwin, runner.clone(), capture()).with_metrics(Arc::clone(&m));
    let s = c.collect(&CancelToken::new()).expect("collect");
    assert_eq!(runner.calls().len(), 1);
    assert_eq!(s.kinds.as_ref().expect("kinds")["gradle"].count, 1);
    assert_eq!(s.top_cpu.as_ref().expect("top").len(), 2);
    assert_eq!(m.recent(42, 10).expect("pid 42").len(), 1);
    assert_eq!(s.ncpu, 8);
}

// Go: TestCollectorJavaArguments.
#[test]
fn java_arguments_split_gradle_kotlin_and_plain_java() {
    let java = "/opt/homebrew/Cellar/openjdk@21/21.0.5/bin/java";
    let bulk: String =
        [42, 43, 44, 45].iter().zip(["95.0", "5.0", "3.0", "1.0"]).map(|(p, c)| format!("{p} 1 1024 {c} {java}\n")).collect();
    let argv = format!(
        "42 {java} org.gradle.launcher.daemon.bootstrap.GradleDaemon 9.7.1\n43 {java} org.jetbrains.kotlin.daemon.KotlinCompileDaemon\n44 {java} org.gradle.wrapper.GradleWrapperMain\n45 {java} -jar app.jar\n"
    );
    let runner = Arc::new(FakeRunner::new());
    runner.on(match_exact("ps", &["-Ao", "pid=,ppid=,rss=,%cpu=,comm="]), Output { stdout: bulk.into_bytes(), ..Output::default() });
    runner.on(match_exact("ps", &["-o", "pid=,args=", "-p", "42,43,44,45"]), Output { stdout: argv.into_bytes(), ..Output::default() });
    let c = fixed_collector(Kind::Darwin, runner.clone(), capture());
    let s = c.collect(&CancelToken::new()).expect("collect");
    let kinds = s.kinds.expect("kinds");
    assert_eq!(runner.calls().len(), 2);
    assert_eq!((kinds["gradle"].count, kinds["kotlin-daemon"].count, kinds["java"].count), (2, 1, 1), "{kinds:?}");
}

// Go: TestCollectorJavaArgumentsFailureFallsBack.
#[test]
fn a_failed_java_arguments_read_falls_back_to_plain_java() {
    let runner = Arc::new(FakeRunner::new());
    runner.on(
        match_exact("ps", &["-Ao", "pid=,ppid=,rss=,%cpu=,comm="]),
        Output { stdout: b"42 1 1024 5.0 /usr/bin/java\n".to_vec(), ..Output::default() },
    );
    let log = capture();
    let c = fixed_collector(Kind::Darwin, runner, log.clone());
    let s = c.collect(&CancelToken::new()).expect("collect");
    assert_eq!(s.kinds.expect("kinds")["java"].count, 1);
    assert!(log.has_message("java arguments unavailable"), "{:?}", log.records());
}

// Go: TestCollectorPersistsHostSignalsWhenPSUnavailable.
#[test]
fn host_signals_survive_an_unavailable_ps() {
    let log = capture();
    let c = fixed_collector(Kind::Linux, Arc::new(FakeRunner::new()), log.clone());
    let sys = FixedSys { ncpu: 8, avail_gb: Some(50.0), ..FixedSys::default() };
    let c = Collector::new(Kind::Linux, c.runner.clone(), c.clock.clone(), c.fs.clone(), Arc::new(sys), log.clone()).with_overrides(
        crate::hostwatch::Overrides {
            load: Some(Arc::new(|| Ok([2.0, 1.0, 1.0]))),
            memory: Some(Arc::new(|| Ok(("warn".to_string(), 512.0, 10.0)))),
            limits: Some(Arc::new(|_| Some(BTreeMap::new()))),
            disk: Some(Arc::new(|| Ok(50.0))),
            thermal: Some(Arc::new(|_| Ok(false))),
            ..Default::default()
        },
    );
    let s = c.collect(&CancelToken::new()).expect("a partial sample");
    assert_eq!((s.load1, s.memory_pressure.as_str()), (2.0, "warn"));
    assert!(log.has_message("process sample unavailable"));
}

// Go: TestServiceTickSelfGuard.
#[test]
fn the_interval_backs_off_for_the_daemons_own_cpu_and_recovers() {
    let (db, _dir) = test_db();
    let samples: Vec<Sample> = (0..20)
        .map(|i| {
            let mut s = base_sample(i);
            if i < 10 {
                s.self_cpu_pct = 3.0;
            }
            s
        })
        .collect();
    let svc = Service::new(ServiceOptions {
        interval: Duration::from_secs(1),
        ..opts(TestStore::new(db), Arc::new(SequenceCollector::new(samples)))
    });
    for _ in 0..10 {
        svc.tick(&Token::new()).expect("tick");
    }
    assert_eq!(svc.interval_for_test(), Duration::from_secs(2), "backoff");
    for _ in 10..20 {
        svc.tick(&Token::new()).expect("tick");
    }
    assert_eq!(svc.interval_for_test(), Duration::from_secs(1), "restore");
}

fn run_in_thread(svc: &Arc<Service>, stop: &Stop) -> std::sync::mpsc::Receiver<Result<(), String>> {
    let (tx, rx) = std::sync::mpsc::channel();
    let (svc, stop) = (Arc::clone(svc), stop.clone());
    std::thread::spawn(move || {
        let _ = tx.send(svc.run(&stop));
    });
    rx
}

// Go: TestServiceSkipsSlowCollector.
#[test]
fn a_slow_collector_is_never_run_twice_at_once() {
    let (db, _dir) = test_db();
    let (c, release) = SlowCollector::new();
    let svc = Service::new(ServiceOptions {
        interval: Duration::from_millis(10),
        logger: Some(capture()),
        ..opts(TestStore::new(db), c.clone())
    });
    let stop = Stop::new();
    let done = run_in_thread(&svc, &stop);
    std::thread::sleep(Duration::from_millis(80));
    assert_eq!(c.calls.load(Ordering::SeqCst), 1, "overlapping collectors");
    stop.stop();
    drop(release);
    done.recv_timeout(Duration::from_secs(3)).expect("run stuck").expect("run");
}

/// A timer whose bounded waits never run out: they end only when their flag rises.
struct NeverTimesOut;

impl Timer for NeverTimesOut {
    fn wait(&self, stop: &Stop, d: Duration) -> bool {
        if !d.is_zero() {
            stop.wait();
        }
        stop.is_stopped()
    }
}

// Go: TestServiceCancellationWaitsForStoreWrite.
#[test]
fn cancellation_waits_for_the_tick_in_flight() {
    let (db, _dir) = test_db();
    let store = TestStore::new(db);
    let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let release_rx = Mutex::new(release_rx);
    let started = Mutex::new(Some(started_tx));
    *store.on_save_host_sample.lock().expect("lock") = Some(Box::new(move || {
        if let Some(tx) = started.lock().expect("lock").take() {
            let _ = tx.send(());
        }
        let _ = release_rx.lock().expect("lock").recv();
    }));
    let log = capture();
    let svc = Service::new(ServiceOptions {
        // The tick's deadline never passes, however slow the runner (#854, #1160): only the
        // stop below can end the wait for it.
        timer: Some(Arc::new(NeverTimesOut)),
        logger: Some(log.clone()),
        ..opts(store.clone(), Arc::new(SequenceCollector::new(vec![base_sample(0)])))
    });
    let stop = Stop::new();
    let done = run_in_thread(&svc, &stop);
    started_rx.recv_timeout(Duration::from_secs(1)).expect("store write did not start");
    stop.stop();
    assert!(done.recv_timeout(Duration::from_millis(60)).is_err(), "Run returned before the tick finished");
    release_tx.send(()).expect("release");
    done.recv_timeout(Duration::from_secs(2)).expect("Run did not wait for the tick").expect("run");
    assert_eq!(store.host_samples.load(Ordering::SeqCst), 1, "Run returned before the store write completed");
    assert!(!log.has_message("watch tick timed out"), "shutdown logged a timeout: {:?}", log.records());
}

// Go: TestServiceCollectorTimeoutContinues.
#[test]
fn a_collector_that_overruns_is_logged_and_the_loop_continues() {
    let (db, _dir) = test_db();
    let (c, release) = SlowCollector::new();
    let log = capture();
    let svc = Service::new(ServiceOptions {
        interval: Duration::from_millis(60),
        logger: Some(log.clone()),
        ..opts(TestStore::new(db), c.clone())
    });
    let stop = Stop::new();
    let done = run_in_thread(&svc, &stop);
    assert!(wait_for(Duration::from_secs(2), || log.has_message("watch tick timed out")), "genuine collector timeout not logged");
    release.send(()).expect("release");
    drop(release);
    assert!(wait_for(Duration::from_secs(3), || c.calls.load(Ordering::SeqCst) >= 2), "the loop did not continue");
    stop.stop();
    done.recv_timeout(Duration::from_secs(3)).expect("run stuck").expect("run");
}

// Go: TestRPCSubscriptionAndHistory.
#[test]
fn the_rpc_methods_serve_a_subscription_the_window_and_process_history() {
    let dir = crate::testutil::ShortDir::new();
    let (db, _dbdir) = test_db();
    let mut s = base_sample(0);
    s.data_free_gb = 4.0;
    let m = Arc::new(metrics::Collector::new());
    let svc = Service::new(ServiceOptions {
        metrics: Some(Arc::clone(&m)),
        ..opts(TestStore::new(db), Arc::new(SequenceCollector::new(vec![s]).with_metrics(Arc::clone(&m))))
    });
    let server = Server::new(RunningServer::options(&dir));
    register_methods(&server, &svc);
    let mut running = RunningServer::start(dir, &server);
    let client = running.client();
    let (tx, rx) = std::sync::mpsc::channel();
    client.on_notification(move |method, params| {
        if method == "alerts.event" {
            let _ = tx.send(params.map(|p| p.get().to_string()).unwrap_or_default());
        }
    });
    let sub: BTreeMap<String, bool> =
        client.call("alerts.subscribe", Some(&BTreeMap::from([("samples", true)])), Duration::from_secs(5)).expect("subscribe");
    assert_eq!(sub.get("subscribed"), Some(&true));
    svc.tick(&Token::new()).expect("tick");
    let samples: Vec<Sample> = client.call::<(), Vec<Sample>>("watch.samples", None, Duration::from_secs(5)).expect("samples");
    assert_eq!(samples.len(), 1);
    let event: crate::hostwatch::Event =
        serde_json::from_str(&rx.recv_timeout(Duration::from_secs(2)).expect("missing alert event")).expect("event");
    assert!(event.kind == "fired" && event.alert.key == "disk.free", "{event:?}");
    let history: Vec<metrics::Sample> =
        client.call("process.history", Some(&BTreeMap::from([("pid", 42)])), Duration::from_secs(5)).expect("history");
    assert!(history.len() == 1 && history[0].rss_kib == 123, "{history:?}");
    running.stop().expect("clean stop");
}

// Go: TestServiceSamplesImmediatelyOnRun.
#[test]
fn run_samples_at_once_not_after_the_first_interval() {
    let (db, _dir) = test_db();
    let svc = Service::new(ServiceOptions {
        interval: Duration::from_secs(3600),
        logger: Some(capture()),
        ..opts(TestStore::new(db), Arc::new(ConstCollector))
    });
    let stop = Stop::new();
    let done = run_in_thread(&svc, &stop);
    assert!(wait_for(Duration::from_secs(5), || !svc.current().0.at.is_zero()), "no sample before the first interval (1h) elapsed");
    stop.stop();
    done.recv_timeout(Duration::from_secs(3)).expect("run stuck").expect("run");
}

// Go: TestMaintenanceRetriesFailedMetricsSave.
#[test]
fn a_failed_process_metrics_save_is_retried_by_the_next_flush() {
    let (db, _dir) = test_db();
    let store = TestStore::new(Arc::clone(&db));
    store.fail_metrics.store(1, Ordering::SeqCst);
    let m = Arc::new(metrics::Collector::new());
    let svc = Service::new(ServiceOptions { metrics: Some(Arc::clone(&m)), ..opts(store, Arc::new(ConstCollector)) });
    let sample = |secs: i64, rss: i64| metrics::Sample { taken_at: at(secs), pid: 42, rss_kib: rss, ..metrics::Sample::default() };
    m.add(sample(10, 100));
    svc.maintenance(&at(15)); // the first call only arms the timers
    svc.maintenance(&at(90)); // save fails
    assert!(db.get_process_metrics(42, 0).expect("rows").is_empty(), "after failed save");
    m.add(sample(100, 300));
    svc.maintenance(&at(160)); // save succeeds
    let rows = db.get_process_metrics(42, 0).expect("rows");
    assert_eq!(rows.len(), 2, "after retry: {rows:?}; want minutes 0 and 1");
}

// Go: TestWindowStaysBounded.
#[test]
fn the_evaluation_window_holds_two_hours() {
    let mut window = std::collections::VecDeque::new();
    let step = 15;
    let mut t = 0;
    for _ in 0..(24 * 3600 / step) {
        t += step;
        super::super::service::append_window(&mut window, Sample { at: at(t), ..Sample::default() });
    }
    let want = usize::try_from(2 * 3600 / step).expect("small") + 1;
    assert_eq!(window.len(), want);
    assert!(window.capacity() <= 2 * want + 64, "window capacity {} for {want} samples", window.capacity());
    assert_eq!(window.back().expect("newest").at, at(t));
    assert!(window.front().expect("oldest").at.instant >= at(t - 2 * 3600).instant);
}

// Go: TestParseProcessesTopCPUBounded.
#[test]
fn only_the_five_busiest_processes_are_kept() {
    let mut b = String::new();
    for pid in 1..=500 {
        b.push_str(&format!("{pid} 1 1024 {}.{} /usr/bin/p{pid}\n", pid % 97, pid % 10));
    }
    let mut s = Sample { kinds: Some(BTreeMap::new()), ..Sample::default() };
    let n = super::super::sample::parse_processes(b.as_bytes(), &BTreeMap::new(), &mut s, None);
    assert_eq!(n, 500);
    let top = s.top_cpu.expect("top");
    assert_eq!(top.len(), 5);
    // pid%97 == 96 at pids 96, 193, 290, 387 and 484; pid%10 orders them.
    let names: Vec<&str> = top.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["p387", "p96", "p484", "p193", "p290"]);
}

#[test]
fn json_of_a_sample_matches_go_field_order_and_nulls() {
    let s = Sample {
        at: at(0),
        ncpu: 4,
        load1: 1.5,
        memory_pressure: "normal".into(),
        limits: Some(BTreeMap::from([("files".to_string(), LimitUsage { current: 1, limit: 4, pct: 25.0 })])),
        kinds: Some(BTreeMap::from([("go".to_string(), KindStat { count: 2, cpu_pct: 1.5, rss_mb: 10.0 })])),
        data_free_gb: -1.0,
        ..Sample::default()
    };
    let got = String::from_utf8(gojson::to_vec(&s).expect("encode")).expect("utf8");
    assert_eq!(
        got,
        "{\"at\":\"2026-01-01T00:00:00Z\",\"ncpu\":4,\"load1\":1.5,\"load5\":0,\"load15\":0,\"memory_pressure\":\"normal\",\"swap_used_mb\":0,\"mem_free_pct\":0,\"limits\":{\"files\":{\"current\":1,\"limit\":4,\"pct\":25}},\"data_free_gb\":-1,\"thermal_throttled\":false,\"kinds\":{\"go\":{\"count\":2,\"cpu_pct\":1.5,\"rss_mb\":10}},\"top_cpu\":null,\"self_cpu_pct\":0}"
    );
    let back: Sample = serde_json::from_str(&got).expect("decode");
    assert_eq!(back, s);
}
