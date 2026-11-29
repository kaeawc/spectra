#![allow(clippy::disallowed_methods)] // real threads and waits

use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use spectra_base::clock::FakeClock;
use spectra_base::gojson::GoTime;
use spectra_base::proc::CancelToken;

use super::at;
use super::common::{
    ConstCollector, CountNotifier, FakeSpawnBackend, SequenceCollector, SlowCollector, TestStore, base_sample, spawn_processes, test_db,
    wait_for,
};
use crate::hostwatch::{Alert, Config, Engine, Notifier, Sample, Service, ServiceOptions, SpawnProcess, SpawnState, load_config};
use crate::stop::Stop;

fn clock(secs: i64) -> Arc<FakeClock> {
    Arc::new(FakeClock::new(at(secs).instant))
}

fn spawn_opts(store: Arc<TestStore>, b: Arc<FakeSpawnBackend>, clk: Arc<FakeClock>) -> ServiceOptions {
    ServiceOptions {
        store: Some(store),
        spawn_backend: Some(b),
        uid: Some(501),
        clock: Some(clk),
        collector: Some(Arc::new(ConstCollector)),
        ..ServiceOptions::default()
    }
}

fn parent_rows(pid: i64, children: i64) -> Vec<SpawnProcess> {
    let mut rows = vec![SpawnProcess { pid, uid: 501, comm: "parent".into(), ..SpawnProcess::default() }];
    rows.extend(spawn_processes(100, children, pid, "child"));
    rows
}

// Go: TestSpawnRateAndThresholds.
#[test]
fn spawn_rate_warns_after_two_probes_and_goes_critical_at_once() {
    let cfg = Config::default();
    let mut tracker = super::super::spawn::SpawnTracker::default();
    let upd = |tracker: &mut super::super::spawn::SpawnTracker, secs: i64, procs: &[SpawnProcess]| {
        tracker.update(at(secs), procs, 501, 1000, 1000)
    };
    let base = spawn_processes(100, 10, 1, "base");
    let state = upd(&mut tracker, 0, &base);
    assert!(
        state.delta == 0 && state.new_per_sec == 0.0 && super::super::spawn::evaluate_spawn(&cfg, &mut tracker, &state).is_empty(),
        "first probe: {state:?}"
    );
    let first: Vec<SpawnProcess> = base.iter().cloned().chain(spawn_processes(1, 40, 1, "new")).collect();
    let state = upd(&mut tracker, 1, &first);
    assert!(state.delta == 40 && state.new_per_sec == 40.0, "{state:?}");
    assert!(super::super::spawn::evaluate_spawn(&cfg, &mut tracker, &state).is_empty(), "first warning probe");
    let second: Vec<SpawnProcess> = first.iter().cloned().chain(spawn_processes(100_000, 40, 1, "new")).collect();
    let state = upd(&mut tracker, 2, &second);
    let conditions = super::super::spawn::evaluate_spawn(&cfg, &mut tracker, &state);
    assert!(
        conditions.len() == 1 && conditions[0].key == "spawn.rate" && conditions[0].severity == "warn",
        "second warning probe: {conditions:?}"
    );
    let wrapped: Vec<SpawnProcess> = second.iter().cloned().chain(spawn_processes(1_000_000, 120, 1, "new")).collect();
    let state = upd(&mut tracker, 3, &wrapped);
    let conditions = super::super::spawn::evaluate_spawn(&cfg, &mut tracker, &state);
    assert!(
        conditions.len() == 1 && conditions[0].severity == "critical" && state.delta == 120,
        "critical probe: {state:?} {conditions:?}"
    );
    // A wrapped pid that remains in both snapshots is not a new set member.
    let state = upd(&mut tracker, 4, &wrapped);
    assert!(state.delta == 0 && state.new_per_sec == 0.0, "stable pid set: {state:?}");
    let mut wrap = super::super::spawn::SpawnTracker::default();
    upd(&mut wrap, 0, &spawn_processes(999_990, 5, 1, "old"));
    let state = upd(&mut wrap, 1, &spawn_processes(1, 5, 1, "wrapped"));
    assert!(state.delta == 5 && state.new_per_sec == 5.0, "pid wrap: {state:?}");
}

// Go: TestSpawnUIDLimitsAndClearCount.
#[test]
fn the_uid_limit_alert_fires_escalates_and_clears_after_three_probes() {
    let cfg = Config::default();
    let mut tracker = super::super::spawn::SpawnTracker::default();
    let mut e = Engine::new(None);
    for (i, n) in [4, 7, 3, 3, 3].into_iter().enumerate() {
        let state = tracker.update(at(i as i64), &spawn_processes(10, n, 1, "test"), 501, 10, 100);
        let conditions = super::super::spawn::evaluate_spawn(&cfg, &mut tracker, &state);
        let events = e.evaluate_spawn(&state.at, &conditions, None);
        let want = ["fired", "updated", "", "", "resolved"][i];
        if want.is_empty() && events.is_empty() {
            continue;
        }
        assert!(events.len() == 1 && events[0].kind == want && events[0].alert.key == "procs.uid", "probe {i}: {events:?}");
    }
    let sev = super::super::spawn::pct_severity;
    assert!(
        sev(8, 10, 50.0, 80.0) == "critical"
            && sev(5, 10, 50.0, 80.0) == "warn"
            && sev(100, 0, 50.0, 80.0).is_empty()
            && sev(50, 100, 50.0, 80.0) == "warn"
    );
}

// Go: TestSpawnAttributionAndDetail.
#[test]
fn attribution_names_the_biggest_parents_and_the_detail_is_bounded() {
    let b = FakeSpawnBackend::new(0, 0);
    b.set_argv(10, &"a".repeat(250));
    b.set_argv(20, "other");
    let mut processes = vec![
        SpawnProcess { pid: 10, uid: 501, comm: "go".into(), ..SpawnProcess::default() },
        SpawnProcess { pid: 20, uid: 501, comm: "shell".into(), ..SpawnProcess::default() },
    ];
    processes.extend(spawn_processes(100, 7, 10, "krit.test"));
    processes.extend(spawn_processes(200, 3, 20, "git"));
    let mut s = SpawnState { uid: 501, procs_uid: processes.len() as i64, new_per_sec: 120.0, ..SpawnState::default() };
    super::super::spawn::attribute_spawn(&mut s, &processes, b.as_ref(), true);
    assert_eq!(s.top_parents.len(), 2);
    assert!(s.top_parents[0].pid == 10 && s.top_parents[0].child_count == 7 && s.top_parents[0].argv.chars().count() == 200, "{s:?}");
    assert_eq!(s.top_commands[0].comm, "krit.test");
    assert_eq!(b.argv_calls.load(Ordering::SeqCst), 2);
    assert!(super::super::spawn::spawn_detail(&s).chars().count() <= 300, "detail too long");
}

#[test]
fn the_detail_text_matches_go() {
    let s = SpawnState {
        uid: 501,
        procs_uid: 12,
        new_per_sec: 41.6,
        top_parents: vec![crate::hostwatch::SpawnParent { pid: 7, comm: "make".into(), child_count: 9, argv: "make -j \"all\"".into() }],
        top_commands: vec![
            crate::hostwatch::SpawnCommand { comm: "cc".into(), count: 8 },
            crate::hostwatch::SpawnCommand { comm: "ld".into(), count: 3 },
            crate::hostwatch::SpawnCommand { comm: "sh".into(), count: 1 },
        ],
        ..SpawnState::default()
    };
    assert_eq!(
        super::super::spawn::spawn_detail(&s),
        "42 new/s; 12 procs for uid 501; top parent: make (pid 7, 9 children) \"make -j \\\"all\\\"\"; top: cc\u{d7}8, ld\u{d7}3"
    );
}

// Go: TestSpawnDetailPersistenceIsThrottled.
#[test]
fn detail_only_changes_are_persisted_at_most_every_thirty_seconds() {
    let (db, _dir) = test_db();
    let clk = clock(0);
    let b = FakeSpawnBackend::new(10, 1000);
    b.set_argv(10, "parent");
    let st = TestStore::new(db);
    let svc = Service::new(spawn_opts(st.clone(), b.clone(), clk.clone()));
    for i in 0..8 {
        let mut rows = vec![SpawnProcess { pid: 10, uid: 501, comm: "parent".into(), ..SpawnProcess::default() }];
        rows.extend(spawn_processes(100, 7, 10, &format!("child{i}")));
        b.set(rows);
        svc.tick_spawn(&CancelToken::new()).expect("probe");
        clk.advance(Duration::from_secs(5));
    }
    assert!(wait_for(Duration::from_secs(1), || st.alerts.load(Ordering::SeqCst) >= 2));
    assert_eq!((st.alerts.load(Ordering::SeqCst), st.host_samples.load(Ordering::SeqCst)), (2, 1), "alert writes, sample writes");
    svc.stop_spawn_persister();
}

#[test]
fn a_write_queued_after_shutdown_does_not_restart_the_persister() {
    let (db, _dir) = test_db();
    let clk = clock(0);
    let b = FakeSpawnBackend::new(10, 1000);
    b.set_argv(10, "parent");
    let st = TestStore::new(db);
    let svc = Service::new(spawn_opts(st.clone(), b.clone(), clk.clone()));
    b.set(parent_rows(10, 7));
    svc.tick_spawn(&CancelToken::new()).expect("probe");
    assert!(wait_for(Duration::from_secs(1), || svc.spawn_worker_running_for_test()));
    svc.stop_spawn_persister();
    let (current, alerts) = svc.current();
    svc.enqueue_for_test(current.spawn.clone().expect("spawn"), alerts[0].clone());
    assert!(!svc.spawn_worker_running_for_test(), "a worker nobody will stop was started");
}

// Go: TestSpawnRotatingParentPersistenceIsThrottled.
#[test]
fn a_rotating_top_parent_is_persisted_at_most_every_thirty_seconds() {
    let (db, _dir) = test_db();
    let clk = clock(0);
    let b = FakeSpawnBackend::new(10, 1000);
    let st = TestStore::new(db);
    let svc = Service::new(spawn_opts(st.clone(), b.clone(), clk.clone()));
    for i in 0..8 {
        let pid = 10 + i;
        b.set_argv(pid, &format!("argv {pid}"));
        b.set(parent_rows(pid, 7));
        svc.tick_spawn(&CancelToken::new()).expect("probe");
        clk.advance(Duration::from_secs(5));
    }
    assert!(wait_for(Duration::from_secs(1), || st.alerts.load(Ordering::SeqCst) >= 2));
    assert_eq!((st.alerts.load(Ordering::SeqCst), st.host_samples.load(Ordering::SeqCst)), (2, 1));
    svc.stop_spawn_persister();
}

// Go: TestSpawnPersistsOnlyFireAndEscalation.
#[test]
fn only_a_fire_and_an_escalation_write_a_host_sample() {
    let (db, _dir) = test_db();
    let clk = clock(0);
    let b = FakeSpawnBackend::new(10, 1000);
    let st = TestStore::new(db);
    let svc = Service::new(spawn_opts(st.clone(), b.clone(), clk.clone()));
    for (i, n) in [3, 4, 4, 7, 7, 3, 3, 3].into_iter().enumerate() {
        b.set(spawn_processes(100, n, 1, "test"));
        svc.tick_spawn(&CancelToken::new()).expect("probe");
        clk.advance(Duration::from_secs(1));
        let want = [0, 1, 1, 2, 2, 2, 2, 2][i];
        assert!(wait_for(Duration::from_secs(1), || st.host_samples.load(Ordering::SeqCst) >= want));
        assert_eq!(st.host_samples.load(Ordering::SeqCst), want, "probe {i} wrote samples");
        if i == 5 {
            let (current, _) = svc.current();
            assert!(current.spawn.is_some_and(|s| !s.top_parents.is_empty()), "active alert lost parent attribution during clear grace");
        }
    }
    assert!(b.argv_calls.load(Ordering::SeqCst) <= 8, "argv reads = {}", b.argv_calls.load(Ordering::SeqCst));
    assert!(svc.spawn_argv_cache_len_for_test() <= 5);
    let (sample, alerts) = svc.current();
    assert!(sample.spawn.as_ref().is_some_and(|s| s.procs_uid == 3) && alerts.is_empty(), "current: {:?} alerts: {alerts:?}", sample.spawn);
    let rows = st.db.list_host_samples(GoTime::zero(), 10).expect("rows");
    assert_eq!(rows.len(), 2);
    let saved: Sample = serde_json::from_slice(&rows[0].json).expect("saved sample");
    assert_eq!(saved.spawn.expect("spawn").procs_uid, 7);
    svc.stop_spawn_persister();
}

/// Waits for `release` or cancellation, like a stuck `notify-send`.
struct BlockedNotifier {
    release: Mutex<std::sync::mpsc::Receiver<()>>,
}

impl Notifier for BlockedNotifier {
    fn notify(&self, cancel: &CancelToken, _alert: &Alert) -> Result<(), String> {
        let rx = self.release.lock().expect("lock");
        while !cancel.is_cancelled() {
            if rx.recv_timeout(Duration::from_millis(5)).is_ok()
                || matches!(rx.try_recv(), Err(std::sync::mpsc::TryRecvError::Disconnected))
            {
                break;
            }
        }
        Ok(())
    }
}

fn blocked() -> (Arc<BlockedNotifier>, std::sync::mpsc::Sender<()>) {
    let (tx, rx) = std::sync::mpsc::channel();
    (Arc::new(BlockedNotifier { release: Mutex::new(rx) }), tx)
}

/// A spawn backend that never lists.
struct StuckBackend {
    entered: Mutex<Option<std::sync::mpsc::Sender<()>>>,
    release: Mutex<std::sync::mpsc::Receiver<()>>,
}

impl crate::hostwatch::SpawnBackend for StuckBackend {
    fn list(&self) -> Result<Vec<SpawnProcess>, String> {
        if let Some(tx) = self.entered.lock().expect("lock").take() {
            let _ = tx.send(());
        }
        let _ = self.release.lock().expect("lock").recv();
        Ok(Vec::new())
    }

    fn argv(&self, _pid: i64) -> Result<String, String> {
        Ok(String::new())
    }

    fn limits(&self) -> (i64, i64) {
        (0, 0)
    }
}

fn run_in_thread(svc: &Arc<Service>, stop: &Stop) -> std::sync::mpsc::Receiver<Result<(), String>> {
    let (tx, rx) = std::sync::mpsc::channel();
    let (svc, stop) = (Arc::clone(svc), stop.clone());
    std::thread::spawn(move || {
        let _ = tx.send(svc.run(&stop));
    });
    rx
}

// Go: TestSpawnBlockedPersistenceKeepsProbingAndEmitting.
#[test]
fn a_blocked_store_never_blocks_probes_or_subscribers() {
    let (db, _dir) = test_db();
    let clk = clock(0);
    let b = FakeSpawnBackend::new(10, 1000);
    let st = TestStore::new(db);
    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let entered = Mutex::new(Some(entered_tx));
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let release_rx = Mutex::new(release_rx);
    *st.on_upsert_alert.lock().expect("lock") = Some(Box::new(move || {
        if let Some(tx) = entered.lock().expect("lock").take() {
            let _ = tx.send(());
        }
        let _ = release_rx.lock().expect("lock").recv();
    }));
    let notify = Arc::new(CountNotifier::default());
    let svc = Service::new(ServiceOptions { notifier: Some(notify.clone()), ..spawn_opts(st, b.clone(), clk.clone()) });
    let received = Arc::new(AtomicI32::new(0));
    let last = Arc::new(Mutex::new(String::new()));
    let (id, mut rx) = svc.add_subscriber_for_test(false);
    let reader = {
        let (received, last) = (Arc::clone(&received), Arc::clone(&last));
        std::thread::spawn(move || {
            while let Some(n) = rx.blocking_recv() {
                if let Some(e) = n.event() {
                    *last.lock().expect("lock") = e.alert.detail.clone();
                    received.fetch_add(1, Ordering::SeqCst);
                }
            }
        })
    };
    for i in 0..22 {
        let pid = 10 + i;
        b.set_argv(pid, &format!("parent argv {pid}"));
        b.set(parent_rows(pid, 7));
        svc.tick_spawn(&CancelToken::new()).expect("probe");
        if i == 0 {
            entered_rx.recv_timeout(Duration::from_secs(1)).expect("persister did not enter store");
        }
        assert!(
            wait_for(Duration::from_secs(1), || received.load(Ordering::SeqCst) > i32::try_from(i).expect("small")),
            "probe {i} subscriber events = {}",
            received.load(Ordering::SeqCst)
        );
        clk.advance(Duration::from_secs(5));
    }
    assert!(wait_for(Duration::from_secs(1), || received.load(Ordering::SeqCst) >= 22));
    assert_eq!(received.load(Ordering::SeqCst), 22, "subscriber events");
    assert!(last.lock().expect("lock").contains("parent argv 31"), "stale subscriber payload: {}", last.lock().expect("lock"));
    let (current, alerts) = svc.current();
    for _ in 0..20 {
        svc.enqueue_for_test(current.spawn.clone().expect("spawn"), alerts[0].clone());
    }
    assert!(svc.spawn_persist_dropped_for_test() > 0, "expected persistence queue drops");
    assert!(
        alerts.len() == 1
            && alerts[0].detail.contains("parent argv 31")
            && current.spawn.as_ref().is_some_and(|s| s.top_parents[0].pid == 31),
        "latest attribution: {:?} {alerts:?}",
        current.spawn
    );
    assert!(svc.spawn_argv_cache_len_for_test() <= 5);
    assert!(wait_for(Duration::from_secs(1), || notify.0.load(Ordering::SeqCst) >= 1));
    assert_eq!(notify.0.load(Ordering::SeqCst), 1, "desktop notifications");
    drop(release_tx);
    svc.stop_spawn_persister();
    svc.unsubscribe_for_test(id);
    reader.join().expect("reader");
}

// Go: TestSpawnRunShutdownWaitIsBounded.
#[test]
fn run_stops_waiting_for_a_stuck_probe_after_two_seconds() {
    let (db, _dir) = test_db();
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let b = Arc::new(StuckBackend { entered: Mutex::new(Some(entered_tx)), release: Mutex::new(release_rx) });
    let svc = Service::new(ServiceOptions {
        store: Some(TestStore::new(db)),
        spawn_backend: Some(b),
        interval: Duration::from_secs(3600),
        collector: Some(Arc::new(ConstCollector)),
        ..ServiceOptions::default()
    });
    let stop = Stop::new();
    let done = run_in_thread(&svc, &stop);
    entered_rx.recv_timeout(Duration::from_secs(1)).expect("probe did not start");
    let started = std::time::Instant::now();
    stop.stop();
    done.recv_timeout(Duration::from_secs(4)).expect("Run waited indefinitely for List").expect("run");
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(1900) && elapsed <= Duration::from_secs(3), "shutdown wait = {elapsed:?}");
    drop(release_tx);
}

// Go: TestSpawnPersisterShutdownWaitIsBounded.
#[test]
fn run_stops_waiting_for_a_stuck_persister_after_two_seconds() {
    let (db, _dir) = test_db();
    let b = FakeSpawnBackend::new(10, 1000);
    b.set(spawn_processes(100, 7, 1, "child"));
    let st = TestStore::new(db);
    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let entered = Mutex::new(Some(entered_tx));
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let release_rx = Mutex::new(release_rx);
    *st.on_upsert_alert.lock().expect("lock") = Some(Box::new(move || {
        if let Some(tx) = entered.lock().expect("lock").take() {
            let _ = tx.send(());
        }
        let _ = release_rx.lock().expect("lock").recv();
    }));
    let svc = Service::new(ServiceOptions { interval: Duration::from_secs(3600), ..spawn_opts(st, b, clock(0)) });
    let stop = Stop::new();
    let done = run_in_thread(&svc, &stop);
    entered_rx.recv_timeout(Duration::from_secs(2)).expect("persister did not block in store");
    let started = std::time::Instant::now();
    stop.stop();
    done.recv_timeout(Duration::from_secs(4)).expect("Run waited indefinitely for the store").expect("run");
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(1900) && elapsed <= Duration::from_secs(3), "shutdown wait = {elapsed:?}");
    drop(release_tx);
}

// Go: TestSpawnAlertWhileSlowCollectorBlockedAndNotifierNonblocking.
#[test]
fn a_spawn_alert_fires_while_the_slow_collector_is_blocked() {
    let (db, _dir) = test_db();
    let b = FakeSpawnBackend::new(10, 1000);
    b.set(spawn_processes(100, 7, 1, "test"));
    let (slow, slow_release) = SlowCollector::new();
    let (notify, notify_release) = blocked();
    let svc = Service::new(ServiceOptions {
        store: Some(TestStore::new(db)),
        collector: Some(slow.clone()),
        spawn_backend: Some(b),
        uid: Some(501),
        notifier: Some(notify),
        interval: Duration::from_millis(10),
        ..ServiceOptions::default()
    });
    let stop = Stop::new();
    let done = run_in_thread(&svc, &stop);
    assert!(
        wait_for(Duration::from_secs(2), || {
            let (_, alerts) = svc.current();
            slow.calls.load(Ordering::SeqCst) > 0 && alerts.len() == 1 && alerts[0].key == "procs.uid"
        }),
        "fast alert missing while slow collector blocked"
    );
    drop(notify_release);
    stop.stop();
    drop(slow_release);
    done.recv_timeout(Duration::from_secs(5)).expect("run stuck").expect("run");
}

// Go: TestSpawnProbeDoesNotWaitForNotifier.
#[test]
fn the_probe_does_not_wait_for_the_notifier() {
    let (db, _dir) = test_db();
    let b = FakeSpawnBackend::new(10, 1000);
    b.set(spawn_processes(100, 7, 1, "test"));
    let (notify, release) = blocked();
    let svc = Service::new(ServiceOptions { notifier: Some(notify), ..spawn_opts(TestStore::new(db), b, clock(0)) });
    let (tx, rx) = std::sync::mpsc::channel();
    let s = Arc::clone(&svc);
    std::thread::spawn(move || {
        let _ = tx.send(s.tick_spawn(&CancelToken::new()));
    });
    rx.recv_timeout(Duration::from_secs(1)).expect("probe waited for blocked notifier").expect("probe");
    drop(release);
    svc.stop_spawn_persister();
}

// Go: TestSlowSampleUsesSpawnUIDCount.
#[test]
fn the_slow_sample_carries_the_spawn_uid_count() {
    let (db, _dir) = test_db();
    let b = FakeSpawnBackend::new(10, 1000);
    b.set(spawn_processes(100, 4, 1, "test"));
    let svc = Service::new(ServiceOptions {
        collector: Some(Arc::new(SequenceCollector::new(vec![base_sample(0)]))),
        ..spawn_opts(TestStore::new(db), b, clock(0))
    });
    svc.tick_spawn(&CancelToken::new()).expect("probe");
    svc.tick(&CancelToken::new()).expect("tick");
    let (s, _) = svc.current();
    assert_eq!(s.limits.as_ref().expect("limits")["procs_per_uid"].current, 4, "{s:?}");
    assert_eq!(s.spawn.expect("spawn").procs_uid, 4);
    svc.stop_spawn_persister();
}

// Go: TestSpawnConfigValidation.
#[test]
fn spawn_config_values_are_validated() {
    use spectra_base::gojson::GoDuration;
    let load = |y: &'static str| {
        let fs = super::common::OneFile(y);
        load_config(&fs, "watch.yml")
    };
    let (cfg, err) = load("spawn:\n  interval: 500ms\n  rate_warn: -1\n  uid_critical_pct: 0\n");
    assert!(err.is_some(), "the invalid values are reported");
    assert!(
        cfg.spawn.interval == GoDuration(5_000_000_000) && cfg.spawn.rate_warn == 40.0 && cfg.spawn.uid_critical_pct == 70.0,
        "{:?}",
        cfg.spawn
    );
    let (cfg, err) = load("spawn:\n  interval: 1s\n  rate_warn: 50\n  rate_critical: 130\n");
    assert!(err.is_none(), "{err:?}");
    assert!(
        cfg.spawn.interval == GoDuration(1_000_000_000) && cfg.spawn.rate_warn == 50.0 && cfg.spawn.rate_critical == 130.0,
        "{:?}",
        cfg.spawn
    );
}
