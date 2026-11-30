#![allow(clippy::disallowed_methods)] // real sockets, threads and waits

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc as std_mpsc;

use spectra_base::clock::{FakeClock, SystemClock};
use spectra_host::classify::{App, Role, Runtime};

use super::*;
use crate::client::Client;
use crate::testutil::{RunningServer, ShortDir, wait_until};

fn at(secs: i64) -> Timestamp {
    Timestamp::from_second(secs).expect("timestamp")
}

fn info(pid: i64, rss_kib: i64) -> Info {
    Info { pid, rss_kib, ..Info::default() }
}

fn counting(calls: &Arc<AtomicU32>) -> CollectFn {
    let calls = Arc::clone(calls);
    Arc::new(move |_| Ok(vec![info(i64::from(calls.fetch_add(1, Ordering::SeqCst) + 1), 10)]))
}

fn classifying(calls: &Arc<AtomicU32>) -> ClassifyFn {
    let calls = Arc::clone(calls);
    Arc::new(move |_, rows| {
        calls.fetch_add(1, Ordering::SeqCst);
        mark_app(rows);
        Ok(())
    })
}

fn mark_app(rows: &mut [Info]) {
    for r in rows {
        r.role = Role::App;
        r.runtime = Runtime::from_name("jvm");
        r.app = Some(App { name: "App".into(), ..App::default() });
        r.evidence = vec!["fake".into()];
    }
}

fn service(collect: CollectFn, classify: Option<ClassifyFn>, tweak: impl FnOnce(&mut Options)) -> (Arc<Service>, Arc<FakeClock>) {
    let clock = Arc::new(FakeClock::new(at(1000)));
    let mut opts = Options {
        collectors: Collectors { collect: Some(collect), classify },
        clock: clock.clone(),
        ttl: Duration::ZERO,
        timeout: Duration::ZERO,
        interval: Duration::ZERO,
        answer_within: Duration::ZERO,
        grace: Duration::ZERO,
    };
    tweak(&mut opts);
    (Service::new(opts).expect("a service"), clock)
}

fn plain(calls: &Arc<AtomicU32>) -> (Arc<Service>, Arc<FakeClock>) {
    service(counting(calls), None, |_| {})
}

async fn eventually(what: &str, cond: impl Fn() -> bool) {
    for _ in 0..1000 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("{what}");
}

type Gate = Arc<Mutex<Option<std_mpsc::Receiver<()>>>>;

fn gate() -> (std_mpsc::Sender<()>, Gate) {
    let (tx, rx) = std_mpsc::channel();
    (tx, Arc::new(Mutex::new(Some(rx))))
}

fn wait_gate(g: &Gate) {
    let rx = lock(g).take();
    if let Some(rx) = rx {
        let _ = rx.recv();
    }
}

// Go: TestListCachesWithinTTLAndExpires.
#[tokio::test]
async fn list_caches_within_the_ttl_and_expires() {
    let calls = Arc::new(AtomicU32::new(0));
    let (s, clock) = plain(&calls);
    let a = s.list(None, false).await.expect("a");
    clock.advance(DEFAULT_TTL - Duration::from_millis(1));
    let b = s.list(None, false).await.expect("b");
    assert!(calls.load(Ordering::SeqCst) == 1 && a.sampled_at == b.sampled_at, "calls={}", calls.load(Ordering::SeqCst));
    clock.advance(Duration::from_millis(1));
    let c = s.list(None, false).await.expect("c");
    assert_eq!((calls.load(Ordering::SeqCst), c.processes[0].pid), (2, 2));
}

// Go: TestListRefreshBypassesCache.
#[tokio::test]
async fn refresh_bypasses_the_cache() {
    let calls = Arc::new(AtomicU32::new(0));
    let (s, _) = plain(&calls);
    s.list(None, false).await.expect("first");
    s.list(None, true).await.expect("refresh");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

// Go: TestListSingleFlight.
#[tokio::test]
async fn concurrent_lists_share_one_collection() {
    let calls = Arc::new(AtomicU32::new(0));
    let (release, rx) = gate();
    let seen = Arc::clone(&calls);
    let (s, _) = service(
        Arc::new(move |_| {
            seen.fetch_add(1, Ordering::SeqCst);
            wait_gate(&rx);
            Ok(vec![info(1, 0)])
        }),
        None,
        |_| {},
    );
    let callers: Vec<_> = (0..8)
        .map(|i| {
            let s = Arc::clone(&s);
            tokio::spawn(async move { s.list(None, i % 2 == 0).await })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(release);
    for c in callers {
        assert_eq!(c.await.expect("join").expect("snapshot").processes.len(), 1);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

// Go: TestListHungCollectorTimesOutAndReleases.
#[tokio::test]
async fn a_hung_collector_times_out_and_the_next_call_collects_again() {
    let (release, rx) = gate();
    let hang = Arc::new(AtomicBool::new(true));
    let h = Arc::clone(&hang);
    let (s, _) = service(
        Arc::new(move |_| {
            if h.load(Ordering::SeqCst) {
                wait_gate(&rx);
            }
            Ok(vec![info(1, 0)])
        }),
        None,
        |o| o.timeout = Duration::from_millis(30),
    );
    let err = s.list(None, false).await.expect_err("deadline");
    assert_eq!(err, "process list: collection timed out after 30ms: context deadline exceeded");
    hang.store(false, Ordering::SeqCst);
    assert_eq!(s.list(None, false).await.expect("collects again").processes.len(), 1);
    drop(release);
}

// Go: TestListPanicReturnsErrorToAllWaiters.
#[tokio::test]
async fn a_panic_is_an_error_for_every_waiter() {
    let (release, rx) = gate();
    let (s, _) = service(
        Arc::new(move |_| {
            wait_gate(&rx);
            panic!("boom")
        }),
        None,
        |_| {},
    );
    let callers: Vec<_> = (0..3)
        .map(|_| {
            let s = Arc::clone(&s);
            tokio::spawn(async move { s.list(None, false).await })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(30)).await;
    drop(release);
    for c in callers {
        assert_eq!(c.await.expect("join").expect_err("panic"), "process list: collector panicked: boom");
    }
}

// Go: TestListCancelledCallerReturns.
#[tokio::test]
async fn a_caller_that_goes_away_is_released() {
    let (release, rx) = gate();
    let (s, _) = service(
        Arc::new(move |_| {
            wait_gate(&rx);
            Ok(vec![info(1, 0)])
        }),
        None,
        |_| {},
    );
    let (trigger, gone) = signal();
    let waiter = tokio::spawn({
        let s = Arc::clone(&s);
        async move { s.list(Some(&gone), false).await }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    trigger.fire();
    assert_eq!(waiter.await.expect("join").expect_err("canceled"), "process list: context canceled");
    drop(release);
}

// Go: TestPayloadMatchesCLIRows.
#[tokio::test]
async fn the_payload_is_the_cli_rows_sorted_by_rss() {
    let rows = || {
        vec![
            Info { pid: 1, user: "u".into(), command: "a".into(), full_command_line: "a -x".into(), rss_kib: 100, ..Info::default() },
            Info {
                pid: 2,
                ppid: 1,
                command: "b".into(),
                full_command_line: "b".into(),
                rss_kib: 900,
                thread_count: 4,
                vsz_bytes: 7,
                ..Info::default()
            },
        ]
    };
    let (s, _) = service(Arc::new(move |_| Ok(rows())), None, |_| {});
    let snap = s.list(None, false).await.expect("snapshot");
    let mut want = rows();
    want.reverse();
    assert_eq!(gojson::to_vec(&snap.processes).expect("rows"), gojson::to_vec(&want).expect("want"));
    let json: serde_json::Value = serde_json::from_slice(&gojson::to_vec(&snap).expect("snapshot")).expect("json");
    assert_eq!(json.as_object().map(|o| o.len()), Some(2), "{json}");
    assert!(json["sampled_at"].is_string());
}

// Go: TestEmptyCollectionIsErrorNotCached.
#[tokio::test]
async fn a_failed_collection_is_not_cached() {
    let calls = Arc::new(AtomicU32::new(0));
    let fail = Arc::new(AtomicBool::new(true));
    let (c, f) = (Arc::clone(&calls), Arc::clone(&fail));
    let (s, clock) = service(
        Arc::new(move |_| {
            c.fetch_add(1, Ordering::SeqCst);
            if f.load(Ordering::SeqCst) { Err(NO_PROCESSES.to_string()) } else { Ok(vec![info(1, 0)]) }
        }),
        None,
        |_| {},
    );
    assert_eq!(s.list(None, false).await.expect_err("fails"), NO_PROCESSES);
    fail.store(false, Ordering::SeqCst);
    clock.advance(Duration::from_millis(1));
    let snap = s.list(None, false).await.expect("collects again");
    assert_eq!((snap.processes.len(), calls.load(Ordering::SeqCst)), (1, 2));
}

// Go: TestListServesStaleSnapshotOnOverrunAndFailure.
#[tokio::test]
async fn an_overrun_or_a_failure_serves_the_last_snapshot_marked_stale() {
    let calls = Arc::new(AtomicU32::new(0));
    let (release, rx) = std_mpsc::channel::<()>();
    let rx = Arc::new(Mutex::new(Some(rx)));
    let fail = Arc::new(AtomicBool::new(false));
    let (c, f) = (Arc::clone(&calls), Arc::clone(&fail));
    let (s, clock) = service(
        Arc::new(move |token| {
            let n = c.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 1 {
                return Ok(vec![info(1, 0)]);
            }
            if f.load(Ordering::SeqCst) {
                return Err("ps: exit 1".into());
            }
            let rx = lock(&rx).take();
            if let Some(rx) = rx {
                while !token.is_cancelled() {
                    if rx.recv_timeout(Duration::from_millis(5)).is_ok() || rx.try_recv() == Err(std_mpsc::TryRecvError::Disconnected) {
                        return Ok(vec![info(i64::from(n), 0)]);
                    }
                }
            }
            Err("context canceled".into())
        }),
        None,
        |o| o.answer_within = Duration::from_millis(20),
    );
    let first = s.list(None, false).await.expect("first");
    assert!(!first.stale);
    clock.advance(Duration::from_secs(60));
    let snap = s.list(None, false).await.expect("overrun");
    assert!(snap.stale && snap.processes[0].pid == 1 && snap.sampled_at == first.sampled_at, "{snap:?}");
    assert_eq!(snap.stale_reason, "collection still running after 20ms");
    drop(release);
    eventually("the finished collection", || !lock(&s.state).plain.inflight.is_some()).await;
    let fresh = s.list(None, false).await.expect("fresh");
    assert!(!fresh.stale && fresh.processes[0].pid == 2, "{fresh:?}");
    fail.store(true, Ordering::SeqCst);
    clock.advance(Duration::from_secs(60));
    let snap = s.list(None, true).await.expect("failure");
    assert!(snap.stale && snap.stale_reason == "ps: exit 1", "{snap:?}");
}

// ---- classification ----

// Go: TestClassifySingleFlightAndCache.
#[tokio::test]
async fn classification_is_single_flight_and_cached() {
    let (collect, cls) = (Arc::new(AtomicU32::new(0)), Arc::new(AtomicU32::new(0)));
    let (release, rx) = gate();
    let inner = classifying(&cls);
    let (s, _) = service(
        counting(&collect),
        Some(Arc::new(move |t, rows| {
            wait_gate(&rx);
            inner(t, rows)
        })),
        |_| {},
    );
    let callers: Vec<_> = (0..8)
        .map(|_| {
            let s = Arc::clone(&s);
            tokio::spawn(async move { s.list_classified(None, false).await })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(release);
    for c in callers {
        assert_eq!(c.await.expect("join").expect("snapshot").processes[0].role, Role::App);
    }
    s.list_classified(None, false).await.expect("cached");
    assert_eq!((cls.load(Ordering::SeqCst), collect.load(Ordering::SeqCst)), (1, 1));
}

// Go: TestPlainNeverClassifiesAndVariantsAreSeparate.
#[tokio::test]
async fn a_plain_call_never_classifies_and_the_variants_are_separate() {
    let (collect, cls) = (Arc::new(AtomicU32::new(0)), Arc::new(AtomicU32::new(0)));
    let (s, _) = service(counting(&collect), Some(classifying(&cls)), |_| {});
    let plain = s.list(None, false).await.expect("plain");
    assert!(cls.load(Ordering::SeqCst) == 0 && plain.processes[0].role == Role::default());
    let class = s.list_classified(None, false).await.expect("classified");
    assert!(class.processes[0].role == Role::App && cls.load(Ordering::SeqCst) == 1);
    assert_eq!(collect.load(Ordering::SeqCst), 1, "a classified request recollected a fresh plain snapshot");
    let again = s.list(None, false).await.expect("plain again");
    assert!(again.processes[0].role == Role::default() && again.processes[0].app.is_none(), "classification leaked into the plain cache");
    let c2 = s.list_classified(None, false).await.expect("classified again");
    assert!(c2.processes[0].role == Role::App && cls.load(Ordering::SeqCst) == 1);
}

// Go: TestClassifiedPayloadMatchesCLIRows.
#[tokio::test]
async fn the_classified_payload_is_the_cli_rows_with_the_classify_fields() {
    let rows = || {
        vec![
            Info { pid: 1, command: "a".into(), rss_kib: 100, ..Info::default() },
            Info { pid: 2, command: "b".into(), rss_kib: 900, ..Info::default() },
        ]
    };
    let cls = Arc::new(AtomicU32::new(0));
    let (s, _) = service(Arc::new(move |_| Ok(rows())), Some(classifying(&cls)), |_| {});
    let snap = s.list_classified(None, false).await.expect("snapshot");
    let mut want = rows();
    want.reverse();
    mark_app(&mut want);
    assert_eq!(gojson::to_vec(&snap.processes).expect("rows"), gojson::to_vec(&want).expect("want"));
    assert_eq!(snap.warning, "");
}

// Go: TestClassifierErrorKeepsRowsWithWarning.
#[tokio::test]
async fn a_classifier_error_or_panic_keeps_the_rows_with_a_warning() {
    let calls = Arc::new(AtomicU32::new(0));
    let cases: [(&str, ClassifyFn, &str); 2] = [
        ("error", Arc::new(|_, _| Err("boom".into())), "classify: boom (remaining processes left unknown)"),
        ("panic", Arc::new(|_, _| panic!("boom")), "classify: classifier panicked: boom (remaining processes left unknown)"),
    ];
    for (name, f, warning) in cases {
        let (s, _) = service(counting(&calls), Some(f), |_| {});
        let snap = s.list_classified(None, false).await.expect(name);
        assert!(snap.processes.len() == 1 && snap.processes[0].role == Role::default(), "{name}: {snap:?}");
        assert_eq!(snap.warning, warning, "{name}");
    }
}

// Go: TestClassifierTimeoutKeepsRowsWithWarning.
#[tokio::test]
async fn a_classifier_timeout_keeps_the_rows_with_a_warning() {
    let collect = Arc::new(AtomicU32::new(0));
    let (release, rx) = gate();
    let (s, _) = service(
        counting(&collect),
        Some(Arc::new(move |_, _| {
            wait_gate(&rx);
            Ok(())
        })),
        |o| {
            o.timeout = Duration::from_millis(30);
            o.grace = Duration::from_millis(20);
        },
    );
    let snap = s.list_classified(None, false).await.expect("snapshot");
    assert_eq!(snap.processes.len(), 1);
    assert_eq!(snap.warning, "classify: timed out after 30ms: context deadline exceeded (remaining processes left unknown)");
    drop(release);
}

// Go: TestClassifierTimeoutGraceKeepsPartialResults.
#[tokio::test]
async fn a_classifier_that_finishes_inside_the_grace_keeps_its_partial_results() {
    let collect = Arc::new(AtomicU32::new(0));
    let (s, _) = service(
        counting(&collect),
        Some(Arc::new(|token, rows| {
            rows[0].role = Role::App;
            while !token.is_cancelled() {
                std::thread::sleep(Duration::from_millis(2));
            }
            std::thread::sleep(Duration::from_millis(40)); // finishing in-flight work after the deadline
            Err("context canceled".into())
        })),
        |o| o.timeout = Duration::from_millis(30),
    );
    let snap = s.list_classified(None, false).await.expect("snapshot");
    assert!(!snap.warning.is_empty() && snap.processes[0].role == Role::App, "partial results lost: {snap:?}");
}

// Go: TestClassifiedRequestPropagatesCollectionError.
#[tokio::test]
async fn a_classified_call_fails_with_the_collection() {
    let cls = Arc::new(AtomicU32::new(0));
    let (s, _) = service(Arc::new(|_| Err("ps failed".into())), Some(classifying(&cls)), |_| {});
    assert_eq!(s.list_classified(None, false).await.expect_err("fails"), "ps failed");
    assert_eq!(cls.load(Ordering::SeqCst), 0);
}

// Go: TestSlowClassificationDoesNotExpireCache.
#[tokio::test]
async fn slow_classification_does_not_expire_the_cache() {
    let (collect, cls) = (Arc::new(AtomicU32::new(0)), Arc::new(AtomicU32::new(0)));
    let clock = Arc::new(FakeClock::new(at(1000)));
    let (c, k) = (Arc::clone(&clock), classifying(&cls));
    let s = Service::new(Options {
        collectors: Collectors {
            collect: Some(counting(&collect)),
            classify: Some(Arc::new(move |t, rows| {
                c.advance(5 * DEFAULT_TTL); // classification outlasts the TTL
                k(t, rows)
            })),
        },
        clock: clock.clone(),
        ttl: Duration::ZERO,
        timeout: Duration::ZERO,
        interval: Duration::ZERO,
        answer_within: Duration::ZERO,
        grace: Duration::ZERO,
    })
    .expect("a service");
    let first = s.list_classified(None, false).await.expect("first");
    let second = s.list_classified(None, false).await.expect("second");
    assert!(cls.load(Ordering::SeqCst) == 1 && collect.load(Ordering::SeqCst) == 1 && second.sampled_at == first.sampled_at);
    assert_eq!(first.sampled_at.instant, at(1000), "sampled_at moved off the collection time");
    clock.advance(DEFAULT_TTL);
    s.list_classified(None, false).await.expect("third");
    assert_eq!(cls.load(Ordering::SeqCst), 2, "the classified cache never expires");
}

// ---- over the socket ----

fn serve(svc: &Arc<Service>) -> (RunningServer, Client) {
    let dir = ShortDir::new();
    let server = Server::new(RunningServer::options(&dir));
    svc.register(&server);
    let running = RunningServer::start(dir, &server);
    let client = running.client();
    (running, client)
}

fn updates(client: &Client) -> std_mpsc::Receiver<Snapshot2> {
    let (tx, rx) = std_mpsc::channel();
    client.on_notification(move |method, params| {
        if method == NOTIFY_UPDATE
            && let Some(p) = params
            && let Ok(s) = serde_json::from_str::<Snapshot2>(p.get())
        {
            let _ = tx.send(s);
        }
    });
    rx
}

/// What a client reads of a snapshot.
#[derive(serde::Deserialize, Debug, Default)]
struct Snapshot2 {
    #[serde(default)]
    processes: Vec<Info>,
    #[serde(default)]
    sampled_at: String,
}

const T: Duration = Duration::from_secs(5);

// Go: TestMethodsOverDaemonSocket.
#[test]
fn list_and_subscribe_work_over_the_daemon_socket() {
    let (s, _) = service(Arc::new(|_| Ok(vec![info(1, 1), info(2, 2)])), None, |o| {
        o.interval = Duration::from_millis(10);
        o.ttl = Duration::from_millis(1);
        o.clock = Arc::new(SystemClock);
    });
    let (mut running, client) = serve(&s);
    let st = client.status(T).expect("status");
    for m in [METHOD_LIST, METHOD_SUBSCRIBE] {
        assert!(st.methods.iter().any(|x| x == m), "daemon.status methods {:?} missing {m}", st.methods);
    }
    let snap: Snapshot2 = client.call(METHOD_LIST, Some(&BTreeMap::from([("refresh", true)])), T).expect("list");
    assert!(snap.processes.len() == 2 && snap.processes[0].pid == 2 && !snap.sampled_at.is_empty(), "{snap:?}");
    let rx = updates(&client);
    let sub: BTreeMap<String, bool> = client.call::<(), _>(METHOD_SUBSCRIBE, None, T).expect("subscribe");
    assert_eq!(sub.get("subscribed"), Some(&true));
    assert_eq!(rx.recv_timeout(T).expect("process.update").processes.len(), 2);
    client.close();
    assert!(wait_until(T, || s.subscribers() == 0), "subscriber not removed on disconnect");
    running.stop().expect("clean stop");
}

// Go: TestNoCollectionWithoutSubscribers and TestSubscribeStreamsThenStopsOnDone.
#[test]
fn collection_runs_only_while_someone_is_subscribed() {
    let calls = Arc::new(AtomicU32::new(0));
    let (s, _) = service(counting(&calls), None, |o| {
        o.interval = Duration::from_millis(10);
        o.ttl = Duration::from_millis(1);
        o.clock = Arc::new(SystemClock);
    });
    let (_running, client) = serve(&s);
    std::thread::sleep(Duration::from_millis(60));
    assert_eq!((calls.load(Ordering::SeqCst), s.subscribers()), (0, 0), "collected with zero clients");
    let rx = updates(&client);
    let _: BTreeMap<String, bool> = client.call::<(), _>(METHOD_SUBSCRIBE, None, T).expect("subscribe");
    for _ in 0..2 {
        rx.recv_timeout(T).expect("an update");
    }
    client.close();
    assert!(wait_until(T, || s.subscribers() == 0), "subscriber not removed");
    std::thread::sleep(Duration::from_millis(60)); // let an in-flight collection finish
    let n = calls.load(Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(120));
    assert_eq!(calls.load(Ordering::SeqCst), n, "collection continued after the last subscriber left");
}

// Go: TestSubscribeSkipsFailedTicks.
#[test]
fn failed_ticks_push_no_update() {
    let calls = Arc::new(AtomicU32::new(0));
    let c = Arc::clone(&calls);
    let (s, _) = service(
        Arc::new(move |_| if c.fetch_add(1, Ordering::SeqCst) < 2 { Err(NO_PROCESSES.into()) } else { Ok(vec![info(9, 0)]) }),
        None,
        |o| {
            o.interval = Duration::from_millis(10);
            o.ttl = Duration::from_millis(1);
            o.clock = Arc::new(SystemClock);
        },
    );
    let (_running, client) = serve(&s);
    let rx = updates(&client);
    let _: BTreeMap<String, bool> = client.call::<(), _>(METHOD_SUBSCRIBE, None, T).expect("subscribe");
    let snap = rx.recv_timeout(T).expect("an update");
    assert!(snap.processes.len() == 1 && calls.load(Ordering::SeqCst) >= 3, "pushed an empty or failed update: {snap:?}");
}

// Go: TestSubscribeMixedVariants, TestSubscribePlainOnlyNeverClassifies and
// TestSubscribeVariantsShareOneSnapshotPerTick.
#[test]
fn subscribers_get_their_variant_and_the_variants_share_a_snapshot() {
    let (collect, cls) = (Arc::new(AtomicU32::new(0)), Arc::new(AtomicU32::new(0)));
    let (s, _) = service(counting(&collect), Some(classifying(&cls)), |o| {
        o.interval = Duration::from_millis(30);
        o.ttl = Duration::from_millis(1);
        o.clock = Arc::new(SystemClock);
    });
    let (_running, plain_client) = serve(&s);
    let plain = updates(&plain_client);
    let _: BTreeMap<String, bool> = plain_client.call::<(), _>(METHOD_SUBSCRIBE, None, T).expect("plain subscribe");
    for _ in 0..2 {
        assert!(plain.recv_timeout(T).expect("a plain update").processes[0].role == Role::default());
    }
    assert_eq!(cls.load(Ordering::SeqCst), 0, "the classifier ran for plain-only subscribers");
    let class_client = Client::dial(&_running.paths.socket).expect("dial");
    let class = updates(&class_client);
    let _: BTreeMap<String, bool> =
        class_client.call(METHOD_SUBSCRIBE, Some(&BTreeMap::from([("classify", true)])), T).expect("classified subscribe");
    for _ in 0..3 {
        let a = plain.recv_timeout(T).expect("plain");
        assert!(a.processes[0].role == Role::default(), "a plain subscriber got classified rows");
        let b = class.recv_timeout(T).expect("classified");
        assert!(b.processes[0].role == Role::App, "a classified subscriber got plain rows");
    }
    assert!(cls.load(Ordering::SeqCst) >= 2 && cls.load(Ordering::SeqCst) <= collect.load(Ordering::SeqCst));
}

// ---- shutdown during a slow cold classification (#922) ----

/// A classifier that runs until its token is cancelled (or `release` is set, so a regression
/// cannot hang the test binary), recording that it started and whether the token tripped.
fn slow_classifier(started: &Arc<AtomicBool>, tripped: &Arc<AtomicBool>, release: &Arc<AtomicBool>, honor: bool) -> ClassifyFn {
    let (started, tripped, release) = (Arc::clone(started), Arc::clone(tripped), Arc::clone(release));
    Arc::new(move |token, _| {
        started.store(true, Ordering::SeqCst);
        let give_up = std::time::Instant::now() + Duration::from_secs(60);
        while !release.load(Ordering::SeqCst) && std::time::Instant::now() < give_up {
            if token.is_cancelled() {
                tripped.store(true, Ordering::SeqCst);
                if honor {
                    return Err("context canceled".into());
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    })
}

/// Starts a classified `process.list` that blocks in the classifier, stops the server the way
/// SIGTERM does (its cancel future resolves) and returns how long the stop took.
fn stop_during_classification(honor: bool) -> (Duration, Arc<AtomicBool>, Arc<AtomicBool>) {
    let (started, tripped, release) =
        (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    let classify = slow_classifier(&started, &tripped, &release, honor);
    let (s, _) = service(Arc::new(|_| Ok(vec![info(1, 1)])), Some(classify), |o| {
        o.timeout = Duration::from_secs(60);
        o.clock = Arc::new(SystemClock);
    });
    let (mut running, client) = serve(&s);
    let caller = std::thread::spawn(move || {
        let _ = client.call::<_, Snapshot2>(METHOD_LIST, Some(&BTreeMap::from([("classify", true)])), Duration::from_secs(30));
    });
    assert!(wait_until(T, || started.load(Ordering::SeqCst)), "classification did not start");
    let begun = std::time::Instant::now();
    running.stop().expect("clean stop");
    let took = begun.elapsed();
    let _ = caller.join();
    (took, tripped, release)
}

#[test]
fn shutdown_cancels_a_slow_classification_and_returns_promptly() {
    let (took, tripped, release) = stop_during_classification(true);
    release.store(true, Ordering::SeqCst);
    assert!(tripped.load(Ordering::SeqCst), "the classifier's token was not cancelled on shutdown");
    // Well under the runtime's shutdown timeout: the token, not the timeout, ended the job.
    assert!(took < crate::server::RUNTIME_SHUTDOWN_TIMEOUT, "stop took {took:?}");
}

#[test]
fn shutdown_does_not_wait_for_a_classifier_that_ignores_its_token() {
    let (took, tripped, release) = stop_during_classification(false);
    release.store(true, Ordering::SeqCst);
    assert!(tripped.load(Ordering::SeqCst), "the classifier's token was not cancelled on shutdown");
    assert!(took < crate::server::RUNTIME_SHUTDOWN_TIMEOUT + Duration::from_secs(2), "stop took {took:?}");
}
