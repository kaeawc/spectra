#![allow(clippy::disallowed_methods)] // real threads and waits around the collectors

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;

use spectra_base::clock::FakeClock;

use super::*;
use crate::server::{Trigger, signal};

const SECOND: Duration = Duration::from_secs(1);

fn raw(text: &str) -> Box<RawValue> {
    RawValue::from_string(text.to_string()).expect("json")
}

fn start() -> Timestamp {
    Timestamp::from_second(1000).expect("timestamp")
}

fn policy(ttl: Duration, stale: Duration) -> Policy {
    Policy {
        name: "memory.current".into(),
        ttl,
        stale,
        timeout: Duration::from_secs(20),
        answer_within: Duration::from_secs(3),
        mark_stale: true,
    }
}

fn cache(policy: Policy, collect: CollectFn) -> (Arc<Cached>, Arc<FakeClock>) {
    let clock = Arc::new(FakeClock::new(start()));
    (Cached::new(policy, collect, clock.clone()), clock)
}

fn counting(calls: &Arc<AtomicU32>) -> CollectFn {
    let calls = Arc::clone(calls);
    Arc::new(move |_| Ok(raw(&(calls.fetch_add(1, Ordering::SeqCst) + 1).to_string())))
}

/// Answers the first collection at once; the later ones wait for `release` or fail.
fn after_first(calls: &Arc<AtomicU32>, release: Option<mpsc::Receiver<()>>, fail: bool) -> CollectFn {
    let calls = Arc::clone(calls);
    let release = Mutex::new(release);
    Arc::new(move |token| {
        let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
        if n == 1 {
            return Ok(raw(&format!("{{\"n\":{n}}}")));
        }
        if fail {
            return Err("vm_stat: exit 1".into());
        }
        let rx = lock(&release).take().expect("one release");
        loop {
            match rx.recv_timeout(Duration::from_millis(5)) {
                Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(raw(&format!("{{\"n\":{n}}}"))),
                Err(mpsc::RecvTimeoutError::Timeout) if token.is_cancelled() => return Err("context canceled".into()),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
    })
}

fn never() -> Signal {
    let (trigger, gone) = signal();
    std::mem::forget(trigger);
    gone
}

fn parsed(r: &Result<Box<RawValue>, String>) -> serde_json::Value {
    serde_json::from_str(r.as_ref().expect("reply").get()).expect("json")
}

async fn eventually<F: Fn() -> bool>(what: &str, cond: F) {
    for _ in 0..1000 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("{what}");
}

// Go: TestTTLHitAndExpiryPerMethod.
#[tokio::test]
async fn a_hit_within_the_ttl_and_a_recollection_past_the_window() {
    for (ttl, stale) in [(2 * SECOND, Duration::ZERO), (5 * SECOND, 120 * SECOND), (15 * SECOND, 300 * SECOND)] {
        let calls = Arc::new(AtomicU32::new(0));
        let (c, clock) = cache(policy(ttl, stale), counting(&calls));
        let a = c.get(&never(), false).await.expect("cold");
        clock.advance(ttl - Duration::from_millis(1));
        let b = c.get(&never(), false).await.expect("hit");
        assert_eq!((calls.load(Ordering::SeqCst), a.get(), b.get()), (1, "1", "1"), "ttl {ttl:?}");
        clock.advance(Duration::from_millis(1) + stale);
        let d = c.get(&never(), false).await.expect("recollect");
        assert_eq!((calls.load(Ordering::SeqCst), d.get()), (2, "2"), "ttl {ttl:?}");
    }
}

// Go: TestRefreshBypassesCache.
#[tokio::test]
async fn refresh_bypasses_the_cache() {
    let calls = Arc::new(AtomicU32::new(0));
    let (c, _) = cache(policy(5 * SECOND, 120 * SECOND), counting(&calls));
    c.get(&never(), false).await.expect("first");
    c.get(&never(), true).await.expect("refresh");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

// Go: TestSingleFlight.
#[tokio::test]
async fn concurrent_callers_share_one_collection() {
    let calls = Arc::new(AtomicU32::new(0));
    let (release, rx) = mpsc::channel::<()>();
    let rx = Mutex::new(Some(rx));
    let seen = Arc::clone(&calls);
    let (c, _) = cache(
        policy(2 * SECOND, Duration::ZERO),
        Arc::new(move |_| {
            seen.fetch_add(1, Ordering::SeqCst);
            let rx = lock(&rx).take().expect("one collection");
            let _ = rx.recv();
            Ok(raw("\"ok\""))
        }),
    );
    let mut callers = Vec::new();
    for i in 0..8 {
        let c = Arc::clone(&c);
        callers.push(tokio::spawn(async move { c.get(&never(), i % 2 == 0).await }));
    }
    eventually("a collection started", || calls.load(Ordering::SeqCst) > 0).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    drop(release);
    for caller in callers {
        assert_eq!(caller.await.expect("join").expect("reply").get(), "\"ok\"");
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1, "one shared collection");
}

// Go: TestTimeoutKillsRunner and TestTimeoutReleasesWaitersFromIgnoringCollector.
#[tokio::test]
async fn a_timeout_cancels_the_collector_and_releases_the_waiters() {
    let (seen_tx, seen) = mpsc::channel();
    let seen_tx = Mutex::new(seen_tx);
    let mut p = policy(2 * SECOND, Duration::ZERO);
    p.timeout = Duration::from_millis(100);
    let (c, _) = cache(
        p,
        Arc::new(move |token| {
            while !token.is_cancelled() {
                std::thread::sleep(Duration::from_millis(2));
            }
            let _ = lock(&seen_tx).send(());
            Err("context canceled".into())
        }),
    );
    let started = std::time::Instant::now();
    let err = c.get(&never(), false).await.expect_err("timeout");
    assert_eq!(err, "memory.current: collection timed out after 100ms: context deadline exceeded");
    assert!(started.elapsed() < Duration::from_secs(5));
    seen.recv_timeout(Duration::from_secs(5)).expect("the collector saw the cancel");
}

#[tokio::test]
async fn a_collector_that_ignores_its_token_still_lets_waiters_go() {
    let (release, rx) = mpsc::channel::<()>();
    let rx = Mutex::new(Some(rx));
    let mut p = policy(2 * SECOND, Duration::ZERO);
    p.timeout = Duration::from_millis(50);
    let (c, _) = cache(
        p,
        Arc::new(move |_| {
            let _ = lock(&rx).take().map(|rx| rx.recv());
            Ok(raw("1"))
        }),
    );
    let err = c.get(&never(), false).await.expect_err("timeout");
    assert!(err.ends_with("context deadline exceeded"), "{err}");
    drop(release);
}

// Go: TestPanicRecovered.
#[tokio::test]
async fn a_panic_becomes_an_error_and_the_next_call_collects_again() {
    let calls = Arc::new(AtomicU32::new(0));
    let seen = Arc::clone(&calls);
    let (c, _) = cache(
        policy(2 * SECOND, Duration::ZERO),
        Arc::new(move |_| {
            if seen.fetch_add(1, Ordering::SeqCst) == 0 {
                panic!("boom");
            }
            Ok(raw("\"fine\""))
        }),
    );
    assert_eq!(c.get(&never(), false).await.expect_err("panic"), "memory.current: collector panicked: boom");
    assert_eq!(c.get(&never(), false).await.expect("fine").get(), "\"fine\"");
}

// Go: TestErrorsAreNotCached and TestNoReadingYetStillErrors.
#[tokio::test]
async fn errors_are_not_cached() {
    let calls = Arc::new(AtomicU32::new(0));
    let seen = Arc::clone(&calls);
    let (c, _) = cache(
        policy(2 * SECOND, Duration::ZERO),
        Arc::new(move |_| if seen.fetch_add(1, Ordering::SeqCst) == 0 { Err("not supported".into()) } else { Ok(raw("\"ok\"")) }),
    );
    assert_eq!(c.get(&never(), false).await.expect_err("first"), "not supported");
    assert_eq!(c.get(&never(), false).await.expect("second").get(), "\"ok\"");
}

// Go: TestWaiterReleasedOnDone.
#[tokio::test]
async fn a_waiter_is_released_when_its_connection_closes() {
    let (release, rx) = mpsc::channel::<()>();
    let rx = Mutex::new(Some(rx));
    let (c, _) = cache(
        policy(2 * SECOND, Duration::ZERO),
        Arc::new(move |_| {
            let _ = lock(&rx).take().map(|rx| rx.recv());
            Ok(raw("1"))
        }),
    );
    let (trigger, gone): (Trigger, Signal) = signal();
    let waiter = tokio::spawn({
        let c = Arc::clone(&c);
        async move { c.get(&gone, false).await }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    trigger.fire();
    let err = tokio::time::timeout(Duration::from_secs(3), waiter).await.expect("released").expect("join").expect_err("canceled");
    assert_eq!(err, "memory.current: context canceled");
    drop(release);
}

// Go: TestOverrunAnswersWithStaleReading.
#[tokio::test]
async fn an_overrun_answers_with_the_stale_reading_and_the_collection_carries_on() {
    let calls = Arc::new(AtomicU32::new(0));
    let (release, rx) = mpsc::channel();
    let mut p = policy(2 * SECOND, Duration::ZERO);
    p.answer_within = Duration::from_millis(20);
    let (c, clock) = cache(p, after_first(&calls, Some(rx), false));
    c.get(&never(), false).await.expect("cold");
    clock.advance(Duration::from_secs(60));
    let r = c.get(&never(), false).await;
    let m = parsed(&r);
    assert_eq!(m["stale"], true);
    assert_eq!(m["n"], 1);
    assert!(m["stale_reason"].as_str().expect("reason").contains("still running"), "{m}");
    assert_eq!(m["sampled_at"], "1970-01-01T00:16:40Z", "when reading 1 was taken");
    assert_eq!(
        r.expect("reply").get(),
        "{\"n\":1,\"sampled_at\":\"1970-01-01T00:16:40Z\",\"stale\":true,\"stale_reason\":\"collection still running after 20ms\"}"
    );
    release.send(()).expect("release");
    eventually("the finished collection", || {
        !c.is_collecting() && lock(&c.state).value.as_ref().is_some_and(|v| v.raw.get() == "{\"n\":2}")
    })
    .await;
    assert_eq!(c.get(&never(), false).await.expect("fresh").get(), "{\"n\":2}");
}

// Go: TestFailedCollectionAnswersWithStaleReading.
#[tokio::test]
async fn a_failed_collection_answers_with_the_stale_reading() {
    let calls = Arc::new(AtomicU32::new(0));
    let (c, clock) = cache(policy(2 * SECOND, Duration::ZERO), after_first(&calls, None, true));
    let _ = c.get(&never(), false).await;
    clock.advance(Duration::from_secs(60));
    for refresh in [false, true] {
        let r = c.get(&never(), refresh).await;
        let m = parsed(&r);
        assert_eq!((&m["stale"], &m["stale_reason"]), (&true.into(), &"vm_stat: exit 1".into()), "refresh={refresh}");
    }
}

// Go: TestStaleKeepsPayloadSampledAt.
#[test]
fn marking_stale_keeps_the_payloads_own_sampled_at_and_skips_non_objects() {
    let at = Timestamp::from_second(1_767_323_045).expect("ts");
    let m = mark_stale(raw("{\"sampled_at\":\"2025-12-31T00:00:00Z\"}"), at, "x").expect("stale");
    assert_eq!(m.get(), "{\"sampled_at\":\"2025-12-31T00:00:00Z\",\"stale\":true,\"stale_reason\":\"x\"}");
    assert_eq!(mark_stale(raw("7"), at, "x").expect("non-object").get(), "7");
    assert_eq!(mark_stale(raw("null"), at, "x").expect("null").get(), "null");
    let escaped = mark_stale(raw("{\"b\":1}"), at, "a<b>&c").expect("escaped");
    assert_eq!(
        escaped.get(),
        "{\"b\":1,\"sampled_at\":\"2026-01-02T03:04:05Z\",\"stale\":true,\"stale_reason\":\"a\\u003cb\\u003e\\u0026c\"}"
    );
}

// Go: TestStaleWhileRevalidate.
#[tokio::test]
async fn a_slow_method_serves_the_old_value_while_one_refresh_runs() {
    for ttl in [5 * SECOND, 15 * SECOND] {
        let calls = Arc::new(AtomicU32::new(0));
        let (release, rx) = mpsc::channel::<()>();
        let rx = Mutex::new(Some(rx));
        let seen = Arc::clone(&calls);
        let (c, clock) = cache(
            policy(ttl, 120 * SECOND),
            Arc::new(move |_| {
                let n = seen.fetch_add(1, Ordering::SeqCst) + 1;
                if n > 1 {
                    let _ = lock(&rx).take().map(|rx| rx.recv());
                }
                Ok(raw(&n.to_string()))
            }),
        );
        assert_eq!(c.get(&never(), false).await.expect("cold").get(), "1");
        clock.advance(ttl);
        // The blocked refresh proves stale callers do not wait for it.
        for _ in 0..5 {
            assert_eq!(c.get(&never(), false).await.expect("stale").get(), "1");
        }
        eventually("one refresh", || calls.load(Ordering::SeqCst) == 2).await;
        drop(release);
        eventually("the refreshed value", || !c.is_collecting()).await;
        assert_eq!(c.get(&never(), false).await.expect("fresh").get(), "2");
        assert_eq!(calls.load(Ordering::SeqCst), 2, "one background refresh");
    }
}

// Go: TestStaleRefreshFailureNotCached.
#[tokio::test]
async fn a_failed_background_refresh_keeps_the_old_value_and_the_next_call_retries() {
    let calls = Arc::new(AtomicU32::new(0));
    let seen = Arc::clone(&calls);
    let (c, clock) = cache(
        policy(15 * SECOND, 300 * SECOND),
        Arc::new(move |_| match seen.fetch_add(1, Ordering::SeqCst) + 1 {
            2 => Err("top failed".into()),
            n => Ok(raw(&n.to_string())),
        }),
    );
    c.get(&never(), false).await.expect("cold");
    clock.advance(15 * SECOND);
    assert_eq!(c.get(&never(), false).await.expect("stale").get(), "1");
    eventually("the failed refresh", || calls.load(Ordering::SeqCst) == 2 && !c.is_collecting()).await;
    assert_eq!(c.get(&never(), false).await.expect("after failure").get(), "1");
    eventually("the retry", || calls.load(Ordering::SeqCst) == 3 && !c.is_collecting()).await;
    assert_eq!(c.get(&never(), false).await.expect("retried").get(), "3");
}

// Go: TestRefreshForcesCollectionWhenStaleServed.
#[tokio::test]
async fn refresh_forces_a_collection_even_while_a_stale_value_could_be_served() {
    let calls = Arc::new(AtomicU32::new(0));
    let (c, _) = cache(policy(15 * SECOND, 300 * SECOND), counting(&calls));
    c.get(&never(), false).await.expect("cold");
    assert_eq!(c.get(&never(), true).await.expect("forced").get(), "2");
}

#[tokio::test]
async fn without_stale_marking_a_failure_is_the_calls_error_and_an_overrun_is_waited_out() {
    let calls = Arc::new(AtomicU32::new(0));
    let (release, rx) = mpsc::channel();
    let mut p = policy(2 * SECOND, Duration::ZERO);
    p.mark_stale = false;
    p.answer_within = Duration::from_millis(20);
    let (c, clock) = cache(p, after_first(&calls, Some(rx), false));
    c.get(&never(), false).await.expect("cold");
    clock.advance(Duration::from_secs(60));
    let waiter = tokio::spawn({
        let c = Arc::clone(&c);
        async move { c.get(&never(), false).await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!waiter.is_finished(), "the call answered before the collection finished");
    release.send(()).expect("release");
    assert_eq!(waiter.await.expect("join").expect("fresh").get(), "{\"n\":2}");
    let failing = Arc::new(AtomicU32::new(0));
    let mut p = policy(2 * SECOND, Duration::ZERO);
    p.mark_stale = false;
    let (c, clock) = cache(p, after_first(&failing, None, true));
    c.get(&never(), false).await.expect("cold");
    clock.advance(Duration::from_secs(60));
    assert_eq!(c.get(&never(), false).await.expect_err("fails"), "vm_stat: exit 1");
}
