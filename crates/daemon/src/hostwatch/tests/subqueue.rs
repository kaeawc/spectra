//! A subscriber that falls behind keeps the newest sample (#948).

use std::sync::Arc;

use spectra_base::proc::CancelToken;

use super::common::{SequenceCollector, TestStore, base_sample, test_db};
use crate::hostwatch::service::Notification;
use crate::hostwatch::subqueue::{self, CAPACITY};
use crate::hostwatch::{Alert, Event, Sample, Service, ServiceOptions};

fn sample(load1: f64) -> Notification {
    Notification::Sample(Sample { load1, ..Sample::default() })
}

fn event(id: &str) -> Notification {
    Notification::Event(Event::new("fired", Alert { id: id.to_string(), ..Alert::default() }))
}

fn load(n: &Notification) -> f64 {
    match n {
        Notification::Sample(s) => s.load1,
        Notification::Event(_) => f64::NAN,
    }
}

fn drain(rx: &mut subqueue::Receiver) -> Vec<Notification> {
    std::iter::from_fn(|| rx.try_recv()).collect()
}

#[test]
fn a_full_queue_drops_its_oldest_sample_and_keeps_the_newest() {
    let (tx, mut rx) = subqueue::with_capacity(4);
    for i in 0..4 {
        assert!(tx.push(sample(f64::from(i))).is_none(), "room for {i}");
    }
    for i in 4..60 {
        let evicted = tx.push(sample(f64::from(i))).expect("a full queue evicts");
        assert_eq!(load(&evicted), f64::from(i - 4), "the oldest goes first");
    }
    let got: Vec<f64> = drain(&mut rx).iter().map(load).collect();
    assert_eq!(got, [56.0, 57.0, 58.0, 59.0]);
}

#[test]
fn queued_events_outlive_the_samples_around_them() {
    let (tx, mut rx) = subqueue::with_capacity(3);
    tx.push(sample(1.0));
    tx.push(event("a"));
    tx.push(sample(2.0));
    assert_eq!(tx.push(sample(3.0)).as_ref().map(load), Some(1.0));
    assert_eq!(tx.push(sample(4.0)).as_ref().map(load), Some(2.0));
    let got = drain(&mut rx);
    assert!(matches!(&got[0], Notification::Event(e) if e.alert.id == "a"), "{got:?}");
    assert_eq!(got[1..].iter().map(load).collect::<Vec<_>>(), [3.0, 4.0]);
}

#[test]
fn a_queue_of_only_events_drops_the_oldest_and_still_takes_the_new_sample() {
    let (tx, mut rx) = subqueue::with_capacity(2);
    tx.push(event("a"));
    tx.push(event("b"));
    let evicted = tx.push(sample(9.0)).expect("evicts");
    assert!(matches!(&evicted, Notification::Event(e) if e.alert.id == "a"), "{evicted:?}");
    let got = drain(&mut rx);
    assert!(matches!(&got[0], Notification::Event(e) if e.alert.id == "b"), "{got:?}");
    assert_eq!(load(&got[1]), 9.0);
}

#[test]
fn the_receiver_drains_then_ends_when_the_sender_goes() {
    let (tx, mut rx) = subqueue::channel();
    tx.push(sample(1.0));
    drop(tx);
    assert_eq!(rx.blocking_recv().as_ref().map(load), Some(1.0));
    assert!(rx.blocking_recv().is_none());
}

#[test]
fn an_async_receiver_is_woken_by_a_push_from_another_thread() {
    let rt = tokio::runtime::Builder::new_current_thread().build().expect("runtime");
    let (tx, mut rx) = subqueue::channel();
    // Whether the push lands before or after the receiver waits, it is received.
    let pusher = std::thread::spawn(move || {
        tx.push(sample(7.0));
        tx
    });
    assert_eq!(rt.block_on(rx.recv()).as_ref().map(load), Some(7.0));
    drop(pusher.join().expect("pusher"));
    assert!(rt.block_on(rx.recv()).is_none(), "ends once the sender is gone");
}

#[test]
fn a_dropped_receiver_takes_nothing_more() {
    let (tx, rx) = subqueue::with_capacity(1);
    drop(rx);
    assert!(tx.push(sample(1.0)).is_none());
    assert!(tx.push(sample(2.0)).is_none(), "nothing is queued, so nothing is evicted");
}

// The daemon side of the daemon_live flake: a subscriber that reads nothing while the service
// ticks far past its queue still finds the newest sample at the end of its queue.
#[test]
fn a_stalled_subscriber_gets_the_newest_tick_from_the_service() {
    let (db, _dir) = test_db();
    let n = i64::try_from(CAPACITY).expect("small") * 4;
    let samples = (0..n).map(|i| Sample { load1: 100.0 + i as f64, ..base_sample(i) }).collect();
    let svc = Service::new(ServiceOptions {
        store: Some(TestStore::new(db)),
        collector: Some(Arc::new(SequenceCollector::new(samples))),
        ..ServiceOptions::default()
    });
    let (id, mut rx) = svc.add_subscriber_for_test(true);
    for _ in 0..n {
        svc.tick(&CancelToken::new()).expect("tick");
    }
    let got: Vec<f64> = drain(&mut rx).iter().filter(|m| matches!(m, Notification::Sample(_))).map(load).collect();
    assert!(got.len() <= CAPACITY, "the queue grew past its bound: {}", got.len());
    assert_eq!(got.last().copied(), Some(100.0 + (n - 1) as f64), "the newest sample was dropped: {got:?}");
    svc.unsubscribe_for_test(id);
}
