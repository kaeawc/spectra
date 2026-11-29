use std::sync::atomic::AtomicUsize;
use std::sync::mpsc::{Receiver, Sender, channel};

use spectra_base::clock::FakeClock;

use super::*;

enum Msg {
    Event,
    Sample(Sample),
}

/// A daemon whose stream the test drives (Go's `fakeStream`).
struct Fake {
    up: bool,
    /// Subscribe fails before any data.
    sub_err: Option<String>,
    /// Subscribe fails after its first sample.
    data_err: Option<String>,
    msgs: Mutex<Receiver<Msg>>,
    tx: Mutex<Sender<Msg>>,
    streams: AtomicUsize,
    subscribed: AtomicUsize,
    locals: AtomicUsize,
    local: Mutex<Sample>,
    current: Sample,
}

impl Fake {
    fn new(up: bool) -> Arc<Fake> {
        let (tx, rx) = channel();
        Arc::new(Fake {
            up,
            sub_err: None,
            data_err: None,
            msgs: Mutex::new(rx),
            tx: Mutex::new(tx),
            streams: AtomicUsize::new(0),
            subscribed: AtomicUsize::new(0),
            locals: AtomicUsize::new(0),
            local: Mutex::new(sample(1.0)),
            current: sample(1.0),
        })
    }

    fn send(&self, m: Msg) {
        let _ = lock(&self.tx).send(m);
    }
}

fn sample(load1: f64) -> Sample {
    Sample { ncpu: 4, load1, memory_pressure: "normal".into(), ..Sample::default() }
}

struct Conn(Arc<Fake>);

impl Drop for Conn {
    fn drop(&mut self) {
        self.0.streams.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Stream for Conn {
    fn subscribe(&mut self, cancel: &Cancel, on_event: &mut dyn FnMut(), on_sample: &mut dyn FnMut(Sample)) -> Result<(), String> {
        let f = Arc::clone(&self.0);
        f.subscribed.fetch_add(1, Ordering::SeqCst);
        if let Some(e) = &f.sub_err {
            return Err(e.clone());
        }
        loop {
            if cancel.is_cancelled() {
                return Ok(());
            }
            let m = lock(&f.msgs).recv_timeout(Duration::from_millis(2));
            match m {
                Ok(Msg::Event) => on_event(),
                Ok(Msg::Sample(s)) => {
                    on_sample(s);
                    if let Some(e) = &f.data_err {
                        return Err(e.clone());
                    }
                }
                Err(_) => {}
            }
        }
    }
}

impl HostWatch for Fake {
    fn current(&self, _: &Cancel) -> Result<(Sample, Vec<Alert>), WatchError> {
        if !self.up {
            return Err(WatchError::Unavailable);
        }
        Ok((self.current.clone(), vec![alert("a1")]))
    }

    fn alerts(&self, _: &Cancel, _: &str, _: i64) -> Result<Option<Vec<Alert>>, WatchError> {
        if !self.up {
            return Err(WatchError::Unavailable);
        }
        Ok(Some(vec![alert("a1")]))
    }

    fn connect(&self) -> Option<Box<dyn Stream>> {
        None
    }

    fn local_sample(&self, _: &Cancel) -> Result<Sample, String> {
        self.locals.fetch_add(1, Ordering::SeqCst);
        Ok(lock(&self.local).clone())
    }
}

/// Connects to the fake through a wrapper, since `connect` needs the `Arc`.
struct Source(Arc<Fake>);

impl HostWatch for Source {
    fn current(&self, c: &Cancel) -> Result<(Sample, Vec<Alert>), WatchError> {
        self.0.current(c)
    }
    fn alerts(&self, c: &Cancel, s: &str, l: i64) -> Result<Option<Vec<Alert>>, WatchError> {
        self.0.alerts(c, s, l)
    }
    fn connect(&self) -> Option<Box<dyn Stream>> {
        self.0.up.then(|| {
            self.0.streams.fetch_add(1, Ordering::SeqCst);
            Box::new(Conn(Arc::clone(&self.0))) as Box<dyn Stream>
        })
    }
    fn local_sample(&self, c: &Cancel) -> Result<Sample, String> {
        self.0.local_sample(c)
    }
}

fn alert(id: &str) -> Alert {
    RawValue::from_string(format!(r#"{{"id":"{id}"}}"#)).expect("json")
}

fn clock() -> Arc<FakeClock> {
    Arc::new(FakeClock::new("2026-11-20T12:00:00Z".parse().expect("t")))
}

/// A hub over `fake` that records the URIs it notifies.
fn hub(fake: &Arc<Fake>, timing: Timing, clock: Arc<FakeClock>) -> (Arc<Hub>, Arc<Mutex<Vec<String>>>) {
    let hub = Arc::new(Hub::new(Arc::new(Source(Arc::clone(fake))), clock, timing));
    let sent = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&sent);
    hub.set_notify(move |uri| lock(&sink).push(uri.to_string()));
    (hub, sent)
}

fn fast() -> Timing {
    Timing {
        poll_interval: Duration::from_millis(10),
        health_min_interval: Duration::from_millis(1),
        alert_debounce: Duration::from_millis(20),
    }
}

/// Waits (up to 5s) for `cond`.
fn wait_for(what: &str, cond: impl Fn() -> bool) {
    let cancel = Cancel::new();
    for _ in 0..1000 {
        if cond() {
            return;
        }
        cancel.wait_timeout(Duration::from_millis(5));
    }
    panic!("timed out waiting for {what}");
}

fn pause(ms: u64) {
    Cancel::new().wait_timeout(Duration::from_millis(ms));
}

fn count(sent: &Mutex<Vec<String>>) -> usize {
    lock(sent).len()
}

/// A hub whose watcher generation 1 is current, without a thread.
fn bare(clock: Arc<FakeClock>) -> (Arc<Hub>, Arc<Mutex<Vec<String>>>) {
    let fake = Fake::new(false);
    let timing = Timing { health_min_interval: Duration::from_secs(10), ..Timing::default() };
    let (hub, sent) = hub(&fake, timing, clock);
    lock(&hub.state).epoch = 1;
    (hub, sent)
}

#[test]
fn health_level_thresholds() {
    let clock = clock();
    let (h, sent) = bare(clock.clone());
    lock(&h.state).counts.insert(HOST_HEALTH_URI.into(), 1);
    let step = |secs: u64, s: &Sample, want: usize| {
        clock.advance(Duration::from_secs(secs));
        h.observe(1, s, true);
        assert_eq!(count(&sent), want, "after load {} {}", s.load1, s.memory_pressure);
    };
    let base = sample(2.0);
    step(0, &base, 0); // baseline
    step(1, &Sample { load1: 5.0, mem_free_pct: 3.0, swap_used_mb: 900.0, ..base.clone() }, 0); // raw values only
    step(1, &sample(6.0), 1); // 1.5 per CPU: hold
    step(20, &sample(5.6), 1); // 1.4 per CPU: still hold
    step(20, &base, 2); // back to admit
    let warn = Sample { memory_pressure: "warn".into(), ..base.clone() };
    step(1, &warn, 2); // inside the minimum interval: held back
    step(1, &warn, 2); // still held back
    step(10, &warn, 3); // sent once the interval has passed
    let hot = Sample { thermal_throttled: true, ..warn };
    step(10, &hot, 4);
    h.observe(1, &hot, false); // the daemon went away: the source is part of the level
    assert_eq!(count(&sent), 4, "a source change inside the interval is held back");
    clock.advance(Duration::from_secs(11));
    h.observe(1, &hot, false);
    assert_eq!(count(&sent), 5);
    h.observe(2, &base, true); // a stale watcher generation is ignored
    assert_eq!(count(&sent), 5);
}

#[test]
fn hysteresis_advances_while_a_notification_is_held_back() {
    let clock = clock();
    let (h, sent) = bare(clock.clone());
    lock(&h.state).counts.insert(HOST_HEALTH_URI.into(), 1);
    h.observe(1, &sample(2.0), true); // baseline admit
    h.observe(1, &sample(7.0), true); // hold, notified
    clock.advance(Duration::from_secs(1));
    h.observe(1, &sample(4.0), true); // 1.0 per CPU releases; the notification is held back
    clock.advance(Duration::from_secs(10));
    h.observe(1, &sample(5.6), true); // 1.4 per CPU: admit, since hold was released
    assert_eq!(count(&sent), 2, "hold then admit");
    assert_eq!(h.level_verdict(true).as_deref(), Some("admit"));
}

#[test]
fn the_verdict_is_served_only_while_health_is_subscribed() {
    let (h, _) = bare(clock());
    lock(&h.state).counts.insert(HOST_HEALTH_URI.into(), 1);
    h.observe(1, &sample(7.0), true);
    assert_eq!(h.level_verdict(true).as_deref(), Some("hold"));
    assert_eq!(h.level_verdict(false), None, "another source");
    {
        let mut st = lock(&h.state);
        st.counts.insert(FIRING_ALERTS_URI.into(), 1); // keeps the watcher running
        Hub::dec(&mut st, HOST_HEALTH_URI);
    }
    assert_eq!(h.level_verdict(true), None);
}

#[test]
fn a_stream_error_change_notifies_the_alerts() {
    let (h, sent) = bare(clock());
    lock(&h.state).counts.insert(FIRING_ALERTS_URI.into(), 1);
    for reason in ["method not found", "method not found", "", ""] {
        h.set_stream_err(1, reason);
    }
    assert_eq!(count(&sent), 2, "one per change of reason");
}

#[test]
fn load_verdict_has_a_hysteresis_band() {
    assert_eq!(load_verdict(6.0, 4, ""), "hold");
    assert_eq!(load_verdict(5.99, 4, ""), "admit");
    assert_eq!(load_verdict(5.6, 4, "hold"), "hold");
    assert_eq!(load_verdict(5.39, 4, "hold"), "admit");
    assert_eq!(load_verdict(9.0, 0, ""), "hold", "no CPUs counts as one");
    assert_eq!(round2(1.005), 1.0);
    assert_eq!(round2(2.5555), 2.56);
}

#[test]
fn watcher_follows_the_daemon_and_stops_with_the_last_subscriber() {
    let fake = Fake::new(true);
    let (h, sent) = hub(&fake, fast(), clock());
    h.add(1, FIRING_ALERTS_URI);
    wait_for("the stream", || fake.streams.load(Ordering::SeqCst) == 1);
    fake.send(Msg::Event);
    wait_for("an update", || count(&sent) == 1);
    assert_eq!(lock(&sent)[0], FIRING_ALERTS_URI);
    h.remove(1, FIRING_ALERTS_URI);
    wait_for("the watcher to stop", || !h.running() && fake.streams.load(Ordering::SeqCst) == 0);
    pause(30);
    assert_eq!(count(&sent), 1);
}

#[test]
fn health_follows_daemon_samples_by_level() {
    let fake = Fake::new(true);
    let (h, sent) = hub(&fake, fast(), clock());
    h.add(1, HOST_HEALTH_URI);
    wait_for("the stream", || fake.streams.load(Ordering::SeqCst) == 1);
    fake.send(Msg::Sample(sample(1.0)));
    fake.send(Msg::Sample(sample(2.0))); // the same level
    pause(40);
    assert_eq!(count(&sent), 0);
    fake.send(Msg::Sample(sample(7.0))); // hold
    wait_for("an update", || count(&sent) == 1);
    fake.send(Msg::Event); // alerts are not subscribed
    pause(40);
    assert_eq!(count(&sent), 1);
    assert_eq!(h.level_verdict(true).as_deref(), Some("hold"));
    h.close();
}

#[test]
fn without_a_daemon_the_host_is_polled_only_while_health_is_subscribed() {
    let fake = Fake::new(false);
    let (h, sent) = hub(&fake, fast(), clock());
    pause(30);
    assert_eq!(fake.locals.load(Ordering::SeqCst), 0);
    h.add(1, FIRING_ALERTS_URI);
    pause(40);
    assert_eq!(fake.locals.load(Ordering::SeqCst), 0, "an alerts-only subscription never samples the host");
    h.add(1, HOST_HEALTH_URI);
    wait_for("local polling", || fake.locals.load(Ordering::SeqCst) >= 3);
    *lock(&fake.local) = sample(7.0);
    wait_for("an update", || count(&sent) == 1);
    assert_eq!(lock(&sent)[0], HOST_HEALTH_URI);
    h.remove(1, HOST_HEALTH_URI);
    h.remove(1, FIRING_ALERTS_URI);
    wait_for("the watcher to stop", || !h.running());
    let before = fake.locals.load(Ordering::SeqCst);
    pause(50);
    assert_eq!(fake.locals.load(Ordering::SeqCst), before, "still polling after unsubscribe");
}

#[test]
fn an_alert_burst_becomes_one_update() {
    let fake = Fake::new(true);
    let (h, sent) = hub(&fake, fast(), clock());
    h.add(1, FIRING_ALERTS_URI);
    wait_for("the stream", || fake.streams.load(Ordering::SeqCst) == 1);
    for _ in 0..5 {
        fake.send(Msg::Event);
    }
    wait_for("the update", || count(&sent) >= 1);
    pause(80);
    assert_eq!(count(&sent), 1);
    h.close();
}

#[test]
fn a_failing_stream_falls_back_to_local_polling() {
    let mut f = Fake::new(true);
    Arc::get_mut(&mut f).expect("unshared").sub_err = Some("method not found".into());
    *lock(&f.local) = Sample { thermal_throttled: true, ..sample(1.0) };
    let (h, _) = hub(&f, Timing { poll_interval: Duration::from_secs(3600), ..fast() }, clock());
    h.add(1, HOST_HEALTH_URI);
    h.add(1, FIRING_ALERTS_URI);
    wait_for("a local poll after the stream failure", || f.locals.load(Ordering::SeqCst) > 0);
    wait_for("the reason", || !h.alerts_unavailable().is_empty());
    let read = h.read_alerts(&Cancel::new()).expect("read");
    let text = read.contents[0].text.clone().unwrap_or_default();
    assert!(text.contains("alerts unavailable") && text.contains("method not found"), "{text}");
    // The daemon's current sample is replaced by the local one while the stream is unusable.
    let health = h.read_health(&Cancel::new()).expect("read").contents[0].text.clone().unwrap_or_default();
    assert!(
        health.contains(r#""thermal_throttled":true"#)
            && health.contains(r#""daemon":"running""#)
            && health.contains(r#""active_alerts":1"#),
        "{health}"
    );
    h.close();
}

#[test]
fn a_stream_that_breaks_after_data_polls_locally() {
    let mut f = Fake::new(true);
    Arc::get_mut(&mut f).expect("unshared").data_err = Some("decode: unexpected EOF".into());
    let (h, _) = hub(&f, Timing { poll_interval: Duration::from_secs(3600), ..fast() }, clock());
    h.add(1, HOST_HEALTH_URI);
    wait_for("the stream", || f.subscribed.load(Ordering::SeqCst) == 1);
    f.send(Msg::Sample(sample(1.0)));
    wait_for("a local poll", || f.locals.load(Ordering::SeqCst) > 0);
    h.close();
}

#[test]
fn the_reason_is_cleared_when_the_watcher_stops() {
    let f = Fake::new(false);
    let (h, _) = hub(&f, Timing { poll_interval: Duration::from_secs(3600), ..fast() }, clock());
    h.add(1, FIRING_ALERTS_URI);
    let epoch = h.generation();
    h.set_stream_err(epoch, "method not found");
    assert_eq!(h.alerts_unavailable(), "method not found");
    h.remove(1, FIRING_ALERTS_URI);
    assert_eq!(h.alerts_unavailable(), "");
    h.set_stream_err(epoch, "late"); // the cancelled watcher reporting late
    assert_eq!(h.alerts_unavailable(), "");
    h.close();
}

#[test]
fn closing_a_session_ends_its_subscriptions_and_a_closed_hub_ignores_new_ones() {
    let f = Fake::new(true);
    let (h, _) = hub(&f, fast(), clock());
    h.add(1, FIRING_ALERTS_URI);
    h.add(2, FIRING_ALERTS_URI);
    h.add(1, "spectra://capabilities"); // static resources are not tracked
    wait_for("the stream", || f.streams.load(Ordering::SeqCst) == 1);
    h.drop_session(1);
    assert!(h.running(), "another session still subscribes");
    h.drop_session(2);
    wait_for("the watcher to stop", || !h.running() && f.streams.load(Ordering::SeqCst) == 0);
    h.close();
    h.add(3, FIRING_ALERTS_URI);
    assert!(!h.running());
}

#[test]
fn the_live_resources_answer_a_missing_daemon() {
    let fake = Fake::new(false);
    *lock(&fake.local) = sample(7.0);
    let (h, _) = hub(&fake, Timing::default(), clock());
    let alerts = h.read_alerts(&Cancel::new()).expect("alerts");
    assert_eq!(
        alerts.contents[0].text.as_deref(),
        Some(
            r#"{"alerts":[],"daemon":"not running","message":"start it with `spectra daemon start` or install it with `spectra daemon install`"}"#
        )
    );
    assert_eq!((alerts.ttl_ms, alerts.cache_scope), (5000, "private"));
    let health = h.read_health(&Cancel::new()).expect("health");
    let text = health.contents[0].text.clone().unwrap_or_default();
    assert!(text.starts_with(r#"{"daemon":"not running","at":"0001-01-01T00:00:00Z","ncpu":4,"load1":7,"#), "{text}");
    assert!(text.contains(r#""load_verdict":"hold""#) && !text.contains("active_alerts"), "{text}");
    assert_eq!((health.ttl_ms, health.cache_scope), (10_000, "private"));
}

#[test]
fn the_default_source_is_not_ported() {
    let (h, _) = hub(&Fake::new(false), Timing::default(), clock());
    let hub = Hub::new(Arc::new(NotPorted), clock(), Timing::default());
    let e = hub.read_alerts(&Cancel::new()).err().expect("not ported");
    assert_eq!(e.code, 0);
    assert!(e.message.contains("\"spectra://alerts/firing\"") && e.message.contains("not yet ported"), "{}", e.message);
    assert!(hub.read_health(&Cancel::new()).is_err());
    drop(h);
}
