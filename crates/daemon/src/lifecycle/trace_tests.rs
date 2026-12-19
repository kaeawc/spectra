//! Trace validation for the daemon lifecycle model (#1227). Each scenario runs the real server,
//! its on-start and shutdown hooks, the host watch's real tick loop (with a stand-in tick and a
//! timer the test fires) and the real [`ensure_running_with`] poll loop, and records every step
//! the model `verification/tla/DaemonLifecycle.tla` takes, in the order it happened. The test
//! writes nothing: it compares the traces with `verification/tla/DaemonLifecycleTraces.tla`,
//! which TLC replays against the model (`MCDaemonLifecycleTraces`). A change in what the daemon
//! does fails here first; `SPECTRA_TRACE_UPDATE=1` rewrites the file, and TLC then says whether
//! the model still allows the new order.
//!
//! The test fixes the order of each step with gates (a server starts when the client's first
//! poll lets it, a tick ends when the test lets it), so every run records the same trace.
//! Process ids are the model's: daemon slot `s`, its ticker `s + 10`, clients 21 and 22.

#![allow(clippy::disallowed_methods)] // real sockets, threads and waits, and the trace file

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use spectra_base::clock::{FakeClock, Sleeper};
use spectra_base::proc::CancelToken;

use super::*;
use crate::hostwatch::ticker::{TICK_SHUTDOWN_WAIT, TickHost, tick_loop};
use crate::server::{Options, Server};
use crate::stop::{Stop, Timer};
use crate::testutil::ShortDir;

/// The watch interval: long enough never to pass on its own, so only [`StepTimer::fire`] ends it.
const INTERVAL: Duration = Duration::from_secs(3600);
const IDLE: Duration = Duration::from_secs(3600);
/// How long any one step may take before the test gives up.
const STEP: Duration = Duration::from_secs(20);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Clone, Debug, PartialEq)]
struct Event {
    p: u32,
    e: &'static str,
    /// The slot a `spawn` started.
    s: Option<u32>,
}

/// The events in the order they happened, from every thread.
#[derive(Default)]
struct Recorder {
    events: Mutex<Vec<Event>>,
    cv: Condvar,
}

impl Recorder {
    fn push(&self, ev: Event) {
        lock(&self.events).push(ev);
        self.cv.notify_all();
    }

    fn record(&self, p: u32, e: &'static str) {
        self.push(Event { p, e, s: None });
    }

    /// Waits until `p` has recorded `e` `n` times.
    fn wait_for(&self, p: u32, e: &str, n: usize) {
        let deadline = Instant::now() + STEP;
        let mut events = lock(&self.events);
        while events.iter().filter(|ev| ev.p == p && ev.e == e).count() < n {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "{p} did not record {e} {n} time(s): {:?}", *events);
            events = self.cv.wait_timeout(events, left).unwrap_or_else(PoisonError::into_inner).0;
        }
    }

    fn take(&self) -> Vec<Event> {
        std::mem::take(&mut *lock(&self.events))
    }
}

/// The tick loop's timer: a zero wait polls, the shutdown wait for the tick in flight waits for
/// it, and an interval wait ends when its flag rises or the test fires it.
#[derive(Default)]
struct StepTimer {
    /// The interval waits begun so far, and the one in progress.
    pending: Mutex<(usize, Option<Stop>)>,
    cv: Condvar,
}

impl Timer for StepTimer {
    fn wait(&self, stop: &Stop, d: Duration) -> bool {
        if d.is_zero() {
            return stop.is_stopped();
        }
        if d == TICK_SHUTDOWN_WAIT {
            stop.wait();
            return true;
        }
        assert_eq!(d, INTERVAL, "unexpected timer wait");
        let deadline = stop.child();
        {
            let mut pending = lock(&self.pending);
            pending.0 += 1;
            pending.1 = Some(deadline.clone());
        }
        self.cv.notify_all();
        deadline.wait();
        lock(&self.pending).1.take();
        stop.is_stopped()
    }
}

impl StepTimer {
    /// Ends the `n`th interval wait (from 1) once it has begun.
    fn fire(&self, n: usize) {
        let deadline = Instant::now() + STEP;
        let mut pending = lock(&self.pending);
        while pending.0 < n || pending.1.is_none() {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "interval wait {n} never began");
            pending = self.cv.wait_timeout(pending, left).unwrap_or_else(PoisonError::into_inner).0;
        }
        assert_eq!(pending.0, n, "interval wait {n} already passed");
        if let Some(d) = pending.1.take() {
            d.stop();
        }
    }
}

/// The tick's stand-in: it collects until the test lets it finish or shutdown cancels it, then
/// checks its cancellation, as the service's tick does, and only then takes effect.
struct TraceTicks {
    rec: Arc<Recorder>,
    id: u32,
    permits: AtomicUsize,
}

impl TickHost for TraceTicks {
    fn tick(&self, cancel: &CancelToken) -> Result<(), String> {
        self.rec.record(self.id, "tick");
        let deadline = Instant::now() + STEP;
        while !cancel.is_cancelled() && self.permits.try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1)).is_err() {
            assert!(Instant::now() < deadline, "tick {} was neither let through nor cancelled", self.id);
            std::thread::sleep(Duration::from_millis(1));
        }
        if cancel.is_cancelled() {
            self.rec.record(self.id, "cancelled");
            return Err("context canceled".into());
        }
        self.rec.record(self.id, "checked");
        self.rec.record(self.id, "applied");
        Ok(())
    }

    fn interval(&self) -> Duration {
        INTERVAL
    }

    fn warn(&self, _msg: &str, _error: Option<String>) {}
}

/// One `spectra daemon run`: a server with the watch beside it, on its own thread, which starts
/// when `gate` rises.
struct Daemon {
    timer: Arc<StepTimer>,
    ticks: Arc<TraceTicks>,
    server: Server,
    thread: JoinHandle<()>,
}

impl Daemon {
    fn spawn(rec: &Arc<Recorder>, paths: &Paths, clock: &Arc<FakeClock>, slot: u32, gate: Stop) -> Daemon {
        let server = Server::new(Options {
            paths: paths.clone(),
            version: "v1".into(),
            clock: Arc::clone(clock) as Arc<dyn spectra_base::clock::Clock>,
            idle_timeout: IDLE,
            socket_check_interval: Duration::from_millis(20),
            ..Options::default()
        });
        let r = Arc::clone(rec);
        server.on_start(move || r.record(slot, "start"));
        let r = Arc::clone(rec);
        server.on_shutdown(move || r.record(slot, "closing"));
        let timer = Arc::new(StepTimer::default());
        let ticks = Arc::new(TraceTicks { rec: Arc::clone(rec), id: slot + 10, permits: AtomicUsize::new(0) });
        {
            let (timer, ticks) = (Arc::clone(&timer), Arc::clone(&ticks));
            crate::services::watch_while_serving(&server, spectra_base::logger::discard(), move |stop| {
                tick_loop(&ticks, stop, timer.as_ref());
            });
        }
        let r = Arc::clone(rec);
        server.on_shutdown(move || r.record(slot, "hooked"));
        let thread = {
            let (server, rec) = (server.clone(), Arc::clone(rec));
            std::thread::spawn(move || {
                gate.wait();
                match server.run_blocking(std::future::pending::<()>()) {
                    Ok(()) => rec.record(slot, "stopped"),
                    Err(e) if e.is_already_running() => rec.record(slot, "refused"),
                    Err(e) => panic!("daemon {slot}: {e}"),
                }
            })
        };
        Daemon { timer, ticks, server, thread }
    }

    /// Lets the tick in flight finish and take effect.
    fn let_tick_through(&self) {
        self.ticks.permits.fetch_add(1, Ordering::SeqCst);
    }

    fn join(self) {
        drop(self.server);
        self.thread.join().expect("daemon thread");
    }
}

/// A sleeper that runs `f` in place of each 25ms poll sleep.
struct OnSleep<F: Fn() + Send + Sync>(F);

impl<F: Fn() + Send + Sync> Sleeper for OnSleep<F> {
    fn sleep(&self, _d: Duration) {
        (self.0)();
    }
}

struct World {
    rec: Arc<Recorder>,
    paths: Paths,
    clock: Arc<FakeClock>,
    _dir: ShortDir,
}

impl World {
    fn new() -> World {
        let dir = ShortDir::new();
        World {
            rec: Arc::default(),
            paths: Paths::in_dir(&dir.str()),
            clock: Arc::new(FakeClock::new(jiff::Timestamp::UNIX_EPOCH)),
            _dir: dir,
        }
    }

    /// `client`'s `ensure_running` finding no daemon: it spawns `slot`, gated, and runs
    /// `first_poll` with the gate at its first poll. Returns the connected client and the daemon.
    fn ensure(&self, client: u32, slot: u32, first_poll: &(dyn Fn(&Stop) + Sync)) -> (Client, Daemon) {
        let gate = Stop::new();
        let mut daemon = None;
        let mut spawn = || {
            self.rec.record(client, "nodaemon");
            self.rec.push(Event { p: client, e: "spawn", s: Some(slot) });
            daemon = Some(Daemon::spawn(&self.rec, &self.paths, &self.clock, slot, gate.clone()));
            Ok(())
        };
        let polls = AtomicUsize::new(0);
        let sleeper = OnSleep(|| {
            self.rec.record(client, "poll");
            if polls.fetch_add(1, Ordering::SeqCst) == 0 {
                first_poll(&gate);
            }
        });
        // The deadline clock never moves: the gates, not the time, decide when a poll succeeds.
        let deadline = FakeClock::new(jiff::Timestamp::UNIX_EPOCH);
        let c = ensure_running_with(&self.paths, STEP, &mut spawn, &deadline, &sleeper).expect("ensure running");
        self.rec.record(client, "dial");
        (c, daemon.expect("spawned"))
    }

    /// Lets daemon `slot` go and waits until it serves and its first tick has begun.
    fn let_start(&self, gate: &Stop, slot: u32) {
        gate.stop();
        self.rec.wait_for(slot, "start", 1);
        self.rec.wait_for(slot + 10, "tick", 1);
    }

    fn status(&self, client: u32, c: &Client) {
        c.status(STEP).expect("status");
        self.rec.record(client, "reply");
    }

    fn shutdown(&self, client: u32, c: &Client) {
        // Recorded as it is sent: the daemon may close before the reply is read.
        self.rec.record(client, "shutdown");
        c.call::<(), serde_json::Value>(crate::protocol::METHOD_SHUTDOWN, None, STEP).expect("shutdown");
    }
}

/// A client asks the daemon it started to shut down while a tick is in flight, then its next call
/// fails and it starts a new daemon, which it shuts down too.
fn restart() -> Vec<Event> {
    let w = World::new();
    let (c, d1) = w.ensure(21, 1, &|g| w.let_start(g, 1));
    d1.let_tick_through();
    w.rec.wait_for(11, "applied", 1);
    w.status(21, &c);
    d1.timer.fire(2);
    w.rec.wait_for(11, "tick", 2);
    w.shutdown(21, &c);
    w.rec.wait_for(1, "stopped", 1);
    let err = c.status(STEP).expect_err("the daemon is gone");
    assert!(crate::client::is_unavailable(&err), "{err}");
    w.rec.record(21, "closed");
    d1.join();

    let (c, d2) = w.ensure(21, 2, &|g| w.let_start(g, 2));
    d2.let_tick_through();
    w.rec.wait_for(12, "applied", 1);
    w.shutdown(21, &c);
    w.rec.wait_for(2, "stopped", 1);
    d2.join();
    w.rec.take()
}

/// Two clients find no daemon and each spawns one: the second is refused the lock and never
/// ticks, both clients connect to the first, and it stops on the idle timeout once they hang up.
fn refused_then_idle() -> Vec<Event> {
    let w = World::new();
    let second = Mutex::new(None);
    let (c21, d1) = w.ensure(21, 1, &|g1| {
        let found = w.ensure(22, 2, &|g2| {
            w.let_start(g1, 1);
            g2.stop();
            w.rec.wait_for(2, "refused", 1);
        });
        *lock(&second) = Some(found);
    });
    let (c22, d2) = lock(&second).take().expect("second client");
    d1.let_tick_through();
    w.rec.wait_for(11, "applied", 1);
    w.rec.record(21, "hangup");
    c21.close();
    w.rec.record(22, "hangup");
    c22.close();
    w.clock.advance(2 * IDLE);
    w.rec.wait_for(1, "stopped", 1);
    d1.join();
    d2.join();
    w.rec.take()
}

/// Renders the traces as the TLA+ module MCDaemonLifecycleTraces replays.
fn render(traces: &[(&str, Vec<Event>)]) -> String {
    let mut out = String::from(
        "----------------------- MODULE DaemonLifecycleTraces -----------------------\n\
         \\* Written by crates/daemon/src/lifecycle/trace_tests.rs from the steps the real server,\n\
         \\* tick loop and ensure_running took; do not edit. `SPECTRA_TRACE_UPDATE=1 cargo test -p\n\
         \\* kae-spectra-daemon lifecycle_traces` rewrites it; MCDaemonLifecycleTraces replays it.\n\
         RecordedTraces == [\n",
    );
    for (i, (name, events)) in traces.iter().enumerate() {
        out.push_str(&format!("    {name} |-> <<\n"));
        for (j, ev) in events.iter().enumerate() {
            let sep = if j + 1 < events.len() { "," } else { "" };
            match ev.s {
                Some(s) => out.push_str(&format!("        [p |-> {}, e |-> \"{}\", s |-> {s}]{sep}\n", ev.p, ev.e)),
                None => out.push_str(&format!("        [p |-> {}, e |-> \"{}\"]{sep}\n", ev.p, ev.e)),
            }
        }
        let sep = if i + 1 < traces.len() { "," } else { "" };
        out.push_str(&format!("    >>{sep}\n"));
    }
    out.push_str("]\n=============================================================================\n");
    out
}

#[test]
fn lifecycle_traces_match_the_recorded_model_input() {
    let traces = [("restart", restart()), ("refused_then_idle", refused_then_idle())];
    let got = render(&traces);
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../verification/tla/DaemonLifecycleTraces.tla");
    if std::env::var("SPECTRA_TRACE_UPDATE").as_deref() == Ok("1") {
        std::fs::write(&path, &got).expect("write traces");
        return;
    }
    let want = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        got == want,
        "the daemon's lifecycle trace changed; rerun with SPECTRA_TRACE_UPDATE=1, then scripts/tlc.sh \
         MCDaemonLifecycleTraces to check the model still allows it\n--- recorded:\n{got}"
    );
}
