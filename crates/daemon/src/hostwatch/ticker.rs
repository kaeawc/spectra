//! The host watch's tick loop (Go's `Run` select loop): a tick at once and then every interval,
//! each on its own thread so an overrun cannot hold the loop, and at shutdown a bounded wait for the
//! tick in flight. Every wait goes through a [`Timer`], which lets the interleaving model drive
//! "the interval passed" and "shutdown was asked for" as schedule choices.

use std::sync::Arc;
use std::time::Duration;

use spectra_base::proc::CancelToken;

use crate::stop::{RaiseOnDrop, Stop, Timer};
use crate::sync::{Mutex, lock, thread};

/// How long shutdown waits for the tick in flight before leaving it behind.
pub(super) const TICK_SHUTDOWN_WAIT: Duration = Duration::from_secs(2);

/// What the loop ticks: the service, or the model's stand-in.
pub(super) trait TickHost: Send + Sync + 'static {
    /// One sampling pass.
    fn tick(&self, cancel: &CancelToken) -> Result<(), String>;
    /// The current interval between ticks.
    fn interval(&self) -> Duration;
    /// Logs `msg` as a warning, with `error` when there is one.
    fn warn(&self, msg: &str, error: Option<String>);
}

/// A tick running on its own thread: `done` rises once it has returned (its result in `result`)
/// or unwound.
struct InFlight {
    done: Stop,
    result: Arc<Mutex<Option<Result<(), String>>>>,
}

/// Ticks at once and then every interval until `stop`, then waits for the tick in flight.
pub(super) fn tick_loop<H: TickHost>(host: &Arc<H>, stop: &Stop, timer: &dyn Timer) {
    let mut in_flight: Option<InFlight> = None;
    let mut wait = Duration::ZERO;
    loop {
        if timer.wait(stop, wait) {
            wait_for_tick(host.as_ref(), timer, in_flight.take());
            return;
        }
        in_flight = drain_tick(host.as_ref(), in_flight);
        match in_flight.take() {
            None => in_flight = run_tick(host, stop, timer),
            Some(busy) => {
                host.warn("watch tick skipped: collector still busy", None);
                in_flight = Some(busy);
            }
        }
        wait = host.interval();
    }
}

/// Runs one tick on its own thread, waiting up to the interval for it. A tick that overruns is
/// cancelled and left in flight: the next timer skips while it is still running.
fn run_tick<H: TickHost>(host: &Arc<H>, stop: &Stop, timer: &dyn Timer) -> Option<InFlight> {
    let interval = host.interval();
    // Rises when the tick finishes, the loop stops, or the tick is abandoned (which cancels it).
    let tick_stop = stop.child();
    let flight = InFlight { done: Stop::new(), result: Arc::default() };
    {
        let (host, token, result) = (Arc::clone(host), tick_stop.token(), Arc::clone(&flight.result));
        // `done` first: whoever wakes on `tick_stop` must see the tick finished.
        let finish = RaiseOnDrop(vec![flight.done.clone(), tick_stop.clone()]);
        thread::spawn(move || {
            let _finish = finish;
            let res = host.tick(&token);
            *lock(&result) = Some(res);
        });
    }
    timer.wait(&tick_stop, interval);
    if flight.done.is_stopped() {
        report(host.as_ref(), &flight);
        return None;
    }
    if !stop.is_stopped() {
        host.warn("watch tick timed out", None);
    }
    tick_stop.stop();
    Some(flight)
}

/// `None` if the tick in flight has finished (logging its error), else the same tick.
fn drain_tick<H: TickHost>(host: &H, in_flight: Option<InFlight>) -> Option<InFlight> {
    let flight = in_flight?;
    if !flight.done.is_stopped() {
        return Some(flight);
    }
    report(host, &flight);
    None
}

fn wait_for_tick<H: TickHost>(host: &H, timer: &dyn Timer, in_flight: Option<InFlight>) {
    let Some(flight) = in_flight else { return };
    if timer.wait(&flight.done, TICK_SHUTDOWN_WAIT) {
        report(host, &flight);
    } else {
        host.warn("watch tick still running after shutdown wait", None);
    }
}

fn report<H: TickHost>(host: &H, flight: &InFlight) {
    if let Some(Err(e)) = lock(&flight.result).take() {
        host.warn("watch tick failed", Some(e));
    }
}
