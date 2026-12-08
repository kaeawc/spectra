//! The interleaving model of daemon shutdown against the host-watch ticks (D1, #1248), run by
//! scripts/concurrency.sh under `--cfg spectra_loom`; without the cfg it is not compiled.
//!
//! The tick loop, [`Stop`] and the shutdown hook's [`stop_and_wait`] are the real ones; the locks,
//! condition variables and threads are loom's, the tick body is a stand-in that records its one
//! side effect, and the [`Timer`] is [`ModelTimer`]: a wait shorter than the shutdown bounds ends
//! either when its flag rises or when the model's "clock" (the shutdown thread, before it shuts
//! down) fires it, and loom explores both orders. Waits as long as the shutdown bounds
//! (`TICK_SHUTDOWN_WAIT`, `WATCH_STOP_WAIT`) never time out: D1 holds only for ticks that finish
//! within them, and a model that let them run out would leave a tick behind by design.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use spectra_base::proc::CancelToken;

use crate::hostwatch::ticker::{TICK_SHUTDOWN_WAIT, TickHost, tick_loop};
use crate::services::WATCH_STOP_WAIT;
use crate::stop::{Stop, Timer, spawn_until_done, stop_and_wait};
use crate::sync::{Mutex, lock};

/// Shorter than the shutdown bounds, so the interval wait and a tick's deadline can time out.
const INTERVAL: Duration = Duration::from_secs(1);
/// How many times the clock may fire. Each tick past the first needs one, and the model has room
/// for five threads (loom's cap): the shutdown thread, the loop and at most three ticks.
const FIRES: usize = 2;
/// Preemptions per schedule, unless LOOM_MAX_PREEMPTIONS says otherwise.
const PREEMPTIONS: usize = 5;

/// A timer whose timeouts happen only when [`ModelTimer::fire`] says so.
struct ModelTimer {
    /// The bounded wait in progress, raised by a firing. Only the loop's thread waits on a bound.
    pending: Mutex<Option<Stop>>,
}

impl Timer for ModelTimer {
    fn wait(&self, stop: &Stop, d: Duration) -> bool {
        if d.is_zero() {
            return stop.is_stopped();
        }
        if d >= TICK_SHUTDOWN_WAIT {
            stop.wait();
            return true;
        }
        let deadline = stop.child();
        *lock(&self.pending) = Some(deadline.clone());
        deadline.wait();
        lock(&self.pending).take();
        stop.is_stopped()
    }
}

impl ModelTimer {
    /// Times out the bounded wait in progress, if there is one.
    fn fire(&self) {
        if let Some(deadline) = lock(&self.pending).take() {
            deadline.stop();
        }
    }
}

struct Ledger {
    shut_down: bool,
    effects: u32,
}

/// The tick's stand-in: a collection (a schedule point), the cancellation check the real tick
/// makes after it, then one recorded side effect.
struct ModelHost {
    ledger: Mutex<Ledger>,
}

impl TickHost for ModelHost {
    fn tick(&self, cancel: &CancelToken) -> Result<(), String> {
        drop(lock(&self.ledger));
        if cancel.is_cancelled() {
            return Err("context canceled".into());
        }
        let mut ledger = lock(&self.ledger);
        assert!(!ledger.shut_down, "a tick took effect after shutdown completed ({} before it)", ledger.effects);
        ledger.effects += 1;
        Ok(())
    }

    fn interval(&self) -> Duration {
        INTERVAL
    }

    fn warn(&self, _msg: &str, _error: Option<String>) {}
}

/// D1: with shutdown racing the ticks, (i) shutdown completes in every schedule (the loop and
/// every tick thread finish; loom fails a schedule that deadlocks), and (ii) no tick takes effect
/// after it has.
#[test]
fn loom_shutdown_completes_and_no_tick_outlives_it() {
    static SCHEDULES: AtomicU64 = AtomicU64::new(0);
    let mut model = loom::model::Builder::new();
    // Bounding the preemptions per schedule (LOOM_MAX_PREEMPTIONS overrides it) keeps the run to
    // about a minute; races that need more preemptions than this between two sync points are
    // not explored.
    model.preemption_bound.get_or_insert(PREEMPTIONS);
    model.check(|| {
        SCHEDULES.fetch_add(1, Ordering::SeqCst);
        let host = Arc::new(ModelHost { ledger: Mutex::new(Ledger { shut_down: false, effects: 0 }) });
        let timer = Arc::new(ModelTimer { pending: Mutex::new(None) });
        let stop = Stop::new();
        let done = {
            let (host, timer, stop) = (Arc::clone(&host), Arc::clone(&timer), stop.clone());
            spawn_until_done(move || tick_loop(&host, &stop, timer.as_ref()))
        };
        for _ in 0..FIRES {
            timer.fire();
        }
        // The shutdown hook (services.rs `start_watch`).
        assert!(stop_and_wait(&stop, &done, timer.as_ref(), WATCH_STOP_WAIT), "the watch loop outlived shutdown");
        lock(&host.ledger).shut_down = true;
    });
    eprintln!("loom_shutdown: {} schedules explored", SCHEDULES.load(Ordering::SeqCst));
}
