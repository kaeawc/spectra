//! Waiting on a host's own threads without the wall clock in the model: a condition variable
//! every state change pings, and a deadline measured by the clock, never by counting polls.

use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use spectra_base::clock::{Clock, SystemClock};

/// State shared with the threads a host starts; [`Watched::changed`] wakes [`Watched::wait`].
pub struct Watched<T> {
    state: Mutex<T>,
    cv: Condvar,
}

impl<T> Watched<T> {
    pub fn new(state: T) -> Watched<T> {
        Watched { state: Mutex::new(state), cv: Condvar::new() }
    }

    pub fn lock(&self) -> MutexGuard<'_, T> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `f` on the state and wakes every waiter.
    pub fn changed<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        let r = f(&mut self.lock());
        self.cv.notify_all();
        r
    }

    /// Waits until `done` holds or `within` has passed on the clock; returns whether it held.
    pub fn wait(&self, within: Duration, mut done: impl FnMut(&T) -> bool) -> bool {
        let clock = SystemClock;
        let deadline = clock
            .now()
            .checked_add(jiff::SignedDuration::try_from(within).unwrap_or(jiff::SignedDuration::MAX))
            .unwrap_or(jiff::Timestamp::MAX);
        let mut st = self.lock();
        loop {
            if done(&st) {
                return true;
            }
            let left = Duration::try_from(deadline.duration_since(clock.now())).unwrap_or(Duration::ZERO);
            if left.is_zero() {
                return false;
            }
            st = self.cv.wait_timeout(st, left).unwrap_or_else(PoisonError::into_inner).0;
        }
    }
}
