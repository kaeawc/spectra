//! The lock, condition variable and thread types under [`crate::stop`] and the host-watch tick
//! loop: std's, or loom's in the unit tests under `--cfg spectra_loom`, where the interleaving model
//! of shutdown against the ticks (scripts/concurrency.sh) explores every schedule of them. Loom is a
//! dev-dependency, so a non-test build under the cfg keeps std's.

#[cfg(all(spectra_loom, test))]
pub(crate) use loom::sync::{Condvar, Mutex, MutexGuard};
#[cfg(all(spectra_loom, test))]
pub(crate) use loom::thread;
pub(crate) use std::sync::PoisonError;
#[cfg(not(all(spectra_loom, test)))]
pub(crate) use std::sync::{Condvar, Mutex, MutexGuard};
#[cfg(not(all(spectra_loom, test)))]
pub(crate) use std::thread;

use std::time::Duration;

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Waits on `cv` while `blocked` holds, for at most `d`.
#[cfg(not(all(spectra_loom, test)))]
pub(crate) fn wait_timeout_while<'a, T>(
    cv: &Condvar,
    guard: MutexGuard<'a, T>,
    d: Duration,
    blocked: impl FnMut(&mut T) -> bool,
) -> MutexGuard<'a, T> {
    cv.wait_timeout_while(guard, d, blocked).map_or_else(|e| e.into_inner().0, |(g, _)| g)
}

/// Loom has no timed waits; the model never reaches this (its timer is a schedule choice), so
/// it waits as loom's `wait_timeout` does: until notified.
#[cfg(all(spectra_loom, test))]
pub(crate) fn wait_timeout_while<'a, T>(
    cv: &Condvar,
    mut guard: MutexGuard<'a, T>,
    _d: Duration,
    mut blocked: impl FnMut(&mut T) -> bool,
) -> MutexGuard<'a, T> {
    while blocked(&mut guard) {
        guard = cv.wait(guard).unwrap_or_else(PoisonError::into_inner);
    }
    guard
}
