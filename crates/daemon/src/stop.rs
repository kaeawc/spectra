//! A cancellation flag the daemon's background threads wait on (Go's `context.Context` for a
//! goroutine): raised once, it wakes every waiter and everything derived from it.

use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

use spectra_base::proc::CancelToken;

struct Inner {
    stopped: Mutex<bool>,
    cv: Condvar,
    token: CancelToken,
    children: Mutex<Vec<Weak<Inner>>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Inner {
    fn stop(&self) {
        *lock(&self.stopped) = true;
        self.token.cancel();
        self.cv.notify_all();
        let children = std::mem::take(&mut *lock(&self.children));
        for child in children.iter().filter_map(Weak::upgrade) {
            child.stop();
        }
    }
}

/// A cancellable scope. Cloning shares it; [`Stop::child`] makes one that is also cancelled when
/// its parent is.
#[derive(Clone)]
pub struct Stop(Arc<Inner>);

impl Default for Stop {
    fn default() -> Self {
        Stop::new()
    }
}

impl Stop {
    pub fn new() -> Stop {
        Stop(Arc::new(Inner {
            stopped: Mutex::new(false),
            cv: Condvar::new(),
            token: CancelToken::new(),
            children: Mutex::new(Vec::new()),
        }))
    }

    /// Raises the flag, waking every waiter and stopping every child. Idempotent.
    pub fn stop(&self) {
        self.0.stop();
    }

    pub fn is_stopped(&self) -> bool {
        *lock(&self.0.stopped)
    }

    /// The flag as a [`CancelToken`], for commands that must be killed when it rises.
    pub fn token(&self) -> CancelToken {
        self.0.token.clone()
    }

    /// A scope stopped by this one or by itself (Go's `context.WithCancel`).
    pub fn child(&self) -> Stop {
        let child = Stop::new();
        let mut children = lock(&self.0.children);
        // Children come and go every tick; drop the ones already gone so the list tracks the live ones.
        children.retain(|c| c.strong_count() > 0);
        children.push(Arc::downgrade(&child.0));
        drop(children);
        if self.is_stopped() {
            child.stop();
        }
        child
    }

    /// Waits up to `d` for the flag; returns whether it is up.
    pub fn wait_timeout(&self, d: Duration) -> bool {
        let guard = lock(&self.0.stopped);
        let (guard, _) = self.0.cv.wait_timeout_while(guard, d, |stopped| !*stopped).unwrap_or_else(PoisonError::into_inner);
        *guard
    }

    /// Waits for the flag.
    pub fn wait(&self) {
        let guard = lock(&self.0.stopped);
        drop(self.0.cv.wait_while(guard, |stopped| !*stopped).unwrap_or_else(PoisonError::into_inner));
    }
}

/// Waits up to `d` for `thread` to finish; whether it did. A thread still running is left behind.
pub fn join_within(thread: JoinHandle<()>, d: Duration) -> bool {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = thread.join();
        let _ = tx.send(());
    });
    rx.recv_timeout(d).is_ok()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn stopping_a_parent_stops_its_children() {
        let parent = Stop::new();
        let child = parent.child();
        let grandchild = child.child();
        assert!(!child.is_stopped() && !child.token().is_cancelled());
        parent.stop();
        assert!(child.is_stopped() && grandchild.is_stopped() && grandchild.token().is_cancelled());
        assert!(parent.child().is_stopped(), "a child of a stopped scope starts stopped");
    }

    #[test]
    fn dropped_children_do_not_accumulate_in_a_long_lived_parent() {
        let parent = Stop::new();
        let keep = parent.child();
        for _ in 0..1000 {
            drop(parent.child());
        }
        assert!(lock(&parent.0.children).len() <= 3, "{} entries", lock(&parent.0.children).len());
        parent.stop();
        assert!(keep.is_stopped(), "a live child is still stopped by its parent");
    }

    #[test]
    fn a_child_stops_alone() {
        let parent = Stop::new();
        let child = parent.child();
        child.stop();
        assert!(child.is_stopped() && !parent.is_stopped());
    }

    #[test]
    #[allow(clippy::disallowed_methods)] // a real thread and a real wait
    fn waiters_wake_when_the_flag_rises() {
        let s = Stop::new();
        let t = s.clone();
        let h = std::thread::spawn(move || t.wait_timeout(Duration::from_secs(10)));
        s.stop();
        assert!(h.join().expect("waiter"));
        assert!(!Stop::new().wait_timeout(Duration::from_millis(5)), "an unraised flag times out");
    }
}
