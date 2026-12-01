//! Seams that end with a [`CancelToken`], for work the daemon bounds or abandons (Go's
//! `context.Context` carried through `proc.Runner` and `time.Sleep`).

use std::sync::Arc;
use std::time::Duration;

use spectra_base::clock::Sleeper;
use spectra_base::proc::{CancelToken, Cmd, Output, RunError, Runner};

/// Runs every command so that it is killed once `token` is cancelled.
pub struct CancelRunner {
    pub inner: Arc<dyn Runner>,
    pub token: CancelToken,
}

impl CancelRunner {
    fn bound(&self, cmd: &Cmd) -> Cmd {
        let mut cmd = cmd.clone();
        cmd.cancel.get_or_insert_with(|| self.token.clone());
        cmd
    }
}

impl Runner for CancelRunner {
    fn run(&self, cmd: &Cmd) -> Result<Output, RunError> {
        self.inner.run(&self.bound(cmd))
    }

    fn run_streaming(&self, cmd: &Cmd, on_stdout: &mut dyn FnMut(&[u8])) -> Result<Output, RunError> {
        self.inner.run_streaming(&self.bound(cmd), on_stdout)
    }
}

/// Cancels its token when dropped, so work on a blocking thread is told to stop when the task
/// that owns it goes away: on a timeout, or when the runtime shuts down and drops its tasks
/// (which otherwise waits for every blocking job to finish on its own).
pub(crate) struct CancelOnDrop(pub CancelToken);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// Sleeps in short slices and returns early once `token` is cancelled.
pub struct CancelSleeper {
    pub inner: Arc<dyn Sleeper>,
    pub token: CancelToken,
}

impl Sleeper for CancelSleeper {
    fn sleep(&self, d: Duration) {
        const SLICE: Duration = Duration::from_millis(20);
        let mut left = d;
        while !left.is_zero() && !self.token.is_cancelled() {
            let step = left.min(SLICE);
            self.inner.sleep(step);
            left -= step;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use spectra_base::clock::FakeSleeper;

    use super::*;

    #[test]
    fn commands_carry_the_token_unless_they_have_their_own() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        struct Spy(Arc<Mutex<Vec<bool>>>);
        impl Runner for Spy {
            fn run(&self, cmd: &Cmd) -> Result<Output, RunError> {
                self.0.lock().expect("lock").push(cmd.cancel.as_ref().is_some_and(CancelToken::is_cancelled));
                Ok(Output::default())
            }
        }
        let token = CancelToken::new();
        let r = CancelRunner { inner: Arc::new(Spy(Arc::clone(&seen))), token: token.clone() };
        r.run(&Cmd::new("a", ["b"])).expect("run");
        token.cancel();
        r.run(&Cmd::new("a", ["b"])).expect("run");
        let own = Cmd { cancel: Some(CancelToken::new()), ..Cmd::new("a", ["b"]) };
        r.run(&own).expect("run");
        assert_eq!(*seen.lock().expect("lock"), [false, true, false]);
    }

    #[test]
    fn dropping_the_guard_cancels_its_token() {
        let token = CancelToken::new();
        let guard = CancelOnDrop(token.clone());
        assert!(!token.is_cancelled());
        drop(guard);
        assert!(token.is_cancelled());
    }

    #[test]
    fn a_cancelled_sleep_ends_early() {
        let inner = Arc::new(FakeSleeper::default());
        let token = CancelToken::new();
        let s = CancelSleeper { inner: inner.clone(), token: token.clone() };
        token.cancel();
        s.sleep(Duration::from_secs(60));
        assert!(inner.slept().is_empty());
        let live = CancelSleeper { inner: inner.clone(), token: CancelToken::new() };
        live.sleep(Duration::from_millis(50));
        assert_eq!(inner.slept(), [Duration::from_millis(20), Duration::from_millis(20), Duration::from_millis(10)]);
    }
}
