//! A call's context: cancellation (Go's `ctx.Done()`) and its progress reporter.

use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use jiff::Timestamp;
use spectra_base::clock::Clock;
use spectra_base::proc::CancelToken;

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A cancellation flag that waiters can block on. Its [`Cancel::token`] is the same flag as the
/// command layer's seams see it, so a cancelled call kills its subprocesses and ends its sleeps.
#[derive(Clone, Debug, Default)]
pub struct Cancel(Arc<CancelInner>);

#[derive(Debug, Default)]
struct CancelInner {
    flag: CancelToken,
    /// Guards the flag's waiters and holds the children [`Cancel::child`] made.
    m: Mutex<Vec<Cancel>>,
    cv: Condvar,
}

impl Cancel {
    pub fn new() -> Cancel {
        Cancel::default()
    }

    /// Cancels this and every child made from it.
    pub fn cancel(&self) {
        let children = {
            let mut g = lock(&self.0.m);
            self.0.flag.cancel();
            self.0.cv.notify_all();
            std::mem::take(&mut *g)
        };
        for c in children {
            c.cancel();
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.flag.is_cancelled()
    }

    /// A cancellation that ends with this one (at once, when this is already cancelled) and can
    /// also be cancelled on its own (Go's `context.WithCancel`).
    pub fn child(&self) -> Cancel {
        let child = Cancel::new();
        let cancelled = {
            let mut g = lock(&self.0.m);
            if !self.is_cancelled() {
                g.push(child.clone());
            }
            self.is_cancelled()
        };
        if cancelled {
            child.cancel();
        }
        child
    }

    /// The flag as a [`CancelToken`] (cancelled exactly when this is), for `proc::Runner`
    /// commands and the command layer's `Ctx::cancel`. Only [`Cancel::cancel`] should set it, so
    /// that waiters wake.
    pub fn token(&self) -> CancelToken {
        self.0.flag.clone()
    }

    /// Waits up to `d`; true when cancelled (Go's `select` on `ctx.Done()` and a timer).
    pub fn wait_timeout(&self, d: Duration) -> bool {
        let g = lock(&self.0.m);
        let (_g, _) =
            self.0.cv.wait_timeout_while(g, d, |_| !self.0.flag.is_cancelled()).unwrap_or_else(std::sync::PoisonError::into_inner);
        self.is_cancelled()
    }
}

/// What a running tool gets: its cancellation and, when the client asked for progress (or the
/// call runs as a job), a reporter.
#[derive(Clone, Default)]
pub struct CallCtx {
    pub cancel: Cancel,
    pub progress: Option<Arc<Progress>>,
}

impl CallCtx {
    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// Go's `progressFrom(ctx).step(ctx, name)`: a no-op without a reporter.
    pub fn step(&self, name: &str) {
        if let Some(p) = &self.progress {
            p.step(&self.cancel, name);
        }
    }

    /// Go's `progressFrom(ctx).report(ctx, progress, total, msg)`.
    pub fn report(&self, progress: f64, total: f64, msg: &str) {
        if let Some(p) = &self.progress {
            p.report(&self.cancel, progress, total, msg);
        }
    }
}

/// How often a deadline's watcher looks at the clock.
const DEADLINE_WATCH: Duration = Duration::from_millis(20);

/// Go's `context.WithTimeout` around one handler: `f` runs with a child of `call` that is
/// cancelled when `call` is, or once `clock` says `limit` has passed since the start (looked at
/// every [`DEADLINE_WATCH`]); no `limit` means no deadline, only `call`'s cancel. `None` when the
/// deadline passed: whatever `f` returned is dropped, as the work under it was told to stop and
/// may be partial. The watcher ends and is joined even if `f` panics.
pub fn with_deadline<R>(call: &CallCtx, clock: &Arc<dyn Clock>, limit: Option<Duration>, f: impl FnOnce(&CallCtx) -> R) -> Option<R> {
    let child = CallCtx { cancel: call.cancel.child(), progress: call.progress.clone() };
    let Some(limit) = limit else { return Some(f(&child)) };
    let mut watch = Watcher { cancel: child.cancel.clone(), handle: None };
    let (token, clock) = (child.cancel.clone(), Arc::clone(clock));
    let limit = jiff::SignedDuration::try_from(limit).unwrap_or(jiff::SignedDuration::MAX);
    let start = clock.now();
    watch.handle = Some(std::thread::spawn(move || {
        // The child ends with the call, or once `f` returns (the guard cancels it then).
        while !token.wait_timeout(DEADLINE_WATCH) {
            if clock.now().duration_since(start) >= limit {
                token.cancel();
                return true;
            }
        }
        false
    }));
    let out = f(&child);
    (!watch.finish()).then_some(out)
}

/// A deadline's watcher thread: cancelled and joined on drop, so an unwinding handler leaves no
/// thread polling the clock.
struct Watcher {
    cancel: Cancel,
    handle: Option<std::thread::JoinHandle<bool>>,
}

impl Watcher {
    /// Stops the watcher; whether the deadline had passed.
    fn finish(&mut self) -> bool {
        self.cancel.cancel();
        self.handle.take().is_some_and(|h| h.join().unwrap_or(false))
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        self.finish();
    }
}

/// One progress update (Go's `ProgressNotificationParams` without the token).
#[derive(Clone, Debug, PartialEq)]
pub struct ProgressUpdate {
    pub progress: f64,
    pub total: f64,
    pub message: String,
}

/// Where updates go: a `notifications/progress` to the client, or a job's record.
pub type ProgressSink = Box<dyn Fn(ProgressUpdate) + Send + Sync>;

/// Go's `progressMinGap`: at most four notifications a second.
pub const PROGRESS_MIN_GAP: Duration = Duration::from_millis(250);
/// Go's `defaultProgressEvery`: the period of elapsed-time progress.
pub const PROGRESS_EVERY: Duration = Duration::from_millis(300);

/// Go's `progressReporter`: rate-limited, monotonic progress for one call.
pub struct Progress {
    sink: ProgressSink,
    clock: Arc<dyn Clock>,
    every: Duration,
    state: Mutex<ProgressState>,
}

#[derive(Default)]
struct ProgressState {
    last: Option<Timestamp>,
    progress: f64,
    steps: u32,
}

impl Progress {
    pub fn new(sink: ProgressSink, clock: Arc<dyn Clock>, every: Duration) -> Progress {
        Progress { sink, clock, every, state: Mutex::new(ProgressState::default()) }
    }

    /// Sends progress unless the last update was under [`PROGRESS_MIN_GAP`] ago or progress
    /// has not advanced.
    pub fn report(&self, cancel: &Cancel, progress: f64, total: f64, msg: &str) {
        if cancel.is_cancelled() {
            return;
        }
        {
            let mut st = lock(&self.state);
            let now = self.clock.now();
            let too_soon =
                st.last.is_some_and(|last| now.duration_since(last) < jiff::SignedDuration::try_from(PROGRESS_MIN_GAP).unwrap_or_default());
            if progress <= st.progress || too_soon {
                return;
            }
            st.last = Some(now);
            st.progress = progress;
        }
        (self.sink)(ProgressUpdate { progress, total, message: msg.to_string() });
    }

    /// The start of the call's next phase; the total is unknown.
    pub fn step(&self, cancel: &Cancel, name: &str) {
        let n = {
            let mut st = lock(&self.state);
            st.steps += 1;
            st.steps
        };
        self.report(cancel, f64::from(n), 0.0, name);
    }

    /// Go's `elapsed`: wall-clock progress through a call of known length until the returned
    /// guard drops. `format` renders the message from the elapsed and total time.
    pub fn elapsed(
        self: &Arc<Progress>,
        cancel: &Cancel,
        total: Duration,
        format: Box<dyn Fn(Duration, Duration) -> String + Send>,
    ) -> ElapsedGuard {
        let done = Cancel::new();
        if total.is_zero() {
            return ElapsedGuard { done, thread: None };
        }
        let (p, call, stop) = (Arc::clone(self), cancel.clone(), done.clone());
        let thread = std::thread::spawn(move || {
            let start = p.clock.now();
            loop {
                if stop.wait_timeout(p.every) || call.is_cancelled() {
                    return;
                }
                let e = p.clock.now().duration_since(start).unsigned_abs().min(total);
                p.report(&call, e.as_secs_f64(), total.as_secs_f64(), &format(e, total));
            }
        });
        ElapsedGuard { done, thread: Some(thread) }
    }
}

/// Stops an [`Progress::elapsed`] ticker when dropped.
pub struct ElapsedGuard {
    done: Cancel,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for ElapsedGuard {
    fn drop(&mut self) {
        self.done.cancel();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}
