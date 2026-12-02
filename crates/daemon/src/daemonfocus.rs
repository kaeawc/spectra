//! `process.focus` (#864): when each live process was last focused. A dedicated thread samples the
//! frontmost app each tick (`lsappinfo` through the injected `Runner` on macOS, #1064) and the
//! [`Tracker`] keeps one `last_focused_at` per process, keyed by pid and start time, dropping it
//! once that process is gone. There is no history log and no retention setting (owner decision on
//! #864, 2026-11-28).
//!
//! Sampling rather than observing AppKit's activation notifications: those, and
//! `frontmostApplication`, are refreshed on the main run loop, which the tokio daemon never spins.
//!
//! Only the activated process is stamped; its helpers and children are not. Off macOS no thread
//! runs and the method answers with nothing recorded.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use spectra_base::clock::Clock;
use spectra_base::gojson::GoTime;
use spectra_base::hostos::Kind;
use spectra_base::logger::{Logger, Value};
use spectra_base::proc::Runner;
use spectra_host::focus::lsappinfo::{self, Error as SampleError};
use spectra_host::focus::{FocusedApp, Recorded, Stamp};

use crate::hostwatch::{HostSys, SysProc};
use crate::server::{HandlerResult, Server, reply};
use crate::stop::Stop;

/// The method that answers the focused app and the live processes' last-focused times.
pub const METHOD_PROCESS_FOCUS: &str = "process.focus";

/// How often the process table is checked for exits and the front app sampled.
pub const DEFAULT_TICK: Duration = Duration::from_secs(5);

/// How long shutdown waits for the sampling thread to finish its tick.
const STOP_WAIT: Duration = Duration::from_secs(10);

/// (pid, start time in Unix nanoseconds): a reused pid never inherits a stamp.
type Key = (i64, i128);

/// Where the front app comes from. The real one is [`LsappinfoWatcher`]; tests drive a fake.
pub trait Watcher: Send + Sync {
    /// The frontmost app now; `Ok(None)` when no app is in front.
    fn frontmost(&self) -> Result<Option<FocusedApp>, SampleError>;
}

/// Answers no front app: what a daemon without focus tracking holds.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoWatcher;

impl Watcher for NoWatcher {
    fn frontmost(&self) -> Result<Option<FocusedApp>, SampleError> {
        Ok(None)
    }
}

/// `lsappinfo front` each sample; the app behind an ASN is described once, until the ASN changes.
pub struct LsappinfoWatcher {
    runner: Arc<dyn Runner>,
    /// The last ASN and the app it named.
    last: Mutex<Option<(String, Option<FocusedApp>)>>,
}

impl LsappinfoWatcher {
    pub fn new(runner: Arc<dyn Runner>) -> LsappinfoWatcher {
        LsappinfoWatcher { runner, last: Mutex::new(None) }
    }

    fn describe(&self, asn: String) -> Result<Option<FocusedApp>, SampleError> {
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((prev, app)) = last.as_ref()
            && *prev == asn
        {
            return Ok(app.clone());
        }
        *last = None;
        let app = lsappinfo::describe(self.runner.as_ref(), &asn)?;
        *last = Some((asn, app.clone()));
        Ok(app)
    }
}

impl Watcher for LsappinfoWatcher {
    fn frontmost(&self) -> Result<Option<FocusedApp>, SampleError> {
        match lsappinfo::front(self.runner.as_ref())? {
            Some(asn) => self.describe(asn),
            None => Ok(None),
        }
    }
}

#[derive(Default)]
struct State {
    stamps: BTreeMap<Key, GoTime>,
    /// The app focused now and its key, when its start time was found.
    current: Option<(FocusedApp, Option<Key>)>,
}

/// The per-process last-focused stamps.
#[derive(Default)]
pub struct Tracker {
    state: Mutex<State>,
}

fn start_ns(p: &SysProc) -> i128 {
    i128::from(p.start_sec) * 1_000_000_000 + i128::from(p.start_usec) * 1_000
}

fn key_in(procs: &[SysProc], pid: i64) -> Option<Key> {
    procs.iter().find(|p| p.pid == pid && p.known).map(|p| (pid, start_ns(p)))
}

impl Tracker {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `app` became the front app at `at`. The app it replaces was focused until `at`, so both
    /// are stamped `at`; an app whose start time is unknown (`procs` lacks it) is not stamped.
    pub fn activated(&self, app: FocusedApp, procs: &[SysProc], at: GoTime) {
        let key = key_in(procs, app.pid);
        let mut st = self.lock();
        if let Some((_, Some(prev))) = st.current.take() {
            st.stamps.insert(prev, at);
        }
        if let Some(k) = key {
            st.stamps.insert(k, at);
        }
        st.current = Some((app, key));
    }

    /// No app is known to be in front from `at`: the one that was is stamped `at` and is no
    /// longer focused now.
    pub fn ended(&self, at: GoTime) {
        let mut st = self.lock();
        if let Some((_, Some(prev))) = st.current.take() {
            st.stamps.insert(prev, at);
        }
    }

    /// Whether `pid` is the app recorded as focused.
    fn is_current(&self, pid: i64) -> bool {
        self.lock().current.as_ref().is_some_and(|(c, _)| c.pid == pid)
    }

    /// Drops the stamps of processes no longer in `procs`, and the current app once it is gone.
    pub fn prune(&self, procs: &[SysProc]) {
        let live: BTreeSet<Key> = procs.iter().filter(|p| p.known).map(|p| (p.pid, start_ns(p))).collect();
        let mut st = self.lock();
        st.stamps.retain(|k, _| live.contains(k));
        if st.current.as_ref().is_some_and(|(_, k)| k.is_some_and(|k| !live.contains(&k))) {
            st.current = None;
        }
    }

    /// The answer at `now`: the current app's process is focused now, so its stamp reads `now`.
    pub fn answer(&self, now: GoTime) -> Recorded {
        let st = self.lock();
        let current = st.current.as_ref().and_then(|(_, k)| *k);
        let processes = st
            .stamps
            .iter()
            .map(|(&(pid, start), &at)| Stamp {
                pid,
                start_time: GoTime::utc(jiff::Timestamp::from_nanosecond(start).unwrap_or(jiff::Timestamp::UNIX_EPOCH)),
                last_focused_at: if Some((pid, start)) == current { now } else { at },
            })
            .collect();
        Recorded { focused: st.current.as_ref().map(|(a, _)| a.clone()), processes }
    }

    /// How many processes hold a stamp.
    pub fn len(&self) -> usize {
        self.lock().stamps.len()
    }

    /// Whether no process holds a stamp.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// What the focus service runs on.
pub struct Options {
    pub os: Kind,
    pub sys: Arc<dyn HostSys>,
    pub clock: Arc<dyn Clock>,
    pub watcher: Arc<dyn Watcher>,
    pub logger: Arc<dyn Logger>,
    /// How often to sample; zero means [`DEFAULT_TICK`].
    pub tick: Duration,
}

/// The tracker, its sampler and `process.focus`.
pub struct Service {
    opts: Options,
    tracker: Arc<Tracker>,
    /// The watcher cannot run here (`lsappinfo` is missing): it is not asked again.
    gone: AtomicBool,
    /// A failed sample was logged; later failures are not.
    warned: AtomicBool,
}

impl Service {
    pub fn new(opts: Options) -> Arc<Service> {
        Arc::new(Service { opts, tracker: Arc::new(Tracker::default()), gone: AtomicBool::new(false), warned: AtomicBool::new(false) })
    }

    pub fn tracker(&self) -> &Tracker {
        &self.tracker
    }

    fn now(&self) -> GoTime {
        GoTime::utc(self.opts.clock.now())
    }

    fn processes(&self) -> Option<Vec<SysProc>> {
        match self.opts.sys.darwin_processes() {
            Ok(p) => Some(p),
            Err(e) => {
                self.opts.logger.warn("focus: process table", &[("error", Value::from(e))]);
                None
            }
        }
    }

    /// Records an activation now.
    pub fn activate(&self, app: FocusedApp) {
        let procs = self.processes().unwrap_or_default();
        self.tracker.activated(app, &procs, self.now());
    }

    /// The front app now; `None` when there is none or it cannot be read, which is logged once.
    fn sample(&self) -> Option<FocusedApp> {
        if self.gone.load(Ordering::Relaxed) {
            return None;
        }
        match self.opts.watcher.frontmost() {
            Ok(app) => app,
            Err(e) => {
                self.gone.fetch_or(e.is_missing(), Ordering::Relaxed);
                if !self.warned.swap(true, Ordering::Relaxed) {
                    self.opts.logger.warn("focus: cannot read the front app", &[("error", Value::from(e.to_string()))]);
                }
                None
            }
        }
    }

    /// One tick: forgets exited processes and records a change of front app. With no front app
    /// (or none readable) the last one stops being focused, so it is not stamped as focused now.
    pub fn tick(&self) {
        let Some(procs) = self.processes() else { return };
        self.tracker.prune(&procs);
        match self.sample() {
            Some(app) if self.tracker.is_current(app.pid) => {}
            Some(app) => self.tracker.activated(app, &procs, self.now()),
            None => self.tracker.ended(self.now()),
        }
    }

    /// Registers `process.focus`.
    pub fn register(self: &Arc<Self>, server: &Server) {
        let svc = Arc::clone(self);
        server.register_blocking(METHOD_PROCESS_FOCUS, move |_req| svc.focus_rpc());
    }

    fn focus_rpc(&self) -> HandlerResult {
        reply(&self.tracker.answer(self.now()))
    }

    /// Samples on this thread every tick until `stop` rises (macOS); returns at once elsewhere.
    pub fn run(self: &Arc<Self>, stop: &Stop) {
        if self.opts.os.resolve() != Kind::Darwin {
            return;
        }
        let tick = if self.opts.tick.is_zero() { DEFAULT_TICK } else { self.opts.tick };
        loop {
            self.tick();
            if stop.wait_timeout(tick) {
                return;
            }
        }
    }

    /// Runs the sampler on its own thread beside `server` and stops it as shutdown starts.
    pub fn start(self: &Arc<Self>, server: &Server) {
        if self.opts.os.resolve() != Kind::Darwin {
            return;
        }
        let stop = Stop::new();
        let thread = {
            let (svc, stop) = (Arc::clone(self), stop.clone());
            std::thread::Builder::new().name("spectra-focus".into()).spawn(move || svc.run(&stop))
        };
        let thread = match thread {
            Ok(t) => Mutex::new(Some(t)),
            Err(e) => {
                self.opts.logger.warn("focus: sampling thread", &[("error", Value::from(e.to_string()))]);
                return;
            }
        };
        let logger = Arc::clone(&self.opts.logger);
        server.on_shutdown(move || {
            stop.stop();
            if let Some(t) = thread.lock().unwrap_or_else(PoisonError::into_inner).take()
                && !crate::stop::join_within(t, STOP_WAIT)
            {
                logger.warn("focus sampler still running after shutdown wait", &[]);
            }
        });
    }
}

#[cfg(test)]
mod tests;
