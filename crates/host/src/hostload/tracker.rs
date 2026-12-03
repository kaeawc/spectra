//! Recent `/proc` CPU readings held by a long-lived process (Go's `tracker.go`), so a windowed CPU
//! question is answered by diffing against a reading already held instead of sleeping through the
//! window. It reads only while in use: the first [`Tracker::baseline`] call starts a reading
//! loop that stops once nobody has asked for `idle`. Off Linux it does nothing.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use jiff::Timestamp;
use spectra_base::clock::{Clock, Sleeper};
use spectra_base::fs::Fs;
use spectra_base::hostos::Kind;

use super::cgroup::read_cpu_stat;
use super::cgroupcpu::CpuStatReading;
use super::sample::{Baseline, read_times};
use crate::goerr::parse_int;

/// One reading a second.
pub const DEFAULT_TRACK_INTERVAL: Duration = Duration::from_secs(1);
/// Enough history for idle's 5 second default window plus slack.
pub const DEFAULT_TRACK_KEEP: Duration = Duration::from_secs(12);
/// No work once nobody has asked for 10 minutes.
pub const DEFAULT_TRACK_IDLE: Duration = Duration::from_secs(600);

/// At most this many cgroup directories are watched at once.
const MAX_WATCHED_CGROUPS: usize = 64;

#[derive(Default)]
struct State {
    ring: Vec<Baseline>,
    /// Cgroup directories whose `cpu.stat` each reading also takes, each with the tick of its
    /// latest watch; at the cap the smallest tick is evicted.
    cgroups: BTreeMap<String, u64>,
    /// Counts watches, so recency needs no wall clock.
    tick: u64,
    last_use: Option<Timestamp>,
    running: bool,
}

/// Go's `Tracker`.
pub struct Tracker {
    pub os: Kind,
    pub fs: Arc<dyn Fs>,
    pub clock: Arc<dyn Clock>,
    /// Waits between readings of the loop.
    pub sleeper: Arc<dyn Sleeper>,
    pub interval: Duration,
    pub keep: Duration,
    pub idle: Duration,
    /// Leaves reading to [`Tracker::record`], for tests.
    pub no_loop: bool,
    state: Mutex<State>,
}

fn lock(m: &Mutex<State>) -> MutexGuard<'_, State> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn since(now: Timestamp, then: Timestamp) -> Duration {
    Duration::from_nanos(u64::try_from((now.as_nanosecond() - then.as_nanosecond()).max(0)).unwrap_or(u64::MAX))
}

impl Tracker {
    /// Reads the host with the default cadence.
    pub fn new(os: Kind, fs: Arc<dyn Fs>, clock: Arc<dyn Clock>, sleeper: Arc<dyn Sleeper>) -> Tracker {
        Tracker {
            os,
            fs,
            clock,
            sleeper,
            interval: DEFAULT_TRACK_INTERVAL,
            keep: DEFAULT_TRACK_KEEP,
            idle: DEFAULT_TRACK_IDLE,
            no_loop: false,
            state: Mutex::new(State::default()),
        }
    }

    /// The newest held reading at least `window` old, provided it is no older than `window` plus
    /// slack, so the measured window stays close to the one asked for. `None` when none
    /// qualifies; the caller then samples the slow way while the started loop warms up for the
    /// next call.
    pub fn baseline(self: &Arc<Self>, window: Duration) -> Option<Baseline> {
        if self.os.resolve() != Kind::Linux || window.is_zero() {
            return None;
        }
        let mut st = lock(&self.state);
        let now = self.clock.now();
        st.last_use = Some(now);
        self.start_locked(&mut st);
        let max_age = window + (2 * self.interval).max(window / 2);
        for b in st.ring.iter().rev() {
            let age = since(now, b.at);
            if age < window {
                continue;
            }
            if age <= max_age {
                return Some(b.clone());
            }
            break;
        }
        None
    }

    /// Adds `dir` (or refreshes it) in the cgroup directories whose `cpu.stat` every later reading takes, so a
    /// later [`Tracker::baseline`] carries an earlier `cpu.stat` for it. Off Linux it does nothing.
    pub fn watch_cgroup_cpu(&self, dir: &str) {
        if self.os.resolve() != Kind::Linux {
            return;
        }
        let mut st = lock(&self.state);
        st.tick += 1;
        let tick = st.tick;
        if st.cgroups.len() >= MAX_WATCHED_CGROUPS
            && !st.cgroups.contains_key(dir)
            && let Some(oldest) = st.cgroups.iter().min_by_key(|(_, t)| **t).map(|(d, _)| d.clone())
        {
            st.cgroups.remove(&oldest);
        }
        st.cgroups.insert(dir.to_string(), tick);
    }

    /// Takes one reading now and drops readings older than `keep`.
    pub fn record(&self) {
        let times = self.read_all();
        let dirs: Vec<String> = lock(&self.state).cgroups.keys().cloned().collect();
        let cgroup_cpu = dirs
            .into_iter()
            .filter_map(|d| read_cpu_stat(self.fs.as_ref(), &d).map(|stat| (d, CpuStatReading { stat, at: self.clock.now() })))
            .collect();
        let mut st = lock(&self.state);
        let at = self.clock.now();
        let cut = st.ring.iter().take_while(|b| since(at, b.at) > self.keep).count();
        st.ring.drain(..cut);
        st.ring.push(Baseline { at, times, cgroup_cpu });
    }

    /// How many readings are held.
    pub fn held(&self) -> usize {
        lock(&self.state).ring.len()
    }

    /// The pids of the reading at `i`.
    pub fn held_pids(&self, i: usize) -> Vec<i64> {
        lock(&self.state).ring.get(i).map(|b| b.times.keys().copied().collect()).unwrap_or_default()
    }

    /// Whether the reading loop is running.
    pub fn running(&self) -> bool {
        lock(&self.state).running
    }

    fn start_locked(self: &Arc<Self>, st: &mut State) {
        if st.running || self.no_loop {
            return;
        }
        st.running = true;
        let t = Arc::clone(self);
        std::thread::spawn(move || t.run_loop());
    }

    fn run_loop(&self) {
        loop {
            self.record();
            self.sleeper.sleep(self.interval);
            let mut st = lock(&self.state);
            if st.last_use.is_none_or(|u| since(self.clock.now(), u) > self.idle) {
                st.running = false;
                st.ring.clear();
                st.cgroups.clear();
                return;
            }
        }
    }

    fn read_all(&self) -> BTreeMap<i64, super::sample::CpuTimes> {
        let Ok(entries) = self.fs.read_dir(Path::new("/proc")) else { return BTreeMap::new() };
        entries
            .iter()
            .filter_map(|e| parse_int(&e.name).ok().filter(|&pid| pid > 0))
            .filter_map(|pid| read_times(self.fs.as_ref(), pid).map(|ct| (pid, ct)))
            .collect()
    }
}
