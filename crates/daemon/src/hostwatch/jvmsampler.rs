//! The opt-in JVM history sampler (Go's `jvmsampler.go`): every few minutes it reads the GC and
//! native-memory state of the user's JVMs and stores one sample each, so the growth rules have
//! history to judge. Off unless `jvm_history.enabled` is set in `watch.yml`.

use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use spectra_base::clock::Clock;
use spectra_base::logger::{Logger, Value};
use spectra_base::proc::CancelToken;
use spectra_store::snapshot::Snapshot;

use super::config::JvmHistoryConfig;
use super::service::{Host, Service, lock};
use super::store::{JvmHistoryStore, SampleStore};
use crate::stop::{Stop, join_within};

/// Keeps the first pass off the daemon's startup path.
const START_DELAY: Duration = Duration::from_secs(10);
/// How many consecutive failed passes escalate the log to warn and stretch the cadence.
const FAIL_LIMIT: i64 = 3;
const BACKOFF: u32 = 4;
/// Added to the pass timeout when waiting for the sampler to exit at shutdown.
const STOP_GRACE: Duration = Duration::from_secs(5);

/// Why a [`JvmSource`] gave no reading.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourceError {
    /// `jps` could not run (no JDK), so an empty result does not mean there are no JVMs (Go's
    /// `ErrJPSUnavailable`).
    JpsUnavailable,
    Other(String),
}

impl std::fmt::Display for SourceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SourceError::JpsUnavailable => f.write_str("jps unavailable"),
            SourceError::Other(e) => f.write_str(e),
        }
    }
}

/// Observes the running JVMs once: a snapshot whose `jvms` carry GC and (for JVMs started with
/// native memory tracking) NMT readings, whose `processes` carry the start times that identify
/// each lifetime, and whose `taken_at` stamps the samples. It must honor the cancel token.
pub type JvmSource = Arc<dyn Fn(&CancelToken) -> Result<Snapshot, SourceError> + Send + Sync>;

/// Where the samples go.
enum History {
    Explicit(Arc<dyn JvmHistoryStore>),
    OfStore(Arc<dyn SampleStore>),
}

impl History {
    fn attach(&self, snap: &mut Snapshot) -> Result<(), String> {
        let store: Option<&dyn JvmHistoryStore> = match self {
            History::Explicit(h) => Some(h.as_ref()),
            History::OfStore(s) => s.jvm_history(),
        };
        match store {
            Some(h) => h.attach_jvm_history(snap).map_err(|e| e.to_string()),
            None => Err("store cannot persist jvm samples".to_string()),
        }
    }
}

struct State {
    failures: i64,
    /// Set once the no-JDK condition has been warned about, so it is announced once and not on
    /// every pass.
    jps_down: bool,
}

/// The sampler's wiring and state (Go's `jvmSamplerState`).
pub(super) struct JvmSampler {
    source: JvmSource,
    history: Mutex<History>,
    state: Mutex<State>,
    timeout: Duration,
    interval: Duration,
}

fn std_duration(d: spectra_base::gojson::GoDuration) -> Duration {
    Duration::from_nanos(u64::try_from(d.0).unwrap_or(0))
}

impl JvmSampler {
    /// Wires the sampler when `jvm_history.enabled` is set and a history store is available;
    /// otherwise nothing runs (Go's `initJVMSampler`).
    pub(super) fn init(
        cfg: &JvmHistoryConfig,
        host: Option<&Host>,
        clock: &Arc<dyn Clock>,
        source: Option<JvmSource>,
        history: Option<Arc<dyn JvmHistoryStore>>,
        store: Option<&Arc<dyn SampleStore>>,
        logger: &Arc<dyn Logger>,
    ) -> Option<JvmSampler> {
        if !cfg.enabled {
            return None;
        }
        let history = match (history, store) {
            (Some(h), _) => History::Explicit(h),
            (None, Some(s)) if s.jvm_history().is_some() => History::OfStore(Arc::clone(s)),
            _ => {
                logger.warn("jvm history sampler disabled: store cannot persist jvm samples", &[]);
                return None;
            }
        };
        let source = match (source, host) {
            (Some(s), _) => s,
            (None, Some(h)) => super::jvmsource::new_jvm_source(h.clone(), Arc::clone(clock)),
            (None, None) => {
                logger.warn("jvm history sampler disabled: no host to sample", &[]);
                return None;
            }
        };
        Some(JvmSampler {
            source,
            history: Mutex::new(history),
            state: Mutex::new(State { failures: 0, jps_down: false }),
            timeout: std_duration(cfg.timeout),
            interval: std_duration(cfg.interval),
        })
    }
}

impl Service {
    /// Runs the sampler loop when enabled and returns a function that cancels it and waits for the
    /// pass in flight, so the store is not written after the service returns (the daemon closes it
    /// next). The wait is capped at the pass budget plus a grace period so a write stuck in
    /// uninterruptible I/O cannot hang shutdown.
    pub(super) fn start_jvm_sampler(self: &Arc<Service>, parent: &Stop) -> Option<Box<dyn FnOnce() + Send>> {
        let jvm = self.jvm.as_ref()?;
        let stop = parent.child();
        let budget = jvm.timeout + STOP_GRACE;
        let svc = Arc::clone(self);
        let s = stop.clone();
        let thread = std::thread::spawn(move || svc.run_jvm_sampler(&s));
        let svc = Arc::clone(self);
        Some(Box::new(move || {
            stop.stop();
            if !join_within(thread, budget) {
                svc.logger.warn("jvm history sampler still running after shutdown wait; store writes may race close", &[]);
            }
        }))
    }

    fn run_jvm_sampler(&self, stop: &Stop) {
        let Some(jvm) = self.jvm.as_ref() else { return };
        let mut wait = START_DELAY.min(jvm.interval);
        loop {
            if stop.wait_timeout(wait) {
                return;
            }
            let _ = self.tick_jvm(stop);
            wait = self.jvm_next_interval();
        }
    }

    fn jvm_next_interval(&self) -> Duration {
        let Some(jvm) = self.jvm.as_ref() else { return Duration::ZERO };
        if lock(&jvm.state).failures >= FAIL_LIMIT { jvm.interval * BACKOFF } else { jvm.interval }
    }

    /// One bounded sampling pass: collect, then persist. A no-op when the sampler is disabled or
    /// no JVM is running. Failures are rate-limited in the log and returned for callers that care;
    /// a cancelled parent is not a failure (Go's `tickJVM`).
    pub fn tick_jvm(&self, parent: &Stop) -> Result<(), String> {
        let Some(jvm) = self.jvm.as_ref() else { return Ok(()) };
        let pass = parent.child();
        let mut result = self.collect_jvms(jvm, &pass);
        if let Ok(snap) = &result
            && snap.jvms.is_empty()
        {
            self.jvm_succeeded(jvm);
            self.logger.debug("jvm history: no running JVMs", &[]);
            pass.stop();
            return Ok(());
        }
        if let Ok(snap) = &mut result
            && let Err(e) = lock(&jvm.history).attach(snap)
        {
            result = Err(SourceFailure::Other(format!("jvm history persist: {e}")));
        }
        pass.stop();
        if parent.is_stopped() {
            return Err("context canceled".to_string());
        }
        match result {
            Ok(snap) => {
                self.jvm_succeeded(jvm);
                self.logger.debug("jvm history sampled", &[("jvms", Value::from(snap.jvms.len()))]);
                Ok(())
            }
            Err(e) => {
                let err = e.text(jvm.timeout);
                self.jvm_failed(jvm, &e, &err);
                Err(err)
            }
        }
    }

    /// Enforces the time budget even for a source that ignores the cancel token: the pass is
    /// abandoned when it expires (the real source's children are killed by the same token).
    fn collect_jvms(&self, jvm: &JvmSampler, pass: &Stop) -> Result<Snapshot, SourceFailure> {
        let (tx, rx) = mpsc::channel();
        let source = Arc::clone(&jvm.source);
        let token = pass.token();
        std::thread::spawn(move || {
            let _ = tx.send(source(&token));
        });
        let step = Duration::from_millis(10);
        let mut waited = Duration::ZERO;
        loop {
            match rx.recv_timeout(step) {
                Ok(Ok(snap)) => return Ok(snap),
                Ok(Err(e)) => return Err(SourceFailure::Source(e)),
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(SourceFailure::Other("jvm history collect: source panicked".to_string()));
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
            waited += step;
            if pass.is_stopped() || waited >= jvm.timeout {
                pass.stop();
                return Err(SourceFailure::Expired);
            }
        }
    }

    fn jvm_failed(&self, jvm: &JvmSampler, failure: &SourceFailure, err: &str) {
        let (n, first_jps) = {
            let mut st = lock(&jvm.state);
            st.failures += 1;
            let first = matches!(failure, SourceFailure::Source(SourceError::JpsUnavailable)) && !st.jps_down;
            if first {
                st.jps_down = true;
            }
            (st.failures, first)
        };
        let error = || ("error", Value::from(err.to_string()));
        if matches!(failure, SourceFailure::Source(SourceError::JpsUnavailable)) {
            // A host without a JDK fails every pass; announce it once.
            if first_jps {
                self.logger.warn("jvm history sampling unavailable: jps not found; backing off until it appears", &[error()]);
            } else {
                self.logger.debug("jvm history sampling failed", &[error()]);
            }
        } else if n == FAIL_LIMIT {
            self.logger.warn("jvm history sampling failing; backing off", &[error(), ("consecutive_failures", Value::from(n))]);
        } else if n > FAIL_LIMIT && n % FAIL_LIMIT == 0 {
            self.logger.warn("jvm history sampling still failing", &[error(), ("consecutive_failures", Value::from(n))]);
        } else {
            self.logger.debug("jvm history sampling failed", &[error()]);
        }
    }

    fn jvm_succeeded(&self, jvm: &JvmSampler) {
        let (n, was_down) = {
            let mut st = lock(&jvm.state);
            let r = (st.failures, st.jps_down);
            st.failures = 0;
            st.jps_down = false;
            r
        };
        if n >= FAIL_LIMIT || was_down {
            self.logger.info("jvm history sampling recovered", &[("consecutive_failures", Value::from(n))]);
        }
    }
}

/// How one pass failed.
enum SourceFailure {
    Source(SourceError),
    /// The pass ran out of time or was cancelled.
    Expired,
    Other(String),
}

impl SourceFailure {
    /// Go's error text for the failure.
    fn text(&self, timeout: Duration) -> String {
        match self {
            SourceFailure::Source(e) => format!("jvm history collect: {e}"),
            SourceFailure::Expired => {
                format!(
                    "jvm history pass exceeded {}: jvm history collect: context deadline exceeded",
                    spectra_base::goduration::format_duration(spectra_base::gojson::GoDuration::from_std(timeout))
                )
            }
            SourceFailure::Other(e) => e.clone(),
        }
    }
}

#[cfg(test)]
impl Service {
    pub(super) fn jvm_enabled_for_test(&self) -> bool {
        self.jvm.is_some()
    }

    pub(super) fn jvm_failures_for_test(&self) -> i64 {
        self.jvm.as_ref().map_or(0, |j| lock(&j.state).failures)
    }

    pub(super) fn jvm_next_interval_for_test(&self) -> Duration {
        self.jvm_next_interval()
    }

    pub(super) fn set_jvm_history_for_test(&self, h: Arc<dyn JvmHistoryStore>) {
        if let Some(j) = &self.jvm {
            *lock(&j.history) = History::Explicit(h);
        }
    }

    pub(super) fn start_jvm_sampler_for_test(self: &Arc<Service>, parent: &Stop) -> Option<Box<dyn FnOnce() + Send>> {
        self.start_jvm_sampler(parent)
    }
}
