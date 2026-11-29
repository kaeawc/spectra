//! The background Gatekeeper refresher behind `daemon run --assess-gatekeeper` (Go's
//! `GatekeeperRefresher`): it re-assesses the installed apps one at a time, pausing after each
//! `spctl` run so syspolicyd is never kept busy back to back, so a verdict is usually remembered
//! before anyone asks for it. A pass skips apps whose verdict is still fresh without running
//! `spctl`, and stopping the daemon ends the loop between (or during) assessments.

use std::sync::Arc;
use std::time::Duration;

use crate::stop::Stop;
use spectra_base::logger::{Logger, Value};
use spectra_base::proc::CancelToken;

/// The wait between passes when none is configured. Verdicts live 24 h, so most passes find nothing
/// stale.
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// The wait after each `spctl` run when none is configured.
pub const DEFAULT_PAUSE: Duration = Duration::from_secs(5);

/// What assessing one bundle did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Refresh {
    /// `spctl` ran; false when a fresh verdict was already remembered.
    pub assessed: bool,
    /// accepted, rejected, or empty with `err` set.
    pub status: String,
    pub err: String,
}

/// The installed bundles to keep assessed.
pub type AppsFn = Arc<dyn Fn() -> Vec<String> + Send + Sync>;
/// Assesses one bundle; the token ends a running `spctl`.
pub type RefreshFn = Arc<dyn Fn(&str, &CancelToken) -> Refresh + Send + Sync>;
/// Sleeps `d` or until the stop, returning whether the full duration elapsed.
pub type WaitFn = Arc<dyn Fn(&Stop, Duration) -> bool + Send + Sync>;

/// What a [`Refresher`] runs on. Zero durations select the defaults.
pub struct Options {
    pub apps: Option<AppsFn>,
    pub refresh: RefreshFn,
    pub interval: Duration,
    pub pause: Duration,
    /// Nil uses a timed wait on the stop; tests inject their own.
    pub wait: Option<WaitFn>,
    pub logger: Arc<dyn Logger>,
}

pub struct Refresher {
    apps: Option<AppsFn>,
    refresh: RefreshFn,
    interval: Duration,
    pause: Duration,
    wait: WaitFn,
    logger: Arc<dyn Logger>,
}

impl Refresher {
    pub fn new(opts: Options) -> Refresher {
        let or = |d: Duration, def: Duration| if d.is_zero() { def } else { d };
        let wait: WaitFn = opts.wait.unwrap_or_else(|| Arc::new(|stop, d| !stop.wait_timeout(d)));
        Refresher {
            apps: opts.apps,
            refresh: opts.refresh,
            interval: or(opts.interval, DEFAULT_INTERVAL),
            pause: or(opts.pause, DEFAULT_PAUSE),
            wait,
            logger: opts.logger,
        }
    }

    /// Makes passes until `stop` is raised.
    pub fn run(&self, stop: &Stop) {
        loop {
            self.pass(stop);
            if !(self.wait)(stop, self.interval) {
                return;
            }
        }
    }

    /// Assesses every listed app whose verdict is stale, serially, and returns how many `spctl`
    /// runs it made. It stops early when `stop` is raised.
    pub fn pass(&self, stop: &Stop) -> usize {
        let Some(apps) = &self.apps else {
            return 0;
        };
        let token = stop.token();
        let mut assessed = 0;
        for app in apps() {
            if stop.is_stopped() {
                return assessed;
            }
            let res = (self.refresh)(&app, &token);
            if !res.assessed {
                continue;
            }
            assessed += 1;
            if !res.err.is_empty() {
                self.logger.debug(
                    "gatekeeper refresh: no verdict",
                    &[("app", Value::from(app.as_str())), ("error", Value::from(res.err.as_str()))],
                );
            }
            if !(self.wait)(stop, self.pause) {
                return assessed;
            }
        }
        assessed
    }
}

#[cfg(test)]
mod tests;
