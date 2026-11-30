//! What the daemon's host-facts methods collect (Go's `daemonhost.Default*`): the CLI's own
//! collectors, run against this context's seams with every command and sleep tied to the call's
//! cancel token, so a timed-out or abandoned collection stops its children.

use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use serde_json::value::RawValue;
use spectra_base::proc::CancelToken;
use spectra_daemon::cache::CollectFn;
use spectra_daemon::cancel::{CancelRunner, CancelSleeper};
use spectra_daemon::daemonhost::{Collectors, IdleFn, LoadFn};
use spectra_daemon::daemonprocess;
use spectra_daemon::jsonrpc::to_raw;
use spectra_host::classify::Classifier;
use spectra_host::hostload::{Baseline, Tracker};
use spectra_host::process::{self, CollectOptions};

use crate::api::Ctx;

/// `ctx` with its commands and sleeps ending when `token` is cancelled.
pub fn bound(ctx: &Ctx, token: &CancelToken) -> Ctx {
    let mut c = ctx.clone();
    c.runner = Arc::new(CancelRunner { inner: Arc::clone(&ctx.runner), token: token.clone() });
    c.sleeper = Arc::new(CancelSleeper { inner: Arc::clone(&ctx.sleeper), token: token.clone() });
    c.cancel = Some(token.clone());
    c
}

fn encode<T: Serialize>(v: &T) -> Result<Box<RawValue>, String> {
    to_raw(v).map_err(|e| format!("json: {e}"))
}

/// A method that collects `f(ctx)` and encodes it.
fn collect<T: Serialize>(ctx: &Ctx, f: impl Fn(&Ctx) -> Result<T, String> + Send + Sync + 'static) -> CollectFn {
    let ctx = ctx.clone();
    Arc::new(move |token| f(&bound(&ctx, token)).and_then(|v| encode(&v)))
}

/// The collectors of this host. `spectra whatswrong` is not ported, so that method has none.
pub fn host_collectors(ctx: &Ctx) -> Collectors {
    let tracker = Arc::new(Tracker::new(ctx.os, Arc::clone(&ctx.fs), Arc::clone(&ctx.clock), Arc::clone(&ctx.sleeper)));
    Collectors {
        memory: Some(collect(ctx, |c| crate::api::memory(c, crate::memory::Options::default()).map_err(|e| e.to_string()))),
        thermal: Some(collect(ctx, |c| crate::api::thermal(c, crate::thermal::Options::default()).map_err(|e| e.to_string()))),
        power: Some(collect(ctx, |c| crate::api::power(c, crate::power::Options::default()).map_err(|e| e.to_string()))),
        network: Some(collect(ctx, |c| Ok(crate::api::network(c)))),
        whatswrong: None,
        load: Some(load(ctx, &tracker)),
        idle: Some(idle(ctx, &tracker)),
    }
}

fn load(ctx: &Ctx, tracker: &Arc<Tracker>) -> LoadFn {
    let (ctx, tracker) = (ctx.clone(), Arc::clone(tracker));
    Arc::new(move |req, token| {
        let c = bound(&ctx, token);
        let baseline = |window: Duration| -> Option<Baseline> { tracker.baseline(window) };
        let extras = crate::load::Extras { baseline: Some(&baseline), cgroup_pid: req.caller_pid };
        let report = crate::load::collect_with(&c, &req.options, &extras).map_err(|e| e.to_string())?;
        encode(&report)
    })
}

fn idle(ctx: &Ctx, tracker: &Arc<Tracker>) -> IdleFn {
    let (ctx, tracker) = (ctx.clone(), Arc::clone(tracker));
    Arc::new(move |req, token| {
        let c = bound(&ctx, token);
        let baseline = |window: Duration| -> Option<Baseline> { tracker.baseline(window) };
        let pid = (req.exclude_pid > 0).then_some(req.exclude_pid);
        let extras = crate::idle::Extras { baseline: Some(&baseline), pid };
        let report = crate::idle::collect_with(&c, &req.options, &extras)?;
        encode(&report)
    })
}

/// How long one classifier (whose per-executable and per-bundle memo maps never expire) is reused
/// before a fresh one replaces it (Go's `ClassifierMaxAge`).
pub(super) const CLASSIFIER_MAX_AGE: Duration = Duration::from_secs(10 * 60);

/// Hands out a classifier that is rebuilt once it is older than `max_age`, bounding its memo maps
/// and picking up updated app bundles (Go's `rotatingClassifier`).
pub(super) struct RotatingClassifier {
    ctx: Ctx,
    max_age: Duration,
    held: std::sync::Mutex<Option<(Arc<Classifier>, jiff::Timestamp)>>,
}

impl RotatingClassifier {
    pub(super) fn new(ctx: &Ctx, max_age: Duration) -> RotatingClassifier {
        RotatingClassifier { ctx: ctx.clone(), max_age, held: std::sync::Mutex::new(None) }
    }

    pub(super) fn current(&self) -> Arc<Classifier> {
        let mut held = self.held.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = self.ctx.clock.now();
        let age = |at: jiff::Timestamp| u128::try_from(now.as_nanosecond() - at.as_nanosecond()).unwrap_or(0);
        if let Some((c, at)) = held.as_ref()
            && age(*at) < self.max_age.as_nanos()
        {
            return Arc::clone(c);
        }
        let c = Arc::new(crate::process::classifier(&self.ctx, self.ctx.os.resolve()));
        *held = Some((Arc::clone(&c), now));
        c
    }
}

/// The process table and its classification, as `spectra process` collects them.
pub fn process_collectors(ctx: &Ctx) -> daemonprocess::Collectors {
    let collect_ctx = ctx.clone();
    let collect: daemonprocess::CollectFn = Arc::new(move |token| {
        let c = bound(&collect_ctx, token);
        let os = c.os.resolve();
        let procs = process::collect_all(&c.process_seams(os), &CollectOptions::default());
        if procs.is_empty() {
            return Err(if token.is_cancelled() { "context canceled".to_string() } else { daemonprocess::NO_PROCESSES.to_string() });
        }
        Ok(procs)
    });
    let rotating = RotatingClassifier::new(ctx, CLASSIFIER_MAX_AGE);
    let classify_ctx = ctx.clone();
    let classify: daemonprocess::ClassifyFn = Arc::new(move |token, rows| {
        let os = classify_ctx.os.resolve();
        match crate::process::classify_processes(&classify_ctx, os, rows, &rotating.current(), token) {
            Some(e) => Err(e),
            None => Ok(()),
        }
    });
    daemonprocess::Collectors { collect: Some(collect), classify: Some(classify) }
}

/// `spectra toolchain --json`, with its commands tied to the call's cancel token.
pub fn toolchain_collector(ctx: &Ctx) -> spectra_daemon::daemoninventory::ToolchainFn {
    let c = ctx.clone();
    Arc::new(move |token| encode(&crate::api::toolchain(&bound(&c, token), crate::toolchain::Options::default())))
}

#[cfg(test)]
mod tests {
    use spectra_base::clock::FakeClock;

    use super::*;

    // Go: TestClassifierRotates.
    #[test]
    fn the_classifier_is_rebuilt_once_it_is_older_than_its_max_age() {
        let clock = Arc::new(FakeClock::new(jiff::Timestamp::from_second(1000).expect("timestamp")));
        let ctx = Ctx { clock: clock.clone(), ..Ctx::system("test") };
        let r = RotatingClassifier::new(&ctx, Duration::from_secs(60));
        let a = r.current();
        clock.advance(Duration::from_secs(59));
        assert!(Arc::ptr_eq(&r.current(), &a), "rebuilt too early");
        clock.advance(Duration::from_secs(1));
        assert!(!Arc::ptr_eq(&r.current(), &a), "not rebuilt after the max age");
    }

    /// The toolchain answer is the CLI's report, built from this context's seams only: a runner
    /// that finds no tool, an empty tree and no daemon give an empty but well-formed report.
    #[test]
    fn the_toolchain_collector_reads_only_through_the_contexts_seams() {
        let dir = std::env::temp_dir().join(format!("spectra-toolchain-collector-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let ctx = Ctx {
            runner: Arc::new(spectra_base::proc::FakeRunner::new()),
            fs: Arc::new(spectra_base::fs::RootedFs::new(&dir)),
            env: Arc::new(spectra_base::env::MapEnv::default()),
            reports: Arc::new(crate::reports::NoDaemon),
            ..Ctx::system("test")
        };
        let raw = toolchain_collector(&ctx)(&CancelToken::new()).expect("a report");
        let v: serde_json::Value = serde_json::from_str(raw.get()).expect("JSON");
        std::fs::remove_dir_all(&dir).expect("remove temp dir");
        assert!(v.is_object(), "{v}");
    }
}
