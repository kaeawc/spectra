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
use spectra_daemon::jsonrpc::to_raw;
use spectra_host::hostload::{Baseline, Tracker};

use crate::api::Ctx;

/// `ctx` with its commands and sleeps ending when `token` is cancelled.
fn bound(ctx: &Ctx, token: &CancelToken) -> Ctx {
    let mut c = ctx.clone();
    c.runner = Arc::new(CancelRunner { inner: Arc::clone(&ctx.runner), token: token.clone() });
    c.sleeper = Arc::new(CancelSleeper { inner: Arc::clone(&ctx.sleeper), token: token.clone() });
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
pub(super) fn host_collectors(ctx: &Ctx) -> Collectors {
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
