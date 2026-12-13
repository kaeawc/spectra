//! What the daemon's host-facts methods collect (Go's `daemonhost.Default*`): the CLI's own
//! collectors, run against this context's seams with every command and sleep tied to the call's
//! cancel token, so a timed-out or abandoned collection stops its children.

use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::value::RawValue;
use spectra_base::gojson::GoTime;
use spectra_base::proc::CancelToken;
use spectra_daemon::cache::CollectFn;
use spectra_daemon::cancel::{CancelRunner, CancelSleeper};
use spectra_daemon::daemonhost::{Collectors, IdleFn, LoadFn};
use spectra_daemon::daemonprocess;
use spectra_daemon::hostwatch;
use spectra_daemon::jsonrpc::to_raw;
use spectra_host::classify::Classifier;
use spectra_host::hostload::{Baseline, Tracker};
use spectra_host::process::{self, CollectOptions};
use spectra_rules::whatswrong::WatchClient;
use spectra_rules::whatswrong::watch::{Alert, Sample};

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

/// The collectors of this host. `whatswrong.current` here skips the host-watch enrichment (Go's
/// `DefaultWhatswrong(nil)`, `daemonhost`'s default); `spectra daemon run` replaces it through
/// [`watched_whatswrong`] once its host-watch service exists.
pub fn host_collectors(ctx: &Ctx) -> Collectors {
    let tracker = Arc::new(Tracker::new(ctx.os, Arc::clone(&ctx.fs), Arc::clone(&ctx.clock), Arc::clone(&ctx.sleeper)));
    Collectors {
        memory: Some(collect(ctx, |c| crate::memory::collect(c, &crate::memory::Options::default()).map_err(|e| e.to_string()))),
        thermal: Some(collect(ctx, |c| crate::thermal::collect(c, &crate::thermal::Options::default()).map_err(|e| e.to_string()))),
        power: Some(collect(ctx, |c| crate::power::report(c, crate::power::Options::default()).map_err(|e| e.to_string()))),
        network: Some(collect(ctx, |c| Ok(crate::network::collect(c)))),
        whatswrong: Some(whatswrong(ctx, None)),
        load: Some(load(ctx, &tracker)),
        idle: Some(idle(ctx, &tracker)),
    }
}

/// `whatswrong.current` built from the host-watch service `spectra daemon run` starts (Go's
/// `DefaultWhatswrong(watch)` in `daemonRun`).
pub fn watched_whatswrong(ctx: &Ctx) -> spectra_daemon::daemonhost::WatchedFn {
    let ctx = ctx.clone();
    Arc::new(move |watch| whatswrong(&ctx, Some(watch)))
}

/// Go's `DefaultWhatswrong(watch)`: `spectra whatswrong --json` from this host's probes, its
/// alerts and trend read from `watch`, the daemon's own host-watch service (Go's `LocalWatch`), so
/// the daemon never dials its own socket. `None` skips the enrichment.
pub fn whatswrong(ctx: &Ctx, watch: Option<Arc<hostwatch::Service>>) -> CollectFn {
    let ctx = ctx.clone();
    Arc::new(move |token| {
        let c = bound(&ctx, token);
        let report = match &watch {
            Some(w) => {
                let connect = || Some(Box::new(LocalWatch(Arc::clone(w))) as Box<dyn WatchClient>);
                crate::whatswrong::collect_with(&c, Some(&connect))
            }
            None => crate::whatswrong::collect_with(&c, None),
        };
        encode(&report)
    })
}

/// The daemon's in-process host watch as the whatswrong enrichment reads it (Go's `localWatch`).
struct LocalWatch(Arc<hostwatch::Service>);

impl WatchClient for LocalWatch {
    fn current(&self) -> Result<Vec<Alert>, String> {
        retype(&self.0.current().1)
    }

    fn samples(&self, since: GoTime, limit: i64) -> Result<Vec<Sample>, String> {
        retype(&self.0.samples(Some(since), limit)?.unwrap_or_default())
    }
}

/// The daemon's host-watch values as the report's client-side types, through the JSON both
/// encode (Go has one type for both).
fn retype<A: Serialize, B: DeserializeOwned>(v: &A) -> Result<B, String> {
    serde_json::to_value(v).and_then(serde_json::from_value).map_err(|e| format!("json: {e}"))
}

fn load(ctx: &Ctx, tracker: &Arc<Tracker>) -> LoadFn {
    let (ctx, tracker) = (ctx.clone(), Arc::clone(tracker));
    Arc::new(move |req, token| {
        let c = bound(&ctx, token);
        let baseline = |window: Duration| -> Option<Baseline> { tracker.baseline(window) };
        let watch = |dir: &str| tracker.watch_cgroup_cpu(dir);
        let extras = crate::load::Extras { baseline: Some(&baseline), cgroup_pid: req.caller_pid, watch_cgroup_cpu: Some(&watch) };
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
    Arc::new(move |token| encode(&crate::toolchain::collect(&bound(&c, token), &crate::toolchain::Options::default())))
}

/// `spectra timeline --json` over the last `since`, with its commands tied to the call's cancel
/// token; a source that fails is in the answer's errors, not fatal.
pub fn timeline_collector(ctx: &Ctx) -> spectra_daemon::daemoninventory::TimelineFn {
    let c = ctx.clone();
    Arc::new(move |since, token| {
        let opts = crate::timeline::Options { since };
        let report = crate::timeline::collect(&bound(&c, token), &opts);
        Ok(spectra_daemon::daemoninventory::TimelineAnswer { timeline: encode(&report.timeline)?, errors: report.errors })
    })
}

/// `spectra timeline --from --until --json` over the call's range, with its commands tied to the
/// call's cancel token; a bad range or source name is the call's invalid params.
pub fn timeline_range_collector(ctx: &Ctx) -> spectra_daemon::daemoninventory::TimelineRangeFn {
    use spectra_daemon::server::HandlerError;
    let c = ctx.clone();
    Arc::new(move |range, token| {
        let ctx = bound(&c, token);
        let opts = crate::timeline::window::Options::from_range(&ctx, range).map_err(HandlerError::invalid_params)?;
        let report = crate::timeline::window::collect(&ctx, &opts, token);
        let timeline = encode(&report).map_err(HandlerError::internal)?;
        Ok(spectra_daemon::daemoninventory::TimelineAnswer { timeline, errors: report.errors() })
    })
}

/// `spectra snapshot diff --json` over the daemon's own store, a `live` operand captured with its
/// commands tied to the call's cancel token.
pub fn snapshot_diff_collector(ctx: &Ctx) -> spectra_daemon::daemoninventory::SnapshotDiffFn {
    let c = ctx.clone();
    Arc::new(move |reader, opts, token| match crate::snapshot::diff_with(&bound(&c, token), reader, opts).map_err(|e| e.to_string())? {
        crate::snapshot::Report::Diff(r) => encode(&r),
        _ => Err("diff: unexpected report".into()),
    })
}

#[cfg(test)]
mod tests {
    use spectra_base::clock::FakeClock;

    use super::*;

    /// One host-watch sample whose data disk is nearly full, so `disk.free` fires on the first tick.
    struct FullDisk;

    impl hostwatch::Sampler for FullDisk {
        fn collect(&self, _: &CancelToken) -> Result<hostwatch::Sample, String> {
            Ok(hostwatch::Sample {
                at: GoTime::utc("2026-11-22T08:59:00Z".parse().expect("at")),
                ncpu: 4,
                load1: 2.5,
                load5: 1.25,
                load15: 1.0,
                memory_pressure: "warn".into(),
                data_free_gb: 4.0,
                kinds: Some(Default::default()),
                limits: Some(Default::default()),
                ..hostwatch::Sample::default()
            })
        }
    }

    fn whatswrong_ctx() -> Ctx {
        let source = crate::whatswrong::FixedSource {
            load: spectra_host::sysload::Load { memory_pressure: "normal".into(), ..Default::default() },
            ..Default::default()
        };
        Ctx {
            os: spectra_base::hostos::Kind::Linux,
            clock: Arc::new(FakeClock::new("2026-11-22T09:00:00Z".parse().expect("now"))),
            whatswrong: Arc::new(source),
            ..Ctx::system("test")
        }
    }

    // Go: DefaultWhatswrong(nil) skips the enrichment; DefaultWhatswrong(watch) reads the
    // daemon's own host watch (LocalWatch).
    #[test]
    fn the_whatswrong_collector_reads_the_daemons_own_host_watch() {
        let ctx = whatswrong_ctx();
        let plain = host_collectors(&ctx).whatswrong.expect("whatswrong.current is served")(&CancelToken::new()).expect("a report");
        let v: serde_json::Value = serde_json::from_str(plain.get()).expect("JSON");
        assert!(v.get("daemon_alerts").is_none() && v.get("trend").is_none(), "{v}");

        let dir = std::env::temp_dir().join(format!("spectra-whatswrong-collector-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let db = Arc::new(spectra_store::store::Db::open(&dir.join("watch.db")).expect("database"));
        let watch = hostwatch::Service::new(hostwatch::ServiceOptions {
            store: Some(db),
            collector: Some(Arc::new(FullDisk)),
            clock: Some(ctx.clock.clone()),
            ..hostwatch::ServiceOptions::default()
        });
        watch.tick(&CancelToken::new()).expect("tick");
        let raw = whatswrong(&ctx, Some(watch))(&CancelToken::new()).expect("a report");
        std::fs::remove_dir_all(&dir).expect("remove temp dir");
        let v: serde_json::Value = serde_json::from_str(raw.get()).expect("JSON");
        assert_eq!(v["daemon_alerts"][0]["key"], "disk.free", "{v}");
        assert_eq!(v["causes"][0]["title"], v["daemon_alerts"][0]["title"], "{v}");
        assert_eq!(v["trend"], "load 2.50/1.25/1.00; memory pressure elevated in the last 5 min", "{v}");
    }

    // Go: daemonRun's DefaultWhatswrong(watch). The collector `spectra daemon run` hands to
    // the services is built from the host watch they start, and reads that watch in-process: a
    // firing alert reaches daemon_alerts and the causes, and its samples the trend.
    #[test]
    fn the_daemons_whatswrong_reads_the_host_watch_the_services_start() {
        let ctx = whatswrong_ctx();
        let dir = std::env::temp_dir().join(format!("spectra-watched-whatswrong-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let db = Arc::new(spectra_store::store::Db::open(&dir.join("watch.db")).expect("database"));
        let watch = hostwatch::Service::new(hostwatch::ServiceOptions {
            store: Some(db),
            collector: Some(Arc::new(FullDisk)),
            clock: Some(ctx.clock.clone()),
            ..hostwatch::ServiceOptions::default()
        });
        watch.tick(&CancelToken::new()).expect("tick");
        assert_eq!(watch.current().1.len(), 1, "the fake watch holds one firing alert");
        let raw = watched_whatswrong(&ctx)(Arc::clone(&watch))(&CancelToken::new()).expect("a report");
        std::fs::remove_dir_all(&dir).expect("remove temp dir");
        let v: serde_json::Value = serde_json::from_str(raw.get()).expect("JSON");
        assert_eq!(v["daemon_alerts"].as_array().map(Vec::len), Some(1), "{v}");
        assert_eq!(v["daemon_alerts"][0]["key"], "disk.free", "{v}");
        assert!(v["causes"].as_array().is_some_and(|c| c.iter().any(|c| c["title"] == v["daemon_alerts"][0]["title"])), "{v}");
        assert_eq!(v["trend"], "load 2.50/1.25/1.00; memory pressure elevated in the last 5 min", "{v}");
    }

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

    /// A store that holds one snapshot, `a`, and nothing else.
    struct OneSnapshot;

    impl spectra_store::snapshotquery::Reader for OneSnapshot {
        fn list_snapshots(&self, _: &str) -> Result<Vec<spectra_store::store::SnapshotRow>, spectra_store::store::Error> {
            Ok(Vec::new())
        }
        fn get_snapshot(&self, _: &str) -> Result<spectra_store::store::SnapshotRow, spectra_store::store::Error> {
            Err(spectra_store::store::Error::NotFound)
        }
        fn get_snapshot_json(&self, id: &str) -> Result<Option<Vec<u8>>, spectra_store::store::Error> {
            match id {
                "a" => Ok(Some(br#"{"id":"a","host":{"os_version":"15.6"}}"#.to_vec())),
                _ => Err(spectra_store::store::Error::NotFound),
            }
        }
        fn most_recent_snapshot_older_than(&self, _: spectra_base::gojson::GoTime) -> Result<Vec<u8>, spectra_store::store::Error> {
            Err(spectra_store::store::Error::NotFound)
        }
    }

    /// Captures a snapshot named `live-now` and records whether its commands were cancellable.
    struct FakeLive(std::sync::atomic::AtomicBool);

    impl crate::snapshot::LiveSnapshot for FakeLive {
        fn capture(&self, ctx: &Ctx) -> spectra_store::snapshot::Snapshot {
            self.0.store(ctx.cancel.is_some(), std::sync::atomic::Ordering::SeqCst);
            let mut snap = spectra_store::snapshot::Snapshot { id: "live-now".into(), ..Default::default() };
            snap.host.os_version = "15.6.1".into();
            snap
        }
    }

    fn diff_ctx(live: &Arc<FakeLive>) -> Ctx {
        Ctx {
            runner: Arc::new(spectra_base::proc::FakeRunner::new()),
            env: Arc::new(spectra_base::env::MapEnv::default()),
            reports: Arc::new(crate::reports::NoDaemon),
            live_snapshot: live.clone(),
            ..Ctx::system("test")
        }
    }

    #[test]
    fn the_diff_collector_compares_the_daemons_store_with_a_cancellable_live_capture() {
        let live = Arc::new(FakeLive(std::sync::atomic::AtomicBool::new(false)));
        let diff = snapshot_diff_collector(&diff_ctx(&live));
        let opts = spectra_store::snapshotquery::DiffOptions { a: "a".into(), b: "live".into(), ..Default::default() };
        let raw = diff(&OneSnapshot, &opts, &CancelToken::new()).expect("a diff");
        let v: serde_json::Value = serde_json::from_str(raw.get()).expect("JSON");
        assert_eq!((v["AID"].as_str(), v["BID"].as_str()), (Some("a"), Some("live-now")), "{v}");
        assert!(live.0.load(std::sync::atomic::Ordering::SeqCst), "the live capture ran without the call's cancel token");
        let changed = &v["Sections"][0]["Changes"][0];
        assert_eq!(
            (changed["Key"].as_str(), changed["Before"].as_str(), changed["After"].as_str()),
            (Some("os_version"), Some("15.6"), Some("15.6.1"))
        );
        let missing = spectra_store::snapshotquery::DiffOptions { a: "nope".into(), b: "a".into(), ..Default::default() };
        assert_eq!(diff(&OneSnapshot, &missing, &CancelToken::new()).expect_err("unknown id"), "snapshot \"nope\": not found");
    }

    #[test]
    fn the_timeline_collector_answers_the_timeline_through_the_contexts_seams() {
        let ctx = Ctx {
            os: spectra_base::hostos::Kind::Linux,
            runner: Arc::new(spectra_base::proc::FakeRunner::new()),
            env: Arc::new(spectra_base::env::MapEnv::default()),
            reports: Arc::new(crate::reports::NoDaemon),
            ..Ctx::system("test")
        };
        let answer = timeline_collector(&ctx)(spectra_base::gojson::GoDuration::from_std(Duration::from_secs(3600)), &CancelToken::new())
            .expect("a timeline");
        let v: serde_json::Value = serde_json::from_str(answer.timeline.get()).expect("JSON");
        assert!(v["events"].is_array(), "{v}");
    }
}
