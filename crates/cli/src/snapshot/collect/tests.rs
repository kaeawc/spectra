//! The capture policy: the CLI's captures keep the detect cache and their footprint policy, and
//! the long-lived server's skip the detect cache and serve a stale footprint while one background
//! walk refreshes it. Every walk is a fake and every cache root a scratch directory.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use jiff::Timestamp;
use spectra_base::clock::FakeClock;
use spectra_base::env::MapEnv;
use spectra_base::gojson::GoTime;
use spectra_base::hostos::Kind;
use spectra_host::storagestate::Footprint;
use spectra_store::RootedDisk;
use spectra_store::snapshot::footprint_cache::{CollectFn, FOOTPRINT_FRESH_FOR};

use super::*;

const WAIT: Duration = Duration::from_secs(10);
const HOME: &str = "/Users/user";

struct Scratch {
    ctx: Ctx,
    clock: Arc<FakeClock>,
    dir: std::path::PathBuf,
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A macOS context whose cache root and `HOME` live in a fresh scratch directory.
fn scratch(name: &str) -> Scratch {
    let dir = std::env::temp_dir().join(format!("spectra-cli-collect-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let clock = Arc::new(FakeClock::new(Timestamp::from_second(1_800_000_000).expect("ts")));
    let ctx = Ctx {
        os: Kind::Darwin,
        clock: clock.clone(),
        env: Arc::new(MapEnv::new([("HOME", HOME)])),
        local: Arc::new(RootedDisk(dir.clone())),
        ..Ctx::system("test")
    };
    Scratch { ctx, clock, dir }
}

fn caches(s: &Scratch, opts: &Options, extras: &Extras, served: Option<&ServedFootprint>) -> Caches {
    open_caches(&s.ctx, opts, extras, served).expect("cache root resolves")
}

/// A walk that counts its calls, stamps `library_bytes` with the call number and, while `hold` is
/// set, waits to be released.
#[derive(Default)]
struct Walks {
    calls: AtomicUsize,
    hold: Mutex<bool>,
    released: Condvar,
    started: Mutex<usize>,
    started_cv: Condvar,
}

impl Walks {
    fn hold(&self) {
        *self.hold.lock().expect("lock") = true;
    }

    fn release(&self) {
        *self.hold.lock().expect("lock") = false;
        self.released.notify_all();
    }

    fn walk(self: &Arc<Self>) -> Arc<CollectFn> {
        let me = Arc::clone(self);
        Arc::new(move |_, _, now: GoTime| {
            let n = me.calls.fetch_add(1, Ordering::SeqCst) + 1;
            *me.started.lock().expect("lock") = n;
            me.started_cv.notify_all();
            let held = me.hold.lock().expect("lock");
            drop(me.released.wait_while(held, |h| *h).expect("lock"));
            Footprint { library_bytes: n as i64, as_of: now, ..Footprint::default() }
        })
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Walks {
    /// Waits for the `n`th walk to have started.
    fn started(&self, n: usize) {
        let started = self.started.lock().expect("lock");
        let (_started, timeout) = self.started_cv.wait_timeout_while(started, WAIT, |s| *s < n).expect("lock");
        assert!(!timeout.timed_out(), "timed out waiting for walk {n}");
    }
}

/// Waits for the background walk to end and for the cache to have recorded its result.
fn idle(s: &Scratch, served: &ServedFootprint) {
    assert!(served.wait_idle(WAIT), "timed out waiting for the refresh to finish");
    let cache = caches(s, &Options::default(), &Extras::served(FootprintPolicy::ServeStale), Some(served)).footprint;
    // The walk's thread records the entry just after the walk returns.
    for _ in 0..10_000_000 {
        if cache.in_flight() == 0 {
            return;
        }
        std::thread::yield_now();
    }
    panic!("the refresh never settled");
}

// --- the CLI's captures do not change ---------------------------------------------------------

#[test]
fn the_cli_capture_keeps_its_detect_cache_and_footprint_policy() {
    let s = scratch("cli");
    let plain = caches(&s, &Options::default(), &Extras::default(), None);
    assert!(plain.detect_writer.is_some(), "spectra snapshot reads and fills the detect cache");
    assert_eq!(plain.policy, FootprintPolicy::FreshOnly);

    let rules = caches(&s, &Options::default(), &Extras::rules(vec![7]), None);
    assert!(rules.detect_writer.is_some(), "spectra rules reads and fills the detect cache");
    assert_eq!(rules.policy, FootprintPolicy::AcceptStale);
    assert!(rules.toolchain_ttl.is_some() && rules.storage_ttl.is_some(), "spectra rules uses the toolchain and storage TTL caches");
    assert!(plain.toolchain_ttl.is_none() && plain.storage_ttl.is_none(), "only rules does (Go's buildLiveRulesSnapshot)");

    let fresh = caches(&s, &Options { fresh: true, ..Options::default() }, &Extras::default(), None);
    assert!(fresh.detect_writer.is_none());
    assert_eq!(fresh.policy, FootprintPolicy::Refresh);

    let network = caches(&s, &Options { scan_network: true, ..Options::default() }, &Extras::default(), None);
    assert!(network.detect_writer.is_none());
    assert_eq!(network.policy, FootprintPolicy::FreshOnly);
}

#[test]
fn the_rules_extras_are_the_cli_ones() {
    assert_eq!(
        Extras::rules(vec![7, 9]),
        Extras {
            thread_dump_pids: vec![7, 9],
            footprint: FootprintPolicy::AcceptStale,
            sample_nmt: true,
            ttl_caches: true,
            ..Extras::default()
        }
    );
    assert!(!Extras::default().no_detect_cache);
    assert_eq!(Extras::default().footprint, FootprintPolicy::FreshOnly);
}

/// `jps` finds pid 4101, whose `VM.command_line` says `vm_args`; its `VM.native_memory summary`
/// reports a 40 MiB Thread category.
fn nmt_runner(vm_args: &str) -> Arc<spectra_base::proc::FakeRunner> {
    use spectra_base::proc::{Output, match_exact};
    let r = spectra_base::proc::FakeRunner::new();
    let out = |s: String| Output { stdout: s.into_bytes(), ..Output::default() };
    r.on(match_exact("jps", &["-l"]), out("4101 com.example.Main\n".into()));
    r.on(match_exact("jcmd", &["4101", "VM.command_line"]), out(format!("4101:\nVM Arguments:\njvm_args: {vm_args}\n")));
    r.on(
        match_exact("jcmd", &["4101", "VM.native_memory", "summary"]),
        out("4101:\n\nNative Memory Tracking:\n\nTotal: reserved=1KB, committed=40960KB\n\n-                    Thread (reserved=40960KB, committed=40960KB)\n".into()),
    );
    Arc::new(r)
}

fn jvms_with(runner: Arc<spectra_base::proc::FakeRunner>, sample_nmt: bool) -> Vec<spectra_jvm::jvm::Info> {
    let s = scratch("nmt");
    let ctx = Ctx { runner, ..s.ctx.clone() };
    let opts = Options::default();
    CtxCollectors { ctx: &ctx, opts: &opts, caches: None, storage_snapshots: false, sample_nmt }.jvms().0
}

#[test]
fn a_capture_that_samples_nmt_probes_only_the_jvms_that_run_with_it() {
    let on = jvms_with(nmt_runner("-Xmx1g -XX:NativeMemoryTracking=summary"), true);
    assert_eq!(on.len(), 1);
    assert_eq!(on[0].nmt_committed_kib, std::collections::BTreeMap::from([("Thread".to_string(), 40960)]));
    let off_flag = nmt_runner("-Xmx1g");
    assert!(jvms_with(off_flag.clone(), true)[0].nmt_committed_kib.is_empty());
    assert!(!off_flag.calls().iter().any(|c| c.args.get(1).is_some_and(|a| a == "VM.native_memory")), "NMT probed a JVM without it");
}

#[test]
fn an_ordinary_capture_never_attaches_for_nmt() {
    let r = nmt_runner("-XX:NativeMemoryTracking=summary");
    assert!(jvms_with(r.clone(), false)[0].nmt_committed_kib.is_empty());
    assert!(!r.calls().iter().any(|c| c.args.get(1).is_some_and(|a| a == "VM.native_memory")));
}

#[test]
fn an_unshared_footprint_cache_is_private_to_its_capture() {
    let s = scratch("private");
    let (a, b) = (caches(&s, &Options::default(), &Extras::default(), None), caches(&s, &Options::default(), &Extras::default(), None));
    assert!(!Arc::ptr_eq(&a.footprint, &b.footprint));
}

// --- the server's captures -----------------------------------------------------------------

#[test]
fn a_served_capture_skips_the_detect_cache_and_keeps_the_footprint_policy_it_asked_for() {
    let s = scratch("served");
    let served = ServedFootprint::with_walk(Arc::new(Walks::default()).walk());
    for policy in [FootprintPolicy::ServeStale, FootprintPolicy::FreshOnly] {
        let c = caches(&s, &Options::default(), &Extras::served(policy), Some(&served));
        assert!(c.detect_writer.is_none(), "{policy:?}: no detect cache");
        assert_eq!(c.policy, policy);
    }
}

#[test]
fn served_captures_share_one_footprint_cache() {
    let s = scratch("shared");
    let served = ServedFootprint::with_walk(Arc::new(Walks::default()).walk());
    let extras = Extras::served(FootprintPolicy::ServeStale);
    let (a, b) = (caches(&s, &Options::default(), &extras, Some(&served)), caches(&s, &Options::default(), &extras, Some(&served)));
    assert!(Arc::ptr_eq(&a.footprint, &b.footprint));
}

#[test]
fn a_stale_footprint_is_served_while_one_background_walk_refreshes_it() {
    let s = scratch("stale");
    let walks = Arc::new(Walks::default());
    let served = ServedFootprint::with_walk(walks.walk());
    let extras = Extras::served(FootprintPolicy::ServeStale);
    let capture = || {
        let c = caches(&s, &Options::default(), &extras, Some(&served));
        c.footprint.footprint(s.ctx.os, HOME, c.policy)
    };

    // A full miss walks in the foreground, once.
    let (first, stale) = capture();
    assert_eq!((first.library_bytes, stale, walks.calls()), (1, false, 1));
    assert!(!capture().1, "a fresh entry is served as is");
    assert_eq!(walks.calls(), 1);

    // Past the fresh window the old entry comes back at once, marked stale, and a walk starts.
    s.clock.advance(FOOTPRINT_FRESH_FOR + Duration::from_secs(60));
    walks.hold();
    let (aged, stale) = capture();
    assert_eq!((aged.library_bytes, stale), (1, true));
    walks.started(2);
    assert_eq!(served.walks_in_flight(), 1);

    // Further captures while it runs are served stale too and start no second walk.
    for _ in 0..3 {
        assert_eq!(capture(), (aged.clone(), true));
    }
    assert_eq!(walks.calls(), 2, "at most one refresh in flight");
    assert_eq!(served.walks_in_flight(), 1);

    walks.release();
    idle(&s, &served);
    let (fresh, stale) = capture();
    assert_eq!((fresh.library_bytes, stale, walks.calls()), (2, false, 2));
}

#[test]
fn a_served_fresh_only_capture_walks_in_the_foreground() {
    let s = scratch("fresh-only");
    let walks = Arc::new(Walks::default());
    let served = ServedFootprint::with_walk(walks.walk());
    let extras = Extras::served(FootprintPolicy::FreshOnly);
    let capture = || {
        let c = caches(&s, &Options::default(), &extras, Some(&served));
        c.footprint.footprint(s.ctx.os, HOME, c.policy)
    };
    capture();
    s.clock.advance(FOOTPRINT_FRESH_FOR + Duration::from_secs(60));
    let (fp, stale) = capture();
    assert_eq!((fp.library_bytes, stale, walks.calls()), (2, false, 2), "a snapshot that may be persisted never reads a stale footprint");
}

#[test]
fn closing_the_session_stops_background_refreshes_and_waits_for_the_one_running() {
    let s = scratch("close");
    let walks = Arc::new(Walks::default());
    let served = ServedFootprint::with_walk(walks.walk());
    let extras = Extras::served(FootprintPolicy::ServeStale);
    let capture = || {
        let c = caches(&s, &Options::default(), &extras, Some(&served));
        c.footprint.footprint(s.ctx.os, HOME, c.policy)
    };
    capture();
    s.clock.advance(FOOTPRINT_FRESH_FOR + Duration::from_secs(60));
    walks.hold();
    capture();
    walks.started(2);

    // The walk cannot be interrupted: closing gives it a bounded wait and reports it still runs.
    assert!(!served.close(Duration::from_millis(30)));
    assert_eq!(served.walks_in_flight(), 1);

    // Once closed, a stale footprint is still served, but no new walk starts behind it.
    walks.release();
    idle(&s, &served);
    s.clock.advance(FOOTPRINT_FRESH_FOR * 2);
    let (_, stale) = capture();
    assert!(stale);
    assert_eq!(walks.calls(), 2, "no refresh after close");
    assert!(served.close(Duration::from_millis(30)));
}

#[test]
fn dropping_an_idle_session_returns_at_once() {
    let s = scratch("drop");
    let walks = Arc::new(Walks::default());
    let served = ServedFootprint::with_walk(walks.walk());
    let c = caches(&s, &Options::default(), &Extras::served(FootprintPolicy::ServeStale), Some(&served));
    c.footprint.footprint(s.ctx.os, HOME, c.policy);
    assert_eq!(served.walks_in_flight(), 0);
    assert!(served.close(Duration::ZERO), "nothing runs once the foreground walk returned");
    drop(served);
}

// --- without a cache root ------------------------------------------------------------------------

/// A `scratch` context whose environment has neither `HOME` nor `XDG_CACHE_HOME`, so no cache root
/// resolves.
fn rootless(name: &str, os: Kind) -> Scratch {
    let mut s = scratch(name);
    s.ctx.os = os;
    s.ctx.env = Arc::new(MapEnv::new::<&str, &str>([]));
    s
}

#[test]
fn without_a_cache_root_the_cli_capture_gets_no_caches() {
    for os in [Kind::Darwin, Kind::Linux] {
        let s = rootless(&format!("cli-rootless-{os:?}"), os);
        assert!(crate::cache::open(&s.ctx).is_err(), "{os:?}: no cache root resolves");
        for extras in [Extras::default(), Extras::rules(vec![7])] {
            assert!(open_caches(&s.ctx, &Options::default(), &extras, None).is_none(), "{os:?}: the CLI path does not change");
        }
    }
}

#[test]
fn without_a_cache_root_served_captures_share_one_in_memory_footprint() {
    for os in [Kind::Darwin, Kind::Linux] {
        let s = rootless(&format!("served-rootless-{os:?}"), os);
        let walks = Arc::new(Walks::default());
        let served = ServedFootprint::with_walk(walks.walk());
        let extras = Extras::served(FootprintPolicy::ServeStale);
        let capture = || {
            let c = caches(&s, &Options::default(), &extras, Some(&served));
            assert!(c.stores.is_none() && c.detect_writer.is_none(), "{os:?}: no on-disk caches");
            assert!(c.footprint.store.is_none(), "{os:?}: the footprint lives in memory");
            assert_eq!(c.policy, FootprintPolicy::ServeStale);
            c.footprint.footprint(s.ctx.os, "", c.policy)
        };

        // Two captures: one walk, the second served from memory.
        let (first, stale) = capture();
        assert_eq!((first.library_bytes, stale, walks.calls()), (1, false, 1), "{os:?}");
        let (second, stale) = capture();
        assert_eq!((second, stale, walks.calls()), (first.clone(), false, 1), "{os:?}");

        // Aged out, the in-memory entry is served stale while one background walk refreshes it.
        s.clock.advance(FOOTPRINT_FRESH_FOR + Duration::from_secs(60));
        let (aged, stale) = capture();
        assert_eq!((aged.library_bytes, stale), (1, true), "{os:?}");
        idle(&s, &served);
        let (fresh, stale) = capture();
        assert_eq!((fresh.library_bytes, stale, walks.calls()), (2, false, 2), "{os:?}");
    }
}

// Go: collectToolchainCached under `spectra rules`: a second capture inside the 5 min TTL is
// served from the toolchain store without running a probe; an expired entry collects again, and
// a capture without the TTL caches always collects live.
#[test]
fn rules_serve_toolchains_from_the_ttl_cache_until_it_expires() {
    let mut s = scratch("toolchain-ttl");
    let runner = Arc::new(spectra_base::proc::FakeRunner::new());
    s.ctx.runner = runner.clone();
    let opts = Options::default();
    let collect = |extras: &Extras| {
        let c = caches(&s, &opts, extras, None);
        let collectors = CtxCollectors { ctx: &s.ctx, opts: &opts, caches: Some(&c), storage_snapshots: false, sample_nmt: false };
        let before = runner.calls().len();
        let t = collectors.toolchains();
        (t, runner.calls().len() - before)
    };
    let rules = Extras::rules(vec![]);
    let (first, probes) = collect(&rules);
    assert!(probes > 0, "the first capture probes the toolchains");
    let (second, again) = collect(&rules);
    assert_eq!((second, again), (first.clone(), 0), "served from the cache");
    assert!(collect(&Extras::default()).1 > 0, "without the TTL caches every capture probes");
    s.clock.advance(TOOLCHAIN_CACHE_TTL);
    assert!(collect(&rules).1 > 0, "an expired entry is collected again");
}
