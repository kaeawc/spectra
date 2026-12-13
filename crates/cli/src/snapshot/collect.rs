//! The collectors `spectra snapshot` runs, wired to this context's seams (Go's `snapshot.Build`
//! with the CLI's options).

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::Timestamp;
use spectra_base::gojson::GoTime;
use spectra_base::hostos::Kind;
use spectra_host::netstate::State as NetState;
use spectra_host::process::{self, Info as ProcessInfo};
use spectra_host::storagestate::{self, State as StorageState};
use spectra_host::sysinfo::fdlimit::{FdLimit, collect_fd_limit};
use spectra_host::sysinfo::power::{PowerState, collect_power};
use spectra_host::sysinfo::sysctls::collect_sysctls;
use spectra_host::syslimits::{self, SystemLimits};
use spectra_host::toolchain::Toolchains;
use spectra_jvm::jvm::Info as JvmInfo;
use spectra_jvm::telemetry::Process as TelemetryProcess;
use spectra_jvm::threadinspect::Snapshot as ThreadSnapshot;
use spectra_macos::detect::{self, Result as DetectResult};
use spectra_macos::services::{self, LaunchInventory};
use spectra_macos::updates::{self, LogResult};
use spectra_store::cache::{AsyncWriter, ShardedStore, Stores, TtlStore};
use spectra_store::snapshot::cached::{
    StorageKey, TOOLCHAIN_CACHE_TTL, ToolchainKey, collect_storage_cached, toolchain_cache_key, ttl_cached,
};
use spectra_store::snapshot::detect_cache::{DetectCache, detect_with_cache};
use spectra_store::snapshot::footprint_cache::CollectFn;
use spectra_store::snapshot::host::{HostSeams, collect_host};
use spectra_store::snapshot::{BuildOptions, Collectors, FootprintCache, FootprintPolicy, HostInfo, Snapshot};

use crate::api::{Ctx, host_arch};

mod served;
#[cfg(test)]
mod tests;

pub use served::ServedFootprint;

/// What `spectra snapshot` asks of the collectors (Go's flags mapped onto `snapshot.Options`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// `--network`: extract embedded URL hosts.
    pub scan_network: bool,
    /// `--assess-gatekeeper`: run the real `spctl` assessment.
    pub assess_gatekeeper: bool,
    /// `--no-apps`: host facts only.
    pub skip_apps: bool,
    /// `--fresh`: re-walk `~/Library` and bypass the detect cache.
    pub fresh: bool,
}

/// The caches a capture uses (Go's `cacheStores`): the on-disk detect cache behind an async
/// writer when the cache root resolves, and the footprint cache.
struct Caches {
    /// `None` when the cache root cannot be resolved: only a served capture gets this far, with
    /// an in-memory footprint cache and no detect cache.
    stores: Option<Stores>,
    detect_writer: Option<AsyncWriter>,
    /// Go's `sealCache()`, used even when the detect cache is bypassed.
    seal: Option<Arc<dyn detect::SealCache>>,
    footprint: Arc<FootprintCache>,
    policy: FootprintPolicy,
    /// Go's `ToolchainCache` and `StorageCache`: set only for [`Extras::ttl_caches`].
    toolchain_ttl: Option<TtlStore>,
    storage_ttl: Option<TtlStore>,
}

/// What `spectra rules` and the playbooks add to [`Options`] (Go's `buildLiveRulesSnapshot`
/// and `runFSEventsdLeakPlaybook`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Extras {
    /// `--thread-dump-pid`: JVMs to take a thread dump of.
    pub thread_dump_pids: Vec<i64>,
    /// How old a cached `~/Library` footprint may be: the CLI's rules capture accepts any age
    /// and walks only on a full miss (Go's `FootprintAcceptStale`); the MCP server serves a
    /// stale one while a background walk refreshes it (`FootprintServeStale`).
    pub footprint: FootprintPolicy,
    /// Run every app's detection live, without reading or filling the on-disk detect cache
    /// (Go's MCP builds snapshots without a `DetectCache`).
    pub no_detect_cache: bool,
    pub skip_jvms: bool,
    pub skip_updates: bool,
    /// List APFS snapshots in the storage state (Go's `StorageOpts.IncludeSnapshots`).
    pub storage_snapshots: bool,
    /// Take one `jcmd VM.native_memory summary` per JVM that runs with NMT on (Go's
    /// `JVMOpts.SampleNMT`): only the captures whose JVMs are saved as history samples set it, so
    /// the native-memory growth rule has a series to read.
    pub sample_nmt: bool,
    /// Serve toolchains (5 min) and the storage volume state (30 s) from the on-disk TTL caches
    /// (Go's `ToolchainCache` and `StorageCache`, which only `spectra rules` passed).
    pub ttl_caches: bool,
}

impl Extras {
    /// What `spectra rules` adds to a live capture (Go's `buildLiveRulesSnapshot`).
    pub fn rules(thread_dump_pids: Vec<i64>) -> Extras {
        Extras { thread_dump_pids, footprint: FootprintPolicy::AcceptStale, sample_nmt: true, ttl_caches: true, ..Extras::default() }
    }

    /// The capture of a long-lived server (Go's MCP `defaultSnapshotCollector`): no detect cache,
    /// and the footprint under `footprint`, which only a [`ServedFootprint`] can serve stale.
    pub fn served(footprint: FootprintPolicy) -> Extras {
        Extras { footprint, no_detect_cache: true, ..Extras::default() }
    }
}

/// Go's `snapshot.Build` as `runSnapshot` calls it, stamped with `ctx.version`.
pub fn build(ctx: &Ctx, opts: &Options) -> Snapshot {
    build_with(ctx, opts, &Extras::default())
}

/// [`build`] with the extras `spectra rules` asks for.
pub fn build_with(ctx: &Ctx, opts: &Options, extras: &Extras) -> Snapshot {
    build_shared(ctx, opts, extras, None)
}

/// [`build_with`] for a long-lived caller: the footprint comes from `served`, which keeps its
/// cache (and the one background refresh) across captures.
pub fn build_served(ctx: &Ctx, served: &ServedFootprint, opts: &Options, extras: &Extras) -> Snapshot {
    build_shared(ctx, opts, extras, Some(served))
}

fn build_shared(ctx: &Ctx, opts: &Options, extras: &Extras, served: Option<&ServedFootprint>) -> Snapshot {
    let caches = open_caches(ctx, opts, extras, served);
    let snap = run(ctx, opts, extras, caches.as_ref());
    if let Some(w) = caches.as_ref().and_then(|c| c.detect_writer.as_ref()) {
        w.close();
    }
    snap
}

/// Go's `collectLiveSnapshot`: the `live` operand of `snapshot diff` (`snapshot.Build` with only
/// the version set: no caches).
pub fn live(ctx: &Ctx) -> Snapshot {
    run(ctx, &Options::default(), &Extras::default(), None)
}

/// Go's `daemonjvm.DefaultSnapshot`: host facts, toolchains, processes and JVMs, without the slow
/// app, storage, services and update collectors (what the per-JVM rules read).
pub fn for_jvm_findings(ctx: &Ctx) -> Snapshot {
    let opts = Options::default();
    let collectors = CtxCollectors { ctx, opts: &opts, caches: None, storage_snapshots: false, sample_nmt: false };
    let mut b = BuildOptions::new(ctx.fs.as_ref(), &ctx.tz, ctx.clock.as_ref());
    b.spectra_version = ctx.version.clone();
    b.os = ctx.os;
    (b.skip_apps, b.skip_storage, b.skip_services, b.skip_updates) = (true, true, true, true);
    spectra_store::snapshot::build(&b, &collectors)
}

/// [`live`] (no caches) with `opts` and `extras`.
pub fn live_with(ctx: &Ctx, opts: &Options, extras: &Extras) -> Snapshot {
    run(ctx, opts, extras, None)
}

fn run(ctx: &Ctx, opts: &Options, extras: &Extras, caches: Option<&Caches>) -> Snapshot {
    let collectors = CtxCollectors { ctx, opts, caches, storage_snapshots: extras.storage_snapshots, sample_nmt: extras.sample_nmt };
    let mut b = BuildOptions::new(ctx.fs.as_ref(), &ctx.tz, ctx.clock.as_ref());
    b.spectra_version = ctx.version.clone();
    b.os = ctx.os;
    b.skip_apps = opts.skip_apps;
    b.thread_dump_pids = extras.thread_dump_pids.clone();
    b.skip_jvms = extras.skip_jvms;
    b.skip_updates = extras.skip_updates;
    spectra_store::snapshot::build(&b, &collectors)
}

/// Go's `withCLIFootprintCache` and `withCLIDetectCache`: the CLI gets nothing when the cache root
/// cannot be resolved; the detect cache is bypassed for `--network`, `--fresh` and
/// `extras.no_detect_cache`. The footprint comes from `served` when a long-lived caller shares
/// one, kept in memory alone when there is no cache root (Go's MCP `newFootprintCache(nil)`).
fn open_caches(ctx: &Ctx, opts: &Options, extras: &Extras, served: Option<&ServedFootprint>) -> Option<Caches> {
    let stores = crate::cache::open(ctx).ok().map(|(stores, _)| stores);
    if stores.is_none() && served.is_none() {
        return None;
    }
    let use_detect_cache = !(opts.scan_network || opts.fresh || extras.no_detect_cache);
    let detect_writer = stores.as_ref().filter(|_| use_detect_cache).map(|stores| AsyncWriter::new(Arc::clone(&stores.detect), 64, 2));
    let footprint = match served {
        Some(s) => s.cache(ctx, stores.as_ref()),
        None => {
            let (fs, env) = (Arc::clone(&ctx.fs), Arc::clone(&ctx.env));
            footprint_cache(
                ctx,
                stores.as_ref(),
                Arc::new(move |os, home, now| storagestate::collect_footprint(fs.as_ref(), env.as_ref(), os, home, now)),
            )
        }
    };
    let policy = if opts.fresh { FootprintPolicy::Refresh } else { extras.footprint };
    let policy = served.map_or(policy, |s| s.policy(policy));
    let seal = stores.as_ref().map(|stores| crate::cache::seal_store(ctx, stores));
    let ttl = |store: &Arc<ShardedStore>| {
        let ttl = TtlStore::new(Arc::clone(store), None);
        ttl.set_clock(Arc::clone(&ctx.clock));
        ttl
    };
    let ttl_stores = stores.as_ref().filter(|_| extras.ttl_caches);
    let toolchain_ttl = ttl_stores.map(|s| ttl(&s.toolchain));
    let storage_ttl = ttl_stores.map(|s| ttl(&s.storage));
    Some(Caches { stores, detect_writer, seal, footprint, policy, toolchain_ttl, storage_ttl })
}

/// The footprint cache over the storage store (in memory only without one), walking with `walk`.
fn footprint_cache(ctx: &Ctx, stores: Option<&Stores>, walk: Arc<CollectFn>) -> Arc<FootprintCache> {
    let ttl = stores.map(|stores| {
        let ttl = TtlStore::new(Arc::clone(&stores.storage), None);
        ttl.set_clock(Arc::clone(&ctx.clock));
        Arc::new(ttl)
    });
    Arc::new(FootprintCache::new(ttl, Arc::clone(&ctx.clock), Arc::clone(&ctx.env), walk))
}

/// Every collector on `ctx`'s seams.
struct CtxCollectors<'a> {
    ctx: &'a Ctx,
    opts: &'a Options,
    caches: Option<&'a Caches>,
    storage_snapshots: bool,
    sample_nmt: bool,
}

impl CtxCollectors<'_> {
    fn os(&self) -> Kind {
        self.ctx.os.resolve()
    }

    fn arch(&self) -> &str {
        if self.ctx.arch.is_empty() { host_arch() } else { &self.ctx.arch }
    }

    /// Go's `time.Now()`: the clock shown in `time.Local`.
    fn local_now(&self) -> GoTime {
        let now: Timestamp = self.ctx.clock.now();
        GoTime { instant: now, offset: self.ctx.tz.to_offset(now) }
    }

    fn jvm_seams(&self) -> spectra_jvm::jvm::Seams<'_> {
        spectra_jvm::jvm::Seams { os: self.ctx.os, runner: self.ctx.runner.as_ref(), fs: self.ctx.fs.as_ref(), env: self.ctx.env.as_ref() }
    }

    fn storage_live(&self, skip_user_footprint: bool) -> StorageState {
        let ctx = self.ctx;
        let seams = storagestate::Seams {
            os: ctx.os,
            runner: ctx.runner.as_ref(),
            fs: ctx.fs.as_ref(),
            env: ctx.env.as_ref(),
            clock: ctx.clock.as_ref(),
            tz: &ctx.tz,
            mounts: ctx.mounts.as_ref(),
            kernel: ctx.kernel.as_ref(),
        };
        let opts =
            storagestate::Options { skip_user_footprint, include_snapshots: self.storage_snapshots, ..storagestate::Options::default() };
        storagestate::collect(&seams, &opts)
    }
}

impl Collectors for CtxCollectors<'_> {
    fn host(&self, spectra_version: &str) -> HostInfo {
        let ctx = self.ctx;
        let memory = || crate::memory::collect(ctx, &crate::memory::Options::default()).map_err(|e| e.to_string());
        let time_machine = || crate::timemachine::collect(ctx).map_err(|e| format!("{e:?}"));
        let seams = HostSeams {
            os: ctx.os,
            arch: self.arch(),
            runner: ctx.runner.as_ref(),
            fs: ctx.fs.as_ref(),
            clock: ctx.clock.as_ref(),
            tz: &ctx.tz,
            host: ctx.snapshot_host.as_ref(),
            memory: &memory,
            time_machine: &time_machine,
        };
        collect_host(&seams, spectra_version)
    }

    fn detect(&self, app_path: &str) -> Result<DetectResult, String> {
        let ctx = self.ctx;
        let deps =
            detect::Deps { fs: ctx.fs.as_ref(), runner: ctx.runner.as_ref(), env: ctx.env.as_ref(), tz: &ctx.tz, now: ctx.clock.now() };
        let dopts = detect::Options {
            scan_network: self.opts.scan_network,
            assess_gatekeeper: self.opts.assess_gatekeeper,
            os: ctx.os,
            seal_cache: self.caches.and_then(|c| c.seal.clone()),
        };
        let live = || detect::detect_with(app_path, &dopts, &deps).map_err(|e| e.to_string());
        let cache = self.caches.and_then(|c| {
            c.stores.as_ref().zip(c.detect_writer.as_ref()).map(|(stores, w)| DetectCache {
                store: &stores.detect,
                writer: Some(w),
                fs: ctx.fs.as_ref(),
                runner: ctx.runner.as_ref(),
            })
        });
        detect_with_cache(app_path, cache.as_ref(), &live)
    }

    fn toolchains(&self) -> Toolchains {
        let live = || crate::toolchain::collect(self.ctx, &crate::toolchain::Options::default());
        let Some(ttl) = self.caches.and_then(|c| c.toolchain_ttl.as_ref()) else { return live() };
        let key = ToolchainKey { home: self.ctx.env.var("HOME").unwrap_or_default(), ..ToolchainKey::default() };
        ttl_cached(
            Some(ttl),
            &toolchain_cache_key(&key),
            TOOLCHAIN_CACHE_TTL,
            &|blob| serde_json::from_slice(blob).ok(),
            &|t| spectra_base::gojson::to_vec(t).ok(),
            &live,
        )
    }

    fn power(&self) -> PowerState {
        collect_power(self.ctx.os, self.ctx.runner.as_ref(), self.ctx.fs.as_ref())
    }

    fn system_limits(&self) -> SystemLimits {
        let ctx = self.ctx;
        syslimits::collect(&syslimits::Options {
            runner: ctx.runner.as_ref(),
            clock: ctx.clock.as_ref(),
            uid: ctx.system.uid(),
            os: ctx.os,
            fs: ctx.fs.as_ref(),
            nproc_limit: ctx.system.nproc_limit(),
        })
    }

    fn sysctls(&self) -> BTreeMap<String, String> {
        collect_sysctls(self.ctx.os, self.ctx.runner.as_ref(), self.ctx.fs.as_ref())
    }

    fn fd_limit(&self) -> FdLimit {
        collect_fd_limit(self.ctx.runner.as_ref())
    }

    fn network(&self) -> NetState {
        crate::network::collect(self.ctx)
    }

    fn storage(&self) -> StorageState {
        let Some(c) = self.caches else { return self.storage_live(false) };
        let key = StorageKey {
            os: self.os(),
            home: self.ctx.env.var("HOME").unwrap_or_default(),
            include_snapshots: self.storage_snapshots,
            ..StorageKey::default()
        };
        collect_storage_cached(&key, &|skip| self.storage_live(skip), c.storage_ttl.as_ref(), Some(&c.footprint), c.policy)
    }

    fn services(&self) -> Result<LaunchInventory, String> {
        let ctx = self.ctx;
        let deps = services::Deps { fs: ctx.fs.as_ref(), runner: ctx.runner.as_ref(), tz: &ctx.tz, now: ctx.clock.now() };
        Ok(services::list(&deps, &services::Options { os: ctx.os, ..services::Options::default() }))
    }

    fn updates(&self) -> LogResult {
        let ctx = self.ctx;
        let mut result = updates::query_install_log(
            ctx.fs.as_ref(),
            &updates::Query { os: ctx.os, tz: Some(ctx.tz.clone()), ..updates::Query::default() },
        )
        .unwrap_or_default();
        if let Ok(history) = updates::collect(ctx.os, ctx.runner.as_ref(), self.local_now()) {
            result.history = history;
        }
        result
    }

    fn processes(&self, bundle_paths: &[String]) -> Vec<ProcessInfo> {
        let seams = self.ctx.process_seams(self.os());
        process::collect_all(&seams, &process::CollectOptions { bundle_paths: bundle_paths.to_vec(), deep: false })
    }

    fn jvms(&self) -> (Vec<JvmInfo>, bool) {
        spectra_jvm::jvm::collect_all_status(
            &self.jvm_seams(),
            &spectra_jvm::jvm::CollectOptions { sample_nmt: self.sample_nmt, ..spectra_jvm::jvm::CollectOptions::default() },
        )
    }

    fn jvm_telemetry(&self, info: &JvmInfo) -> TelemetryProcess {
        let opts = spectra_jvm::jvm::telemetry::TelemetryOptions::default();
        spectra_jvm::jvm::telemetry::telemetry_for_info(info, self.ctx.runner.as_ref(), self.ctx.clock.as_ref(), &opts)
    }

    fn thread_dump(&self, pid: i64) -> Result<ThreadSnapshot, String> {
        spectra_jvm::jvm::threads::capture_threads(pid, self.ctx.runner.as_ref(), self.local_now())
    }
}
