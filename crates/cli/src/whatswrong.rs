//! `spectra whatswrong` (`cmd/spectra/whatswrong.go`): ranked whole-system triage from memory,
//! thermal and process signals, enriched with the daemon's active alerts and recent trend when
//! one is running ([`spectra_rules::whatswrong`]). The inputs come through [`Source`].

use std::time::Duration;

use serde::Serialize;
use spectra_base::gojson::GoTime;
use spectra_base::hostos::Kind;
use spectra_host::process::{self, CollectOptions, Info as ProcessInfo};
use spectra_host::sysinfo::power::{PowerState, collect_power};
use spectra_host::sysload::{self, Load};
use spectra_macos::xpcattr::{self, Attribution};
use spectra_rules::whatswrong::watch::{Alert, Sample};
use spectra_rules::whatswrong::{self as ww, Deps, Report, WatchClient};

use crate::api::{Cli, Ctx};
use crate::flags::FlagSet;

/// Go's `whatswrong.DaemonTimeout`: one budget for connecting and both daemon calls.
const DAEMON_TIMEOUT: Duration = Duration::from_secs(1);

/// What `spectra whatswrong` reads (Go's `whatswrong.Deps` as `defaultWhatswrongDeps` builds it).
pub trait Source: Send + Sync {
    fn load(&self, ctx: &Ctx) -> Load;
    fn power(&self, ctx: &Ctx) -> PowerState;
    fn procs(&self, ctx: &Ctx) -> Vec<ProcessInfo>;
    /// Logical CPUs; 0 is unknown.
    fn cpus(&self) -> i64;
    /// The collecting process, whose probe children are dropped; 0 keeps every process.
    fn self_pid(&self) -> i64;
    /// Who drives the busy service `pid`; `None` disables the attribution.
    fn xpc(&self, ctx: &Ctx, pid: i64, procs: &[ProcessInfo]) -> Option<Result<Attribution, String>>;
    /// The daemon's host-watch API, when a daemon answers and is not disabled.
    fn connect(&self, ctx: &Ctx) -> Option<Box<dyn WatchClient>>;
}

/// The real host: `sysctl`/procfs, `pmset`, the process table, `sample`/`lsmp` and the local
/// daemon's socket.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostSource;

impl Source for HostSource {
    fn load(&self, ctx: &Ctx) -> Load {
        let mem = spectra_host::memstate::Options {
            os: ctx.os,
            fs: ctx.fs.as_ref(),
            clock: ctx.clock.as_ref(),
            source: ctx.memory.as_ref(),
            proc_root: String::new(),
            page_size: 0,
        };
        sysload::collect(ctx.runner.as_ref(), &mem)
    }

    fn power(&self, ctx: &Ctx) -> PowerState {
        collect_power(ctx.os, ctx.runner.as_ref(), ctx.fs.as_ref())
    }

    fn procs(&self, ctx: &Ctx) -> Vec<ProcessInfo> {
        process::collect_all(&ctx.process_seams(ctx.os.resolve()), &CollectOptions::default())
    }

    fn cpus(&self) -> i64 {
        std::thread::available_parallelism().map_or(0, |n| i64::try_from(n.get()).unwrap_or(0))
    }

    fn self_pid(&self) -> i64 {
        i64::from(std::process::id())
    }

    fn xpc(&self, ctx: &Ctx, pid: i64, procs: &[ProcessInfo]) -> Option<Result<Attribution, String>> {
        let o = xpcattr::Options {
            pid,
            duration: spectra_base::gojson::GoDuration(1_000_000_000),
            sudo: false,
            os: ctx.os.resolve(),
            timeout: Some(Duration::from_secs(4)),
        };
        let procs = procs.to_vec();
        Some(xpcattr::capture(&o, ctx.runner.as_ref(), &|| procs.clone()))
    }

    fn connect(&self, ctx: &Ctx) -> Option<Box<dyn WatchClient>> {
        if spectra_daemon::watchclient::disabled(ctx.env.as_ref()) {
            return None;
        }
        let budget = Budget { clock: ctx.clock.clone(), deadline: ctx.clock.now() + DAEMON_TIMEOUT };
        let paths = crate::daemon::daemon_paths(ctx, ctx.os.resolve()).ok()?;
        if paths.socket.is_empty() {
            return None;
        }
        let client = spectra_daemon::client::Client::dial(&paths.socket).ok()?;
        Some(Box::new(DaemonWatch(client, budget)))
    }
}

/// What is left of [`DAEMON_TIMEOUT`] (Go's one context over `enrich`).
struct Budget {
    clock: std::sync::Arc<dyn spectra_base::clock::Clock>,
    deadline: jiff::Timestamp,
}

impl Budget {
    fn left(&self) -> Result<Duration, String> {
        let left = self.deadline.duration_since(self.clock.now());
        Duration::try_from(left).ok().filter(|d| !d.is_zero()).ok_or_else(|| "context deadline exceeded".to_string())
    }
}

/// The host-watch calls over a daemon connection (Go's `watchclient.Client`).
struct DaemonWatch(spectra_daemon::client::Client, Budget);

impl Drop for DaemonWatch {
    fn drop(&mut self) {
        self.0.close();
    }
}

impl WatchClient for DaemonWatch {
    fn current(&self) -> Result<Vec<Alert>, String> {
        #[derive(Default, serde::Deserialize)]
        #[serde(default)]
        struct Current {
            active_alerts: Vec<Alert>,
        }
        self.0.call::<(), Current>("watch.current", None, self.1.left()?).map(|c| c.active_alerts).map_err(|e| e.to_string())
    }

    fn samples(&self, since: GoTime, limit: i64) -> Result<Vec<Sample>, String> {
        // Go marshals a map, so the keys come out sorted.
        #[derive(Serialize)]
        struct Params {
            limit: i64,
            since: String,
        }
        let since = crate::owner::rfc3339(&GoTime::utc(since.instant));
        self.0.call::<Params, Vec<Sample>>("watch.samples", Some(&Params { limit, since }), self.1.left()?).map_err(|e| e.to_string())
    }
}

/// Recorded inputs, for replayed cases: no XPC attribution and no daemon.
#[derive(Clone, Debug, Default)]
pub struct FixedSource {
    pub load: Load,
    pub power: PowerState,
    pub procs: Vec<ProcessInfo>,
    pub cpus: i64,
    pub self_pid: i64,
}

impl Source for FixedSource {
    fn load(&self, _: &Ctx) -> Load {
        self.load.clone()
    }

    fn power(&self, _: &Ctx) -> PowerState {
        self.power.clone()
    }

    fn procs(&self, _: &Ctx) -> Vec<ProcessInfo> {
        self.procs.clone()
    }

    fn cpus(&self) -> i64 {
        self.cpus
    }

    fn self_pid(&self) -> i64 {
        self.self_pid
    }

    fn xpc(&self, _: &Ctx, _: i64, _: &[ProcessInfo]) -> Option<Result<Attribution, String>> {
        None
    }

    fn connect(&self, _: &Ctx) -> Option<Box<dyn WatchClient>> {
        None
    }
}

/// What `spectra whatswrong` asks for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// `--no-daemon`: skip the daemon enrichment.
    pub no_daemon: bool,
}

/// Go's `whatswrong.Collect` over `ctx.whatswrong`.
pub fn collect(ctx: &Ctx, opts: Options) -> Report {
    let src = ctx.whatswrong.as_ref();
    let load = || src.load(ctx);
    let power = || src.power(ctx);
    let procs = || src.procs(ctx);
    let connect = || src.connect(ctx);
    let xpc = |pid: i64, procs: &[ProcessInfo]| src.xpc(ctx, pid, procs).unwrap_or_else(|| Err("xpc attribution disabled".into()));
    let deps = Deps {
        load: &load,
        power: &power,
        procs: &procs,
        connect: (!opts.no_daemon).then_some(&connect as &dyn Fn() -> Option<Box<dyn WatchClient>>),
        now: ctx.clock.now(),
        cpus: src.cpus(),
        self_pid: src.self_pid(),
        xpc: Some(&xpc),
        darwin: ctx.os.resolve() == Kind::Darwin,
    };
    ww::collect(&deps)
}

/// Go's `runWhatswrongWithIO`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("whatswrong");
    let as_json = fs.bool("json", false, "output JSON");
    let no_daemon = fs.bool("no-daemon", false, "disable daemon enrichment");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let report = crate::api::whatswrong(cli.ctx, Options { no_daemon: no_daemon.get() });
    if as_json.get() {
        return crate::web::encode_json(cli, &report);
    }
    let _ = ww::render(cli.stdout, report.causes());
    if !report.trend.is_empty() {
        let _ = writeln!(cli.stdout, "Trend: {}", report.trend);
    }
    0
}

#[cfg(test)]
mod tests;
