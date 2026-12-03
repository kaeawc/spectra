//! `spectra whatswrong` (`cmd/spectra/whatswrong.go`): ranked whole-system triage from memory,
//! thermal and process signals, enriched with the daemon's active alerts and recent trend when
//! one is running ([`spectra_rules::whatswrong`]). The inputs come through [`Source`].

use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use spectra_base::clock::Clock;
use spectra_base::gojson::{GoDuration, GoTime};
use spectra_base::hostos::Kind;
use spectra_base::proc::{Cmd, FakeRunner, Output, RunError, Runner, match_prefix};
use spectra_host::process::{self, CollectOptions, Info as ProcessInfo};
use spectra_host::sysinfo::power::{PowerState, collect_power};
use spectra_host::sysload::{self, Load};
use spectra_macos::xpcattr::{self, Attribution};
use spectra_rules::whatswrong::watch::{Alert, Sample};
use spectra_rules::whatswrong::{self as ww, Deps, Report, WatchClient};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::FlagSet;

/// Go's `whatswrong.DaemonTimeout`: one budget for connecting and both daemon calls.
const DAEMON_TIMEOUT: Duration = Duration::from_secs(1);

/// Go's `xpcTimeout`: one deadline over the whole XPC attribution, `sample` and `lsmp` together.
const XPC_TIMEOUT: Duration = Duration::from_secs(4);

/// Go's `xpcSampleDuration`.
const XPC_SAMPLE: GoDuration = GoDuration(1_000_000_000);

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
        Some(xpc_attribute(ctx, Arc::clone(&ctx.runner), pid, procs))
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

/// Go's `DefaultXPCAttribute` under `appendXPCCauses`' [`XPC_TIMEOUT`] context: `sample` (and,
/// when it names no client, `lsmp`) run through `runner` with one deadline over both, so the
/// attribution never outlasts it however the time splits between the two tools.
pub fn xpc_attribute(ctx: &Ctx, runner: Arc<dyn Runner>, pid: i64, procs: &[ProcessInfo]) -> Result<Attribution, String> {
    let runner = DeadlineRunner { inner: runner, clock: Arc::clone(&ctx.clock), deadline: ctx.clock.now() + XPC_TIMEOUT };
    let o = xpcattr::Options { pid, duration: XPC_SAMPLE, os: ctx.os.resolve(), ..xpcattr::Options::default() }
        .with_tool_overrides(ctx.env.as_ref());
    let procs = procs.to_vec();
    xpcattr::capture(&o, &runner, &|| procs.clone())
}

/// Runs each command with no more than what is left before `deadline` (Go's context deadline),
/// and none once it has passed.
struct DeadlineRunner {
    inner: Arc<dyn Runner>,
    clock: Arc<dyn Clock>,
    deadline: jiff::Timestamp,
}

impl DeadlineRunner {
    fn bound(&self, cmd: &Cmd) -> Result<Cmd, RunError> {
        let left = Duration::try_from(self.deadline.duration_since(self.clock.now())).ok().filter(|d| !d.is_zero());
        let Some(left) = left else {
            return Err(RunError::TimedOut { cmd: cmd.display(), after: Duration::ZERO });
        };
        let mut cmd = cmd.clone();
        cmd.timeout = Some(cmd.timeout.map_or(left, |t| t.min(left)));
        Ok(cmd)
    }
}

impl Runner for DeadlineRunner {
    fn run(&self, cmd: &Cmd) -> Result<Output, RunError> {
        self.inner.run(&self.bound(cmd)?)
    }

    fn run_streaming(&self, cmd: &Cmd, on_stdout: &mut dyn FnMut(&[u8])) -> Result<Output, RunError> {
        self.inner.run_streaming(&self.bound(cmd)?, on_stdout)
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

/// Recorded inputs, for replayed cases: the signals, and optionally what `sample`/`lsmp` printed
/// for the XPC attribution and what a scripted daemon's host watch answered.
#[derive(Clone, Debug, Default)]
pub struct FixedSource {
    pub load: Load,
    pub power: PowerState,
    pub procs: Vec<ProcessInfo>,
    pub cpus: i64,
    pub self_pid: i64,
    /// `None` disables the XPC attribution.
    pub xpc: Option<FixedXpc>,
    /// `None` is no daemon.
    pub watch: Option<FixedWatch>,
}

/// What the attribution's tools printed: `sample`'s stdout and, when it names no client,
/// `lsmp`'s (a failing `lsmp` when `None`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct FixedXpc {
    pub sample: String,
    pub lsmp: Option<String>,
}

/// A scripted daemon's host watch: its active alerts and samples, or the error either call
/// fails with.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct FixedWatch {
    pub alerts: Vec<Alert>,
    pub samples: Vec<Sample>,
    pub current_error: String,
    pub samples_error: String,
}

impl WatchClient for FixedWatch {
    fn current(&self) -> Result<Vec<Alert>, String> {
        if self.current_error.is_empty() { Ok(self.alerts.clone()) } else { Err(self.current_error.clone()) }
    }

    fn samples(&self, _: GoTime, _: i64) -> Result<Vec<Sample>, String> {
        if self.samples_error.is_empty() { Ok(self.samples.clone()) } else { Err(self.samples_error.clone()) }
    }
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

    fn xpc(&self, ctx: &Ctx, pid: i64, procs: &[ProcessInfo]) -> Option<Result<Attribution, String>> {
        let script = self.xpc.as_ref()?;
        let runner = FakeRunner::new();
        runner.on_stdout(match_prefix("/usr/bin/sample", &[]), script.sample.clone());
        match &script.lsmp {
            Some(out) => runner.on_stdout(match_prefix("/usr/bin/lsmp", &[]), out.clone()),
            None => {
                runner.on(match_prefix("/usr/bin/lsmp", &[]), Output { stderr: b"lsmp failed".to_vec(), exit_code: 1, ..Output::default() })
            }
        };
        Some(xpc_attribute(ctx, Arc::new(runner), pid, procs))
    }

    fn connect(&self, _: &Ctx) -> Option<Box<dyn WatchClient>> {
        self.watch.clone().map(|w| Box::new(w) as Box<dyn WatchClient>)
    }
}

/// What `spectra whatswrong` asks for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// `--no-daemon`: skip the daemon enrichment.
    pub no_daemon: bool,
}

/// Connects to a host-watch API for the enrichment; `None` when none answers.
pub type Connect<'a> = dyn Fn() -> Option<Box<dyn WatchClient>> + 'a;

/// Go's `whatswrong.Collect` over `ctx.whatswrong`, enriched from the daemon it finds unless
/// `--no-daemon`.
pub fn collect(ctx: &Ctx, opts: Options) -> Report {
    let src = ctx.whatswrong.as_ref();
    let connect = || src.connect(ctx);
    collect_with(ctx, (!opts.no_daemon).then_some(&connect as &Connect<'_>))
}

/// Go's `whatswrong.Collect` over `ctx.whatswrong`'s probes, enriched through `connect` (the
/// daemon's own host watch, for `whatswrong.current`) or not at all.
pub fn collect_with(ctx: &Ctx, connect: Option<&Connect<'_>>) -> Report {
    let src = ctx.whatswrong.as_ref();
    let (load, power, procs) = probe(ctx, src);
    let load = move || load.clone();
    let power = move || power.clone();
    let procs = move || procs.clone();
    let xpc = |pid: i64, procs: &[ProcessInfo]| src.xpc(ctx, pid, procs).unwrap_or_else(|| Err("xpc attribution disabled".into()));
    // The rules' clients may borrow for as long as the report's inputs do; ours borrow nothing.
    let connect = connect.map(|f| move || f().map(|c| c as Box<dyn WatchClient + '_>));
    let deps = Deps {
        load: &load,
        power: &power,
        procs: &procs,
        connect: connect.as_ref().map(|c| c as &ww::ConnectFn<'_>),
        now: ctx.clock.now(),
        cpus: src.cpus(),
        self_pid: src.self_pid(),
        xpc: Some(&xpc),
        darwin: ctx.os.resolve() == Kind::Darwin,
    };
    ww::collect(&deps)
}

/// Go's `collectSignals`: the load, power and process probes run at once. A probe that panics
/// leaves its zero value (memory pressure "unknown"), as a failed probe does, instead of taking
/// the caller down.
fn probe(ctx: &Ctx, src: &dyn Source) -> (Load, PowerState, Vec<ProcessInfo>) {
    std::thread::scope(|s| {
        let load = s.spawn(|| src.load(ctx));
        let power = s.spawn(|| src.power(ctx));
        let procs = s.spawn(|| src.procs(ctx));
        let unknown = || Load { memory_pressure: "unknown".into(), ..Load::default() };
        (load.join().unwrap_or_else(|_| unknown()), power.join().unwrap_or_default(), procs.join().unwrap_or_default())
    })
}

/// The `whatswrong` command.
pub const COMMAND: Command = Command::new("whatswrong", 620, "Ranked whole-system triage: why is this Mac slow right now?", run);

/// Go's `runWhatswrongWithIO`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("whatswrong");
    let as_json = fs.bool("json", false, "output JSON");
    let no_daemon = fs.bool("no-daemon", false, "disable daemon enrichment");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let report = crate::api::whatswrong(cli.ctx, Options { no_daemon: no_daemon.get() || cli.no_daemon });
    if as_json.get() {
        return crate::web::encode_json(cli, &report);
    }
    let _ = ww::render(cli.stdout, report.causes(), cli.ctx.os);
    if !report.trend.is_empty() {
        let _ = writeln!(cli.stdout, "Trend: {}", report.trend);
    }
    0
}

#[cfg(test)]
mod tests;
