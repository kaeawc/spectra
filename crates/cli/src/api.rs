//! The command layer's seams and per-invocation state. Commands take a [`Cli`] instead of
//! touching the process: the OS, environment, clock, subprocesses, filesystem and output all
//! come from here, so tests (and the desktop, which calls the command layer directly) supply
//! their own.

use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use jiff::tz::TimeZone;
use spectra_base::clock::{Clock, Sleeper, SystemClock, SystemSleeper};
use spectra_base::env::{Env, SystemEnv};
use spectra_base::fs::{Fs, OsFs};
use spectra_base::hostos::{Kind, Unsupported};
use spectra_base::logger::{self, Format, Level, Logger};
use spectra_base::proc::{OsRunner, Runner};
use spectra_host::captiveportal::{Fetcher, HttpFetcher};
use spectra_host::helperclient::{HelperSource, HostHelper};
use spectra_host::hostload::{HostLoad, LoadSource};
use spectra_host::memstate::{self, HostMemory, MemorySource};
use spectra_host::orphans::origin::OriginsSource;
use spectra_host::process::{self, HostProcesses, ProcessSource};
use spectra_host::storagestate::{HostMounts, MountSource};
use spectra_host::sysinfo::ioreport::{HostSoc, SocSource};
use spectra_host::sysinfo::rusage::{HostRusage, RusageSource};
use spectra_host::syslimits::{HostSystem, SystemSource};

/// The version a source build reports (Go's `buildversion.Dev`).
pub const DEV_VERSION: &str = "dev";

/// What a command reads from standard input (`spectra impact --from-json -`).
pub trait Stdin: Send + Sync {
    /// A fresh reader over the input; a decoder reading one JSON value stops at its end instead
    /// of waiting for the stream to close, as Go's `json.Decoder` does.
    fn reader(&self) -> Box<dyn Read + Send>;

    /// Whether the input is a terminal a person can answer a prompt on (Go's
    /// `os.ModeCharDevice` check of `os.Stdin`).
    fn is_terminal(&self) -> bool {
        false
    }
}

/// The process's standard input.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostStdin;

impl Stdin for HostStdin {
    fn reader(&self) -> Box<dyn Read + Send> {
        Box::new(io::stdin())
    }

    /// A character device, as Go checks (so `/dev/null` counts, as it does in Go).
    #[cfg(unix)]
    #[allow(clippy::disallowed_methods)] // the host seam itself
    fn is_terminal(&self) -> bool {
        use std::os::unix::fs::FileTypeExt;
        std::fs::metadata("/dev/stdin").is_ok_and(|m| m.file_type().is_char_device())
    }
}

/// A fixed input typed at a terminal: [`Stdin::is_terminal`] is true.
#[derive(Clone, Debug, Default)]
pub struct TerminalStdin(pub Vec<u8>);

impl Stdin for TerminalStdin {
    fn reader(&self) -> Box<dyn Read + Send> {
        Box::new(io::Cursor::new(self.0.clone()))
    }

    fn is_terminal(&self) -> bool {
        true
    }
}

/// A fixed input, replayed from the start on every [`Stdin::reader`].
#[derive(Clone, Debug, Default)]
pub struct FixedStdin(pub Vec<u8>);

impl Stdin for FixedStdin {
    fn reader(&self) -> Box<dyn Read + Send> {
        Box::new(io::Cursor::new(self.0.clone()))
    }
}

/// Ctrl-C, for the commands that run until interrupted (Go's `signal.Notify(ch, os.Interrupt)`).
pub trait Interrupt: Send + Sync {
    /// Starts catching Ctrl-C instead of letting it end the process. Idempotent.
    fn catch(&self);
    /// Whether Ctrl-C arrived since [`Interrupt::catch`].
    fn raised(&self) -> bool;
}

/// The real SIGINT.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostInterrupt;

impl Interrupt for HostInterrupt {
    #[cfg(unix)]
    fn catch(&self) {
        spectra_host::catch_sigint();
    }

    #[cfg(not(unix))]
    fn catch(&self) {}

    #[cfg(unix)]
    fn raised(&self) -> bool {
        // Only a command that called `catch` turns Ctrl-C into this flag; any other sleep must
        // leave SIGINT's default in place, as Go does.
        spectra_host::sigint_seen()
    }

    #[cfg(not(unix))]
    fn raised(&self) -> bool {
        false
    }
}

/// An interrupt that never comes.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoInterrupt;

impl Interrupt for NoInterrupt {
    fn catch(&self) {}

    fn raised(&self) -> bool {
        false
    }
}

/// Sleeps in short slices so Ctrl-C ends a wait promptly, as Go's `select` on the signal does.
struct InterruptibleSleeper {
    inner: Arc<dyn Sleeper>,
    interrupt: Arc<dyn Interrupt>,
}

impl Sleeper for InterruptibleSleeper {
    fn sleep(&self, d: Duration) {
        const SLICE: Duration = Duration::from_millis(20);
        let mut left = d;
        while !left.is_zero() && !self.interrupt.raised() {
            let step = left.min(SLICE);
            self.inner.sleep(step);
            left -= step;
        }
    }
}

/// The seams a command runs against.
#[derive(Clone)]
pub struct Ctx {
    /// The OS to behave as; [`Kind::Unknown`] means the host.
    pub os: Kind,
    /// The architecture to report, as Go's `runtime.GOARCH` names it; empty means the host's.
    pub arch: String,
    pub env: Arc<dyn Env>,
    pub clock: Arc<dyn Clock>,
    pub sleeper: Arc<dyn Sleeper>,
    pub runner: Arc<dyn Runner>,
    pub fs: Arc<dyn Fs>,
    /// macOS memory readings (Mach VM statistics and sysctls); recorded cases replay a
    /// [`memstate::FixedMemory`].
    pub memory: Arc<dyn MemorySource>,
    /// macOS process facts (libproc details, `hw.memsize`, `kern.procargs2`) and the page size;
    /// recorded cases replay a [`spectra_host::process::FixedProcesses`].
    pub processes: Arc<dyn ProcessSource>,
    /// Who is running (Go's `os.Getuid`); recorded cases replay a
    /// [`spectra_host::syslimits::FixedSystem`].
    pub system: Arc<dyn SystemSource>,
    /// The CPU count, working directory and root sizes `spectra load` reads; recorded cases
    /// replay a [`spectra_host::hostload::FixedLoad`].
    pub load: Arc<dyn LoadSource>,
    /// Per-pid energy counters (`proc_pid_rusage`) for `spectra power --top` and `spectra impact`;
    /// recorded cases replay a [`spectra_host::sysinfo::rusage::FixedRusage`].
    pub rusage: Arc<dyn RusageSource>,
    /// The Apple Silicon SoC energy sampler (IOReport) for `spectra power --joules`; recorded
    /// cases replay a [`spectra_host::sysinfo::ioreport::FixedSoc`].
    pub soc: Arc<dyn SocSource>,
    /// The privileged helper, for `spectra power --deep`, `network firewall`, `network capture
    /// start|stop` and `startup --scope system`; recorded cases replay a
    /// [`spectra_host::helperclient::FixedHelper`] or a
    /// [`spectra_host::helperclient::RecordedHelper`].
    pub helper: Arc<dyn HelperSource>,
    /// The daemon's recorded spawn origins for `spectra orphans`; recorded cases replay a
    /// [`spectra_host::orphans::origin::FixedOrigins`].
    pub origins: Arc<dyn OriginsSource>,
    /// The focused app and the daemon's last-focused stamps for `spectra process` (macOS);
    /// recorded cases replay a [`spectra_host::focus::FixedFocus`] with no focus.
    pub focus: Arc<dyn spectra_host::focus::FocusSource>,
    /// The macOS mount table (`getfsstat`) for `spectra storage`; recorded cases replay a
    /// [`spectra_host::storagestate::FixedMounts`].
    pub mounts: Arc<dyn MountSource>,
    /// Linux socket tables (netlink `sock_diag`) and filesystem sizes (`statvfs`); recorded cases
    /// replay [`spectra_sys::kernel::NoKernel`], so collectors take their `ss` and `df` path.
    pub kernel: Arc<dyn spectra_sys::kernel::Kernel>,
    /// Standard input.
    pub stdin: Arc<dyn Stdin>,
    /// Ends the work of a daemon call whose deadline passed or whose client went away (Go's
    /// `ctx.Err()`); `None` for a command that runs to the end.
    pub cancel: Option<spectra_base::proc::CancelToken>,
    /// Ctrl-C, for the watch modes.
    pub interrupt: Arc<dyn Interrupt>,
    /// The captive-portal probe's HTTP GET, for `spectra network captive`; recorded cases replay
    /// a [`spectra_host::captiveportal::FixedFetcher`].
    pub captive: Arc<dyn Fetcher>,
    /// `spectra network diagnose`'s TCP dials, TLS handshakes and chain verification; recorded
    /// cases replay a [`spectra_host::netdiag::FixedProbes`].
    pub netdiag: Arc<dyn spectra_host::netdiag::Probes>,
    /// The zone process start times are shown in (Go's `time.Local`).
    pub tz: TimeZone,
    /// What `spectra version` prints (Go's ldflags-stamped `main.version`).
    pub version: String,
    /// Who runs the command and who owns its files (euid, home and login names, file owners),
    /// for `spectra startup`; recorded cases replay a [`spectra_macos::startup::FixedAccounts`].
    pub accounts: Arc<dyn spectra_macos::startup::Accounts>,
    /// `spectra uninstall`'s filesystem (lstat with owners, and the renames and the one `mkdir`
    /// apply makes), the user's groups and the process table; recorded cases replay a
    /// [`spectra_macos::uninstall::FixedUninstall`] over a fixture tree.
    pub uninstall: Arc<dyn spectra_macos::uninstall::Source>,
    /// Where `spectra schedule` writes the launch agent's plist and folders, and this binary's
    /// path; recorded cases replay a [`spectra_macos::schedule::FixedSchedule`].
    pub schedule: Arc<dyn spectra_macos::schedule::Source>,
    /// This process's `RLIMIT_CORE`, for `spectra crash readiness`; recorded cases replay a
    /// [`spectra_macos::crashready::FixedCoreLimit`].
    pub core_limit: Arc<dyn spectra_macos::crashready::CoreLimit>,
    /// Where the sensitive-artifact manifest (`~/.spectra/artifacts.json`) and a default artifact
    /// path's directory are written (`spectra jvm heap-dump`, `jfr dump|stop`, `flamegraph`, `sample`);
    /// recorded cases log the writes in a [`spectra_host::artifact::MemWriter`].
    pub artifacts: Arc<dyn spectra_host::artifact::ManifestWriter>,
    /// This binary's path (for `spectra-agent.jar` beside it) and the wire to an attached JVM
    /// agent (`spectra jvm mbeans`, `mbean-read`, `mbean-invoke`, `probe`); recorded cases replay
    /// a [`spectra_jvm::jvm::agent::FixedAgent`].
    pub jvm_agent: Arc<dyn spectra_jvm::jvm::agent::AgentSource>,
    /// `sample(1)`'s report file and the files `spectra flamegraph` and `spindump --out` write;
    /// recorded cases replay a [`spectra_macos::nativeprofile::FixtureFiles`].
    pub native: Arc<dyn spectra_macos::nativeprofile::Files>,
    /// `spectra daemon`'s host: the executable, service files, pid file and log, signals, the
    /// lock probe and the running daemon; recorded cases replay a [`crate::daemon::FixedDaemon`].
    pub daemon: Arc<dyn crate::daemon::Source>,
    /// What `spectra daemon run` serves beyond the built-in `daemon.*` methods (the services of
    /// the Go daemon register here as they are ported).
    pub daemon_services: Arc<dyn spectra_daemon::server::Services>,
    /// The running daemon's host-watch methods, for `spectra alerts`; recorded cases replay a
    /// scripted client.
    pub alerts: Arc<dyn crate::alerts::Source>,
    /// The running daemon's load and idle reports, which `spectra load` and `spectra idle` ask
    /// before measuring; recorded cases replay a [`crate::reports::FixedReports`] or none.
    pub reports: Arc<dyn crate::reports::Source>,
    /// Where the local database (`~/.spectra/spectra.db`) and blob cache (`~/.cache/spectra/v1`)
    /// are on disk, for `spectra snapshot` and `spectra cache`; recorded cases replay a
    /// [`spectra_store::RootedDisk`] over a scratch directory.
    pub local: Arc<dyn spectra_store::LocalDisk>,
    /// The hostname, boot time and load averages `spectra snapshot` reads through syscalls;
    /// recorded cases replay a [`spectra_store::snapshot::host::FixedHost`].
    pub snapshot_host: Arc<dyn spectra_store::snapshot::host::HostSource>,
    /// The fresh capture behind the `live` operand of `spectra snapshot diff` (Go's
    /// `collectLiveSnapshot`); recorded cases replay a [`crate::snapshot::FixedLive`].
    pub live_snapshot: Arc<dyn crate::snapshot::LiveSnapshot>,
    /// Ids for the rows the commands write to the local database (issues, fix records).
    pub ids: Arc<dyn spectra_base::idgen::IdGen>,
    /// The live snapshot and backupd log `spectra playbook fseventsd-leak` analyzes.
    pub playbook: Arc<dyn crate::playbook::Source>,
    /// The signals, XPC attribution and daemon connection `spectra whatswrong` reads.
    pub whatswrong: Arc<dyn crate::whatswrong::Source>,
    /// `spectra install-helper`'s host: the executable, stat, codesign checks, sudo commands,
    /// temp files and the helper client; recorded cases replay a
    /// [`crate::install_helper::FixedInstallHelper`].
    pub helper_install: Arc<dyn crate::install_helper::Source>,
    /// The read-only database sessions `spectra db` opens and where `storage db-check` opens
    /// SQLite files; recorded cases replay canned catalogs and fixture databases.
    pub db: Arc<dyn spectra_store::dbinspect::Connector>,
}

impl Ctx {
    /// The real host: process environment, wall clock, real subprocesses and filesystem, the
    /// local time zone; `--verbose` records go to the command's stderr as text (Go's `enableVerbose`).
    pub fn system(version: impl Into<String>) -> Ctx {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let interrupt: Arc<dyn Interrupt> = Arc::new(HostInterrupt);
        let runner: Arc<dyn Runner> = Arc::new(OsRunner);
        Ctx {
            os: Kind::Unknown,
            arch: String::new(),
            env: Arc::new(SystemEnv),
            clock,
            sleeper: Arc::new(InterruptibleSleeper { inner: Arc::new(SystemSleeper), interrupt: Arc::clone(&interrupt) }),
            runner: Arc::clone(&runner),
            fs: Arc::new(OsFs),
            memory: Arc::new(HostMemory),
            processes: Arc::new(HostProcesses),
            system: Arc::new(HostSystem),
            load: Arc::new(HostLoad),
            rusage: Arc::new(HostRusage),
            soc: Arc::new(HostSoc),
            helper: Arc::new(HostHelper::default()),
            origins: Arc::new(crate::daemon::DaemonOrigins { env: Arc::new(SystemEnv), os: Kind::current() }),
            focus: Arc::new(crate::daemon::DaemonFocus { env: Arc::new(SystemEnv), os: Kind::current(), runner, local: true }),
            mounts: Arc::new(HostMounts),
            kernel: Arc::new(spectra_sys::kernel::HostKernel),
            stdin: Arc::new(HostStdin),
            cancel: None,
            interrupt,
            captive: Arc::new(HttpFetcher { env: Arc::new(SystemEnv) }),
            netdiag: Arc::new(spectra_host::netdiag::HostProbes),
            tz: spectra_host::localtz::local(&SystemEnv, &OsFs),
            version: version.into(),
            accounts: Arc::new(spectra_macos::startup::HostAccounts),
            uninstall: Arc::new(spectra_macos::uninstall::HostUninstall),
            schedule: Arc::new(spectra_macos::schedule::HostSchedule),
            core_limit: Arc::new(spectra_macos::crashready::HostCoreLimit),
            artifacts: Arc::new(spectra_host::artifact::OsWriter),
            jvm_agent: Arc::new(spectra_jvm::jvm::agent::HostAgent),
            native: Arc::new(spectra_macos::nativeprofile::HostFiles { env: Arc::new(SystemEnv) }),
            daemon: Arc::new(crate::daemon::HostDaemon),
            daemon_services: Arc::new(spectra_daemon::services::HostServices),
            alerts: Arc::new(crate::alerts::HostAlerts),
            reports: Arc::new(crate::reports::HostReports),
            local: Arc::new(spectra_store::HostDisk),
            snapshot_host: Arc::new(spectra_store::snapshot::host::LiveHost),
            live_snapshot: Arc::new(crate::snapshot::HostLive::default()),
            ids: Arc::new(spectra_base::idgen::default_generator()),
            playbook: Arc::new(crate::playbook::HostSource),
            whatswrong: Arc::new(crate::whatswrong::HostSource),
            helper_install: Arc::new(crate::install_helper::HostInstallHelper),
            db: Arc::new(spectra_store::dbinspect::HostConnector { env: Arc::new(SystemEnv) }),
        }
    }

    /// The process-collection seams for this context on `os`.
    pub fn process_seams(&self, os: Kind) -> process::Seams<'_> {
        process::Seams {
            os,
            runner: self.runner.as_ref(),
            env: self.env.as_ref(),
            fs: self.fs.as_ref(),
            clock: self.clock.as_ref(),
            source: self.processes.as_ref(),
            tz: &self.tz,
            proc_fs: "",
        }
    }
}

/// One invocation: the seams, the resolved OS, the logger `--verbose` chose, and the output.
pub struct Cli<'a> {
    pub ctx: &'a Ctx,
    /// `ctx.os`, resolved to the host when it is unknown.
    pub os: Kind,
    /// Go's `cliLogger`: discards unless verbose output was asked for. Records are text lines in
    /// the local zone (`ctx.tz`), held until [`Cli::flush_logs`] writes them to `stderr`.
    pub logger: Arc<dyn Logger>,
    pub stdout: &'a mut dyn Write,
    pub stderr: &'a mut dyn Write,
    /// The global `--no-daemon`: the commands that ask the running daemon (alerts, whatswrong,
    /// load, idle, orphans) treat it as their own `--no-daemon`.
    pub no_daemon: bool,
    /// The subcommand that ran with `--json`, set by dispatch: when it fails with nothing on
    /// stdout, [`crate::run`] prints a [`crate::jsonerror::Report`] there.
    pub json_command: Option<&'static str>,
    /// The records `logger` has written and `stderr` has not yet seen; `None` when not verbose.
    pending: Option<Arc<Mutex<Vec<u8>>>>,
}

/// Where the verbose logger writes: a buffer shared with its [`Cli`], which owns the only handle
/// on `stderr` and so has to do the writing.
struct Pending(Arc<Mutex<Vec<u8>>>);

impl Write for Pending {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> Cli<'a> {
    pub fn new(ctx: &'a Ctx, verbose: bool, stdout: &'a mut dyn Write, stderr: &'a mut dyn Write) -> Cli<'a> {
        let (logger, pending) = if verbose {
            let pending = Arc::new(Mutex::new(Vec::new()));
            let logger = logger::new(logger::Config {
                writer: Some(Box::new(Pending(Arc::clone(&pending)))),
                format: Format::Text,
                level: Some(Level::Debug),
                clock: Some(Arc::clone(&ctx.clock)),
                tz: Some(ctx.tz.clone()),
            });
            (logger, Some(pending))
        } else {
            (logger::discard(), None)
        };
        Cli { ctx, os: ctx.os.resolve(), logger, stdout, stderr, no_daemon: false, json_command: None, pending }
    }

    /// Writes the debug records logged so far to `stderr`. Go's logger writes to stderr as it
    /// logs, so a command calls this where it logs and then prints more on stderr, to keep the
    /// lines in order; [`crate::run`] writes whatever is left once the command returns.
    pub fn flush_logs(&mut self) {
        let Some(pending) = &self.pending else { return };
        let lines = std::mem::take(&mut *pending.lock().unwrap_or_else(PoisonError::into_inner));
        let _ = self.stderr.write_all(&lines);
    }
}

/// What `spectra version` reports.
pub fn version(ctx: &Ctx) -> &str {
    &ctx.version
}

/// The help text `spectra help` prints.
pub fn help() -> String {
    let mut out = Vec::new();
    crate::help::write(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

/// Why `command` cannot run on `os`, when it is macOS-only and `os` is not macOS: the report
/// `spectra <command> --json` prints there, with its hint.
pub fn unsupported(command: &str, os: Kind) -> Option<spectra_base::hostos::CommandReport> {
    let os = os.resolve();
    let d = crate::unsupported::darwin_only(command)?;
    (os != Kind::Darwin).then(|| Unsupported::new(d.feature, os).command_report(command, d.hint))
}

/// Go's `runtime.GOARCH` for the host (Rust names the same two architectures `aarch64` and
/// `x86_64`).
pub fn host_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        other => other,
    }
}

/// What `spectra capabilities` reports: the manifest of the machine-readable interfaces this
/// build supports on `ctx.os` (Go's `capabilities.Build(version, GOOS, GOARCH)`).
pub fn capabilities(ctx: &Ctx) -> spectra_protocol::SpectraCapabilities {
    let arch = if ctx.arch.is_empty() { host_arch() } else { ctx.arch.as_str() };
    crate::capabilities::build(&ctx.version, ctx.os.resolve(), arch)
}

/// What `spectra memory` reports: one host memory sample for `ctx.os` (Go's `memstate.Collect`).
pub fn memory(ctx: &Ctx, opts: crate::memory::Options) -> Result<crate::memory::Report, memstate::Error> {
    crate::memory::collect(ctx, &opts)
}

/// What `spectra pressure` reports: host PSI and, for `opts.pid`, its cgroup v2 accounting, with
/// the findings drawn from them. Linux only; elsewhere [`crate::pressure::Error::Unsupported`].
pub fn pressure(ctx: &Ctx, opts: crate::pressure::Options) -> Result<crate::pressure::Report, crate::pressure::Error> {
    crate::pressure::collect(ctx, &opts)
}

/// What `spectra procdiag` reports: two `/proc` samples of `opts.pid`, `opts.interval` apart
/// (through `ctx.fs`, `ctx.clock` and `ctx.sleeper`), and the findings drawn from them. Linux
/// only; elsewhere [`crate::procdiag::Error::Unsupported`].
pub fn procdiag(ctx: &Ctx, opts: crate::procdiag::Options) -> Result<spectra_host::procdiag::Report, crate::procdiag::Error> {
    crate::procdiag::collect(ctx, &opts)
}

/// What `spectra process` reports: the process table for `ctx.os` (`ps` and libproc facts on
/// macOS, `/proc` on Linux), filtered, then as rows, a tree or families (Go's `runProcess`).
pub fn process(ctx: &Ctx, opts: crate::process::Options) -> Result<crate::process::Report, crate::process::Error> {
    crate::process::collect(ctx, &opts)
}

/// What `spectra lineage` reports: `opts.pid`'s ancestor chain and descendant subtree with
/// RSS and CPU totals, from one process snapshot (Go's `lineage.Collect`).
pub fn lineage(ctx: &Ctx, opts: crate::lineage::Options) -> Result<crate::lineage::Report, spectra_host::lineage::NotFound> {
    crate::lineage::collect(ctx, &opts)
}

/// What `spectra system limits` reports: kernel pty, file and process limits against current
/// usage, and with `opts.top` the processes holding the saturated ones (Go's `runSystemLimits`).
pub fn system(ctx: &Ctx, opts: crate::system::Options) -> crate::system::Report {
    crate::system::collect(ctx, &opts)
}

/// What `spectra load` reports: the admit/hold/backoff verdict from load and available memory,
/// with CPU and RSS attributed to processes, families, worktrees under `opts.roots`, CI runners
/// and booted devices (Go's `hostload.BuildReport`).
pub fn load(ctx: &Ctx, opts: crate::load::Options) -> Result<crate::load::Report, crate::load::Error> {
    crate::load::collect(ctx, &opts)
}

/// What `spectra thermal` reports: one reading, or with `opts.watch` the worst of the samples
/// taken over that long (Go's `thermal.Collector`). `Err` is what Go prints after
/// `spectra thermal: `.
pub fn thermal(ctx: &Ctx, opts: crate::thermal::Options) -> Result<crate::thermal::Report, spectra_host::thermal::Error> {
    crate::thermal::collect(ctx, &opts)
}

/// What `spectra power` reports: battery, thermal and sleep assertions with the processes behind
/// them, from the backend `opts.mode` picks (Go's `collectPower`).
pub fn power(ctx: &Ctx, opts: crate::power::Options) -> Result<crate::power::Report, crate::power::Error> {
    crate::power::collect(ctx, &opts).map(|c| c.report)
}

/// What `spectra power log` reports: recent sleep and wake events and what is keeping the Mac
/// awake (Go's `powerlog.Collect`). `Err` is the text Go prints.
pub fn power_log(ctx: &Ctx) -> Result<crate::power::LogReport, String> {
    crate::power::collect_log(ctx)
}

/// What `spectra impact` reports: the per-pid energy impact scores, highest first, from
/// `--from-json` records or a live rusage sample (Go's `sysinfo.ScoreImpacts`).
pub fn impact(ctx: &Ctx, opts: crate::impact::Options) -> Result<Vec<crate::impact::ScoredImpact>, crate::impact::Error> {
    crate::impact::collect(ctx, &opts)
}

/// What `spectra network` reports: routes, DNS, VPN, proxies, `/etc/hosts` overrides, listening
/// ports and per-process throughput for `ctx.os` (Go's `netstate.Collect`).
pub fn network(ctx: &Ctx) -> spectra_host::netstate::State {
    crate::network::collect(ctx)
}

/// What `spectra network connections` reports: the active sockets matching `opts` (Go's
/// `netstate.CollectConnections`, filtered).
pub fn network_connections(ctx: &Ctx, opts: crate::network::ConnectionsOptions) -> Vec<spectra_host::netstate::Connection> {
    crate::network::collect_connections(ctx, &opts)
}

/// What `spectra network captive` reports: the captive-portal probe's verdict, fetched through
/// `ctx.captive` (Go's `captiveportal.Probe`).
pub fn network_captive(ctx: &Ctx) -> spectra_host::captiveportal::ProbeResult {
    crate::network::captive::collect(ctx)
}

/// What `spectra network diagnose` reports: the network state, the matching processes and
/// sockets, and bounded probes of their endpoints through `ctx.netdiag` (Go's
/// `netdiag.Diagnose`).
pub fn network_diagnose(ctx: &Ctx, opts: &spectra_host::netdiag::Options) -> spectra_host::netdiag::Report {
    crate::network::diagnose::collect(ctx, opts)
}

/// What `spectra network top` reports: processes ranked by the bytes they moved over the window,
/// sampled on `ctx.clock` until it ends or Ctrl-C (Go's `nettop.Run` and `Summarize`, enriched).
pub fn network_top(ctx: &Ctx, opts: crate::network::top::Options) -> Result<spectra_host::nettop::Report, crate::network::top::Error> {
    crate::network::top::collect(ctx, &opts, crate::network::top::Progress::default())
}

/// What `spectra network capture summarize` reports: the DNS, TLS ClientHello and HTTP/1.x
/// metadata of a pcap file read through `ctx.fs` (Go's `netcap.SummarizePCAP`).
pub fn network_capture_summary(
    ctx: &Ctx,
    opts: &crate::network::capture::SummaryOptions,
) -> Result<spectra_host::netcap::PcapSummary, String> {
    crate::network::capture::summarize(ctx, opts)
}

/// What `spectra network capture start` does: the privileged helper (`ctx.helper`) starts a
/// bounded tcpdump capture, filed in the artifact manifest through `ctx.artifacts` (Go's
/// `helperclient.NetCaptureStart` and `recordNetworkCaptureArtifact`).
pub fn network_capture_start(
    ctx: &Ctx,
    opts: &crate::network::capture::StartOptions,
) -> Result<crate::network::capture::Recorded, spectra_host::helperclient::HelperError> {
    crate::network::capture::start(ctx, opts)
}

/// What `spectra network capture stop` does: the privileged helper stops the capture `handle`,
/// filed in the artifact manifest (Go's `helperclient.NetCaptureStop`).
pub fn network_capture_stop(ctx: &Ctx, handle: &str) -> Result<crate::network::capture::Recorded, spectra_host::helperclient::HelperError> {
    crate::network::capture::stop(ctx, handle)
}

/// What `spectra network firewall` reports: the pf rules, read by the privileged helper
/// (`ctx.helper`; Go's `helperclient.FirewallRules`).
pub fn network_firewall(ctx: &Ctx) -> Result<Option<spectra_host::helperclient::ResultMap>, spectra_host::helperclient::HelperError> {
    crate::network::firewall::collect(ctx)
}

/// What `spectra owner` reports: who holds a port, a path or a pid, or with `opts.under` who is
/// working under the directories (Go's `owner.BuildReport` and `owner.BuildUnderReport`). `Err`
/// is what Go prints after `owner: `.
pub fn owner(ctx: &Ctx, opts: crate::owner::Options) -> Result<crate::owner::Answer, String> {
    crate::owner::collect(ctx, &opts)
}

/// What `spectra orphans` reports: leftover processes (parent pid 1) whose working directory is
/// under a root, grouped by worktree, with how each started where the daemon recorded it (Go's
/// `orphans.BuildReport`). `Err` is what Go prints after `spectra orphans: `.
pub fn orphans(ctx: &Ctx, opts: crate::orphans::Options) -> Result<crate::orphans::Report, String> {
    crate::orphans::collect(ctx, &opts)
}

/// What `spectra idle` reports: processes under `opts.roots` (or named by `opts.pids`) that are
/// alive past `opts.min_age` while they and their descendants used under `opts.max_cpu` percent of
/// one CPU over a sample window (Go's `idle.BuildReport`). `Err` is what Go prints after
/// `spectra idle: `.
pub fn idle(ctx: &Ctx, opts: crate::idle::Options) -> Result<crate::idle::Report, String> {
    crate::idle::collect(ctx, &opts)
}

/// What `spectra spawns` reports as one document: a bounded live trace of process starts and
/// exits, polled on `opts.interval` for `opts.duration` and driven by `ctx`'s clock and sleeper
/// (Go's `spawntrace.Trace`), keeping at most `max_events` events (0 keeps all). `opts` must
/// already be valid ([`spectra_host::spawntrace::validate`]).
pub fn spawns(ctx: &Ctx, opts: crate::spawns::Options, max_events: usize) -> Result<crate::spawns::TraceReport, crate::spawns::TraceError> {
    crate::spawns::collect(ctx, &opts, max_events)
}

/// What `spectra storage` reports: volumes, mounts and the `~/Library` footprint for `ctx.os`
/// (Go's `storagestate.Collect`). The Go build can serve the footprint from its on-disk cache;
/// this build always measures it, as `--fresh` does.
pub fn storage(ctx: &Ctx, opts: crate::storage::Options) -> spectra_host::storagestate::State {
    crate::storage::collect(ctx, &opts)
}

/// What `spectra storage growth` reports: what grew between two snapshot files, and how fast (Go's
/// `storagegrowth.Compute` over the `storage` sections). `Err` is the text Go prints after
/// `storage growth: `.
pub fn storage_growth(ctx: &Ctx, opts: &crate::storage::growth::Options) -> Result<spectra_host::storagegrowth::Report, String> {
    crate::storage::growth::collect(ctx, opts)
}

/// What `spectra storage cache-triage` reports: each subdirectory of the cache root classified as
/// safe, regenerable or risky to delete (Go's `cachetriage.Triage`). `Err` is the text Go prints
/// after `cache-triage: `.
pub fn storage_cache_triage(ctx: &Ctx, root: &str) -> Result<spectra_host::cachetriage::Report, String> {
    crate::storage::triage::collect(ctx, root)
}

/// What `spectra inspect` reports: each bundle `opts` names (and with `opts.all`, every `.app`
/// under `/Applications` and `/Applications/Utilities`), in path order, through
/// `spectra_macos::detect`, and the paths that failed (Go's `scanInspect`). macOS only; elsewhere
/// the unsupported error.
pub fn inspect(ctx: &Ctx, opts: crate::inspect::Options) -> Result<crate::inspect::Report, Unsupported> {
    crate::inspect::collect(ctx, &opts)
}

/// What `spectra list` reports: [`inspect`] over every `.app` under `/Applications` and
/// `/Applications/Utilities`, plus `opts.paths` (Go's `runList`, which is `inspect --all`).
pub fn list(ctx: &Ctx, opts: crate::inspect::Options) -> Result<crate::inspect::Report, Unsupported> {
    crate::inspect::collect(ctx, &crate::inspect::Options { all: true, ..opts })
}

/// What `spectra du` reports: the largest directories and files under a path by allocated size
/// (Go's `diskusage.Walk`). `Err` is the text Go prints after `du: `.
pub fn du(ctx: &Ctx, opts: &crate::du::Options) -> Result<spectra_host::diskusage::Result, String> {
    crate::du::collect(ctx, opts)
}

/// What `spectra toolchain` reports: the installed runtimes, JDKs, package managers and build
/// tools (Go's `toolchain.Collect`); `toolchain brew` and `toolchain jdks` print parts of it.
pub fn toolchain(ctx: &Ctx, opts: crate::toolchain::Options) -> spectra_host::toolchain::Toolchains {
    crate::toolchain::collect(ctx, &opts)
}

/// What `spectra devices` reports: Android devices and emulators adb reaches (asked only when an
/// adb server already runs, unless `opts.start_adb`), booted iOS simulators, and emulator and
/// simulator processes by `opts.roots` (Go's `devices.Collect`, schema `spectra.devices`).
pub fn devices(ctx: &Ctx, opts: crate::devices::Options) -> crate::devices::Report {
    crate::devices::collect(ctx, &opts)
}

/// What `spectra memtrace` reports: `opts.pid`'s RSS (and with `opts.tree` its subtree's) sampled
/// every `opts.interval` for `opts.duration` on `ctx`'s clock and sleeper, with the trend's
/// verdict (Go's `memtrace.Run`). Ctrl-C ends the trace early with what was collected.
pub fn memtrace(ctx: &Ctx, opts: crate::memtrace::Options) -> Result<spectra_host::memtrace::TraceResult, spectra_host::memtrace::Error> {
    crate::memtrace::collect(ctx, &opts)
}

/// What `spectra fswatch` reports: what kept changing under `opts.root`, polled every
/// `opts.interval` for `opts.duration` on `ctx`'s clock and sleeper, with the holders of the
/// busiest files (Go's `fswatch.Run` and `attributeHolders`). Ctrl-C ends the watch early with
/// what was seen; `Err` is the first snapshot's failure.
pub fn fswatch(ctx: &Ctx, opts: crate::fswatch::Options) -> Result<spectra_host::fswatch::WatchResult, spectra_host::fswatch::TakeError> {
    crate::fswatch::collect(ctx, &opts)
}

/// What `spectra xattr-inspect` reports: each path's files (a directory's regular files, walked
/// through `ctx.fs`) with their quarantine, provenance, where-froms and AppleDouble state, read
/// with `xattr` through `ctx.runner` (Go's `xattrinspect.Inspect`).
pub fn xattr_inspect(ctx: &Ctx, opts: crate::xattr::Options) -> spectra_macos::xattrinspect::Report {
    crate::xattr::collect(ctx, &opts)
}

/// What `spectra whois` reports: the client processes driving the XPC/Mach service `opts.pid`,
/// from a `sample` of it (or its `lsmp` port table) and one process snapshot (Go's
/// `xpcattr.Capture`). macOS only; `Err` is what Go prints after `whois: `.
pub fn whois(ctx: &Ctx, opts: crate::whois::Options) -> Result<spectra_macos::xpcattr::Attribution, String> {
    crate::whois::collect(ctx, &opts)
}

/// What `spectra web asar-diff` reports: the file, npm, native add-on and endpoint differences
/// between two Electron apps' `app.asar` payloads, each app inspected through
/// `spectra_macos::detect` (Go's `buildAsarPayload` and `computeWebAsarDiff`). `Err` is the line
/// Go prints.
pub fn web_asar_diff(ctx: &Ctx, opts: crate::web::AsarDiffOptions) -> Result<crate::web::AsarDiff, String> {
    crate::web::collect_asar_diff(ctx, &opts)
}

/// What `spectra web fuses` reports: the Electron fuse wire of `app`'s framework binary and its
/// security findings (Go's `electronfuse.Parse` and `Audit`). `Err` is the line Go prints.
pub fn web_fuses(ctx: &Ctx, app: &str) -> Result<crate::web::FusesReport, String> {
    crate::web::collect_fuses(ctx, app)
}

/// What `spectra web processes` reports: the running processes of `app` grouped by Chromium role,
/// with the renderer outlier (Go's `buildTopology`). `Err` is the line Go prints.
pub fn web_processes(ctx: &Ctx, app: &str) -> Result<crate::web::processes::Topology, String> {
    crate::web::processes::collect(ctx, app)
}

/// What `spectra web symbolicate` reports: each `line:col` resolved through the source map at
/// `opts.map` (Go's `sourcemap.Parse` and `Lookup`).
pub fn web_symbolicate(
    ctx: &Ctx,
    opts: crate::web::symbolicate::Options,
) -> Result<Vec<crate::web::symbolicate::SymResult>, crate::web::symbolicate::Error> {
    crate::web::symbolicate::collect(ctx, &opts)
}

/// What `spectra storage db-check` reports: the integrity, WAL and fragmentation health of each
/// SQLite database the paths name, directories scanned for them (Go's `resolveDBPaths` and
/// `dbcheck.Check`). `None` is Go's "no SQLite databases found in the given paths".
pub fn storage_db_check(ctx: &Ctx, paths: &[String]) -> Option<spectra_store::dbcheck::Report> {
    crate::storage::dbcheck::collect(ctx, paths)
}

/// What `spectra db discover` finds: sockets to database ports, connection env vars (values
/// redacted) and SQLite files held open (Go's `dbinspect.Discover*`).
pub fn db_discover(ctx: &Ctx) -> spectra_store::dbinspect::Discovery {
    crate::db::discover(ctx)
}

/// What `spectra db overview` reports for `dsn` through `ctx.db` (Go's `dbinspect.CollectOverview`).
pub fn db_overview(
    ctx: &Ctx,
    dsn: &str,
    o: &spectra_store::dbinspect::Options,
) -> Result<spectra_store::dbinspect::Overview, spectra_store::dbinspect::Error> {
    spectra_store::dbinspect::collect_overview(ctx.db.as_ref(), dsn, o)
}

/// What `spectra db schema` reports (Go's `dbinspect.CollectSchema`); empty `schema` means every
/// user schema.
pub fn db_schema(
    ctx: &Ctx,
    dsn: &str,
    schema: &str,
    o: &spectra_store::dbinspect::Options,
) -> Result<spectra_store::dbinspect::SchemaReport, spectra_store::dbinspect::Error> {
    spectra_store::dbinspect::collect_schema(ctx.db.as_ref(), dsn, schema, o)
}

/// What `spectra db relations` reports (Go's `dbinspect.CollectRelations`).
pub fn db_relations(
    ctx: &Ctx,
    dsn: &str,
    schema: &str,
    o: &spectra_store::dbinspect::Options,
) -> Result<spectra_store::dbinspect::RelationsReport, spectra_store::dbinspect::Error> {
    spectra_store::dbinspect::collect_relations(ctx.db.as_ref(), dsn, schema, o)
}

/// What `spectra db stats` reports (Go's `dbinspect.CollectStats`).
pub fn db_stats(
    ctx: &Ctx,
    dsn: &str,
    schema: &str,
    o: &spectra_store::dbinspect::Options,
) -> Result<spectra_store::dbinspect::StatsReport, spectra_store::dbinspect::Error> {
    spectra_store::dbinspect::collect_stats(ctx.db.as_ref(), dsn, schema, o)
}

/// What `spectra db sample` reads: up to `limit` rows of `table` (Go's `dbinspect.SampleTable`).
/// Row data may contain PII; the CLI files it in the sensitive-artifact manifest
/// ([`crate::db::record_sample`]).
pub fn db_sample(
    ctx: &Ctx,
    dsn: &str,
    table: &str,
    limit: i64,
    o: &spectra_store::dbinspect::Options,
) -> Result<spectra_store::dbinspect::SampleReport, spectra_store::dbinspect::Error> {
    spectra_store::dbinspect::sample_table(ctx.db.as_ref(), dsn, table, limit, o)
}

/// What `spectra web leveldb-health` reports: the structural health of the LevelDB stores under
/// each path (Go's `leveldbcheck.Discover` and `Check`).
pub fn web_leveldb_health(ctx: &Ctx, paths: &[String]) -> spectra_macos::leveldbcheck::Report {
    crate::web::collect_leveldb_health(ctx, paths)
}

/// What `spectra services` reports: the launchd jobs of `opts.domain` from the job plists (read
/// through `ctx.fs`) merged with `launchctl list` (through `ctx.runner`), filtered (Go's
/// `services.Report`). macOS only; the CLI's gate answers elsewhere.
pub fn services(ctx: &Ctx, opts: crate::services::Options) -> spectra_macos::services::LaunchInventory {
    crate::services::collect(ctx, &opts)
}

/// What `spectra startup` reports: what launches at login or boot, from launchd plists,
/// launchctl's overrides and loaded state, Background Task Management and owner attribution (Go's
/// `startup.List`). macOS only; elsewhere the unsupported error.
pub fn startup(ctx: &Ctx, opts: crate::startup::Options) -> Result<spectra_macos::startup::Report, Unsupported> {
    crate::startup::collect(ctx, &opts)
}

/// What `spectra startup disable|enable` reports for a user-scope launchd item: the launchctl
/// commands it ran and the state re-read afterwards, or why it refused (Go's `startup.Disable`
/// and `startup.Enable`). The error beside the result is the text Go prints after
/// `startup <verb>: `.
pub fn startup_change(ctx: &Ctx, enable: bool, label: &str, scope: &str) -> (spectra_macos::startup::ChangeResult, Option<String>) {
    crate::startup::change(ctx, enable, label, scope)
}

/// What `spectra updates` reports: install-log entries since `opts.since` (30 days by default)
/// from `/var/log/install.log` and its rotated copies, read through `ctx.fs` (Go's
/// `updates.QueryInstallLog`). macOS only.
pub fn updates(ctx: &Ctx, opts: crate::updates::Options) -> Result<spectra_macos::updates::LogResult, spectra_macos::updates::LogError> {
    crate::updates::collect(ctx, &opts)
}

/// What `spectra updates --history` reports: `system_profiler`'s install history through
/// `ctx.runner`, filtered by `opts` (Go's `updates.Collect` and `FilterHistory`).
pub fn updates_history(
    ctx: &Ctx,
    opts: crate::updates::HistoryOptions,
) -> Result<spectra_macos::updates::InstallHistory, crate::updates::HistoryError> {
    crate::updates::collect_history(ctx, &opts)
}

/// What `spectra timemachine` reports: status, destinations and local snapshots from `tmutil`,
/// whether the backup scheduler is loaded, and the AutoBackup preference (Go's
/// `timemachine.Collect`). macOS only.
pub fn timemachine(ctx: &Ctx) -> Result<spectra_macos::timemachine::TimeMachineState, spectra_macos::timemachine::Error> {
    crate::timemachine::collect(ctx)
}

/// What `spectra logs` reports: a bounded `log show` query through `ctx.runner`, its entries
/// filtered by `opts.grep` (Go's `logquery.Report`). `--stream` is [`logs_stream`]. macOS only.
pub fn logs(ctx: &Ctx, opts: crate::logs::Options) -> Result<spectra_macos::logquery::LogResult, crate::logs::LogsError> {
    crate::logs::collect(ctx, &opts)
}

/// What `spectra logs --stream` prints: live `log stream` entries matching `opts`, handed to
/// `on_entry` as they arrive until the stream ends or Ctrl-C (Go's `runLogStream`). The caller
/// starts catching Ctrl-C ([`Interrupt::catch`]) when it wants it to end the stream.
pub fn logs_stream(
    ctx: &Ctx,
    opts: crate::logs::Options,
    on_entry: &mut dyn FnMut(spectra_macos::logquery::LogEntry),
) -> Result<(), crate::logs::LogsError> {
    crate::logs::stream(ctx, &opts, on_entry)
}

/// What `spectra uninstall plan` reports: the bundle `target` names (a `.app` path or a bundle
/// id) and every file tied to it, read-only (Go's `uninstall.BuildPlan`). macOS only.
pub fn uninstall_plan(ctx: &Ctx, target: &str) -> Result<spectra_macos::uninstall::Plan, spectra_macos::uninstall::Error> {
    crate::uninstall::plan(ctx, target)
}

/// What `spectra uninstall apply` reports: what was moved to the Trash (or, with
/// `opts.dry_run`, would be), skipped, left for root, signalled and booted out, acting only on
/// `plan`'s items (Go's `uninstall.Apply`). The result comes back with the error too, as Go's
/// does. macOS only.
pub fn uninstall_apply(
    ctx: &Ctx,
    plan: &spectra_macos::uninstall::Plan,
    opts: spectra_macos::uninstall::ApplyOptions,
) -> (spectra_macos::uninstall::ApplyResult, Option<spectra_macos::uninstall::Error>) {
    crate::uninstall::apply(ctx, plan, opts)
}

/// What `spectra schedule print-plist` prints: the snapshot launch agent's plist for this binary
/// and `interval` (Go's `snapshotLaunchAgentPlist`). `Err` is the line Go prints.
pub fn schedule_plist(ctx: &Ctx, interval: spectra_base::gojson::GoDuration) -> Result<String, String> {
    crate::schedule::plist(ctx, interval)
}

/// [`process`] classifying with the caller's `classifier` instead of a fresh one, so a caller
/// that reads the table again and again (the desktop's process feed) pays the per-executable
/// work, `codesign` above all, once per executable rather than every reading. Classification
/// stops early once `cancel` is cancelled; the processes it didn't reach are left unknown and
/// the report's `classify_error` says so. `classifier` is one [`process_classifier`] made for
/// this `ctx`. Without `opts.classify` it is [`process`].
pub fn process_with(
    ctx: &Ctx,
    opts: crate::process::Options,
    classifier: &spectra_host::classify::Classifier,
    cancel: &spectra_base::proc::CancelToken,
) -> Result<crate::process::Report, crate::process::Error> {
    crate::process::collect_with(ctx, &opts, Some((classifier, cancel)))
}

/// The classifier [`process`] makes for each reading, made once to keep: its in-memory cache
/// (by executable identity) is what makes a later [`process_with`] reading warm. It is `Send`
/// and `Sync`, so reading threads can share it.
pub fn process_classifier(ctx: &Ctx) -> spectra_host::classify::Classifier {
    crate::process::classifier(ctx, ctx.os.resolve())
}

/// What `spectra jvm` reports: every running JVM in pid order (empty when there are none or jps
/// is missing), or with `opts.pid` that one JVM, each read through `jps`, `jcmd` and `jstat` and
/// attributed to an installed JDK (Go's `jvm.CollectAll` and `jvm.InspectPID`).
pub fn jvm(ctx: &Ctx, opts: crate::jvm::Options) -> Result<Vec<spectra_jvm::jvm::Info>, crate::jvm::NotInspectable> {
    crate::jvm::collect(ctx, &opts)
}

/// What `spectra jvm thread-dump` reports: one `jcmd Thread.print` of `opts.pid`, parsed and
/// summarized (with the frames' code sources for JSON) unless the raw dump was asked for. `Err`
/// is the text Go prints.
pub fn jvm_thread_dump(ctx: &Ctx, opts: crate::jvm::ThreadDumpOptions) -> Result<crate::jvm::ThreadDump, String> {
    crate::jvm::thread_dump(ctx, &opts)
}

/// What `spectra runtime` reports: `opts.pid`'s language runtime and the diagnostics available
/// for it (Go's `runtimeattach.Classify`).
pub fn runtime(ctx: &Ctx, opts: crate::runtime::Options) -> Result<spectra_jvm::attach::Classification, crate::runtime::NoProcess> {
    crate::runtime::collect(ctx, &opts)
}

// ---- w6.2: GC logs, heap histograms, HPROF and NMT ----------------------------------------------

/// What `spectra jvm gc-log` reports: a unified-logging GC log's pause summary, read through
/// `ctx.fs` (Go's `gclog.ParseFile`). `Err` is the text Go prints.
pub fn jvm_gc_log(ctx: &Ctx, opts: crate::jvm::gclog::Options) -> Result<spectra_jvm::gclog::Summary, String> {
    crate::jvm::gclog::parse(ctx, &opts)
}

/// What `spectra jvm heap-histogram --json` reports: one `jcmd GC.class_histogram` of `opts.pid`,
/// parsed, with its largest classes (Go's `jvm.ReadHeapHistogram`). `Err` is the text Go prints.
pub fn jvm_heap_histogram(
    ctx: &Ctx,
    opts: crate::jvm::heap::HistogramOptions,
) -> Result<spectra_jvm::jvm::reads::HeapHistogramReport, String> {
    crate::jvm::heap::histogram(ctx, opts)
}

/// What `spectra jvm heap-histogram compare` reports: two saved captures (`GC.class_histogram`
/// text or `.hprof`), diffed, with the classes that grew most.
pub fn jvm_heap_histogram_compare(ctx: &Ctx, opts: crate::jvm::heap::CompareOptions) -> Result<crate::jvm::heap::CompareReport, String> {
    crate::jvm::heap::histogram_compare(ctx, &opts)
}

/// What `spectra jvm heap-hprof` reports: a saved `.hprof` dump's class histogram and largest
/// classes, streamed through `ctx.fs`.
pub fn jvm_heap_hprof(ctx: &Ctx, opts: crate::jvm::heap::HprofOptions) -> Result<spectra_jvm::jvm::reads::HeapHistogramReport, String> {
    crate::jvm::heap::hprof(ctx, &opts)
}

/// What `spectra jvm heap-hprof compare` reports: two `.hprof` dumps diffed.
pub fn jvm_heap_hprof_compare(ctx: &Ctx, opts: crate::jvm::heap::CompareOptions) -> Result<crate::jvm::heap::CompareReport, String> {
    crate::jvm::heap::hprof_compare(ctx, &opts)
}

/// What `spectra jvm dominators` (and `heap-hprof --retained`) reports: a dump's dominator tree,
/// the objects and classes retaining the most memory (Go's `heap.RankRetained`).
pub fn jvm_dominators(
    ctx: &Ctx,
    opts: crate::jvm::heap::RetainedOptions,
) -> Result<crate::jvm::heap::GraphRead<spectra_jvm::heap::DominatorResult>, String> {
    crate::jvm::heap::retained(ctx, &opts)
}

/// What `spectra jvm heap-hprof --leak-suspects` reports: a dump's leak suspects with their
/// accumulation points and paths to GC roots, and the findings it would file.
pub fn jvm_heap_leaks(
    ctx: &Ctx,
    opts: crate::jvm::heap::LeaksOptions,
) -> Result<crate::jvm::heap::GraphRead<crate::jvm::heap::LeakJson>, String> {
    crate::jvm::heap::leaks(ctx, &opts)
}

/// What `spectra jvm heap-hprof --paths` reports: the shortest paths from GC roots to an object
/// or a class's instances.
pub fn jvm_heap_paths(
    ctx: &Ctx,
    opts: crate::jvm::heap::PathsOptions,
) -> Result<crate::jvm::heap::GraphRead<crate::jvm::heap::PathsReport>, crate::jvm::heap::PathsError> {
    crate::jvm::heap::paths(ctx, &opts)
}

/// What `spectra jvm nmt [detail|diff]` reports: one `jcmd VM.native_memory` read of `opts.pid`
/// (Go's `jvm.ReadNMT`). `Err` is the text Go prints.
pub fn jvm_nmt(ctx: &Ctx, opts: crate::jvm::nmt::Options) -> Result<spectra_jvm::jvm::reads::NmtRead, String> {
    crate::jvm::nmt::read(ctx, opts)
}

/// `spectra jvm nmt baseline`: records an NMT baseline in the JVM (it changes the JVM's state).
pub fn jvm_nmt_baseline(ctx: &Ctx, pid: i64) -> Result<(), String> {
    crate::jvm::nmt::baseline(ctx, pid)
}

/// What `spectra jvm nmt compare` reports: two saved NMT captures diffed, with call-site growth
/// when both are detail captures.
pub fn jvm_nmt_compare(ctx: &Ctx, opts: crate::jvm::nmt::CompareOptions) -> Result<crate::jvm::nmt::CompareReport, String> {
    crate::jvm::nmt::compare(ctx, &opts)
}

/// What `spectra crash list` reports: the `.ips` reports under `opts.dir`, newest first, at most
/// `opts.limit`, with how many were parsed and skipped (Go's `crashquery.List`). `Err` is the
/// text Go prints.
pub fn crash_list(ctx: &Ctx, opts: crate::crash::SweepOptions) -> Result<spectra_macos::crashquery::ListResult, String> {
    crate::crash::collect_list(ctx, &opts)
}

/// What `spectra crash signatures` reports: the reports under `opts.dir` grouped by process,
/// exception and top faulting frame, ranked by count (Go's `crashquery.Signatures`).
pub fn crash_signatures(ctx: &Ctx, opts: crate::crash::SweepOptions) -> Result<spectra_macos::crashquery::SignaturesResult, String> {
    crate::crash::collect_signatures(ctx, &opts)
}

/// What `spectra crash oom` reports: the memory and jetsam kills under `opts.dir`, newest first
/// (Go's `crashquery.OOM`).
pub fn crash_oom(ctx: &Ctx, opts: crate::crash::SweepOptions) -> Result<spectra_macos::crashquery::OomResult, String> {
    crate::crash::collect_oom(ctx, &opts)
}

/// What `spectra crash inspect --json` reports: one `.ips` report decoded, its frames resolved to
/// source lines when asked, and each image checked against the binary on disk (Go's
/// `crashquery.Inspect`). `Err` is the text Go prints.
pub fn crash_inspect(ctx: &Ctx, opts: crate::crash::InspectOptions) -> Result<spectra_macos::crashreport::Report, String> {
    crate::crash::collect_inspect(ctx, &opts)
}

/// What `spectra crash resource` reports: one `.ips` report decoded, its resource-limit kill in
/// `resource` (Go's `crashquery.Load`).
pub fn crash_resource(ctx: &Ctx, path: &str) -> Result<spectra_macos::crashreport::Report, String> {
    crate::crash::load(ctx, path)
}

/// What `spectra crash readiness` reports: whether this Mac, and with `app` that bundle, can
/// produce a debuggable crash (Go's `crashready.Evaluate`). macOS only.
pub fn crash_readiness(ctx: &Ctx, app: &str) -> Result<spectra_macos::crashready::Report, crate::crash::ReadinessError> {
    crate::crash::collect_readiness(ctx, app)
}

/// What `spectra core inspect` reports: a core file's format, executable and the offline analyzers
/// that support it (Go's `corefile.Inspector.Inspect`). `Err` is the text Go prints.
pub fn core_inspect(ctx: &Ctx, opts: crate::core::Options) -> Result<spectra_macos::corefile::Report, String> {
    crate::core::collect(ctx, &opts)
}

/// What `spectra symbolicate` reports: `req.addresses` resolved against `req.binary` with atos
/// (Go's `symbolicate.Symbolicate`). `Err` is the text Go prints.
pub fn symbolicate(ctx: &Ctx, req: spectra_macos::symbolicate::Request) -> Result<spectra_macos::symbolicate::Result, String> {
    crate::symbolicate::collect(ctx, &req)
}

// ---- w6.1b: the rest of `spectra jvm` ------------------------------------------------------------

/// What `spectra jvm gc-stats` reports: one `jstat -gc` sample of `pid` (Go's `jvm.ReadGCStats`).
/// `Err` is the text Go prints.
pub fn jvm_gc_stats(ctx: &Ctx, pid: i64) -> Result<spectra_jvm::jvm::GcStats, String> {
    crate::jvm::diag::gc_stats(ctx, pid)
}

/// What `spectra jvm vm-memory` reports: the heap, metaspace, NMT, class-loader and code-cache
/// diagnostic commands of `pid`, each section with its output or error (Go's
/// `jvm.CollectVMMemoryDiagnostics`).
pub fn jvm_vm_memory(ctx: &Ctx, pid: i64) -> spectra_jvm::jvm::vm_memory::VmMemoryDiagnostics {
    crate::jvm::diag::vm_memory(ctx, pid)
}

/// What `spectra jvm jmx status|start-local` reports: `jcmd ManagementAgent.status` (or
/// `start_local`, which starts the local agent) of `opts.pid`. `Err` is the text Go prints.
pub fn jvm_jmx(ctx: &Ctx, opts: crate::jvm::diag::JmxOptions) -> Result<Vec<u8>, String> {
    crate::jvm::diag::jmx(ctx, &opts)
}

/// What `spectra jvm explain` reports: `opts.pid`'s GC counters, VM arguments, memory sections,
/// soft references and (over `opts.samples`, slept on `ctx.sleeper`) its trend, interpreted (Go's
/// `jvm.ReadExplanation`). `Err` is the text Go prints.
pub fn jvm_explain(ctx: &Ctx, opts: crate::jvm::diag::ExplainOptions) -> Result<spectra_jvm::jvm::explain::Explanation, String> {
    crate::jvm::diag::explain(ctx, &opts)
}

/// What `spectra jvm jfr summary` reports: `jfr summary` of a recording, parsed (Go's
/// `jvm.SummarizeJFR`). `Err` is the text Go prints.
pub fn jvm_jfr_summary(ctx: &Ctx, path: &str) -> Result<spectra_jvm::jvm::jfr::Summary, String> {
    crate::jvm::jfr::summary(ctx, path)
}

/// What `spectra jvm jfr view` reports: one `jfr view <view>` of a recording, its tables parsed.
pub fn jvm_jfr_view(ctx: &Ctx, path: &str, view: &str) -> Result<spectra_jvm::recording::View, String> {
    crate::jvm::jfr::view(ctx, path, view)
}

/// What `spectra jvm jfr analyze` reports: a recording's summary, event views (`views`, or the
/// incident set) and the findings drawn from them (Go's `jvm.AnalyzeJFR`).
pub fn jvm_jfr_analyze(ctx: &Ctx, path: &str, views: &[String]) -> Result<spectra_jvm::jvm::jfr::JfrAnalysis, String> {
    crate::jvm::jfr::analyze(ctx, path, views)
}

/// `spectra jvm jfr start|dump|stop`: a JFR recording started, dumped or stopped in `opts.pid`
/// (it changes the JVM's state); a dump or a stop with a destination is filed in the artifact
/// manifest through `ctx.artifacts`. Returns the destination written, if any.
pub fn jvm_jfr_control(ctx: &Ctx, opts: crate::jvm::jfr::ControlOptions) -> Result<crate::jvm::jfr::Control, String> {
    crate::jvm::jfr::control(ctx, &opts)
}

/// `spectra jvm heap-dump`: `jcmd GC.heap_dump` of `opts.pid` to `opts.out` (default
/// `~/.spectra/<pid>-<ts>.hprof`), filed in the artifact manifest through `ctx.artifacts`. Returns
/// the destination.
pub fn jvm_heap_dump(ctx: &Ctx, opts: crate::jvm::artifacts::HeapDumpOptions) -> Result<crate::jvm::artifacts::Written, String> {
    crate::jvm::artifacts::heap_dump(ctx, &opts)
}

/// `spectra jvm flamegraph`: an async-profiler capture of `opts.pid` (it loads a native agent into
/// the JVM) to `opts.out` (default `~/.spectra/<pid>-<ts>-<event>.html`), filed in the artifact
/// manifest. Returns the destination.
pub fn jvm_flamegraph(ctx: &Ctx, opts: crate::jvm::artifacts::FlamegraphOptions) -> Result<crate::jvm::artifacts::Written, String> {
    crate::jvm::artifacts::flamegraph(ctx, &opts)
}

/// `spectra jvm attach`: `spectra-agent.jar` loaded into `opts.pid` (`opts.jar`, or found as Go's
/// `FindAgentJar` does) and the status it published (Go's `jvm.AttachAgentWithOptions`).
pub fn jvm_attach(
    ctx: &Ctx,
    opts: spectra_jvm::jvm::agent::AttachOptions,
    pid: i64,
) -> Result<spectra_jvm::jvm::agent::AgentStatus, String> {
    crate::jvm::agent::attach(ctx, &opts, pid)
}

/// What `spectra jvm mbeans` reports: the attached agent's MBeans, over `ctx.jvm_agent`.
pub fn jvm_mbeans(ctx: &Ctx, pid: i64) -> Result<spectra_jvm::jvm::agent::client::MBeansResult, String> {
    crate::jvm::agent::client(ctx).mbeans(pid).map_err(|e| format!("mbeans failed for PID {pid}: {e}"))
}

/// What `spectra jvm mbean-read` reports: one MBean attribute read by the attached agent.
pub fn jvm_mbean_read(
    ctx: &Ctx,
    pid: i64,
    mbean: &str,
    attribute: &str,
) -> Result<spectra_jvm::jvm::agent::client::MBeanAttributeValue, String> {
    crate::jvm::agent::client(ctx).read_mbean_attribute(pid, mbean, attribute).map_err(|e| format!("mbean-read failed for PID {pid}: {e}"))
}

/// `spectra jvm mbean-invoke`: one zero-argument MBean operation invoked by the attached agent (it
/// can change the JVM's state).
pub fn jvm_mbean_invoke(
    ctx: &Ctx,
    pid: i64,
    mbean: &str,
    operation: &str,
) -> Result<spectra_jvm::jvm::agent::client::MBeanInvocation, String> {
    crate::jvm::agent::client(ctx)
        .invoke_mbean_operation(pid, mbean, operation)
        .map_err(|e| format!("mbean-invoke failed for PID {pid}: {e}"))
}

/// What `spectra jvm probe` reports: the attached agent's runtime, thread, counter and workflow
/// probes.
pub fn jvm_probe(ctx: &Ctx, pid: i64) -> Result<spectra_jvm::jvm::agent::client::AgentProbes, String> {
    crate::jvm::agent::client(ctx).probes(pid).map_err(|e| format!("probe failed for PID {pid}: {e}"))
}

// ---- w6.5: vmmap, vmregions, Mach ports and malloc history ------------------------------------

/// What `spectra vmmap` reports: `opts.pid`'s memory composition by region type from
/// `vmmap --summary` (Go's `vmmap.Parse`). macOS only; `Err` is the line Go prints.
pub fn vmmap(ctx: &Ctx, opts: crate::vmmap::Options) -> Result<spectra_macos::vmmap::Summary, String> {
    crate::vmmap::collect(ctx, &opts)
}

/// What `spectra vmregions` reports: `opts.pid`'s full vmmap region list aggregated by sharing,
/// protection and backing, with RWX regions (Go's `vmregions.Parse`). macOS only; `Err` is the
/// line Go prints.
pub fn vmregions(ctx: &Ctx, opts: crate::vmregions::Options) -> Result<spectra_macos::vmregions::Composition, String> {
    crate::vmregions::collect(ctx, &opts)
}

/// What `spectra lsmp` reports: `opts.pid`'s Mach port rights by type from `lsmp -p` (Go's
/// `lsmp.Parse`). macOS only; `Err` is the line Go prints.
pub fn lsmp(ctx: &Ctx, opts: crate::lsmp::Options) -> Result<spectra_macos::lsmp::Summary, String> {
    crate::lsmp::collect(ctx, &opts)
}

/// What `spectra malloc-history` reports: `opts.pid`'s heaviest allocation sites, or the
/// ALLOC/FREE backtraces of `opts.address` (Go's `mallochistory`). The target must run with
/// MallocStackLogging. macOS only; `Err` is the line Go prints.
pub fn malloc_history(ctx: &Ctx, opts: crate::malloc_history::Options) -> Result<crate::malloc_history::Report, String> {
    crate::malloc_history::collect(ctx, &opts)
}

// ---- w6.4: native sampling, flamegraphs, hang classification and spindump ----------------------

/// What `spectra sample --no-cache` reports: one `sample(1)` capture of `opts.pid` (the tool
/// through `ctx.runner`, its report file through `ctx.native`), the `--json` value, and the
/// capture filed in the artifact manifest through `ctx.artifacts`. `Err` is the text Go prints.
pub fn sample(ctx: &Ctx, opts: crate::native::SampleOptions) -> Result<crate::native::Sample, String> {
    crate::native::sample(ctx, opts)
}

/// `spectra flamegraph`: a capture of `opts.pid` (or the report `opts.input`) folded, its SVG
/// written through `ctx.native`, and the `--json` value. `Err` is the text Go prints.
pub fn flamegraph(
    ctx: &Ctx,
    opts: spectra_macos::nativeprofile::FlamegraphOptions,
) -> Result<spectra_macos::nativeprofile::FlamegraphReport, String> {
    crate::native::flamegraph(ctx, &opts)
}

/// What `spectra hang` reports: the main thread of a capture of `opts.pid` (or the report
/// `opts.input`) classified (Go's `hangcapture.Analyze`). `Err` is the text Go prints.
pub fn hang(ctx: &Ctx, opts: crate::native::HangOptions) -> Result<spectra_macos::hangcapture::Analysis, String> {
    crate::native::hang(ctx, &opts)
}

/// What `spectra spindump` reports: a `spindump` capture of `opts.pid` (or the report
/// `opts.input`), raw and summarized (Go's `nativeprofile.Spindump`). `Err` is the text Go prints.
pub fn spindump(ctx: &Ctx, opts: spectra_macos::nativeprofile::SpindumpOptions) -> Result<crate::native::Spindump, String> {
    crate::native::spindump(ctx, &opts)
}

// ---- w8.1: the per-user daemon ------------------------------------------------------------------

/// What `spectra daemon status` reports: the running daemon's `daemon.status`, checked against
/// this build's version (Go's `daemonStatus`). `Err` is the text Go prints (not running,
/// starting, a version mismatch...).
pub fn daemon_status(ctx: &Ctx) -> Result<spectra_daemon::protocol::StatusResult, String> {
    let paths = crate::daemon::daemon_paths(ctx, ctx.os.resolve())?;
    crate::daemon::query_status(ctx, &paths)
}

/// What `spectra alerts`, `spectra alerts ack` and `spectra alerts health` answer: the running
/// daemon's alerts, the one acknowledged, or its host health (Go's `runAlertMode`). It never
/// starts a daemon; `Err` is the text Go prints (not running, access disabled, the daemon's own
/// error). `warn` receives the version-mismatch warning, which Go prints and goes on.
pub fn alerts(ctx: &Ctx, opts: crate::alerts::Options, warn: &mut dyn FnMut(&str)) -> Result<crate::alerts::Report, crate::alerts::Error> {
    crate::alerts::collect(ctx, &opts, warn)
}

/// What `spectra alerts watch` streams: alert events, and with `opts.samples` host samples, until
/// Ctrl-C or the connection fails.
pub fn alerts_watch(
    ctx: &Ctx,
    opts: crate::alerts::Options,
    warn: &mut dyn FnMut(&str),
    on_event: &mut dyn FnMut(spectra_daemon::hostwatch::Event),
    on_sample: &mut dyn FnMut(spectra_daemon::hostwatch::Sample),
) -> Result<(), crate::alerts::Error> {
    crate::alerts::watch(ctx, &opts, warn, on_event, on_sample)
}

/// What `spectra daemon install` writes and `print-plist` prints: the launchd agent (macOS) or
/// systemd user unit (Linux) that runs `spectra daemon run` (with `--assess-gatekeeper` when
/// asked), and where it goes (Go's `daemonServiceContent`).
pub fn daemon_service(ctx: &Ctx, assess_gatekeeper: bool) -> Result<(String, String), String> {
    let mut run_args = vec!["daemon".to_string(), "run".to_string()];
    if assess_gatekeeper {
        run_args.push("--assess-gatekeeper".into());
    }
    crate::daemon::service_content(ctx, ctx.os.resolve(), &run_args)
}

/// What `spectra cache stats` and `spectra cache clear` do: every kind's entries, bytes and
/// newest write under `os.UserCacheDir()/spectra/v1` (opened through `ctx.local`), or removing
/// one kind's entries or all of them (Go's `cache.Registry`). `Err` is the text Go prints.
pub fn cache(ctx: &Ctx, opts: crate::cache::Options) -> Result<crate::cache::Report, crate::cache::Error> {
    crate::cache::collect(ctx, &opts)
}

/// What `spectra snapshot` does: capture a structured snapshot of the host (and with
/// `opts.collect` its apps) and store it in `~/.spectra/spectra.db` (through `ctx.local`), or read
/// stored ones back: the list, one snapshot, a prune, the baselines, a baseline drop, or the two
/// operands of a diff (Go's `runSnapshot*`). `Err` is the text Go prints.
pub fn snapshot(ctx: &Ctx, opts: crate::snapshot::Options) -> Result<crate::snapshot::Report, crate::snapshot::Error> {
    crate::snapshot::collect(ctx, &opts)
}

// ---- w7.3: history views over stored snapshots and metrics --------------------------------------

/// What `spectra diff` (and `spectra snapshot diff`) reports: the structural diff of the two
/// snapshots `opts` names, each a stored one or a live capture (Go's `snapshotquery.Diff`). `Err`
/// is the text Go prints.
pub fn diff(ctx: &Ctx, opts: spectra_store::snapshotquery::DiffOptions) -> Result<spectra_store::diff::Result, crate::snapshot::Error> {
    crate::diff::collect(ctx, &opts)
}

/// What `spectra baseline` does: the stored baseline snapshots, or deleting one by id (Go's
/// `runSnapshotBaseline`). `Err` is the text Go prints.
pub fn baseline(ctx: &Ctx, opts: crate::baseline::Options) -> Result<crate::baseline::Report, crate::snapshot::Error> {
    crate::baseline::collect(ctx, &opts)
}

/// What `spectra bisect` reports: the snapshot where `opts.rule_id` first fired on one stored host,
/// and what changed alongside it (Go's `fleet.BisectSymptom`). `Err` carries Go's exit code.
pub fn bisect(ctx: &Ctx, opts: crate::bisect::Options) -> Result<crate::bisect::Report, crate::bisect::Error> {
    let load = |host: &str| crate::bisect::load_series(ctx, host);
    crate::bisect::collect_with(ctx, &opts, &load)
}

/// What `spectra timeline` reports: process starts, unified-log errors and installs from the last
/// `opts.since`, merged chronologically (Go's `timeline.Report`); a failing source is in
/// `errors`, not fatal.
pub fn timeline(ctx: &Ctx, opts: crate::timeline::Options) -> crate::timeline::Report {
    crate::timeline::collect(ctx, &opts)
}

/// What `spectra anomalies` reports: processes whose latest stored RSS is `opts.z` standard
/// deviations from their rolling baseline (Go's `anomaly.Detect`), with the names of the
/// processes running now. `Err` carries Go's exit code.
pub fn anomalies(ctx: &Ctx, opts: crate::anomalies::Options) -> Result<crate::anomalies::Report, crate::anomalies::Error> {
    crate::anomalies::collect(ctx, &opts)
}

/// What `spectra fleet` reports over each stored host's latest snapshot in `~/.spectra/spectra.db`
/// (through `ctx.local`): which hosts trip a rule, the findings the fleet shares, or JDK or app
/// version drift (Go's `runFleet*` and `internal/fleet`). `Err` is the text Go prints.
pub fn fleet(ctx: &Ctx, opts: crate::fleet::Options) -> Result<crate::fleet::Report, crate::fleet::Error> {
    crate::fleet::collect(ctx, &opts)
}

/// What `spectra reconcile` prints: an advisory plan to make one stored host's toolchain match
/// another's (Go's `runReconcileWithIO` and `fleet.Reconcile`). `Err` is the line Go prints.
pub fn reconcile(ctx: &Ctx, opts: crate::reconcile::Options) -> Result<crate::reconcile::Report, String> {
    crate::reconcile::collect(ctx, &opts)
}

/// `spectra rules`: the catalog's findings for a live or stored snapshot.
pub fn rules(ctx: &Ctx, opts: crate::rules::Options) -> Result<crate::rules::Report, String> {
    crate::rules::collect(ctx, &opts)
}

/// `spectra rules list` (and `explain`): the catalog summary and its override warnings.
pub fn rules_list(
    ctx: &Ctx,
    opts: &crate::rules::CatalogOptions,
) -> Result<(Vec<spectra_rules::rules::CatalogSummary>, Vec<String>), String> {
    crate::rules::list(ctx, opts)
}

/// `spectra rules validate`: the rule files load next to the built-ins.
pub fn rules_validate(ctx: &Ctx, paths: &[String]) -> Result<(), String> {
    crate::rules::validate(ctx, paths)
}

/// `spectra issues list`: this machine's issues; `status` "" for all.
pub fn issues_list(ctx: &Ctx, status: &str) -> Result<Vec<spectra_store::store::IssueRow>, crate::issues::Error> {
    crate::issues::list(ctx, status)
}

/// `spectra issues update|acknowledge|dismiss`.
pub fn issues_update(ctx: &Ctx, id: &str, status: spectra_store::store::IssueStatus) -> Result<(), crate::issues::Error> {
    crate::issues::update(ctx, id, status)
}

/// `spectra issues record-fix`: the fix record's id.
pub fn issues_record_fix(ctx: &Ctx, fix: &spectra_store::store::AppliedFixInput) -> Result<String, crate::issues::Error> {
    crate::issues::record_fix(ctx, fix)
}

/// `spectra issues fix-history`.
pub fn issues_fix_history(ctx: &Ctx, issue_id: &str) -> Result<Vec<spectra_store::store::AppliedFixRow>, crate::issues::Error> {
    crate::issues::fix_history(ctx, issue_id)
}

/// `spectra issues check`: evaluate the catalog and file the findings. The error carries the
/// override warnings printed before it.
pub fn issues_check(
    ctx: &Ctx,
    req: &crate::issues::CheckRequest,
) -> Result<crate::issues::CheckReport, (crate::issues::Error, Vec<String>)> {
    crate::issues::check(ctx, req)
}

/// `spectra crash state`: the stored snapshot nearest a crash report's timestamp.
pub fn crash_state(ctx: &Ctx, opts: &crate::crash::state::Options) -> Result<crate::crash::state::State, String> {
    crate::crash::state::collect(ctx, opts)
}

/// `spectra playbook list`: the built-in playbooks by ID that apply on an `os` host.
pub fn playbook_list(os: Kind) -> Vec<spectra_rules::playbook::Playbook> {
    crate::playbook::list(os)
}

/// `spectra playbook <id>`.
pub fn playbook(id: &str) -> Option<spectra_rules::playbook::Playbook> {
    crate::playbook::get(id)
}

/// `spectra playbook fseventsd-leak`: the analysis over a live snapshot and backupd's errors.
pub fn playbook_fseventsd_leak(ctx: &Ctx) -> crate::playbook::FseventsdRun {
    crate::playbook::fseventsd_leak(ctx)
}

/// `spectra whatswrong`: the ranked causes, families, daemon alerts and trend.
pub fn whatswrong(ctx: &Ctx, opts: crate::whatswrong::Options) -> spectra_rules::whatswrong::Report {
    crate::whatswrong::collect(ctx, opts)
}
