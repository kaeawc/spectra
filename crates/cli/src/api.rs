//! The command layer's seams and per-invocation state. Commands take a [`Cli`] instead of
//! touching the process: the OS, environment, clock, subprocesses, filesystem and output all
//! come from here, so tests (and the desktop, which calls the command layer directly) supply
//! their own.
//!
//! Each command's in-process entry points (what the desktop, MCP and daemon call) live in its own
//! module (`spectra_cli::memory::collect`, `spectra_cli::network::captive::collect`, ...), not
//! here, so adding a command does not touch this file.

use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use jiff::tz::TimeZone;
use spectra_base::clock::{Clock, Sleeper, SystemClock, SystemSleeper};
use spectra_base::env::{Env, SystemEnv};
use spectra_base::fs::{Fs, OsFs};
use spectra_base::hostos::Kind;
use spectra_base::logger::{self, Format, Level, Logger};
use spectra_base::proc::{OsRunner, Runner};
use spectra_host::captiveportal::{Fetcher, HttpFetcher};
use spectra_host::helperclient::{HelperSource, HostHelper};
use spectra_host::hostload::{HostLoad, LoadSource};
use spectra_host::memstate::{HostMemory, MemorySource};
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

/// The seams a command runs against. Fields are sorted, one per line. Build one from
/// [`Ctx::system`] and override only what a test replays (`Ctx { mounts: ..,
/// ..Ctx::system("dev") }`), so a new seam is its field here plus its live default there.
#[derive(Clone)]
pub struct Ctx {
    /// Who runs the command and who owns its files (euid, home and login names, file owners),
    /// for `spectra startup`; recorded cases replay a [`spectra_macos::startup::FixedAccounts`].
    pub accounts: Arc<dyn spectra_macos::startup::Accounts>,
    /// The running daemon's host-watch methods, for `spectra alerts`; recorded cases replay a
    /// scripted client.
    pub alerts: Arc<dyn crate::alerts::Source>,
    /// The architecture to report, as Go's `runtime.GOARCH` names it; empty means the host's.
    pub arch: String,
    /// Where the sensitive-artifact manifest (`~/.spectra/artifacts.json`) and a default artifact
    /// path's directory are written (`spectra jvm heap-dump`, `jfr dump|stop`, `flamegraph`, `sample`);
    /// recorded cases log the writes in a [`spectra_host::artifact::MemWriter`].
    pub artifacts: Arc<dyn spectra_host::artifact::ManifestWriter>,
    /// Ends the work of a daemon call whose deadline passed or whose client went away (Go's
    /// `ctx.Err()`); `None` for a command that runs to the end.
    pub cancel: Option<spectra_base::proc::CancelToken>,
    /// The captive-portal probe's HTTP GET, for `spectra network captive`; recorded cases replay
    /// a [`spectra_host::captiveportal::FixedFetcher`].
    pub captive: Arc<dyn Fetcher>,
    pub clock: Arc<dyn Clock>,
    /// This process's `RLIMIT_CORE`, for `spectra crash readiness`; recorded cases replay a
    /// [`spectra_macos::crashready::FixedCoreLimit`].
    pub core_limit: Arc<dyn spectra_macos::crashready::CoreLimit>,
    /// `spectra daemon`'s host: the executable, service files, pid file and log, signals, the
    /// lock probe and the running daemon; recorded cases replay a [`crate::daemon::FixedDaemon`].
    pub daemon: Arc<dyn crate::daemon::Source>,
    /// What `spectra daemon run` serves beyond the built-in `daemon.*` methods (the services of
    /// the Go daemon register here as they are ported).
    pub daemon_services: Arc<dyn spectra_daemon::server::Services>,
    /// The read-only database sessions `spectra db` opens and where `storage db-check` opens
    /// SQLite files; recorded cases replay canned catalogs and fixture databases.
    pub db: Arc<dyn spectra_store::dbinspect::Connector>,
    pub env: Arc<dyn Env>,
    /// The focused app and the daemon's last-focused stamps for `spectra process` (macOS);
    /// recorded cases replay a [`spectra_host::focus::FixedFocus`] with no focus.
    pub focus: Arc<dyn spectra_host::focus::FocusSource>,
    pub fs: Arc<dyn Fs>,
    /// The privileged helper, for `spectra power --deep`, `network firewall`, `network capture
    /// start|stop` and `startup --scope system`; recorded cases replay a
    /// [`spectra_host::helperclient::FixedHelper`] or a
    /// [`spectra_host::helperclient::RecordedHelper`].
    pub helper: Arc<dyn HelperSource>,
    /// `spectra install-helper`'s host: the executable, stat, codesign checks, sudo commands,
    /// temp files and the helper client; recorded cases replay a
    /// [`crate::install_helper::FixedInstallHelper`].
    pub helper_install: Arc<dyn crate::install_helper::Source>,
    /// Ids for the rows the commands write to the local database (issues, fix records).
    pub ids: Arc<dyn spectra_base::idgen::IdGen>,
    /// Ctrl-C, for the watch modes.
    pub interrupt: Arc<dyn Interrupt>,
    /// This binary's path (for `spectra-agent.jar` beside it) and the wire to an attached JVM
    /// agent (`spectra jvm mbeans`, `mbean-read`, `mbean-invoke`, `probe`); recorded cases replay
    /// a [`spectra_jvm::jvm::agent::FixedAgent`].
    pub jvm_agent: Arc<dyn spectra_jvm::jvm::agent::AgentSource>,
    /// Linux socket tables (netlink `sock_diag`) and filesystem sizes (`statvfs`); recorded cases
    /// replay [`spectra_sys::kernel::NoKernel`], so collectors take their `ss` and `df` path.
    pub kernel: Arc<dyn spectra_sys::kernel::Kernel>,
    /// The fresh capture behind the `live` operand of `spectra snapshot diff` (Go's
    /// `collectLiveSnapshot`); recorded cases replay a [`crate::snapshot::FixedLive`].
    pub live_snapshot: Arc<dyn crate::snapshot::LiveSnapshot>,
    /// The CPU count, working directory and root sizes `spectra load` reads; recorded cases
    /// replay a [`spectra_host::hostload::FixedLoad`].
    pub load: Arc<dyn LoadSource>,
    /// Where the local database (`~/.spectra/spectra.db`) and blob cache (`~/.cache/spectra/v1`)
    /// are on disk, for `spectra snapshot` and `spectra cache`; recorded cases replay a
    /// [`spectra_store::RootedDisk`] over a scratch directory.
    pub local: Arc<dyn spectra_store::LocalDisk>,
    /// macOS memory readings (Mach VM statistics and sysctls); recorded cases replay a
    /// [`spectra_host::memstate::FixedMemory`].
    pub memory: Arc<dyn MemorySource>,
    /// The macOS mount table (`getfsstat`) for `spectra storage`; recorded cases replay a
    /// [`spectra_host::storagestate::FixedMounts`].
    pub mounts: Arc<dyn MountSource>,
    /// `sample(1)`'s report file and the files `spectra flamegraph` and `spindump --out` write;
    /// recorded cases replay a [`spectra_macos::nativeprofile::FixtureFiles`].
    pub native: Arc<dyn spectra_macos::nativeprofile::Files>,
    /// `spectra network diagnose`'s TCP dials, TLS handshakes and chain verification; recorded
    /// cases replay a [`spectra_host::netdiag::FixedProbes`].
    pub netdiag: Arc<dyn spectra_host::netdiag::Probes>,
    /// The daemon's recorded spawn origins for `spectra orphans`; recorded cases replay a
    /// [`spectra_host::orphans::origin::FixedOrigins`].
    pub origins: Arc<dyn OriginsSource>,
    /// The OS to behave as; [`Kind::Unknown`] means the host.
    pub os: Kind,
    /// The live snapshot and backupd log `spectra playbook fseventsd-leak` analyzes.
    pub playbook: Arc<dyn crate::playbook::Source>,
    /// macOS process facts (libproc details, `hw.memsize`, `kern.procargs2`) and the page size;
    /// recorded cases replay a [`spectra_host::process::FixedProcesses`].
    pub processes: Arc<dyn ProcessSource>,
    /// The running daemon's load and idle reports, which `spectra load` and `spectra idle` ask
    /// before measuring; recorded cases replay a [`crate::reports::FixedReports`] or none.
    pub reports: Arc<dyn crate::reports::Source>,
    pub runner: Arc<dyn Runner>,
    /// Per-pid energy counters (`proc_pid_rusage`) for `spectra power --top` and `spectra impact`;
    /// recorded cases replay a [`spectra_host::sysinfo::rusage::FixedRusage`].
    pub rusage: Arc<dyn RusageSource>,
    /// Where `spectra schedule` writes the launch agent's plist and folders, and this binary's
    /// path; recorded cases replay a [`spectra_macos::schedule::FixedSchedule`].
    pub schedule: Arc<dyn spectra_macos::schedule::Source>,
    pub sleeper: Arc<dyn Sleeper>,
    /// The hostname, boot time and load averages `spectra snapshot` reads through syscalls;
    /// recorded cases replay a [`spectra_store::snapshot::host::FixedHost`].
    pub snapshot_host: Arc<dyn spectra_store::snapshot::host::HostSource>,
    /// The Apple Silicon SoC energy sampler (IOReport) for `spectra power --joules`; recorded
    /// cases replay a [`spectra_host::sysinfo::ioreport::FixedSoc`].
    pub soc: Arc<dyn SocSource>,
    /// Standard input.
    pub stdin: Arc<dyn Stdin>,
    /// Who is running (Go's `os.Getuid`); recorded cases replay a
    /// [`spectra_host::syslimits::FixedSystem`].
    pub system: Arc<dyn SystemSource>,
    /// The zone process start times are shown in (Go's `time.Local`).
    pub tz: TimeZone,
    /// `spectra uninstall`'s filesystem (lstat with owners, and the renames and the one `mkdir`
    /// apply makes), the user's groups and the process table; recorded cases replay a
    /// [`spectra_macos::uninstall::FixedUninstall`] over a fixture tree.
    pub uninstall: Arc<dyn spectra_macos::uninstall::Source>,
    /// What `spectra version` prints (Go's ldflags-stamped `main.version`).
    pub version: String,
    /// The signals, XPC attribution and daemon connection `spectra whatswrong` reads.
    pub whatswrong: Arc<dyn crate::whatswrong::Source>,
}

impl Ctx {
    /// The real host: process environment, wall clock, real subprocesses and filesystem, the
    /// local time zone; `--verbose` records go to the command's stderr as text (Go's `enableVerbose`).
    pub fn system(version: impl Into<String>) -> Ctx {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let interrupt: Arc<dyn Interrupt> = Arc::new(HostInterrupt);
        let runner: Arc<dyn Runner> = Arc::new(OsRunner);
        Ctx {
            accounts: Arc::new(spectra_macos::startup::HostAccounts),
            alerts: Arc::new(crate::alerts::HostAlerts),
            arch: String::new(),
            artifacts: Arc::new(spectra_host::artifact::OsWriter),
            cancel: None,
            captive: Arc::new(HttpFetcher { env: Arc::new(SystemEnv) }),
            clock,
            core_limit: Arc::new(spectra_macos::crashready::HostCoreLimit),
            daemon: Arc::new(crate::daemon::HostDaemon),
            daemon_services: Arc::new(spectra_daemon::services::HostServices),
            db: Arc::new(spectra_store::dbinspect::HostConnector { env: Arc::new(SystemEnv) }),
            env: Arc::new(SystemEnv),
            focus: Arc::new(crate::daemon::DaemonFocus {
                env: Arc::new(SystemEnv),
                os: Kind::current(),
                runner: Arc::clone(&runner),
                local: true,
            }),
            fs: Arc::new(OsFs),
            helper: Arc::new(HostHelper::default()),
            helper_install: Arc::new(crate::install_helper::HostInstallHelper),
            ids: Arc::new(spectra_base::idgen::default_generator()),
            interrupt: Arc::clone(&interrupt),
            jvm_agent: Arc::new(spectra_jvm::jvm::agent::HostAgent),
            kernel: Arc::new(spectra_sys::kernel::HostKernel),
            live_snapshot: Arc::new(crate::snapshot::HostLive::default()),
            load: Arc::new(HostLoad),
            local: Arc::new(spectra_store::HostDisk),
            memory: Arc::new(HostMemory),
            mounts: Arc::new(HostMounts),
            native: Arc::new(spectra_macos::nativeprofile::HostFiles { env: Arc::new(SystemEnv) }),
            netdiag: Arc::new(spectra_host::netdiag::HostProbes),
            origins: Arc::new(crate::daemon::DaemonOrigins { env: Arc::new(SystemEnv), os: Kind::current() }),
            os: Kind::Unknown,
            playbook: Arc::new(crate::playbook::HostSource),
            processes: Arc::new(HostProcesses),
            reports: Arc::new(crate::reports::HostReports),
            runner,
            rusage: Arc::new(HostRusage),
            schedule: Arc::new(spectra_macos::schedule::HostSchedule),
            sleeper: Arc::new(InterruptibleSleeper { inner: Arc::new(SystemSleeper), interrupt }),
            snapshot_host: Arc::new(spectra_store::snapshot::host::LiveHost),
            soc: Arc::new(HostSoc),
            stdin: Arc::new(HostStdin),
            system: Arc::new(HostSystem),
            tz: spectra_host::localtz::local(&SystemEnv, &OsFs),
            uninstall: Arc::new(spectra_macos::uninstall::HostUninstall),
            version: version.into(),
            whatswrong: Arc::new(crate::whatswrong::HostSource),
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

/// Go's `runtime.GOARCH` for the host (Rust names the same two architectures `aarch64` and
/// `x86_64`).
pub fn host_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        other => other,
    }
}
