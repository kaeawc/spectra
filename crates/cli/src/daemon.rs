//! `spectra daemon` (`cmd/spectra/daemon.go`): run, start, stop and query the per-user daemon,
//! install it as a launchd agent (macOS) or a systemd user unit (Linux), and read its log.
//!
//! Everything outside the process goes through [`Source`] (`ctx.daemon`) and `ctx.runner`
//! (`launchctl`, `systemctl`); `daemon run` serves the built-in methods plus whatever
//! `ctx.daemon_services` registers.

use std::sync::Arc;
use std::time::Duration;

use spectra_base::gojson::{self, GoDuration};
use spectra_base::hostos::Kind;
use spectra_base::proc::{Cmd, RunError};
use spectra_daemon::client::{self, CallError, Client};
use spectra_daemon::lifecycle::SpawnOptions;
use spectra_daemon::protocol::{self, ProfileParams, ProfileResult};
use spectra_daemon::server::{self, ServiceEnv};
use spectra_daemon::{Paths, paths};
use spectra_host::pressure::gopath;

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::{FlagSet, goconv};

pub mod collectors;
pub mod crash;
pub mod gatekeeper;
pub mod jvm;
pub mod procinfo;
pub mod profile;
mod source;

pub use source::{
    FixedDaemon, HostDaemon, LoggingRunner, ProbeAnswer, ProcessIdentity, ReadError, Signal, SignalError, Source, linux_identity,
};

/// The launchd label (Go's `daemonAgentLabel`).
pub const AGENT_LABEL: &str = "dev.spectra.daemon";
/// The systemd user unit (Go's `daemonUnitName`).
pub const UNIT_NAME: &str = "spectra-daemon.service";

const USAGE: &str = "usage: spectra daemon <run|start|stop|status|install|uninstall|print-plist|logs|profile>";
/// How often stop polls, and how many times (5s in all).
const POLL: Duration = Duration::from_millis(25);
const POLLS: usize = 200;
/// No deadline: Go's `context.Background()`.
const FOREVER: Duration = Duration::MAX;

/// Go's `os.UserHomeDir` on Unix.
fn home_dir(ctx: &Ctx) -> Result<String, String> {
    match ctx.env.var("HOME") {
        Some(h) if !h.is_empty() => Ok(h),
        _ => Err("$HOME is not defined".to_string()),
    }
}

/// The daemon's paths for `os` (Go's `daemon.DefaultPaths(os.Getenv, os.UserHomeDir, GOOS)`).
pub fn daemon_paths(ctx: &Ctx, os: Kind) -> Result<Paths, String> {
    paths::default_paths(ctx.env.as_ref(), &|| home_dir(ctx), os)
}

/// The `daemon` command.
pub const COMMAND: Command = Command::new("daemon", 370, "Manage the local per-user diagnostic daemon", run);

/// Go's `runDaemonWithIO`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let Some(first) = args.first() else {
        let _ = writeln!(cli.stderr, "{USAGE}");
        return 2;
    };
    if matches!(first.as_str(), "help" | "-h" | "-help" | "--help") {
        let _ = writeln!(cli.stdout, "{USAGE}");
        return 0;
    }
    let Some(run_args) = subcommand_args(cli, args) else { return 2 };
    let paths = match daemon_paths(cli.ctx, cli.os) {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    let rest = &args[1..];
    let res = match first.as_str() {
        "run" => run_server(cli, rest, &paths),
        "start" => start(cli, &paths, run_args),
        "stop" => stop(cli, &paths),
        "status" => status(cli, rest, &paths),
        "install" => install(cli, &paths, &run_args),
        "uninstall" => uninstall(cli),
        "print-plist" => print_plist(cli, &run_args),
        "logs" => logs(cli, rest, &paths),
        "profile" => profile(cli, rest, &paths),
        other => {
            let _ = writeln!(cli.stderr, "unknown daemon subcommand {}", goconv::quote(other));
            return 2;
        }
    };
    match res {
        Ok(()) => 0,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            1
        }
    }
}

/// Go's `daemonSubcommandArgs`: refuses arguments to the commands that take none, and parses
/// the run flags start, install and print-plist forward. `None` after printing a usage error.
fn subcommand_args(cli: &mut Cli<'_>, args: &[String]) -> Option<Vec<String>> {
    let command = args[0].as_str();
    if args.len() > 1 && matches!(command, "stop" | "uninstall") {
        let _ = writeln!(cli.stderr, "daemon {command} takes no arguments");
        return None;
    }
    if !matches!(command, "start" | "install" | "print-plist") {
        return Some(Vec::new());
    }
    match forwarded_run_args(cli, command, &args[1..]) {
        Ok(a) => Some(a),
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            None
        }
    }
}

/// Go's `daemonRunArgs`: the `daemon run` argv start, install and print-plist launch, carrying
/// their options so launchd and systemd restarts keep them.
fn forwarded_run_args(cli: &mut Cli<'_>, command: &str, args: &[String]) -> Result<Vec<String>, String> {
    let mut fs = FlagSet::new(format!("daemon {command}"));
    let assess = fs.bool("assess-gatekeeper", false, "re-assess installed apps with spctl in the background, one at a time (macOS)");
    fs.parse(args, cli.stderr).map_err(|e| e.to_string())?;
    if fs.narg() != 0 {
        return Err(format!("usage: spectra daemon {command} [--assess-gatekeeper]"));
    }
    let mut run_args = vec!["daemon".to_string(), "run".to_string()];
    if assess.get() {
        run_args.push("--assess-gatekeeper".into());
    }
    Ok(run_args)
}

/// Go's `daemonRun`: serves until SIGINT, SIGTERM, `daemon.shutdown`, the idle timeout or a
/// lost socket.
fn run_server(cli: &mut Cli<'_>, args: &[String], paths: &Paths) -> Result<(), String> {
    let mut fs = FlagSet::new("daemon run");
    let idle = fs.duration("idle-timeout", GoDuration(0), "stop after inactivity");
    let watch = fs.duration("watch-interval", GoDuration(15_000_000_000), "host monitoring interval");
    let no_notify = fs.bool("no-notify", false, "disable desktop notifications");
    let assess = fs.bool("assess-gatekeeper", false, "re-assess installed apps with spctl in the background, one at a time (macOS)");
    fs.parse(args, cli.stderr).map_err(|e| e.to_string())?;
    if fs.narg() != 0 || idle.get().0 < 0 || watch.get().0 <= 0 {
        return Err(
            "usage: spectra daemon run [--idle-timeout duration] [--watch-interval duration] [--no-notify] [--assess-gatekeeper]".into()
        );
    }
    let ctx = cli.ctx;
    let log_file = open_log(&paths.log)?;
    let logger = spectra_base::logger::new(spectra_base::logger::Config {
        writer: Some(Box::new(log_file)),
        format: spectra_base::logger::Format::Json,
        level: Some(spectra_base::logger::Level::Info),
        clock: Some(Arc::clone(&ctx.clock)),
        tz: None,
    });
    let nanos = |d: GoDuration| Duration::from_nanos(u64::try_from(d.0).unwrap_or(0));
    let server = server::Server::new(server::Options {
        paths: paths.clone(),
        version: ctx.version.clone(),
        logger: Arc::clone(&logger),
        clock: Arc::clone(&ctx.clock),
        tz: ctx.tz.clone(),
        idle_timeout: nanos(idle.get()),
        ..server::Options::default()
    });
    // The refresher writes through the on-disk seal cache `inspect` reads.
    let (gatekeeper_apps, gatekeeper_refresh) = gatekeeper::gatekeeper_collectors(ctx);
    let env = ServiceEnv {
        paths: paths.clone(),
        version: ctx.version.clone(),
        logger,
        watch_interval: nanos(watch.get()),
        no_notify: no_notify.get(),
        assess_gatekeeper: assess.get(),
        host: spectra_daemon::hostwatch::Host {
            os: cli.os,
            runner: Arc::clone(&ctx.runner),
            fs: Arc::clone(&ctx.fs),
            env: Arc::clone(&ctx.env),
            sys: Arc::new(spectra_daemon::hostwatch::RealSys),
            processes: Arc::clone(&ctx.processes),
        },
        clock: Arc::clone(&ctx.clock),
        collectors: collectors::host_collectors(ctx),
        whatswrong: Some(collectors::watched_whatswrong(ctx)),
        processes: collectors::process_collectors(ctx),
        procinfo: procinfo::procinfo_collectors(ctx),
        jvm: jvm::jvm_collectors(ctx),
        crash: crash::crash_collectors(ctx),
        toolchain: Some(collectors::toolchain_collector(ctx)),
        gatekeeper_apps: Some(gatekeeper_apps),
        gatekeeper_refresh: Some(gatekeeper_refresh),
        timeline: Some(collectors::timeline_collector(ctx)),
        timeline_range: Some(collectors::timeline_range_collector(ctx)),
        snapshot_diff: Some(collectors::snapshot_diff_collector(ctx)),
        profile: profile::profile_collectors(ctx),
        profile_create_perm: profile::umask_create_perm(ctx),
        focus: Some(Arc::new(spectra_daemon::daemonfocus::LsappinfoWatcher::new(Arc::clone(&ctx.runner)))),
    };
    ctx.daemon_services.register(&server, &env)?;
    server.run_blocking(server::termination_signal()).map_err(|e| e.to_string())
}

/// The daemon's JSON log, appended (Go: `MkdirAll(dir, 0700)` then `OpenFile(..., 0600)`).
#[allow(clippy::disallowed_methods)] // reason: the daemon log writer opens its own append file
fn open_log(path: &str) -> Result<std::fs::File, String> {
    use std::os::unix::fs::OpenOptionsExt;
    spectra_daemon::lifecycle::mkdir_all(&gopath::dir(path), 0o700).map_err(|e| format!("daemon log directory: {e}"))?;
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("daemon log: {}", spectra_host::goerr::path_error("open", path, &e)))
}

/// Go's `daemonStart`.
fn start(cli: &mut Cli<'_>, paths: &Paths, run_args: Vec<String>) -> Result<(), String> {
    let src = cli.ctx.daemon.as_ref();
    if let Some(c) = src.discover(paths) {
        let st = c.status(FOREVER).map_err(|e| e.to_string())?;
        let _ = writeln!(cli.stdout, "already running (pid {}, socket {})", st.pid, st.socket);
        return Ok(());
    }
    let exe = src.executable().map_err(|e| format!("resolve executable: {e}"))?;
    let opts = SpawnOptions { exe, args: run_args, wait: Duration::from_secs(5), log_path: paths.log.clone() };
    let c = src.ensure_running(paths, &opts)?;
    let st = c.status(Duration::from_secs(6)).map_err(|e| e.to_string())?;
    let _ = writeln!(cli.stdout, "started (pid {}, socket {})", st.pid, st.socket);
    Ok(())
}

/// Go's `daemonStop`: by RPC when the daemon answers, else by signal to the pid the lock
/// holder wrote, cleaning stale files when no one holds the lock.
fn stop(cli: &mut Cli<'_>, paths: &Paths) -> Result<(), String> {
    let src = cli.ctx.daemon.as_ref();
    if let Some(c) = src.discover(paths) {
        return stop_rpc(cli, &c);
    }
    let (running, pid) = src.probe(paths).map_err(|e| format!("probe daemon: {e}"))?;
    if !running {
        let _ = writeln!(cli.stdout, "daemon not running (cleaned stale files)");
        return Ok(());
    }
    if pid == 0 {
        return stop_unknown_pid(cli, paths);
    }
    stop_pid(cli, paths, pid)
}

/// Go's `daemonStopUnknownPID`: the lock is held but the pid file is not written yet.
fn stop_unknown_pid(cli: &mut Cli<'_>, paths: &Paths) -> Result<(), String> {
    let src = cli.ctx.daemon.as_ref();
    for _ in 0..POLLS {
        src.sleep(POLL);
        if let Some(c) = src.discover(paths) {
            return stop_rpc(cli, &c);
        }
        let (running, pid) = src.probe(paths).map_err(|e| format!("probe daemon: {e}"))?;
        if !running {
            let _ = writeln!(cli.stdout, "daemon stopped");
            return Ok(());
        }
        if pid != 0 {
            return stop_pid(cli, paths, pid);
        }
    }
    Err("daemon still starting; PID unavailable after 5s".into())
}

/// Go's `daemonStopPID`.
fn stop_pid(cli: &mut Cli<'_>, paths: &Paths, pid: i64) -> Result<(), String> {
    let src = cli.ctx.daemon.as_ref();
    if let Err(e) = src.signal(pid, Signal::Check) {
        if e.no_such_process {
            let _ = writeln!(cli.stdout, "daemon not running");
            return Ok(());
        }
        return Err(format!("check daemon pid {pid}: {}", e.text));
    }
    if !verified(cli.ctx, pid) {
        return Err(format!(
            "daemon pid {pid} from {} is not a spectra daemon process (pid namespace or stale pid file); not signalling",
            paths.pid
        ));
    }
    src.signal(pid, Signal::Term).map_err(|e| format!("signal daemon pid {pid}: {}", e.text))?;
    for _ in 0..POLLS {
        if src.read_file(&paths.pid).is_err_and(|e| e.not_found) {
            let _ = writeln!(cli.stdout, "daemon stopped");
            return Ok(());
        }
        src.sleep(POLL);
    }
    Err(format!("daemon pid {pid} did not stop within 5s"))
}

/// Whether `pid` is a spectra daemon. A pid file's pid can name another process: one written in
/// the daemon's own pid namespace (#1012), or a stale file whose pid was reused.
fn verified(ctx: &Ctx, pid: i64) -> bool {
    ctx.daemon.process_identity(pid, ctx.fs.as_ref()).is_ok_and(|id| id.is_spectra_daemon())
}

/// Go's `daemonStopRPC`.
fn stop_rpc(cli: &mut Cli<'_>, c: &Client) -> Result<(), String> {
    #[derive(serde::Deserialize, Default)]
    struct Shutdown {
        #[serde(default)]
        ok: bool,
    }
    let res: Shutdown = c.call::<(), _>(protocol::METHOD_SHUTDOWN, None, Duration::from_secs(2)).map_err(|e| e.to_string())?;
    if !res.ok {
        return Err("daemon refused shutdown".into());
    }
    let _ = writeln!(cli.stdout, "daemon stopping");
    Ok(())
}

/// Go's `daemonStatus`.
fn status(cli: &mut Cli<'_>, args: &[String], paths: &Paths) -> Result<(), String> {
    let mut fs = FlagSet::new("daemon status");
    let json = fs.bool("json", false, "print JSON");
    fs.parse(args, cli.stderr).map_err(|e| e.to_string())?;
    if fs.narg() != 0 {
        return Err("usage: spectra daemon status [--json]".into());
    }
    let st = query_status(cli.ctx, paths)?;
    if json.get() {
        return gojson::Encoder::default().encode(&mut *cli.stdout, &st).map_err(|e| e.to_string());
    }
    let _ = writeln!(cli.stdout, "daemon running (pid {}, socket {}, version {})", st.pid, st.socket, st.version);
    Ok(())
}

/// The running daemon's status, checked against this build's version (the query half of Go's
/// `daemonStatus`); `Err` is what Go prints when no daemon answers or it does not match.
pub fn query_status(ctx: &Ctx, paths: &Paths) -> Result<protocol::StatusResult, String> {
    let src = ctx.daemon.as_ref();
    let Some(c) = src.discover(paths) else {
        let (running, pid) = src.probe(paths).map_err(|e| format!("probe daemon: {e}"))?;
        return Err(match (running, pid) {
            (true, 0) => "daemon starting (PID unavailable)".into(),
            (true, pid) if verified(ctx, pid) => format!("daemon running (pid {pid}), socket unavailable"),
            (true, pid) => format!("daemon running (pid {pid} unverified), socket unavailable"),
            _ => "daemon not running".into(),
        });
    };
    let st = c.status(Duration::from_secs(1)).map_err(|e| e.to_string())?;
    client::check_version(&st, &ctx.version)?;
    Ok(st)
}

/// Go's `daemonProfile`: asks the daemon for one runtime profile, written under its directory.
fn profile(cli: &mut Cli<'_>, args: &[String], paths: &Paths) -> Result<(), String> {
    let mut fs = FlagSet::new("daemon profile");
    let kind = fs.string("kind", "heap", "heap, allocs, goroutine or cpu");
    let seconds = fs.int("seconds", 0, "CPU profile duration (kind cpu; default 10, max 120)");
    let json = fs.bool("json", false, "print JSON");
    fs.parse(args, cli.stderr).map_err(|e| e.to_string())?;
    if fs.narg() != 0 {
        return Err("usage: spectra daemon profile [--kind heap|allocs|goroutine|cpu] [--seconds N] [--json]".into());
    }
    let Some(c) = cli.ctx.daemon.discover(paths) else { return Err("daemon not running".into()) };
    let kind = kind.get();
    let wait = Duration::from_secs(if kind == "cpu" { 130 } else { 10 });
    let params = ProfileParams { kind, seconds: seconds.get() };
    let res: ProfileResult = c.call(protocol::METHOD_PROFILE, Some(&params), wait).map_err(|e: CallError| e.to_string())?;
    if json.get() {
        return gojson::Encoder::default().encode(&mut *cli.stdout, &res).map_err(|e| e.to_string());
    }
    let mib = res.heap_inuse as f64 / f64::from(1u32 << 20);
    let _ =
        writeln!(cli.stdout, "{} profile written to {} (heap in use {mib:.1} MiB, {} goroutines)", res.kind, res.path, res.num_goroutine);
    Ok(())
}

/// Go's `daemonLogs`: the last `-n` lines of the daemon's log.
fn logs(cli: &mut Cli<'_>, args: &[String], paths: &Paths) -> Result<(), String> {
    let mut fs = FlagSet::new("daemon logs");
    let n = fs.int("n", 50, "number of lines");
    fs.parse(args, cli.stderr).map_err(|e| e.to_string())?;
    let n = n.get();
    if fs.narg() != 0 || n < 0 {
        return Err("usage: spectra daemon logs [-n N]".into());
    }
    let data = cli.ctx.daemon.read_file(&paths.log).map_err(|e| format!("read daemon log: {}", e.text))?;
    if n == 0 || data.is_empty() {
        return Ok(());
    }
    let end = data.iter().rposition(|&b| b != b'\n').map_or(0, |i| i + 1);
    let lines: Vec<&[u8]> = data[..end].split(|&b| b == b'\n').collect();
    let keep = usize::try_from(n).unwrap_or(usize::MAX).min(lines.len());
    let mut out = lines[lines.len() - keep..].join(&b'\n');
    out.push(b'\n');
    cli.stdout.write_all(&out).map_err(|e| e.to_string())
}

/// Go's `daemonServicePaths`: the service file, and on macOS the launchd stdout and stderr logs.
fn service_paths(home: &str, os: Kind) -> Result<(String, String, String), String> {
    match os {
        Kind::Darwin => Ok((
            gopath::join(&[home, "Library", "LaunchAgents", &format!("{AGENT_LABEL}.plist")]),
            gopath::join(&[home, "Library", "Logs", "Spectra", "daemon.launchd.out.log"]),
            gopath::join(&[home, "Library", "Logs", "Spectra", "daemon.launchd.err.log"]),
        )),
        Kind::Linux => Ok((gopath::join(&[home, ".config", "systemd", "user", UNIT_NAME]), String::new(), String::new())),
        other => Err(format!("daemon service unsupported on {other}")),
    }
}

/// Go's `daemonServiceContent`: the service file's path and text.
pub fn service_content(ctx: &Ctx, os: Kind, run_args: &[String]) -> Result<(String, String), String> {
    let home = home_dir(ctx).map_err(|e| format!("home: {e}"))?;
    let exe = ctx.daemon.executable().map_err(|e| format!("executable: {e}"))?;
    let (path, stdout, stderr) = service_paths(&home, os)?;
    if os == Kind::Darwin {
        return Ok((path, plist(&exe, &stdout, &stderr, run_args)));
    }
    Ok((path, unit(&exe, run_args)))
}

/// Go's `daemonInstall`.
fn install(cli: &mut Cli<'_>, paths: &Paths, run_args: &[String]) -> Result<(), String> {
    let ctx = cli.ctx;
    let (path, content) = service_content(ctx, cli.os, run_args)?;
    let src = ctx.daemon.as_ref();
    src.mkdir_all(&gopath::dir(&path), 0o700).map_err(|e| format!("create service directory: {e}"))?;
    if cli.os == Kind::Darwin {
        src.mkdir_all(&gopath::dir(&paths.log), 0o700).map_err(|e| format!("create log directory: {e}"))?;
    }
    let previous = if cli.os == Kind::Linux { previous_unit(src, &path)? } else { None };
    src.write_file(&path, content.as_bytes(), 0o644).map_err(|e| format!("write service: {e}"))?;
    if cli.os == Kind::Darwin {
        let domain = format!("gui/{}", ctx.system.uid());
        if output(ctx, "launchctl", &["print", &format!("{domain}/{AGENT_LABEL}")]).is_ok() {
            let _ = tool(cli, "launchctl", &["bootout", &domain, &path]);
        }
        tool(cli, "launchctl", &["bootstrap", &domain, &path]).map_err(|e| format!("launchctl bootstrap: {e}"))?;
    } else {
        if let Err(e) = tool(cli, "systemctl", &["--user", "daemon-reload"]) {
            return Err(roll_back_unit(cli, &path, previous.as_deref(), format!("systemctl reload: {e}"), false));
        }
        if let Err(e) = tool(cli, "systemctl", &["--user", "enable", "--now", UNIT_NAME]) {
            return Err(roll_back_unit(cli, &path, previous.as_deref(), format!("systemctl enable: {e}"), true));
        }
    }
    let _ = writeln!(cli.stdout, "daemon service installed at {path}");
    Ok(())
}

/// The unit file a Linux install is about to replace. Only a missing file means there is none;
/// any other read error aborts the install so the unreadable unit is never overwritten.
fn previous_unit(src: &dyn Source, path: &str) -> Result<Option<Vec<u8>>, String> {
    match src.read_file(path) {
        Ok(data) => Ok(Some(data)),
        Err(e) if e.not_found => Ok(None),
        Err(e) => Err(format!("read existing service {path}: {}", e.text)),
    }
}

/// Puts back the unit file a failed `daemon install` replaced (or removes the one it added), so
/// a failure leaves no half-installed unit behind (#1023). `reload` re-reads units once the
/// manager has already answered; a rollback failure is added to `err`.
fn roll_back_unit(cli: &mut Cli<'_>, path: &str, previous: Option<&[u8]>, err: String, reload: bool) -> String {
    let src = cli.ctx.daemon.as_ref();
    let undone = match previous {
        Some(data) => src.write_file(path, data, 0o644),
        None => src.remove(path).map_err(|e| e.to_string()),
    };
    let reloaded = if reload { output(cli.ctx, "systemctl", &["--user", "daemon-reload"]) } else { Ok(()) };
    let mut err = match undone {
        Ok(()) => err,
        Err(e) => format!("{err} (and restoring {path} failed: {e})"),
    };
    if let Err(e) = reloaded {
        err = format!("{err}; rollback daemon-reload: {e}");
    }
    err
}

/// Go's `daemonUninstall`.
fn uninstall(cli: &mut Cli<'_>) -> Result<(), String> {
    let ctx = cli.ctx;
    let home = home_dir(ctx).map_err(|e| format!("home: {e}"))?;
    let (path, _, _) = service_paths(&home, cli.os)?;
    if cli.os == Kind::Darwin {
        let _ = tool(cli, "launchctl", &["bootout", &format!("gui/{}", ctx.system.uid()), &path]);
    } else {
        let _ = tool(cli, "systemctl", &["--user", "disable", "--now", UNIT_NAME]);
    }
    if let Err(e) = ctx.daemon.remove(&path)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        return Err(format!("remove service: {e}"));
    }
    // The unit file is gone either way: a manager that cannot reload now drops the unit at its
    // next reload, so that is a warning, not a failed uninstall (#1023).
    if cli.os == Kind::Linux
        && let Err(e) = tool(cli, "systemctl", &["--user", "daemon-reload"])
    {
        let _ = writeln!(cli.stderr, "warning: systemctl reload: {e}");
    }
    let _ = writeln!(cli.stdout, "daemon service removed from {path}");
    Ok(())
}

/// Go's `daemonPrintPlist`.
fn print_plist(cli: &mut Cli<'_>, run_args: &[String]) -> Result<(), String> {
    if cli.os != Kind::Darwin {
        return Err("print-plist is macOS only".into());
    }
    let (_, content) = service_content(cli.ctx, cli.os, run_args)?;
    cli.stdout.write_all(content.as_bytes()).map_err(|e| e.to_string())
}

/// Go's `exec.ExitError` / start error text for a tool run.
fn run_error_text(e: &RunError, name: &str) -> String {
    match e {
        RunError::Spawn { source, .. } if source.kind() == std::io::ErrorKind::NotFound => {
            format!("exec: {}: executable file not found in $PATH", goconv::quote(name))
        }
        other => other.to_string(),
    }
}

fn exit_text(code: i32) -> String {
    if code < 0 { "signal: killed".into() } else { format!("exit status {code}") }
}

/// Go's `deps.run`: runs `name args` with its output passed through to ours.
fn tool(cli: &mut Cli<'_>, name: &str, args: &[&str]) -> Result<(), String> {
    let out = cli.ctx.runner.run(&Cmd::new(name, args.iter().copied())).map_err(|e| run_error_text(&e, name))?;
    let _ = cli.stdout.write_all(&out.stdout);
    let _ = cli.stderr.write_all(&out.stderr);
    if out.exit_code != 0 {
        return Err(exit_text(out.exit_code));
    }
    Ok(())
}

/// Go's `deps.output`: runs `name args` for its exit status only.
fn output(ctx: &Ctx, name: &str, args: &[&str]) -> Result<(), String> {
    let out = ctx.runner.run(&Cmd::new(name, args.iter().copied())).map_err(|e| run_error_text(&e, name))?;
    if out.exit_code != 0 {
        return Err(exit_text(out.exit_code));
    }
    Ok(())
}

/// Go's `xml.EscapeText`.
fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("&#34;"),
            '\'' => out.push_str("&#39;"),
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            c if matches!(c as u32, 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF) => out.push(c),
            _ => out.push('\u{FFFD}'),
        }
    }
    out
}

/// The launchd agent (Go's `daemonPlist`).
pub fn plist(exe: &str, stdout: &str, stderr: &str, run_args: &[String]) -> String {
    let mut b = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\n");
    for (key, value) in [("Label", AGENT_LABEL), ("StandardOutPath", stdout), ("StandardErrorPath", stderr), ("ProcessType", "Background")]
    {
        b.push_str(&format!("<key>{key}</key><string>{}</string>\n", xml_escape(value)));
    }
    b.push_str("<key>ProgramArguments</key><array>");
    for arg in std::iter::once(exe).chain(run_args.iter().map(String::as_str)) {
        b.push_str(&format!("<string>{}</string>", xml_escape(arg)));
    }
    b.push_str(
        "</array>\n<key>RunAtLoad</key><true/>\n<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\n<key>Nice</key><integer>10</integer>\n<key>LowPriorityIO</key><true/>\n<key>ThrottleInterval</key><integer>30</integer>\n</dict></plist>\n",
    );
    b
}

/// The systemd user unit (Go's `daemonUnit`).
pub fn unit(exe: &str, run_args: &[String]) -> String {
    let escaped = exe.replace('\\', "\\\\").replace('"', "\\\"").replace('%', "%%");
    format!(
        "[Unit]\nDescription=Spectra local daemon\n\n[Service]\nType=simple\nExecStart=\"{escaped}\" {}\nRestart=on-failure\nNice=10\nCPUWeight=20\nIOSchedulingClass=idle\n\n[Install]\nWantedBy=default.target\n",
        run_args.join(" ")
    )
}

/// What `spectra daemon status` reports: the running daemon's `daemon.status`, checked against
/// this build's version (Go's `daemonStatus`). `Err` is the text Go prints (not running,
/// starting, a version mismatch...).
pub fn running_status(ctx: &Ctx) -> Result<spectra_daemon::protocol::StatusResult, String> {
    let paths = daemon_paths(ctx, ctx.os.resolve())?;
    query_status(ctx, &paths)
}

/// What `spectra daemon install` writes and `print-plist` prints: the launchd agent (macOS) or
/// systemd user unit (Linux) that runs `spectra daemon run` (with `--assess-gatekeeper` when
/// asked), and where it goes (Go's `daemonServiceContent`).
pub fn service(ctx: &Ctx, assess_gatekeeper: bool) -> Result<(String, String), String> {
    let mut run_args = vec!["daemon".to_string(), "run".to_string()];
    if assess_gatekeeper {
        run_args.push("--assess-gatekeeper".into());
    }
    service_content(ctx, ctx.os.resolve(), &run_args)
}

#[cfg(test)]
mod tests;

/// The daemon's recorded spawn origins for `spectra orphans` (Go's `orphans.QueryDaemonOrigins`):
/// asks an already-running daemon and never starts one.
pub struct DaemonOrigins {
    pub env: Arc<dyn spectra_base::env::Env>,
    pub os: Kind,
}

impl spectra_host::orphans::OriginsSource for DaemonOrigins {
    fn origins(&self, queries: &[spectra_host::spawnorigin::Query]) -> spectra_host::orphans::origin::OriginSource {
        use spectra_host::orphans::origin::{ORIGIN_NO_DAEMON, OriginSource, origin_lookup_error};
        use spectra_host::spawnorigin::{MAX_QUERIES, Response};
        let unavailable = |why: String| OriginSource { unavailable: why, ..OriginSource::default() };
        if spectra_daemon::watchclient::disabled(self.env.as_ref()) {
            return unavailable("daemon access is disabled (SPECTRA_NO_DAEMON)".to_string());
        }
        let home = match self.env.var("HOME") {
            Some(h) if !h.is_empty() => Ok(h),
            _ => Err("$HOME is not defined".to_string()),
        };
        let Ok(paths) = paths::default_paths(self.env.as_ref(), &|| home.clone(), self.os.resolve()) else {
            return unavailable(ORIGIN_NO_DAEMON.to_string());
        };
        let Some(c) = spectra_daemon::watchclient::WatchClient::connect(Some(self.env.as_ref()), &paths) else {
            return unavailable(ORIGIN_NO_DAEMON.to_string());
        };
        let c = c.with_timeout(Duration::from_secs(3));
        let mut all = Response::default();
        for chunk in queries.chunks(MAX_QUERIES) {
            match c.origins(chunk) {
                Ok(resp) => {
                    let mut answers = std::mem::take(&mut all.answers);
                    answers.extend(resp.answers.iter().cloned());
                    all = Response { answers, ..resp };
                }
                Err(e) => {
                    let code = match &e {
                        CallError::Rpc(r) => Some(r.code),
                        _ => None,
                    };
                    return unavailable(origin_lookup_error(code, &e.to_string()));
                }
            }
        }
        OriginSource { response: all, unavailable: String::new() }
    }
}

/// The focused app as this process sees it, plus the running daemon's last-focused stamps
/// (`process.focus`); it never starts a daemon, and without one only the focused app is known.
pub struct DaemonFocus {
    pub env: Arc<dyn spectra_base::env::Env>,
    pub os: Kind,
    /// Runs `lsappinfo` for the local reading.
    pub runner: Arc<dyn spectra_base::proc::Runner>,
    /// Read the front app in this process (`lsappinfo` on macOS). `spectra-mcp` leaves it to the
    /// daemon; without one it reports no focused app.
    pub local: bool,
}

/// How long `spectra process` waits for the daemon's stamps.
const FOCUS_TIMEOUT: Duration = Duration::from_secs(1);

impl spectra_host::focus::FocusSource for DaemonFocus {
    fn frontmost(&self) -> Option<spectra_host::focus::FocusedApp> {
        if !self.local || self.os.resolve() != Kind::Darwin {
            return None;
        }
        spectra_host::focus::lsappinfo::frontmost(self.runner.as_ref()).ok().flatten()
    }

    fn recorded(&self) -> Option<spectra_host::focus::Recorded> {
        if spectra_daemon::watchclient::disabled(self.env.as_ref()) {
            return None;
        }
        let home = match self.env.var("HOME") {
            Some(h) if !h.is_empty() => Ok(h),
            _ => Err("$HOME is not defined".to_string()),
        };
        let paths = paths::default_paths(self.env.as_ref(), &|| home.clone(), self.os.resolve()).ok()?;
        let c = spectra_daemon::watchclient::WatchClient::connect(Some(self.env.as_ref()), &paths)?;
        c.with_timeout(FOCUS_TIMEOUT).focus().ok()
    }
}
