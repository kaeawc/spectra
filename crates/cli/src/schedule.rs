//! `spectra schedule` (`cmd/spectra/schedule.go`): periodic snapshots through a per-user launchd
//! agent. `install` writes the plist (through `ctx.schedule`) and loads it with `launchctl`
//! (through `ctx.runner`), `uninstall` boots it out and removes it, `status` asks launchd, and
//! `print-plist` only prints. On Linux the same subcommands drive a systemd user timer and its
//! service ([`spectra_macos::schedule::systemd`]); `print-plist` prints both units.

use std::io::Write;

use spectra_base::gojson::GoDuration;
use spectra_base::hostos::{Kind, Unsupported};
use spectra_macos::schedule::{self, Seams, systemd};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::{FlagSet, goconv};

/// The default `--interval`, one hour.
const HOUR: GoDuration = GoDuration(3_600_000_000_000);

/// Go's `os.UserHomeDir` on Unix.
fn home_dir(ctx: &Ctx) -> Result<String, String> {
    match ctx.env.var("HOME") {
        Some(h) if !h.is_empty() => Ok(h),
        _ => Err("$HOME is not defined".to_string()),
    }
}

/// The schedule seams over `ctx`, writing an inherited `launchctl`'s output to `stdout` and
/// `stderr`.
fn seams<'a>(ctx: &'a Ctx, stdout: &'a mut dyn Write, stderr: &'a mut dyn Write) -> Seams<'a> {
    Seams {
        source: ctx.schedule.as_ref(),
        runner: ctx.runner.as_ref(),
        home: home_dir(ctx),
        config_home: ctx.env.var("XDG_CONFIG_HOME"),
        uid: ctx.system.uid().to_string(),
        stdout,
        stderr,
    }
}

/// What `print-plist` prints: the launchd plist, or on Linux the systemd service and timer.
pub fn plist(ctx: &Ctx, os: Kind, interval: GoDuration) -> Result<String, String> {
    let exe = ctx.schedule.executable().map_err(|e| format!("resolve executable: {e}"))?;
    let home = home_dir(ctx).map_err(|e| format!("resolve home directory: {e}"))?;
    let secs = interval.0 / 1_000_000_000;
    if os == Kind::Linux {
        let p = systemd::paths(&home, ctx.env.var("XDG_CONFIG_HOME").as_deref());
        return Ok(systemd::print_units(&p, &exe, secs));
    }
    let p = schedule::paths(&home);
    Ok(schedule::launch_agent_plist(&exe, secs, &p.stdout_path, &p.stderr_path))
}

/// How the output names what was installed: Go's launchd wording, or the systemd timer.
fn agent(os: Kind) -> &'static str {
    if os == Kind::Linux { "systemd timer" } else { "LaunchAgent" }
}

/// The `schedule` command.
pub const COMMAND: Command = Command::new("schedule", 360, "Schedule periodic snapshot capture via a launchd agent or systemd timer", run);

/// Go's `runScheduleWithIO`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let Some(first) = args.first() else {
        let _ = writeln!(cli.stderr, "usage: spectra schedule <install [--interval 1h] [--no-load] | uninstall | status | print-plist>");
        return 2;
    };
    if !matches!(cli.os, Kind::Darwin | Kind::Linux) {
        let err = Unsupported::new("snapshot scheduling", cli.os);
        let _ = writeln!(cli.stderr, "spectra schedule: {err} (run `spectra snapshot` from cron instead)");
        return 1;
    }
    match first.as_str() {
        "install" => run_install(cli, &args[1..]),
        "uninstall" => run_uninstall(cli),
        "status" => run_status(cli),
        "print-plist" => run_print_plist(cli, &args[1..]),
        other => {
            let _ = writeln!(
                cli.stderr,
                "unknown schedule subcommand {} (want: install, uninstall, status, print-plist)",
                goconv::quote(other)
            );
            2
        }
    }
}

/// Parses `--interval` (and whatever else `fs` defines) and validates it; `Err` is the exit code.
fn interval(cli: &mut Cli<'_>, mut fs: FlagSet, args: &[String]) -> Result<GoDuration, i32> {
    let interval = fs.duration("interval", HOUR, "how often to capture a snapshot");
    if fs.parse(args, cli.stderr).is_err() {
        return Err(2);
    }
    if let Err(e) = schedule::validate_interval(interval.get()) {
        let _ = writeln!(cli.stderr, "{e}");
        return Err(2);
    }
    Ok(interval.get())
}

fn run_install(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("schedule install");
    let no_load = fs.bool("no-load", false, "write the plist but do not bootstrap with launchd");
    let every = match interval(cli, fs, args) {
        Ok(d) => d,
        Err(code) => return code,
    };
    let ctx = cli.ctx;
    let mut s = seams(ctx, &mut *cli.stdout, &mut *cli.stderr);
    let secs = every.0 / 1_000_000_000;
    let res =
        if cli.os == Kind::Linux { systemd::install(&mut s, secs, no_load.get()) } else { schedule::install(&mut s, secs, no_load.get()) };
    match res {
        Ok(path) => {
            let what = agent(cli.os);
            let _ = writeln!(cli.stdout, "spectra snapshot {what} installed at {path} (every {})", goconv::format_duration(every));
            0
        }
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            1
        }
    }
}

fn run_uninstall(cli: &mut Cli<'_>) -> i32 {
    let ctx = cli.ctx;
    let mut s = seams(ctx, &mut *cli.stdout, &mut *cli.stderr);
    let res = if cli.os == Kind::Linux { systemd::uninstall(&mut s) } else { schedule::uninstall(&mut s) };
    match res {
        Ok(path) => {
            let _ = writeln!(cli.stdout, "spectra snapshot {} removed from {path}", agent(cli.os));
            0
        }
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            1
        }
    }
}

fn run_status(cli: &mut Cli<'_>) -> i32 {
    let ctx = cli.ctx;
    let (mut sink_out, mut sink_err) = (std::io::sink(), std::io::sink());
    let s = seams(ctx, &mut sink_out, &mut sink_err);
    let res = if cli.os == Kind::Linux { systemd::status(&s) } else { schedule::status(&s) };
    match res {
        Ok(Some(out)) => {
            let _ = cli.stdout.write_all(&out);
            0
        }
        Ok(None) => {
            let _ = writeln!(cli.stdout, "spectra snapshot {} is not loaded", agent(cli.os));
            0
        }
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            1
        }
    }
}

fn run_print_plist(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let every = match interval(cli, FlagSet::new("schedule print-plist"), args) {
        Ok(d) => d,
        Err(code) => return code,
    };
    match plist(cli.ctx, cli.os, every) {
        Ok(p) => {
            let _ = cli.stdout.write_all(p.as_bytes());
            0
        }
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            1
        }
    }
}

#[cfg(test)]
mod tests;
