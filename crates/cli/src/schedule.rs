//! `spectra schedule` (`cmd/spectra/schedule.go`): periodic snapshots through a per-user launchd
//! agent. `install` writes the plist (through `ctx.schedule`) and loads it with `launchctl`
//! (through `ctx.runner`), `uninstall` boots it out and removes it, `status` asks launchd, and
//! `print-plist` only prints. macOS only; elsewhere use cron or a systemd timer.

use std::io::Write;

use spectra_base::gojson::GoDuration;
use spectra_base::hostos::{Kind, Unsupported};
use spectra_macos::schedule::{self, Seams};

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
        uid: ctx.system.uid().to_string(),
        stdout,
        stderr,
    }
}

/// [`crate::api::schedule_plist`].
pub fn plist(ctx: &Ctx, interval: GoDuration) -> Result<String, String> {
    let exe = ctx.schedule.executable().map_err(|e| format!("resolve executable: {e}"))?;
    let home = home_dir(ctx).map_err(|e| format!("resolve home directory: {e}"))?;
    let p = schedule::paths(&home);
    Ok(schedule::launch_agent_plist(&exe, interval.0 / 1_000_000_000, &p.stdout_path, &p.stderr_path))
}

/// The `schedule` command.
pub const COMMAND: Command = Command::new("schedule", 360, "Schedule periodic snapshot capture via a launchd agent", run)
    .macos_only("launchd snapshot scheduling", "run `spectra snapshot` from cron or a systemd timer instead");

/// Go's `runScheduleWithIO`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let Some(first) = args.first() else {
        let _ = writeln!(cli.stderr, "usage: spectra schedule <install [--interval 1h] [--no-load] | uninstall | status | print-plist>");
        return 2;
    };
    if cli.os != Kind::Darwin {
        let err = Unsupported::new("launchd snapshot scheduling", cli.os);
        let _ = writeln!(cli.stderr, "spectra schedule: {err} (run `spectra snapshot` from cron or a systemd timer instead)");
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
    let res = schedule::install(&mut s, every.0 / 1_000_000_000, no_load.get());
    match res {
        Ok(path) => {
            let _ = writeln!(cli.stdout, "spectra snapshot LaunchAgent installed at {path} (every {})", goconv::format_duration(every));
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
    let res = schedule::uninstall(&mut s);
    match res {
        Ok(path) => {
            let _ = writeln!(cli.stdout, "spectra snapshot LaunchAgent removed from {path}");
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
    let res = schedule::status(&seams(ctx, &mut std::io::sink(), &mut std::io::sink()));
    match res {
        Ok(Some(out)) => {
            let _ = cli.stdout.write_all(&out);
            0
        }
        Ok(None) => {
            let _ = writeln!(cli.stdout, "spectra snapshot LaunchAgent is not loaded");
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
    match plist(cli.ctx, every) {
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
