//! `spectra whois <pid>` (`cmd/spectra/whois.go`): the client processes driving a busy XPC/Mach
//! service, through `spectra_macos::xpcattr`. `sample` and `lsmp` run through `ctx.runner`; the
//! process table comes from [`crate::process`]'s collector. macOS only.

use std::io::{self, Write};
use std::time::Duration;

use spectra_base::gojson::{Encoder, GoDuration};
use spectra_host::process::{self, CollectOptions};
use spectra_macos::xpcattr::{self, Attribution, SOURCE_LSMP};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::{FlagSet, goconv};

/// Added to `--duration` for the process listing and the tools (Go's `whoisSlack`).
pub const SLACK: Duration = Duration::from_secs(15);

/// What [`crate::whois::collect`] reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub pid: i64,
    /// How long `sample` runs; zero or less means 3 s.
    pub duration: GoDuration,
    /// Run `sample` and `lsmp` under `sudo -n`.
    pub sudo: bool,
}

/// Snapshots the processes for `ctx.os`, samples `opts.pid` (and reads its Mach ports when the
/// sample names no clients) and resolves the clients (Go's `xpcattr.Capture`). `Err` is what Go
/// prints after `whois: `.
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<Attribution, String> {
    let os = ctx.os.resolve();
    let budget = Duration::from_nanos(u64::try_from(opts.duration.0).unwrap_or(0)).saturating_add(SLACK);
    let o = xpcattr::Options {
        pid: opts.pid,
        duration: opts.duration,
        sudo: opts.sudo,
        os,
        timeout: Some(budget),
        ..xpcattr::Options::default()
    }
    .with_tool_overrides(ctx.env.as_ref());
    let procs = || process::collect_all(&ctx.process_seams(os), &CollectOptions::default());
    xpcattr::capture_with_clock(&o, ctx.runner.as_ref(), &procs, ctx.clock.as_ref())
}

/// The `whois` command.
pub const COMMAND: Command = Command::new("whois", 450, "Attribute a busy XPC/Mach service to the client processes driving it", run)
    .macos_only("XPC/Mach service attribution", "");

/// Go's `runWhoisWithIO`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra whois");
    let as_json = fs.bool("json", false, "Emit JSON instead of a human summary");
    let sudo = fs.bool("sudo", false, "Run sample and lsmp under sudo -n (run sudo -v first)");
    let duration = fs.duration("duration", GoDuration(3_000_000_000), "Sample duration");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 1 {
        let _ = writeln!(cli.stderr, "usage: spectra whois [--json] [--sudo] [--duration 3s] <pid>");
        return 2;
    }
    let raw = fs.arg(0).to_string();
    let pid = match spectra_host::goerr::parse_int(&raw) {
        Ok(p) if p > 0 => p,
        _ => {
            let _ = writeln!(cli.stderr, "invalid PID {}", goconv::quote(&raw));
            return 2;
        }
    };
    let a = match collect(cli.ctx, &Options { pid, duration: duration.get(), sudo: sudo.get() }) {
        Ok(a) => a,
        Err(e) => {
            let _ = writeln!(cli.stderr, "whois: {e}");
            return 1;
        }
    };
    if as_json.get() {
        if let Err(e) = (Encoder { indent: true, escape_html: true }).encode(&mut *cli.stdout, &a) {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
        return 0;
    }
    let _ = write_whois(cli.stdout, &a);
    0
}

/// Go's `printWhois`.
pub fn write_whois(w: &mut dyn Write, a: &Attribution) -> io::Result<()> {
    if a.clients.is_empty() {
        return writeln!(
            w,
            "No XPC/Mach clients found for pid {} (no NSXPCConnection queue PIDs in the sample; the lsmp fallback needs --sudo).",
            a.pid
        );
    }
    writeln!(w, "{}", a.summary())?;
    let unit = if a.source == SOURCE_LSMP { "ports" } else { "samples" };
    writeln!(w, "Clients (by {unit}, source: {}):", a.source)?;
    for c in &a.clients {
        let name = if c.name.is_empty() { "unknown" } else { &c.name };
        writeln!(w, "  {:5.1}%  {name} ({})  {} {unit}", c.share * 100.0, c.pid, c.weight)?;
        if !c.command_line.is_empty() {
            writeln!(w, "           cmd: {}", c.command_line)?;
        }
        for p in &c.chain {
            writeln!(w, "           <- {} ({})", p.name, p.pid)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
