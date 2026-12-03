//! `spectra timemachine` (`cmd/spectra/timemachine.go`): Time Machine status, destinations and
//! local snapshots from `tmutil` and `launchctl` (through `ctx.runner`) and the AutoBackup
//! preference (through `ctx.fs`). macOS only; the dispatch gate answers elsewhere.

use std::io::{self, Write};

use spectra_base::gojson::Encoder;
use spectra_macos::timemachine::{self, Deps, Error, TimeMachineState};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::FlagSet;

/// Collects the read-only state (Go's `timemachine.Collect`).
pub fn collect(ctx: &Ctx) -> Result<TimeMachineState, Error> {
    timemachine::collect(&Deps { runner: ctx.runner.as_ref(), fs: ctx.fs.as_ref(), now: ctx.clock.now(), tz: &ctx.tz })
}

/// The `timemachine` command.
pub const COMMAND: Command =
    Command::new("timemachine", 160, "Show Time Machine status, destinations, and local snapshots", run).macos_only("Time Machine", "");

/// Go's `runTimeMachineWithIO`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra timemachine");
    let as_json = fs.bool("json", false, "Emit JSON");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    match crate::api::timemachine(cli.ctx) {
        Err(Error::NeedsFullDiskAccess) => {
            let _ = writeln!(cli.stderr, "{}", timemachine::FULL_DISK_ACCESS_REMEDIATION);
            1
        }
        Err(Error::Other(e)) => {
            let _ = writeln!(cli.stderr, "{e}");
            1
        }
        Ok(state) if as_json.get() => {
            let _ = (Encoder { indent: true, escape_html: true }).encode(&mut *cli.stdout, &state);
            0
        }
        Ok(state) => {
            let _ = write_state(cli.stdout, &state);
            0
        }
    }
}

/// Go's `printTimeMachineState`.
pub fn write_state(w: &mut dyn Write, s: &TimeMachineState) -> io::Result<()> {
    writeln!(w, "=== Time Machine ===")?;
    let mut status = "idle".to_string();
    if s.status.running {
        status = format!("running {:.0}%", s.status.percent);
        if !s.status.backup_phase.is_empty() {
            status.push(' ');
            status.push_str(&s.status.backup_phase);
        }
    }
    writeln!(w, "status:          {status}")?;
    writeln!(w, "auto-backup:     {}", s.auto_backup_enabled)?;
    writeln!(w, "scheduler:       {}", if s.scheduler_loaded { "loaded" } else { "not loaded" })?;
    if s.destinations.is_empty() {
        writeln!(w, "destinations:    no destinations configured")?;
    } else {
        writeln!(w, "destinations:    {} configured", s.destinations.len())?;
        for d in &s.destinations {
            let label = [&d.name, &d.mount_point, &d.url, &d.id].into_iter().find(|v| !v.is_empty()).map_or("(unnamed)", |v| v.as_str());
            let mut parts = vec![label];
            if !d.kind.is_empty() {
                parts.push(&d.kind);
            }
            if !d.mount_point.is_empty() {
                parts.push(&d.mount_point);
            }
            writeln!(w, "  - {}", parts.join("  "))?;
        }
    }
    writeln!(w, "local snapshots: {}", s.local_snapshots.len())
}
