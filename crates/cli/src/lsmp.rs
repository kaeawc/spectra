//! `spectra lsmp <pid>` (`cmd/spectra/lsmp.go`): a process's Mach port rights counted from
//! `/usr/bin/lsmp -p`, run through `ctx.runner` (under `/usr/bin/sudo` with `--sudo`) and parsed
//! by `spectra_macos::lsmp`. macOS only.

use std::io::{self, Write};

use spectra_macos::lsmp::{self, Summary};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::FlagSet;
use crate::vmmap::{combined_output, encode, parse_pid, require_darwin};

pub const LSMP_BIN: &str = "/usr/bin/lsmp";
pub const LSMP_SUDO_BIN: &str = "/usr/bin/sudo";

/// What [`crate::api::lsmp`] reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub pid: i64,
    /// Prepend `/usr/bin/sudo` (lsmp needs root to read another task's ports).
    pub sudo: bool,
}

/// Go's `isLsmpPermission`.
pub fn is_permission(out: &str) -> bool {
    let l = spectra_macos::gostrings::go_to_lower(out);
    l.contains("task_for_pid() failed") || l.contains("should run as root")
}

/// The command Go runs: `lsmp -p <pid>`, or `sudo lsmp -p <pid>`.
pub fn command(opts: &Options) -> (&'static str, Vec<String>) {
    let args = vec!["-p".to_string(), opts.pid.to_string()];
    if opts.sudo {
        return (LSMP_SUDO_BIN, std::iter::once(LSMP_BIN.to_string()).chain(args).collect());
    }
    (LSMP_BIN, args)
}

/// Runs lsmp and counts the rights (Go's `runLsmpWithIO` after its flags). `Err` is the line Go
/// prints on stderr: the `--sudo` hint when lsmp could not read the task, the tool's error, or
/// the note that nothing parsed.
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<Summary, String> {
    require_darwin(ctx, "lsmp", "Mach port tables")?;
    let pid = opts.pid;
    let (name, args) = command(opts);
    let (out, err) = combined_output(ctx, name, &args, "lsmp -p");
    if is_permission(&out) {
        return Err(format!("lsmp: cannot read ports for PID {pid} — lsmp needs root; re-run with --sudo (or as root)"));
    }
    if let Some(e) = err {
        return Err(format!("lsmp failed for PID {pid}: {e}"));
    }
    let summary = lsmp::parse(&out);
    if summary.total_ports == 0 {
        return Err(format!("lsmp: no ports parsed for PID {pid} — if the report was empty, lsmp likely needs root (--sudo)"));
    }
    Ok(summary)
}

/// The `lsmp` command.
pub const COMMAND: Command = Command::new("lsmp", 440, "Summarize a process's Mach port table (right counts, leak detection)", run)
    .macos_only("Mach port tables", "");

/// Go's `runLsmpWithIO`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra lsmp");
    let sudo = fs.bool("sudo", false, "Prepend sudo (lsmp requires root to read a task's ports)");
    let as_json = fs.bool("json", false, "Emit JSON instead of a human summary");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 1 {
        let _ = writeln!(cli.stderr, "usage: spectra lsmp [--sudo] [--json] <pid>");
        return 2;
    }
    let pid = match parse_pid(fs.arg(0)) {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 2;
        }
    };
    let summary = match crate::api::lsmp(cli.ctx, Options { pid, sudo: sudo.get() }) {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    if as_json.get() {
        let _ = encode(cli, &summary);
        return 0;
    }
    let _ = write_lsmp(cli.stdout, pid, &summary);
    0
}

/// Go's `printLsmp`.
pub fn write_lsmp(w: &mut dyn Write, pid: i64, s: &Summary) -> io::Result<()> {
    writeln!(w, "=== lsmp Mach ports (pid {pid}) ===")?;
    writeln!(w, "  total ports: {}", s.total_ports)?;
    writeln!(w, "  recv:      {}", s.recv_rights)?;
    writeln!(w, "  send:      {}", s.send_rights)?;
    writeln!(w, "  send-once: {}", s.send_once_rights)?;
    writeln!(w, "  port-sets: {}", s.port_sets)?;
    for n in &s.notes {
        writeln!(w, "  ! {n}")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
