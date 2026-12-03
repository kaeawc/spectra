//! `spectra help` (Go's `runHelp` in `cmd/spectra/main.go`).

use std::io::Write;

use crate::api::Cli;
use crate::command::{self, Command};

/// The `help` command.
pub const COMMAND: Command = Command::new("help", 660, "Show this help text", run);

fn run(cli: &mut Cli<'_>, _args: &[String]) -> i32 {
    write(cli.stdout);
    0
}

/// Writes the help text. Output errors are ignored, as Go's `fmt.Fprintln` calls are.
pub fn write(w: &mut dyn Write) {
    let _ = write_text(w);
}

fn write_text(w: &mut dyn Write) -> std::io::Result<()> {
    writeln!(w, "Spectra — macOS app diagnostics and JVM-aware debugging.")?;
    writeln!(w)?;
    writeln!(w, "Usage: spectra <subcommand> [flags] [args]")?;
    writeln!(w)?;
    writeln!(w, "Global flags:")?;
    writeln!(w, "  --verbose, --debug   Log enhancement/collection failures to stderr (or set SPECTRA_DEBUG)")?;
    writeln!(w, "  --no-daemon         Do not use the daemon for alerts, whatswrong, load and idle")?;
    writeln!(w)?;
    subcommands_text(w)?;
    writeln!(w)?;
    writeln!(w, "Flag-only invocations route to `inspect`:")?;
    writeln!(w, "  spectra /Applications/Slack.app")?;
    writeln!(w, "  spectra --all -v")?;
    writeln!(w, "  spectra list -v")?;
    writeln!(w, "  spectra --json /Applications/Cursor.app")
}

/// Writes the `Subcommands:` section alone, as the unknown-subcommand error lists it.
pub fn write_subcommands(w: &mut dyn Write) {
    let _ = subcommands_text(w);
}

fn subcommands_text(w: &mut dyn Write) -> std::io::Result<()> {
    writeln!(w, "Subcommands:")?;
    for sc in command::in_help_order() {
        let mac_only = if sc.darwin_gate().is_some() { " [macOS only]" } else { "" };
        // Go's "%-10s": pad to ten characters, never truncate.
        writeln!(w, "  {:<10} {}{mac_only}", sc.name, sc.desc)?;
    }
    Ok(())
}

/// The help text `spectra help` prints.
pub fn text() -> String {
    let mut out = Vec::new();
    write(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}
