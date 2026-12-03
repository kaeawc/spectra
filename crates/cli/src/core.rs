//! `spectra core` (`cmd/spectra/core.go`): a crashed-process core described and the offline
//! analyzers that support it, through `spectra_macos::corefile`, and `core run`, which executes
//! one suggested `jhsdb` inspection through `ctx.runner`. The core and executables are read
//! through `ctx.fs`.

use std::io::{self, Write};

use spectra_base::proc::{Cmd, RunError};
use spectra_macos::corefile::{Inspector, JvmAnalyzer, Report, select_command};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::FlagSet;
use crate::web::encode_json;

const USAGE: &str = "usage: spectra core inspect [--json] [--exe <path>] <core-file>\n";
const RUN_USAGE: &str = "usage: spectra core run [--exe <path>] <jstack|jmap-histo> <core-file>\n";

/// What [`crate::api::core_inspect`] probes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub path: String,
    /// The crashed process's executable; empty resolves it from the core when it can.
    pub exe: String,
}

/// Go's `corefile.Inspector{Analyzers: {JVMAnalyzer}}.Inspect`.
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<Report, String> {
    Inspector { analyzers: vec![Box::new(JvmAnalyzer)], fs: ctx.fs.as_ref() }.inspect(&opts.path, &opts.exe)
}

/// The `core` command.
pub const COMMAND: Command = Command::new("core", 590, "Inspect crashed-process core files and suggest offline analyzers", run);

/// Go's `runCore`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        Some("inspect") => run_inspect(cli, &args[1..]),
        Some("run") => run_run(cli, &args[1..]),
        _ => {
            let _ = write!(cli.stderr, "{USAGE}       {}", &RUN_USAGE["usage: ".len()..]);
            2
        }
    }
}

fn run_inspect(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra core inspect");
    let as_json = fs.bool("json", false, "Emit JSON instead of a human summary");
    let exe = fs.string("exe", "", "Executable path for the crashed process");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 1 {
        let _ = cli.stderr.write_all(USAGE.as_bytes());
        return 2;
    }
    let report = match crate::api::core_inspect(cli.ctx, Options { path: fs.arg(0).to_string(), exe: exe.get() }) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    if as_json.get() {
        encode_json(cli, &report);
        return 0;
    }
    let _ = write_report(cli.stdout, &report);
    0
}

/// Go's `printCoreReport`.
pub fn write_report(w: &mut dyn Write, r: &Report) -> io::Result<()> {
    let a = &r.artifact;
    writeln!(w, "core:          {}", a.path)?;
    if !a.executable_path.is_empty() {
        let suffix = if a.executable_resolved { " (auto-resolved from core image; override with --exe)" } else { "" };
        writeln!(w, "executable:    {}{suffix}", a.executable_path)?;
    }
    writeln!(w, "format:        {}", if a.format.is_empty() { "unknown" } else { &a.format })?;
    if !a.architecture.is_empty() {
        writeln!(w, "architecture:  {}", a.architecture)?;
    }
    writeln!(w, "size:          {} bytes", a.size_bytes)?;
    if !r.runtime.is_empty() {
        writeln!(w, "runtime:       {}", r.runtime)?;
    }
    if !r.analyzers.is_empty() {
        writeln!(w, "analyzers:     {}", r.analyzers.join(", "))?;
    }
    for obs in &r.observations {
        writeln!(w, "{}: {}", obs.key, obs.value)?;
    }
    if r.commands.is_empty() {
        return Ok(());
    }
    writeln!(w)?;
    writeln!(w, "Suggested commands:")?;
    for cmd in &r.commands {
        let args: Vec<String> = cmd.args.iter().map(|a| shell_quote(a)).collect();
        writeln!(w, "  {} {}", cmd.tool, args.join(" "))?;
        if !cmd.purpose.is_empty() {
            writeln!(w, "    {}", cmd.purpose)?;
        }
    }
    Ok(())
}

/// Go's `shellQuote`: `strconv.Quote` unless every rune is a letter, digit or one of `/.-_=:<>`.
pub fn shell_quote(arg: &str) -> String {
    if arg.chars().all(|r| r.is_ascii_alphanumeric() || "/.-_=:<>".contains(r)) {
        return arg.to_string();
    }
    spectra_host::goerr::quote(arg)
}

fn run_run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra core run");
    let exe = fs.string("exe", "", "Executable path for the crashed process");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 2 {
        let _ = cli.stderr.write_all(RUN_USAGE.as_bytes());
        return 2;
    }
    let (action, core) = (fs.arg(0).to_string(), fs.arg(1).to_string());
    core_run(cli, &action, &core, &exe.get())
}

/// Go's `coreRun`: inspects the core, picks the requested command and runs it, its output going
/// to stdout and stderr.
fn core_run(cli: &mut Cli<'_>, action: &str, core: &str, exe: &str) -> i32 {
    let report = match collect(cli.ctx, &Options { path: core.to_string(), exe: exe.to_string() }) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    if report.artifact.executable_path.is_empty() {
        let _ = writeln!(cli.stderr, "no executable resolved from the core; pass --exe <path>");
        return 1;
    }
    let Some(cmd) = select_command(&report, action) else {
        let _ = writeln!(cli.stderr, "unsupported action {} (want jstack or jmap-histo)", crate::flags::goconv::quote(action));
        return 2;
    };
    let c = Cmd::new(cmd.tool.clone(), cmd.args.iter().cloned());
    let stdout = &mut *cli.stdout;
    let result = cli.ctx.runner.run_streaming(&c, &mut |chunk| {
        let _ = stdout.write_all(chunk);
    });
    let err = match result {
        Ok(out) => {
            let _ = cli.stderr.write_all(&out.stderr);
            match out.exit_code {
                0 => None,
                -1 => Some("signal: killed".to_string()),
                code => Some(format!("exit status {code}")),
            }
        }
        Err(RunError::Spawn { source, .. }) if source.kind() == io::ErrorKind::Other => Some(source.to_string()),
        Err(e) => Some(spectra_macos::xpcattr::go_run_error(&cmd.tool, &e)),
    };
    if let Some(e) = err {
        let _ = writeln!(cli.stderr, "{} {action} failed: jhsdb: {e}", cmd.tool);
        return 1;
    }
    0
}

#[cfg(test)]
mod tests;
