//! `spectra playbook` (`cmd/spectra/playbook.go`): the built-in diagnostic playbooks, listed,
//! shown, or reduced to their command plan, and `playbook fseventsd-leak`, which runs its
//! analysis on a live snapshot and the backupd error log ([`Source`]).

use std::io::{self, BufRead, Write};

use spectra_base::gojson::GoDuration;
use spectra_macos::logquery::{LogResult, Query};
use spectra_rules::playbook::{self as playbook, Catalog, FseventsdLeakReport, Playbook};
use spectra_store::snapshot::Snapshot;

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::FlagSet;
use crate::process::truncate;
use crate::rules::encode;

#[cfg(test)]
mod tests;

/// What `playbook fseventsd-leak` analyzes: a live snapshot and the last day's backupd errors.
pub trait Source: Send + Sync {
    /// Go's `snapshot.Build` with apps, JVMs and updates skipped and APFS snapshots listed.
    fn snapshot(&self, ctx: &Ctx) -> Snapshot;
    /// Go's `logquery.Run` for backupd at Error and above over 24h, 50 rows; the error is the
    /// text Go prints after `warning: backupd log query failed: `.
    fn backupd_logs(&self, ctx: &Ctx) -> Result<LogResult, String>;
}

/// The real collectors on `ctx`'s seams.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostSource;

impl Source for HostSource {
    fn snapshot(&self, ctx: &Ctx) -> Snapshot {
        let opts = crate::snapshot::collect::Options { skip_apps: true, ..Default::default() };
        let extras =
            crate::snapshot::collect::Extras { skip_jvms: true, skip_updates: true, storage_snapshots: true, ..Default::default() };
        crate::snapshot::collect::live_with(ctx, &opts, &extras)
    }

    fn backupd_logs(&self, ctx: &Ctx) -> Result<LogResult, String> {
        let query = Query {
            os: ctx.os,
            process: "backupd".into(),
            min_level: "Error".into(),
            last: GoDuration(24 * 3_600_000_000_000),
            max_rows: 50,
            ..Query::default()
        };
        crate::logs::collect(ctx, &crate::logs::Options { query, grep: String::new() }).map_err(|e| e.message)
    }
}

/// A recorded snapshot and log answer, for replayed cases.
#[derive(Clone, Debug)]
pub struct FixedSource {
    pub snapshot: Snapshot,
    pub logs: Result<LogResult, String>,
}

impl Source for FixedSource {
    fn snapshot(&self, _: &Ctx) -> Snapshot {
        self.snapshot.clone()
    }

    fn backupd_logs(&self, _: &Ctx) -> Result<LogResult, String> {
        self.logs.clone()
    }
}

/// The fseventsd-leak analysis and the log query's failure, if any.
#[derive(Clone, Debug, PartialEq)]
pub struct FseventsdRun {
    pub report: FseventsdLeakReport,
    pub log_error: Option<String>,
}

/// `spectra playbook list`: the built-in catalog by ID, without the macOS-only playbooks off macOS.
pub fn list(os: spectra_base::hostos::Kind) -> Vec<Playbook> {
    playbook::for_os(playbook::default_catalog().list(), os)
}

/// `spectra playbook <id>`.
pub fn get(id: &str) -> Option<Playbook> {
    playbook::default_catalog().get(id)
}

/// `spectra playbook fseventsd-leak` (Go's `runFSEventsdLeakPlaybook` without the printing).
pub fn fseventsd_leak(ctx: &Ctx) -> FseventsdRun {
    let snap = ctx.playbook.snapshot(ctx);
    let (logs, log_error) = match ctx.playbook.backupd_logs(ctx) {
        Ok(l) => (l, None),
        Err(e) => (LogResult::default(), Some(e)),
    };
    FseventsdRun { report: playbook::analyze_fseventsd_leak(&snap, &logs), log_error }
}

/// Go's `playbookRunFlags`, taken out of the arguments wherever they appear.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct RunFlags {
    auto_fix: bool,
    non_interactive: bool,
    yes: bool,
}

fn extract_run_flags(args: &[String]) -> (Vec<String>, RunFlags) {
    let mut flags = RunFlags::default();
    let mut out = Vec::with_capacity(args.len());
    for a in args {
        match a.as_str() {
            "--auto-fix" => flags.auto_fix = true,
            "--non-interactive" => flags.non_interactive = true,
            "--yes" | "-y" => flags.yes = true,
            _ => out.push(a.clone()),
        }
    }
    (out, flags)
}

/// The `playbook` command.
pub const COMMAND: Command = Command::new("playbook", 260, "Show diagnostic playbooks and command plans", run);

/// Go's `runPlaybookWith`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let (args, run_flags) = extract_run_flags(args);
    let mut fs = FlagSet::new("spectra playbook");
    let as_json = fs.bool("json", false, "Emit JSON instead of human output");
    let commands_only = fs.bool("commands", false, "Show only command plan for a playbook");
    if fs.parse(&args, cli.stderr).is_err() {
        return 2;
    }
    if run_flags.auto_fix && run_flags.non_interactive && !run_flags.yes {
        let _ = writeln!(cli.stderr, "--auto-fix cannot be combined with --non-interactive unless --yes is also passed");
        return 2;
    }
    let rest = fs.args().to_vec();
    if rest.is_empty() || rest[0] == "list" {
        return run_list(cli, as_json.get());
    }
    let id = &rest[0];
    let Some(pb) = crate::api::playbook(id) else {
        let _ = writeln!(cli.stderr, "unknown playbook {}", spectra_host::goerr::quote(id));
        let _ = write_usage(cli.stderr);
        return 2;
    };
    if id == "fseventsd-leak" && !commands_only.get() {
        return run_fseventsd(cli, as_json.get(), run_flags);
    }
    if as_json.get() {
        let _ = encode(cli.stdout, &pb);
        return 0;
    }
    if commands_only.get() {
        let _ = write_commands(cli.stdout, &pb);
        return 0;
    }
    let _ = write_playbook(cli.stdout, &pb);
    0
}

fn run_fseventsd(cli: &mut Cli<'_>, as_json: bool, flags: RunFlags) -> i32 {
    let run = crate::api::playbook_fseventsd_leak(cli.ctx);
    if let Some(e) = &run.log_error {
        let _ = writeln!(cli.stderr, "warning: backupd log query failed: {e}");
    }
    if as_json {
        let _ = encode(cli.stdout, &run.report);
        return 0;
    }
    let _ = write_fseventsd_report(cli.stdout, &run.report);
    if flags.auto_fix {
        return auto_fix(cli, flags, &run.report);
    }
    0
}

/// Go's `printFSEventsdLeakReport`.
pub fn write_fseventsd_report(w: &mut dyn Write, r: &FseventsdLeakReport) -> io::Result<()> {
    if !r.exit_reason.is_empty() {
        return writeln!(w, "{}", r.exit_reason);
    }
    writeln!(w, "=> {}: {}", if r.matched { "Match" } else { "No match" }, r.rule_id)?;
    let s = &r.signals;
    writeln!(w, "   - fseventsd RSS: {}", playbook::format_bytes(s.fseventsd_rss_bytes))?;
    writeln!(w, "   - swap used: {:.1}% of physical memory", s.swap_ratio * 100.0)?;
    writeln!(w, "   - TM destinations: {}", s.tm_destination_count)?;
    writeln!(w, "   - backupd-auto: {}", if s.backupd_auto_loaded { "loaded" } else { "not loaded" })?;
    writeln!(w, "   - MSUPrepareUpdate snapshot: {}", if s.msu_prepare_snapshot { "yes" } else { "no" })?;
    writeln!(
        w,
        "   - backupd error rate: {}",
        playbook::format_backupd_error_rate(s.backupd_error_count, GoDuration(24 * 3_600_000_000_000))
    )?;
    if !r.remediation.is_empty() {
        writeln!(w, "Remediation:")?;
        for cmd in &r.remediation {
            writeln!(w, "   {cmd}")?;
        }
    }
    Ok(())
}

/// Go's `handleFSEventsdAutoFix`: confirms (unless `--yes`) and lists the remediation; nothing
/// is executed.
fn auto_fix(cli: &mut Cli<'_>, flags: RunFlags, r: &FseventsdLeakReport) -> i32 {
    if !r.matched {
        let _ = writeln!(cli.stdout, "auto-fix skipped: playbook did not match");
        return 0;
    }
    if !flags.yes {
        let _ = write!(cli.stdout, "Apply remediation through spectra-helper? [y/N] ");
        // stdout is line-buffered; Go's is not, so the prompt shows before the read.
        let _ = cli.stdout.flush();
        let mut answer = String::new();
        let _ = io::BufReader::new(cli.ctx.stdin.reader()).read_line(&mut answer);
        let answer = answer.trim();
        if !answer.eq_ignore_ascii_case("y") && !answer.eq_ignore_ascii_case("yes") {
            let _ = writeln!(cli.stdout, "auto-fix cancelled");
            return 0;
        }
    }
    let _ = writeln!(cli.stdout, "confirmed remediation commands:");
    for cmd in &r.remediation {
        let _ = writeln!(cli.stdout, "   {cmd}");
    }
    0
}

/// Go's `runPlaybookList`.
fn run_list(cli: &mut Cli<'_>, as_json: bool) -> i32 {
    let rows = crate::api::playbook_list(cli.ctx.os);
    if as_json {
        let _ = encode(cli.stdout, &rows);
        return 0;
    }
    if rows.is_empty() {
        let _ = writeln!(cli.stderr, "no playbooks registered");
        return 0;
    }
    let _ = write_list(cli.stdout, &rows);
    0
}

fn write_list(w: &mut dyn Write, rows: &[Playbook]) -> io::Result<()> {
    writeln!(w, "{:<18}  {:<22}  SYMPTOM", "ID", "TITLE")?;
    writeln!(w, "{}", "-".repeat(78))?;
    for pb in rows {
        writeln!(w, "{:<18}  {:<22}  {}", pb.id, truncate(&pb.title, 22), truncate(&pb.symptom, 34))?;
    }
    Ok(())
}

/// Go's `printPlaybook`.
pub fn write_playbook(w: &mut dyn Write, pb: &Playbook) -> io::Result<()> {
    writeln!(w, "# {}\n", pb.title)?;
    writeln!(w, "id:      {}", pb.id)?;
    writeln!(w, "symptom: {}", pb.symptom)?;
    if !pb.description.is_empty() {
        writeln!(w, "\n{}", pb.description)?;
    }
    for (i, step) in pb.steps().iter().enumerate() {
        writeln!(w, "\n{}. {}", i + 1, step.title)?;
        if !step.purpose.is_empty() {
            writeln!(w, "   {}", step.purpose)?;
        }
        for cmd in step.commands() {
            write!(w, "   $ spectra {}", cmd.args().join(" "))?;
            if cmd.destructive {
                write!(w, "  # capture/pausing action")?;
            }
            if !cmd.description.is_empty() {
                write!(w, "\n     {}", cmd.description)?;
            }
            writeln!(w)?;
        }
        for sig in step.signals() {
            writeln!(w, "   - {}: {}", sig.name, sig.meaning)?;
        }
    }
    if !pb.references().is_empty() {
        writeln!(w, "\nReferences:")?;
        for r in pb.references() {
            writeln!(w, "  - {}: {}", r.title, r.path)?;
        }
    }
    Ok(())
}

/// Go's `printPlaybookCommands`.
pub fn write_commands(w: &mut dyn Write, pb: &Playbook) -> io::Result<()> {
    for step in pb.steps() {
        for cmd in step.commands() {
            writeln!(w, "spectra {}", cmd.args().join(" "))?;
        }
    }
    Ok(())
}

/// Go's `printPlaybookUsage`.
fn write_usage(w: &mut dyn Write) -> io::Result<()> {
    writeln!(w, "usage: spectra playbook [--json] [list|<id>]")?;
    writeln!(w, "   or: spectra playbook --commands <id>")?;
    writeln!(w, "   or: spectra playbook fseventsd-leak [--auto-fix] [--non-interactive --yes]")
}
