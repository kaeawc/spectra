//! `spectra issues` (`cmd/spectra/issues.go`): persisted findings from the recommendations engine
//! in `~/.spectra/spectra.db` (through `ctx.local`, with `ctx.clock` and `ctx.ids` stamping
//! rows): list them, change their status, record fix attempts, and `check` (evaluate the rules
//! and file what fires).

use std::io::{self, Write};

use spectra_rules::issues::{self as issueflow, CheckOptions, Service, SnapshotSource};
use spectra_rules::rules;
use spectra_store::snapshot::Snapshot;
use spectra_store::store::{self, AppliedFixInput, AppliedFixRow, Db, IssueRow, IssueStatus};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::FlagSet;
use crate::process::truncate;
use crate::rules::{CatalogOptions, encode};

#[cfg(test)]
mod tests;

/// Why an issues command failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The database could not be located or opened; Go prints the text alone.
    Open(String),
    /// The operation failed; Go prints it after the subcommand's own prefix.
    Failed(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Open(s) | Error::Failed(s) => f.write_str(s),
        }
    }
}

impl std::error::Error for Error {}

/// Go's `openIssuesDB`: the default database with this context's clock and ids, and the machine
/// UUID of its most recent snapshot ("local" when there is none).
pub fn open_db(ctx: &Ctx) -> Result<(Db, String), Error> {
    let path = store::default_path(ctx.env.as_ref()).map_err(|e| Error::Open(e.to_string()))?;
    let opts = store::Options { clock: Some(ctx.clock.clone()), ids: Some(ctx.ids.clone()) };
    let db = Db::open_with_options(&ctx.local.path(&path), opts).map_err(|e| Error::Open(e.to_string()))?;
    let machine =
        db.list_snapshots("").ok().and_then(|rows| rows.into_iter().next()).map_or_else(|| "local".to_string(), |r| r.machine_uuid);
    Ok((db, machine))
}

fn failed(e: impl std::fmt::Display) -> Error {
    Error::Failed(e.to_string())
}

/// `issues list`: this machine's issues, `status` "" for every status.
pub fn list(ctx: &Ctx, status: &str) -> Result<Vec<IssueRow>, Error> {
    let (db, machine) = open_db(ctx)?;
    Service::new(&db).list(&machine, status).map_err(failed)
}

/// `issues update|acknowledge|dismiss`.
pub fn update(ctx: &Ctx, id: &str, status: IssueStatus) -> Result<(), Error> {
    let (db, _) = open_db(ctx)?;
    Service::new(&db).update(id, status).map_err(failed)
}

/// `issues record-fix`: the new fix record's id.
pub fn record_fix(ctx: &Ctx, fix: &AppliedFixInput) -> Result<String, Error> {
    let (db, _) = open_db(ctx)?;
    Service::new(&db).record_fix(fix).map_err(failed)
}

/// `issues fix-history`.
pub fn fix_history(ctx: &Ctx, issue_id: &str) -> Result<Vec<AppliedFixRow>, Error> {
    let (db, _) = open_db(ctx)?;
    Service::new(&db).fix_history(issue_id).map_err(failed)
}

/// What `issues check` evaluates.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CheckRequest {
    /// `--snapshot`: a stored snapshot by id; "" captures (and stores) a live one.
    pub snapshot_id: String,
    pub catalog: CatalogOptions,
}

/// What `issues check` found: the findings it filed and the catalog's override warnings.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CheckReport {
    pub result: issueflow::CheckResult,
    pub override_warnings: Vec<String>,
}

/// The CLI's snapshot source (Go's `cliSnapshotSource`).
struct CtxSnapshots<'a>(&'a Ctx);

impl SnapshotSource for CtxSnapshots<'_> {
    fn live(&self) -> Result<Snapshot, String> {
        Ok(self.0.live_snapshot.capture(self.0))
    }

    fn stored(&self, id: &str) -> Result<Snapshot, String> {
        crate::rules::load_stored_snapshot(self.0, id)
    }
}

/// `issues check` (Go's `runIssuesCheck` without the printing). The override warnings of a
/// catalog that loaded are returned with the error too, since Go prints them before failing.
pub fn check(ctx: &Ctx, req: &CheckRequest) -> Result<CheckReport, (Error, Vec<String>)> {
    let catalog = crate::rules::load_catalog(ctx, &req.catalog).map_err(|e| (Error::Failed(e), Vec::new()))?;
    let warnings = catalog.warnings;
    let (db, _) = open_db(ctx).map_err(|e| (e, warnings.clone()))?;
    let source = CtxSnapshots(ctx);
    let engine = |s: &Snapshot| rules::evaluate(s, &catalog.rules);
    let svc = Service { store: &db, snapshot_store: Some(&db), snapshots: Some(&source), engine: Some(&engine) };
    match svc.check(&CheckOptions { snapshot_id: req.snapshot_id.clone() }) {
        Ok(result) => Ok(CheckReport { result, override_warnings: warnings }),
        Err(e) => Err((failed(e), warnings)),
    }
}

/// Go's `fileLeakIssues` through `openIssuesDB`: files heap leak suspects as issues against this
/// machine, with no snapshot. The error is the full line Go prints.
pub fn file_leak_issues(ctx: &Ctx, findings: &[store::FindingInput]) -> Result<Vec<String>, String> {
    let (db, machine) = open_db(ctx).map_err(|e| format!("open issues db: {e}"))?;
    db.upsert_issues(&machine, "", findings).map_err(|e| {
        let text = e.to_string();
        if text.contains("FOREIGN KEY constraint failed") {
            return "file leak-suspect issues: this host is not registered in the Spectra database; run `spectra issues check` once (or take a snapshot) and retry".to_string();
        }
        format!("file leak-suspect issues: {text}")
    })
}

/// The `issues` command.
pub const COMMAND: Command = Command::new("issues", 290, "List, check, or update persisted issues from the recommendations engine", run);

/// Go's `issuesSubcommands` and `runIssues`: a subcommand by name, otherwise `list`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    if let Some(first) = args.first().filter(|a| !a.starts_with('-')) {
        let rest = &args[1..];
        match first.as_str() {
            "list" => return run_list(cli, rest),
            "update" => return run_update(cli, rest),
            "acknowledge" => return run_set_status(cli, rest, "acknowledge", IssueStatus::Acknowledged),
            "dismiss" => return run_set_status(cli, rest, "dismiss", IssueStatus::Dismissed),
            "record-fix" => return run_record_fix(cli, rest),
            "fix-history" => return run_fix_history(cli, rest),
            "check" => return run_check(cli, rest),
            _ => {}
        }
    }
    run_list(cli, args)
}

fn print_error(cli: &mut Cli<'_>, prefix: &str, e: &Error) -> i32 {
    let _ = match e {
        Error::Open(s) => writeln!(cli.stderr, "{s}"),
        Error::Failed(s) => writeln!(cli.stderr, "{prefix}{s}"),
    };
    1
}

/// The rows as a JSON array, `[]` when there are none (Go printed `null`; #1027).
fn encode_rows<T: serde::Serialize>(cli: &mut Cli<'_>, rows: &[T]) {
    let _ = encode(cli.stdout, rows);
}

fn run_list(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra issues list");
    let as_json = fs.bool("json", false, "Emit JSON");
    let status = fs.string("status", "", "Filter by status: open, acknowledged, dismissed, fixed, closed");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let status = status.get();
    let rows = match crate::api::issues_list(cli.ctx, &status) {
        Ok(r) => r,
        Err(e) => return print_error(cli, "", &e),
    };
    if as_json.get() {
        encode_rows(cli, &rows);
        return 0;
    }
    let _ = write_list(cli.stdout, &status, &rows);
    0
}

fn write_list(w: &mut dyn Write, status: &str, rows: &[IssueRow]) -> io::Result<()> {
    if rows.is_empty() {
        if status.is_empty() {
            return writeln!(w, "no issues \u{2014} run `spectra issues check` to evaluate rules");
        }
        return writeln!(w, "no {status} issues");
    }
    writeln!(w, "{:<20}  {:<8}  {:<10}  {:<30}  MESSAGE", "ID", "SEVERITY", "STATUS", "RULE")?;
    writeln!(w, "{}", "-".repeat(100))?;
    for r in rows {
        let msg = if r.subject.is_empty() { r.message.clone() } else { format!("[{}] {}", r.subject, r.message) };
        writeln!(
            w,
            "{:<20}  {:<8}  {:<10}  {:<30}  {}",
            truncate(&r.id, 20),
            r.severity,
            r.status,
            truncate(&r.rule_id, 30),
            truncate(&msg, 60)
        )?;
    }
    writeln!(w, "\n{} issue(s)", rows.len())
}

fn run_update(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra issues update");
    let status = fs.string("status", "", "New status: open, acknowledged, dismissed, fixed, closed");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() == 0 || status.get().is_empty() {
        let _ = writeln!(cli.stderr, "usage: spectra issues update --status <status> <issue-id>");
        return 2;
    }
    let new_status = match store::parse_issue_status(&status.get()) {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(cli.stderr, "spectra issues update: {e}");
            return 2;
        }
    };
    let id = fs.arg(0).to_string();
    if let Err(e) = crate::api::issues_update(cli.ctx, &id, new_status) {
        return print_error(cli, &format!("update {}: ", spectra_host::goerr::quote(&id)), &e);
    }
    let _ = writeln!(cli.stdout, "issue {id} \u{2192} {}", new_status.as_str());
    0
}

fn run_set_status(cli: &mut Cli<'_>, args: &[String], verb: &str, status: IssueStatus) -> i32 {
    let mut fs = FlagSet::new(format!("spectra issues {verb}"));
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() == 0 {
        let _ = writeln!(cli.stderr, "usage: spectra issues {verb} <issue-id>");
        return 2;
    }
    let id = fs.arg(0).to_string();
    if let Err(e) = crate::api::issues_update(cli.ctx, &id, status) {
        return print_error(cli, &format!("{verb} {}: ", spectra_host::goerr::quote(&id)), &e);
    }
    let _ = writeln!(cli.stdout, "issue {id} \u{2192} {}", status.as_str());
    0
}

fn run_record_fix(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra issues record-fix");
    let applied_by = fs.string("applied-by", "", "Actor that applied the fix");
    let command = fs.string("command", "", "Command or action taken");
    let output = fs.string("output", "", "Command output or result note");
    let exit_code = fs.int("exit-code", 0, "Command exit code");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() == 0 {
        let _ = writeln!(
            cli.stderr,
            "usage: spectra issues record-fix [--applied-by user] [--command cmd] [--output text] [--exit-code code] <issue-id>"
        );
        return 2;
    }
    let issue = fs.arg(0).to_string();
    let fix = AppliedFixInput {
        issue_id: issue.clone(),
        applied_by: applied_by.get(),
        command: command.get(),
        output: output.get(),
        exit_code: exit_code.get(),
    };
    match crate::api::issues_record_fix(cli.ctx, &fix) {
        Ok(id) => {
            let _ = writeln!(cli.stdout, "recorded fix {id} for issue {issue}");
            0
        }
        Err(e) => print_error(cli, &format!("record fix for {}: ", spectra_host::goerr::quote(&issue)), &e),
    }
}

fn run_fix_history(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra issues fix-history");
    let as_json = fs.bool("json", false, "Emit JSON");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() == 0 {
        let _ = writeln!(cli.stderr, "usage: spectra issues fix-history [--json] <issue-id>");
        return 2;
    }
    let issue = fs.arg(0).to_string();
    let rows = match crate::api::issues_fix_history(cli.ctx, &issue) {
        Ok(r) => r,
        Err(e) => return print_error(cli, &format!("fix history for {}: ", spectra_host::goerr::quote(&issue)), &e),
    };
    if as_json.get() {
        encode_rows(cli, &rows);
        return 0;
    }
    let _ = write_fix_history(cli.stdout, &issue, &rows);
    0
}

fn write_fix_history(w: &mut dyn Write, issue: &str, rows: &[AppliedFixRow]) -> io::Result<()> {
    if rows.is_empty() {
        return writeln!(w, "no fix history for issue {issue}");
    }
    writeln!(w, "{:<20}  {:<20}  {:<12}  {:<8}  COMMAND", "ID", "APPLIED_AT", "APPLIED_BY", "EXIT")?;
    writeln!(w, "{}", "-".repeat(90))?;
    for r in rows {
        writeln!(
            w,
            "{:<20}  {:<20}  {:<12}  {:<8}  {}",
            truncate(&r.id, 20),
            crate::owner::rfc3339(&r.applied_at),
            truncate(&r.applied_by, 12),
            r.exit_code,
            truncate(&r.command, 60)
        )?;
    }
    writeln!(w, "\n{} fix attempt(s)", rows.len())
}

fn run_check(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra issues check");
    let as_json = fs.bool("json", false, "Emit findings JSON");
    let snap_id = fs.string("snapshot", "", "Evaluate against a stored snapshot by ID (default: live)");
    let config = fs.string("rules-config", "", "Path to spectra.yml rule overrides (default: ./spectra.yml if present)");
    let rule_paths = fs.string("rules", "", "Comma-separated YAML rule files or globs to load");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let req = CheckRequest {
        snapshot_id: snap_id.get(),
        catalog: CatalogOptions { config_path: config.get(), rule_paths: crate::rules::split_rule_paths(cli.ctx, &rule_paths.get()) },
    };
    let report = match crate::api::issues_check(cli.ctx, &req) {
        Ok(r) => r,
        Err((e, warnings)) => {
            warn(cli, &warnings);
            return print_error(cli, "issues check: ", &e);
        }
    };
    warn(cli, &report.override_warnings);
    let findings = &report.result.findings;
    if as_json.get() {
        encode_rows(cli, findings);
        return 0;
    }
    if findings.is_empty() {
        let _ = writeln!(cli.stdout, "no findings \u{2014} all rules passed");
        return 0;
    }
    let _ = crate::rules::write_findings(cli.stdout, findings);
    0
}

fn warn(cli: &mut Cli<'_>, warnings: &[String]) {
    for w in warnings {
        let _ = writeln!(cli.stderr, "warning: {w}");
    }
}
