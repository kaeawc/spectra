//! `spectra rules` (`cmd/spectra/rules.go`): evaluate the recommendations catalog against a live
//! or stored snapshot, and `rules list|explain|validate` over the catalog itself.
//!
//! The catalog is the built-in rules plus any `--rules` YAML files, with the `spectra.yml`
//! overrides applied ([`load_catalog`]); `spectra issues check` loads it the same way.

mod glob;

use std::io::{self, Write};
use std::path::Path;

use spectra_base::logger::{self, Logger};
use spectra_rules::rules::{self as rules, CatalogSummary, Finding, Rule};
use spectra_store::snapshot::Snapshot;
use spectra_store::store;

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::FlagSet;
use crate::process::truncate;
use crate::snapshot::RulesLiveOptions;

#[cfg(test)]
mod tests;

/// Where the catalog comes from (Go's `ruleCatalogOptions`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CatalogOptions {
    /// `--rules-config`: the overrides file; "" means `./spectra.yml` when it exists.
    pub config_path: String,
    /// `--rules`, already split and glob-expanded ([`split_rule_paths`]).
    pub rule_paths: Vec<String>,
}

/// A loaded catalog and the override warnings Go prints on stderr while loading it.
#[derive(Clone)]
pub struct Catalog {
    pub rules: Vec<Rule>,
    pub warnings: Vec<String>,
}

/// What `spectra rules` evaluates (Go's `runRules` flags).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// `--snapshot`: a stored snapshot by id; "" takes a live one.
    pub snapshot_id: String,
    pub catalog: CatalogOptions,
    /// `--thread-dump-pid`.
    pub thread_dump_pids: Vec<i64>,
    /// `--assess-gatekeeper`.
    pub assess_gatekeeper: bool,
}

/// What `spectra rules` found.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Report {
    pub findings: Vec<Finding>,
    /// The catalog's override warnings, printed on stderr in every mode.
    pub override_warnings: Vec<String>,
    /// The snapshot's degraded-collection warnings, printed on stderr in text mode.
    pub snapshot_warnings: Vec<String>,
}

/// Go's `rules.SplitRulePaths` with `filepath.Glob` over `ctx.fs`.
pub fn split_rule_paths(ctx: &Ctx, raw: &str) -> Vec<String> {
    rules::split_rule_paths(raw, &|pattern| glob::glob(ctx.fs.as_ref(), pattern).unwrap_or_default())
}

/// Go's `loadRuleCatalogWithOptions`: the built-in and YAML rules, with the overrides file
/// applied. A missing default `spectra.yml` is fine; a missing explicit one is an error.
pub fn load_catalog(ctx: &Ctx, opts: &CatalogOptions) -> Result<Catalog, String> {
    let catalog = rules::load_catalog(&[
        &rules::BuiltinCatalogSource { seams: crate::fleet::seams(ctx) },
        &rules::YamlFileCatalogSource { fs: ctx.fs.clone(), paths: opts.rule_paths.clone() },
    ])
    .map_err(|e| e.to_string())?;
    let (path, explicit) = if opts.config_path.is_empty() { ("spectra.yml", false) } else { (opts.config_path.as_str(), true) };
    let overrides = match ctx.fs.read(Path::new(path)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound && !explicit => return Ok(Catalog { rules: catalog, warnings: Vec::new() }),
        Err(_) => return Err(rules::load_overrides(ctx.fs.as_ref(), path).err().map(|e| e.to_string()).unwrap_or_default()),
        Ok(data) => rules::parse_overrides(&data).map_err(|e| e.to_string())?,
    };
    let warnings = rules::override_warnings(&overrides, &catalog);
    Ok(Catalog { rules: rules::apply_overrides(catalog, &overrides), warnings })
}

/// Go's `loadStoredSnapshot`: the stored snapshot `id`, decoded from its JSON blob.
pub fn load_stored_snapshot(ctx: &Ctx, id: &str) -> Result<Snapshot, String> {
    let path = store::default_path(ctx.env.as_ref()).map_err(|e| e.to_string())?;
    let db = store::Db::open(&ctx.local.path(&path)).map_err(|e| e.to_string())?;
    let q = spectra_host::goerr::quote(id);
    let raw = match db.get_snapshot_json(id) {
        Ok(Some(raw)) => raw,
        Ok(None) => return Err(format!("snapshot {q} has no JSON blob (taken before this version)")),
        Err(e) => return Err(format!("snapshot {q}: {e}")),
    };
    crate::fleet::decode_snapshot(&raw).map_err(|e| format!("unmarshal snapshot {q}: {e}"))
}

/// Go's `attachCLIHistory`: saves the snapshot's JVM and open-fd samples and loads their recent
/// history so the trend rules engage. Failures only reach the debug log.
fn attach_cli_history(ctx: &Ctx, log: &dyn Logger, snap: &mut Snapshot) {
    if snap.jvms.is_empty() && !snap.processes.iter().any(|p| p.open_fds > 0) {
        return;
    }
    let path = match store::default_path(ctx.env.as_ref()) {
        Ok(path) => path,
        Err(e) => {
            log.debug("rules: history unavailable, cannot resolve store path", &[("error", e.to_string().into())]);
            return;
        }
    };
    let db = match store::Db::open(&ctx.local.path(&path)) {
        Ok(db) => db,
        Err(e) => {
            log.debug(
                "rules: history unavailable, cannot open store",
                &[("path", path.display().to_string().into()), ("error", e.to_string().into())],
            );
            return;
        }
    };
    if let Err(e) = db.attach_jvm_history(snap) {
        log.debug("rules: jvm history incomplete", &[("error", e.to_string().into())]);
    }
    if let Err(e) = db.attach_fd_history(snap) {
        log.debug("rules: fd history incomplete", &[("error", e.to_string().into())]);
    }
}

/// Go's `threadDumpPIDsFlag`: thread dumps describe the live process, so they cannot be combined
/// with a stored snapshot.
pub fn thread_dump_pids_flag(raw: &str, snapshot_id: &str) -> Result<Vec<i64>, String> {
    let pids = parse_pid_list(raw).map_err(|e| format!("--thread-dump-pid: {e}"))?;
    if !pids.is_empty() && !snapshot_id.is_empty() {
        return Err("--thread-dump-pid requires a live snapshot, not --snapshot".into());
    }
    Ok(pids)
}

/// Go's `parsePIDList`: comma-separated positive pids; empty input is none.
pub fn parse_pid_list(raw: &str) -> Result<Vec<i64>, String> {
    let mut pids = Vec::new();
    for field in raw.split(',') {
        let field = field.trim();
        if field.is_empty() {
            continue;
        }
        match spectra_host::goerr::parse_int(field) {
            Ok(pid) if pid > 0 => pids.push(pid),
            _ => return Err(format!("invalid pid {}", spectra_host::goerr::quote(field))),
        }
    }
    Ok(pids)
}

/// Runs `opts` (Go's `runRules` without the printing). Errors are the text after `rules: `.
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<Report, String> {
    collect_logged(ctx, &*logger::discard(), opts)
}

/// [`collect`] with the debug records of `--verbose` going to `log`.
pub fn collect_logged(ctx: &Ctx, log: &dyn Logger, opts: &Options) -> Result<Report, String> {
    let mut snap = if opts.snapshot_id.is_empty() {
        let live = RulesLiveOptions { thread_dump_pids: opts.thread_dump_pids.clone(), assess_gatekeeper: opts.assess_gatekeeper };
        ctx.live_snapshot.capture_for_rules(ctx, &live)
    } else {
        load_stored_snapshot(ctx, &opts.snapshot_id)?
    };
    let catalog = load_catalog(ctx, &opts.catalog)?;
    attach_cli_history(ctx, log, &mut snap);
    let findings = rules::evaluate(&snap, &catalog.rules);
    Ok(Report { findings, override_warnings: catalog.warnings, snapshot_warnings: snap.warnings })
}

/// Go's `rules.SummarizeCatalog` over the loaded catalog, with its override warnings.
pub fn list(ctx: &Ctx, opts: &CatalogOptions) -> Result<(Vec<CatalogSummary>, Vec<String>), String> {
    let catalog = load_catalog(ctx, opts)?;
    Ok((rules::summarize_catalog(&catalog.rules), catalog.warnings))
}

/// Go's `runRulesValidate` check: the YAML files load next to the built-ins.
pub fn validate(ctx: &Ctx, paths: &[String]) -> Result<(), String> {
    rules::load_catalog(&[
        &rules::BuiltinCatalogSource { seams: crate::fleet::seams(ctx) },
        &rules::YamlFileCatalogSource { fs: ctx.fs.clone(), paths: paths.to_vec() },
    ])
    .map(|_| ())
    .map_err(|e| e.to_string())
}

fn warn(cli: &mut Cli<'_>, warnings: &[String]) {
    for w in warnings {
        let _ = writeln!(cli.stderr, "warning: {w}");
    }
}

/// The `rules` command.
pub const COMMAND: Command = Command::new("rules", 280, "Evaluate recommendations rules against a snapshot", run);

/// Go's `runRules`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    match args.first().filter(|a| !a.starts_with('-')).map(String::as_str) {
        Some("validate") => return run_validate(cli, &args[1..]),
        Some("list") => return run_list(cli, &args[1..]),
        Some("explain") => return run_explain(cli, &args[1..]),
        _ => {}
    }
    let mut fs = FlagSet::new("spectra rules");
    let as_json = fs.bool("json", false, "Emit JSON instead of a human summary");
    let snap_id = fs.string("snapshot", "", "Evaluate against a stored snapshot by ID (default: take a live snapshot)");
    let config = fs.string("rules-config", "", "Path to spectra.yml rule overrides (default: ./spectra.yml if present)");
    let rule_paths = fs.string("rules", "", "Comma-separated YAML rule files or globs to load");
    let dump_pids = fs.string("thread-dump-pid", "", "Comma-separated JVM PIDs to capture a thread dump for (enables jvm-deadlock)");
    let gatekeeper = fs.bool(
        "assess-gatekeeper",
        false,
        "Run the real spctl Gatekeeper assessment so app-gatekeeper-rejected can fire (slow; serialized, 15s timeout per app)",
    );
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let thread_dump_pids = match thread_dump_pids_flag(&dump_pids.get(), &snap_id.get()) {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(cli.stderr, "rules: {e}");
            return 2;
        }
    };
    let opts = Options {
        snapshot_id: snap_id.get(),
        catalog: CatalogOptions { config_path: config.get(), rule_paths: split_rule_paths(cli.ctx, &rule_paths.get()) },
        thread_dump_pids,
        assess_gatekeeper: gatekeeper.get(),
    };
    let report = match collect_logged(cli.ctx, &*cli.logger, &opts) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(cli.stderr, "rules: {e}");
            return 1;
        }
    };
    warn(cli, &report.override_warnings);
    // Go logs while attaching history, after the catalog's warnings and before the findings.
    cli.flush_logs();
    if as_json.get() {
        let _ = encode(cli.stdout, &report.findings);
        return 0;
    }
    warn(cli, &report.snapshot_warnings);
    if report.findings.is_empty() {
        let _ = writeln!(cli.stdout, "no findings \u{2014} all rules passed");
        return 0;
    }
    let _ = write_findings(cli.stdout, &report.findings);
    0
}

/// Go's `json.NewEncoder` with `SetIndent("", "  ")`.
pub(crate) fn encode<T: serde::Serialize + ?Sized>(w: &mut dyn Write, v: &T) -> Result<(), spectra_base::gojson::Error> {
    spectra_base::gojson::Encoder { indent: true, escape_html: true }.encode(w, v)
}

/// Go's `printFindings`.
pub fn write_findings(w: &mut dyn Write, findings: &[Finding]) -> io::Result<()> {
    writeln!(w, "{:<8}  {:<30}  MESSAGE", "SEVERITY", "RULE")?;
    writeln!(w, "{}", "-".repeat(90))?;
    for f in findings {
        let msg = if f.subject.is_empty() { f.message.clone() } else { format!("[{}] {}", f.subject, f.message) };
        writeln!(w, "{:<8}  {:<30}  {msg}", f.severity.as_str(), truncate(&f.rule_id, 30))?;
    }
    writeln!(w, "\n{} finding(s)", findings.len())
}

fn catalog_flags(fs: &mut FlagSet) -> (crate::flags::Handle<String>, crate::flags::Handle<String>) {
    let config = fs.string("rules-config", "", "Path to spectra.yml rule overrides (default: ./spectra.yml if present)");
    let rule_paths = fs.string("rules", "", "Comma-separated YAML rule files or globs to load");
    (config, rule_paths)
}

/// Go's `runRulesValidate`.
fn run_validate(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra rules validate");
    let rule_paths = fs.string("rules", "", "Comma-separated YAML rule files or globs to validate");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let mut paths = split_rule_paths(cli.ctx, &rule_paths.get());
    if paths.is_empty() {
        paths = split_rule_paths(cli.ctx, &fs.args().join(","));
    }
    if paths.is_empty() {
        let _ = writeln!(cli.stderr, "usage: spectra rules validate --rules <rules.yml[,more.yml]>");
        return 2;
    }
    if let Err(e) = crate::api::rules_validate(cli.ctx, &paths) {
        let _ = writeln!(cli.stderr, "rules validate: {e}");
        return 1;
    }
    let _ = writeln!(cli.stdout, "validated {} rule file(s)", paths.len());
    0
}

/// Go's `runRulesList`.
fn run_list(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra rules list");
    let as_json = fs.bool("json", false, "Emit JSON");
    let (config, rule_paths) = catalog_flags(&mut fs);
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let opts = CatalogOptions { config_path: config.get(), rule_paths: split_rule_paths(cli.ctx, &rule_paths.get()) };
    let (summary, warnings) = match crate::api::rules_list(cli.ctx, &opts) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(cli.stderr, "rules list: {e}");
            return 1;
        }
    };
    warn(cli, &warnings);
    if as_json.get() {
        let _ = encode(cli.stdout, &summary);
        return 0;
    }
    let _ = write_list(cli.stdout, &summary);
    0
}

fn write_list(w: &mut dyn Write, summary: &[CatalogSummary]) -> io::Result<()> {
    writeln!(w, "{:<8}  {:<30}  SOURCE", "SEVERITY", "RULE")?;
    writeln!(w, "{}", "-".repeat(80))?;
    for row in summary {
        writeln!(w, "{:<8}  {:<30}  {}", row.severity.as_str(), truncate(&row.id, 30), row.source)?;
    }
    writeln!(w, "\n{} rule(s)", summary.len())
}

/// Go's `runRulesExplain`.
fn run_explain(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra rules explain");
    let as_json = fs.bool("json", false, "Emit JSON");
    let (config, rule_paths) = catalog_flags(&mut fs);
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 1 {
        let _ = writeln!(cli.stderr, "usage: spectra rules explain [--rules rules.yml] <rule-id>");
        return 2;
    }
    let opts = CatalogOptions { config_path: config.get(), rule_paths: split_rule_paths(cli.ctx, &rule_paths.get()) };
    let (summary, warnings) = match crate::api::rules_list(cli.ctx, &opts) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(cli.stderr, "rules explain: {e}");
            return 1;
        }
    };
    warn(cli, &warnings);
    let id = fs.arg(0).to_string();
    let Some(row) = summary.iter().find(|r| r.id == id) else {
        let _ = writeln!(cli.stderr, "rules explain: unknown rule {}", spectra_host::goerr::quote(&id));
        return 1;
    };
    if as_json.get() {
        let _ = encode(cli.stdout, row);
        return 0;
    }
    let _ = write_explain(cli.stdout, row);
    0
}

fn write_explain(w: &mut dyn Write, row: &CatalogSummary) -> io::Result<()> {
    writeln!(w, "Rule:     {}", row.id)?;
    writeln!(w, "Severity: {}", row.severity.as_str())?;
    writeln!(w, "Source:   {}", row.source)?;
    if !row.message.is_empty() {
        writeln!(w, "Message:  {}", row.message)?;
    }
    if !row.fix.is_empty() {
        writeln!(w, "Fix:      {}", row.fix)?;
    }
    Ok(())
}
