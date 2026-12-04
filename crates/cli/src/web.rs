//! `spectra web` (`cmd/spectra/web.go`): Electron and Chromium app diagnostics.
//!
//! - `asar-diff`: two apps' `app.asar` payloads diffed, with the npm packages, native add-ons and
//!   endpoints one has and the other lacks (`spectra_macos::asar` and `detect`);
//! - `fuses`: the Electron fuse wire and its risks (`spectra_macos::electronfuse`);
//! - `processes`: a running app's memory by Chromium role ([`processes`]);
//! - `symbolicate`: minified positions resolved through a source map ([`symbolicate`]);
//! - `leveldb-health`: the structure of LevelDB stores (`spectra_macos::leveldbcheck`).
//!
//! Files come from `ctx.fs`, the inspection's tools from `ctx.runner`.

pub mod processes;
pub mod symbolicate;

use std::io::{self, Write};
use std::path::Path;

use serde::Serialize;
use spectra_base::gojson::{self, Encoder};
use spectra_macos::asar::{self, Archive, Diff};
use spectra_macos::detect::{self, Deps, gopath};
use spectra_macos::electronfuse::{self, Config, Finding};
use spectra_macos::leveldbcheck::{self, FsDeps, Store};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::{FlagSet, goconv};
use crate::inspect::human_size;

const SUBCOMMANDS: &str = "asar-diff, fuses, processes, symbolicate, leveldb-health";

/// The `web` command.
pub const COMMAND: Command = Command::new("web", 610, "Diff an Electron app's app.asar payload between two versions", run);

/// Go's `runWebWithIO`: the first argument picks the subcommand unless it is a flag.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let (sub, rest) = match args.first() {
        Some(a) if !a.starts_with('-') => (a.as_str(), &args[1..]),
        _ => ("", args),
    };
    match sub {
        "asar-diff" => run_asar_diff(cli, rest),
        "fuses" => run_fuses(cli, rest),
        "processes" => processes::run(cli, rest),
        "symbolicate" => symbolicate::run(cli, rest),
        "leveldb-health" => run_leveldb_health(cli, rest),
        _ => {
            let _ = writeln!(cli.stderr, "unknown web subcommand {} (want: {SUBCOMMANDS})", goconv::quote(sub));
            2
        }
    }
}

/// Encodes `v` as Go's `json.NewEncoder` with `SetIndent("", "  ")`; a write error is reported
/// on stderr and exits 1.
pub(crate) fn encode_json<T: Serialize + ?Sized>(cli: &mut Cli<'_>, v: &T) -> i32 {
    if let Err(e) = (Encoder { indent: true, escape_html: true }).encode(&mut *cli.stdout, v) {
        let _ = writeln!(cli.stderr, "{e}");
        return 1;
    }
    0
}

/// Go's `os.ReadFile` error: the open fails, or reading a directory does.
pub fn read_file_error(path: &str, e: &io::Error) -> String {
    const EISDIR: i32 = 21;
    let op = if e.raw_os_error() == Some(EISDIR) { "read" } else { "open" };
    spectra_host::goerr::path_error(op, path, e)
}

/// Reads a whole file through `ctx.fs`, with Go's error text.
pub(crate) fn read_file(ctx: &Ctx, path: &str) -> Result<Vec<u8>, String> {
    ctx.fs.read(Path::new(path)).map_err(|e| read_file_error(path, &e))
}

/// `strings.TrimSuffix(filepath.Base(app), ".app")`.
fn app_name(app: &str) -> String {
    let base = gopath::base(app);
    base.strip_suffix(".app").unwrap_or(&base).to_string()
}

// --- asar-diff -----------------------------------------------------------------------------

/// What [`crate::web::collect_asar_diff`] compares: the older and the newer app.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AsarDiffOptions {
    pub old_app: String,
    pub new_app: String,
}

/// The version-independent inventory of one Electron app (Go's `asarPayload`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AsarPayload {
    pub app: String,
    pub archive: Archive,
    pub npm: Vec<String>,
    pub native: Vec<String>,
    pub endpoints: Vec<String>,
}

/// What `spectra web asar-diff` reports (Go's `webAsarDiff`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct AsarDiff {
    pub app_a: String,
    pub app_b: String,
    pub files: Diff,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub npm_added: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub npm_removed: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub native_added: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub native_removed: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub endpoints_added: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub endpoints_removed: Vec<String>,
}

/// Both apps' payloads (old first) and their difference. `Err` is the line Go prints.
pub fn collect_asar_diff(ctx: &Ctx, opts: &AsarDiffOptions) -> Result<AsarDiff, String> {
    let a = build_asar_payload(ctx, &opts.old_app)?;
    let b = build_asar_payload(ctx, &opts.new_app)?;
    Ok(compute_asar_diff(&a, &b))
}

/// Go's `buildAsarPayload`: the archive header, then an inspection with network scanning for
/// the npm packages and endpoints.
pub fn build_asar_payload(ctx: &Ctx, app_path: &str) -> Result<AsarPayload, String> {
    let asar_path = gopath::join(&[app_path, "Contents", "Resources", "app.asar"]);
    let archive = asar::parse_file(ctx.fs.as_ref(), &asar_path).map_err(|e| format!("{app_path}: {e}"))?;
    let deps = Deps { fs: ctx.fs.as_ref(), runner: ctx.runner.as_ref(), env: ctx.env.as_ref(), tz: &ctx.tz, now: ctx.clock.now() };
    let dopts =
        detect::Options { scan_network: true, assess_gatekeeper: false, os: ctx.os.resolve(), seal_cache: crate::cache::seal_cache(ctx) };
    let res = detect::detect_with(app_path, &dopts, &deps).map_err(|e| format!("inspect {app_path}: {e}"))?;
    Ok(AsarPayload {
        app: app_name(app_path),
        native: archive.native_module_paths(),
        archive,
        npm: res.dependencies.map(|d| d.npm_packages).unwrap_or_default(),
        endpoints: res.network_endpoints.unwrap_or_default(),
    })
}

/// Go's `computeWebAsarDiff`.
pub fn compute_asar_diff(a: &AsarPayload, b: &AsarPayload) -> AsarDiff {
    AsarDiff {
        app_a: a.app.clone(),
        app_b: b.app.clone(),
        files: asar::diff_archives(&a.archive, &b.archive),
        npm_added: set_subtract(&b.npm, &a.npm),
        npm_removed: set_subtract(&a.npm, &b.npm),
        native_added: set_subtract(&b.native, &a.native),
        native_removed: set_subtract(&a.native, &b.native),
        endpoints_added: set_subtract(&b.endpoints, &a.endpoints),
        endpoints_removed: set_subtract(&a.endpoints, &b.endpoints),
    }
}

/// Go's `setSubtract`: the items of `a` not in `b`, de-duplicated and sorted.
pub fn set_subtract(a: &[String], b: &[String]) -> Vec<String> {
    let out: std::collections::BTreeSet<&String> = a.iter().filter(|x| !b.contains(x)).collect();
    out.into_iter().cloned().collect()
}

fn asar_diff_usage(fs: &mut FlagSet) {
    fs.set_usage(Box::new(|_, out| {
        let _ = writeln!(out, "usage: spectra web asar-diff [--json] <oldApp.app> <newApp.app>");
        let _ = writeln!(out, "Diff two Electron apps' app.asar payloads: changed files and new npm/native/endpoint capabilities.");
    }));
}

/// Go's `runAsarDiff`.
fn run_asar_diff(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("web asar-diff");
    let as_json = fs.bool("json", false, "output JSON");
    asar_diff_usage(&mut fs);
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 2 {
        fs.usage(cli.stderr);
        return 2;
    }
    let opts = AsarDiffOptions { old_app: fs.arg(0).to_string(), new_app: fs.arg(1).to_string() };
    let diff = match collect_asar_diff(cli.ctx, &opts) {
        Ok(d) => d,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    if as_json.get() {
        return encode_json(cli, &diff);
    }
    let _ = write_asar_diff(cli.stdout, &diff);
    0
}

/// Go's `renderWebAsarDiff`.
pub fn write_asar_diff(w: &mut dyn Write, d: &AsarDiff) -> io::Result<()> {
    writeln!(w, "asar-diff {} -> {}", d.app_a, d.app_b)?;
    writeln!(w, "files: +{} added, -{} removed, ~{} changed", d.files.added.len(), d.files.removed.len(), d.files.changed.len())?;
    for (label, items) in [
        ("+ npm", &d.npm_added),
        ("- npm", &d.npm_removed),
        ("+ native", &d.native_added),
        ("- native", &d.native_removed),
        ("+ endpoint", &d.endpoints_added),
        ("- endpoint", &d.endpoints_removed),
    ] {
        for it in items {
            writeln!(w, "  {label} {it}")?;
        }
    }
    if d.npm_added.len() + d.native_added.len() + d.endpoints_added.len() == 0 && d.files.is_empty() {
        writeln!(w, "no changes")?;
    }
    Ok(())
}

// --- fuses ---------------------------------------------------------------------------------

/// What `spectra web fuses --json` prints (Go's `webFusesOutput`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct FusesReport {
    pub app: String,
    pub config: Config,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub findings: Vec<Finding>,
}

/// The framework binary inside an Electron app.
pub fn framework_binary(app: &str) -> String {
    gopath::join(&[app, "Contents", "Frameworks", "Electron Framework.framework", "Electron Framework"])
}

/// The fuse wire of `app`'s Electron Framework binary and its audit. `Err` is the line Go prints.
pub fn collect_fuses(ctx: &Ctx, app: &str) -> Result<FusesReport, String> {
    let data =
        read_file(ctx, &framework_binary(app)).map_err(|e| format!("{app}: not an Electron app or no Electron Framework binary: {e}"))?;
    let config = electronfuse::parse(&data).map_err(|e| match e {
        electronfuse::Error::NoSentinel => format!("{app}: no Electron fuse wire found in the framework binary"),
        other => format!("{app}: {other}"),
    })?;
    Ok(FusesReport { app: app_name(app), findings: config.audit(), config })
}

fn fuses_usage(fs: &mut FlagSet) {
    fs.set_usage(Box::new(|_, out| {
        let _ = writeln!(out, "usage: spectra web fuses [--json] <app.app>");
        let _ = writeln!(out, "Audit an Electron app's build-time security fuses (RunAsNode, inspect args, asar integrity).");
    }));
}

/// Go's `runWebFuses`.
fn run_fuses(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("web fuses");
    let as_json = fs.bool("json", false, "output JSON");
    fuses_usage(&mut fs);
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 1 {
        fs.usage(cli.stderr);
        return 2;
    }
    let report = match collect_fuses(cli.ctx, fs.arg(0)) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    if as_json.get() {
        return encode_json(cli, &report);
    }
    let _ = write_fuses(cli.stdout, &report);
    0
}

/// Go's `renderWebFuses`.
pub fn write_fuses(w: &mut dyn Write, r: &FusesReport) -> io::Result<()> {
    writeln!(w, "{} — Electron fuses (schema v{})", r.app, r.config.version)?;
    for f in &r.config.fuses {
        writeln!(w, "  {:<40} {}", f.name, f.status.as_str())?;
    }
    if r.findings.is_empty() {
        return writeln!(w, "\nno dangerous fuse configuration detected");
    }
    writeln!(w)?;
    for fd in &r.findings {
        writeln!(w, "  [{}] {}: {}", fd.severity, fd.fuse, fd.message)?;
    }
    Ok(())
}

// --- leveldb-health ------------------------------------------------------------------------

/// Each argument's stores (its own nested stores, or the argument itself when it holds none, so
/// a store whose CURRENT is missing is still reported), checked in order.
pub fn collect_leveldb_health(ctx: &Ctx, args: &[String]) -> leveldbcheck::Report {
    let deps = FsDeps(ctx.fs.as_ref());
    let mut paths = Vec::new();
    for arg in args {
        let found = leveldbcheck::discover(arg, &deps);
        if found.is_empty() {
            paths.push(arg.clone());
        } else {
            paths.extend(found);
        }
    }
    leveldbcheck::check(&paths, &deps)
}

/// Go's `runWebLevelDBHealth`.
fn run_leveldb_health(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra web leveldb-health");
    let as_json = fs.bool("json", false, "Emit JSON instead of a human summary");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() == 0 {
        let _ = writeln!(cli.stderr, "usage: spectra web leveldb-health [--json] <path>...  (a LevelDB store dir, or a parent to scan)");
        return 2;
    }
    let report = collect_leveldb_health(cli.ctx, fs.args());
    if as_json.get() {
        let _ = Encoder { indent: true, escape_html: true }.encode(&mut *cli.stdout, &report);
        return 0;
    }
    let _ = write_leveldb_health(cli.stdout, &report);
    0
}

/// Go's `renderLevelDBHealth`.
pub fn write_leveldb_health(w: &mut dyn Write, report: &leveldbcheck::Report) -> io::Result<()> {
    writeln!(w, "=== LevelDB health ({} scanned, {} with problems) ===", report.scanned, report.problems)?;
    for s in report.stores.iter().flatten() {
        if !s.error.is_empty() {
            writeln!(w, "  {}\n    error: {}", s.path, s.error)?;
            continue;
        }
        writeln!(w, "  {}", s.path)?;
        writeln!(
            w,
            "    tables={} ({}) logs={} ({}) manifest={} total={}",
            s.table_files,
            human_size(s.table_bytes),
            s.log_files,
            human_size(s.log_bytes),
            manifest_label(s),
            human_size(s.total_bytes)
        )?;
        for p in &s.problems {
            writeln!(w, "      - {p}")?;
        }
    }
    Ok(())
}

/// Go's `manifestLabel`.
fn manifest_label(s: &Store) -> String {
    if s.manifest_ok {
        format!("{} (ok)", s.manifest_file)
    } else if !s.manifest_file.is_empty() {
        format!("{} (MISSING)", s.manifest_file)
    } else {
        "none".into()
    }
}

#[cfg(test)]
pub(crate) mod tests;
