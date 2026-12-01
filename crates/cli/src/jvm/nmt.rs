//! `spectra jvm nmt` (`cmd/spectra/jvm_nmt.go`): Native Memory Tracking summary, detail call
//! sites, a baseline and the growth since it, read with `jcmd VM.native_memory`, and two saved
//! captures compared ([`spectra_jvm::jvm::nmt`]).

use serde::Serialize;
use spectra_jvm::goio;
use spectra_jvm::jvm::nmt::{self, Breakdown, CallSite, CallSiteDelta, Detail, Diff};
use spectra_jvm::jvm::reads::{self, NMT_DISABLED_HINT, NmtRead};
use std::io::{self, Write};

use super::{encode, parse_pid};
use crate::api::{Cli, Ctx};
use crate::flags::{FlagSet, goconv};

const USAGE: &str = "usage: spectra jvm nmt [--json] [--top N] <pid>
       spectra jvm nmt detail [--json] [--top N] <pid>
       spectra jvm nmt baseline <pid>
       spectra jvm nmt diff [--json] [--top N] <pid>
       spectra jvm nmt compare [--json] [--top N] <before-file> <after-file>";

/// Which live NMT read [`crate::api::jvm_nmt`] makes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Summary,
    Detail,
    /// Growth since `nmt baseline`.
    Diff,
}

impl Mode {
    fn as_str(self) -> &'static str {
        match self {
            Mode::Summary => "summary",
            Mode::Detail => "detail",
            Mode::Diff => "diff",
        }
    }
}

/// What [`crate::api::jvm_nmt`] reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub pid: i64,
    pub mode: Mode,
}

/// What [`crate::api::jvm_nmt_compare`] reads: two saved summary or detail captures.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompareOptions {
    pub before: String,
    pub after: String,
}

/// `spectra jvm nmt compare --json` (Go's `nmtCompareReport`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct CompareReport {
    pub summary: Diff,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sites: Vec<CallSiteDelta>,
}

/// Go's `ReadNMT`; `Err` is the text Go prints.
pub fn read(ctx: &Ctx, opts: Options) -> Result<NmtRead, String> {
    reads::read_nmt(opts.pid, opts.mode.as_str(), ctx.runner.as_ref())
}

/// `jcmd VM.native_memory baseline`; `Err` is the text Go prints.
pub fn baseline(ctx: &Ctx, pid: i64) -> Result<(), String> {
    let out = nmt::native_memory(pid, "baseline", ctx.runner.as_ref()).map_err(|e| format!("nmt baseline failed for PID {pid}: {e}"))?;
    if nmt::says_disabled(&out) {
        return Err(NMT_DISABLED_HINT.into());
    }
    Ok(())
}

/// Go's `runNMTCompare` without its output: call-site growth only when both are detail
/// captures (a summary has none, so every site would look new).
pub fn compare(ctx: &Ctx, opts: &CompareOptions) -> Result<CompareReport, String> {
    let mut details: Vec<Detail> = Vec::with_capacity(2);
    for path in [&opts.before, &opts.after] {
        let q = goconv::quote(path);
        let data = goio::open(ctx.fs.as_ref(), path).and_then(|mut f| f.read_all()).map_err(|e| format!("reading {q}: {e}"))?;
        let text = goio::go_string(&data);
        nmt::check_capture_totals(&text).map_err(|e| format!("{q}: {e}"))?;
        let d = nmt::parse_detail(&text);
        if !d.summary.enabled || d.summary.categories.is_empty() {
            return Err(format!("{q} is not a native memory tracking summary or detail capture"));
        }
        details.push(d);
    }
    let (before, after) = (&details[0], &details[1]);
    let mut report = CompareReport { summary: nmt::diff_summaries(&before.summary, &after.summary), sites: Vec::new() };
    if !before.sites.is_empty() && !after.sites.is_empty() {
        report.sites = nmt::diff_call_sites(&before.sites, &after.sites);
    }
    Ok(report)
}

/// Go's `runJVMNMTWith`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        Some("detail") => run_read(cli, "detail", Mode::Detail, &args[1..]),
        Some("baseline") => run_baseline(cli, &args[1..]),
        Some("diff") => run_read(cli, "diff", Mode::Diff, &args[1..]),
        Some("compare") => run_compare(cli, &args[1..]),
        _ => run_read(cli, "summary", Mode::Summary, args),
    }
}

/// Go's `parseNMTArgs`: the shared flags and the positional count.
fn parse_args(cli: &mut Cli<'_>, name: &str, args: &[String], nargs: usize) -> Option<(FlagSet, bool, i64)> {
    let mut fs = FlagSet::new(format!("spectra jvm nmt {name}"));
    let as_json = fs.bool("json", false, "Emit JSON");
    let top = fs.int("top", 20, "Number of call sites / categories to print");
    if fs.parse(args, cli.stderr).is_err() {
        return None;
    }
    if fs.narg() != nargs {
        let _ = writeln!(cli.stderr, "{USAGE}");
        return None;
    }
    Some((fs, as_json.get(), top.get()))
}

/// Go's `nmtTarget`: one pid.
fn target(cli: &mut Cli<'_>, name: &str, args: &[String]) -> Option<(i64, bool, i64)> {
    let (fs, as_json, top) = parse_args(cli, name, args, 1)?;
    let pid = parse_pid(cli, fs.arg(0))?;
    Some((pid, as_json, top))
}

fn fail(cli: &mut Cli<'_>, e: &str) -> i32 {
    let _ = writeln!(cli.stderr, "{e}");
    1
}

/// Go's `runNMTSummary`, `runNMTDetail` and `runNMTLiveDiff`.
fn run_read(cli: &mut Cli<'_>, name: &str, mode: Mode, args: &[String]) -> i32 {
    let Some((pid, as_json, top)) = target(cli, name, args) else { return 2 };
    let r = match crate::api::jvm_nmt(cli.ctx, Options { pid, mode }) {
        Ok(r) => r,
        Err(e) => return fail(cli, &e),
    };
    if as_json {
        encode(cli.stdout, &r);
        return 0;
    }
    let _ = match &r {
        NmtRead::Summary(b) => write_summary(cli.stdout, b, top),
        NmtRead::Detail(d) => write_summary(cli.stdout, &d.summary, top).and_then(|()| write_sites(cli.stdout, &d.sites, top)),
        NmtRead::Diff(d) => write_diff(cli.stdout, d, top),
    };
    0
}

/// Go's `runNMTBaseline`.
fn run_baseline(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let Some((pid, _, _)) = target(cli, "baseline", args) else { return 2 };
    if let Err(e) = crate::api::jvm_nmt_baseline(cli.ctx, pid) {
        return fail(cli, &e);
    }
    let _ = writeln!(cli.stdout, "NMT baseline recorded; run `spectra jvm nmt diff <pid>` later to see growth.");
    0
}

/// Go's `runNMTCompare`.
fn run_compare(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let Some((fs, as_json, top)) = parse_args(cli, "compare", args, 2) else { return 2 };
    let opts = CompareOptions { before: fs.arg(0).into(), after: fs.arg(1).into() };
    let report = match crate::api::jvm_nmt_compare(cli.ctx, opts) {
        Ok(r) => r,
        Err(e) => return fail(cli, &e),
    };
    if as_json {
        encode(cli.stdout, &report);
        return 0;
    }
    let _ = write_diff(cli.stdout, &report.summary, top).and_then(|()| write_site_deltas(cli.stdout, &report.sites, top));
    0
}

/// The first `top` rows (none for `top <= 0`), as Go's `if i >= top { break }`.
fn first<T>(rows: &[T], top: i64) -> &[T] {
    &rows[..usize::try_from(top).unwrap_or(0).min(rows.len())]
}

/// Go's `printNMTSummary`.
pub fn write_summary(w: &mut dyn Write, b: &Breakdown, top: i64) -> io::Result<()> {
    writeln!(w, "Native memory: reserved {} KB, committed {} KB", b.total_reserved_kib, b.total_committed_kib)?;
    writeln!(w, "  {:<28} {:>14} {:>14}", "CATEGORY", "RESERVED KB", "COMMITTED KB")?;
    for c in first(&b.categories, top) {
        writeln!(w, "  {:<28} {:14} {:14}", c.name, c.reserved_kib, c.committed_kib)?;
    }
    Ok(())
}

/// Go's `printNMTSites`.
pub fn write_sites(w: &mut dyn Write, sites: &[CallSite], top: i64) -> io::Result<()> {
    if sites.is_empty() {
        return writeln!(w, "\nNo call sites (restart the JVM with -XX:NativeMemoryTracking=detail).");
    }
    writeln!(w, "\nTop call sites by committed size ({} total):", sites.len())?;
    for (i, s) in first(sites, top).iter().enumerate() {
        writeln!(w, "  {:2}. {:<6} {:<20} reserved {} KB, committed {} KB", i + 1, s.kind, s.category, s.reserved_kib, s.committed_kib)?;
        write_frames(w, &s.frames)?;
    }
    Ok(())
}

fn write_frames(w: &mut dyn Write, frames: &[String]) -> io::Result<()> {
    for f in frames {
        writeln!(w, "        {f}")?;
    }
    Ok(())
}

/// Go's `printNMTDiff`.
pub fn write_diff(w: &mut dyn Write, d: &Diff, top: i64) -> io::Result<()> {
    writeln!(
        w,
        "Native memory change: reserved {:+} KB ({} -> {}), committed {:+} KB ({} -> {})",
        d.delta_reserved_kib,
        d.before_reserved_kib,
        d.after_reserved_kib,
        d.delta_committed_kib,
        d.before_committed_kib,
        d.after_committed_kib
    )?;
    writeln!(w, "  {:<28} {:>16} {:>16} {:>14}", "CATEGORY", "+COMMITTED KB", "+RESERVED KB", "COMMITTED KB")?;
    for c in first(&d.categories, top) {
        writeln!(w, "  {:<28} {:+16} {:+16} {:14}", c.name, c.delta_committed_kib, c.delta_reserved_kib, c.after_committed_kib)?;
    }
    Ok(())
}

/// Go's `printNMTSiteDeltas`.
pub fn write_site_deltas(w: &mut dyn Write, sites: &[CallSiteDelta], top: i64) -> io::Result<()> {
    if sites.is_empty() {
        return Ok(());
    }
    writeln!(w, "\nCall sites by committed growth ({} changed):", sites.len())?;
    for (i, s) in first(sites, top).iter().enumerate() {
        writeln!(
            w,
            "  {:2}. {:<6} {:<20} committed {:+} KB ({} -> {})",
            i + 1,
            s.kind,
            s.category,
            s.delta_committed_kib,
            s.before_committed_kib,
            s.after_committed_kib
        )?;
        write_frames(w, &s.frames)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
