//! `spectra jvm heap-histogram`, `heap-hprof` and `dominators` (`cmd/spectra/jvm.go`,
//! `jvm_dominators.go` and `jvm_heap_leaks.go`): a live `GC.class_histogram`, saved histograms and
//! `.hprof` dumps diffed and ranked, and an `.hprof` dump's object graph for retained sizes, leak
//! suspects and paths to GC roots ([`spectra_jvm::heap`]). Files are read through `ctx.fs`.
//!
//! `heap-hprof --leak-suspects --file-issues` files its findings in the issues database
//! (`crate::issues::file_leak_issues`).

use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};
use spectra_base::gojson;
use spectra_jvm::goio;
use spectra_jvm::heap::leaks::{DEFAULT_LEAK_THRESHOLD_PERCENT, LEAK_SUSPECT_CLASS};
use spectra_jvm::heap::{
    self, DominatorResult, Histogram, HistogramDelta, LeakOptions, LeakReport, Limits, ObjectGraph, RootPath, Suspect,
    parse_object_graph_file,
};
use spectra_jvm::jvm::reads::{self, HeapHistogramReport};

use super::{encode, parse_pid};
use crate::api::{Cli, Ctx};
use crate::flags::{FlagSet, Handle, goconv};
use crate::process::truncate;

/// Go's `leakSuspectRuleID`: heap leak-suspect findings in the issues table.
pub const LEAK_SUSPECT_RULE_ID: &str = "jvm-heap-leak-suspect";

/// What [`crate::jvm::heap::histogram`] reads: a live `GC.class_histogram` and its `suspects`
/// largest classes (0 selects 20).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HistogramOptions {
    pub pid: i64,
    pub suspects: i64,
}

/// What the compare reads take: two saved captures and how many growth suspects to rank.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompareOptions {
    pub before: String,
    pub after: String,
    pub limit: i64,
}

/// `heap-histogram compare --json` and `heap-hprof compare --json` (Go's `heapCompareReport`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct CompareReport {
    pub deltas: Vec<HistogramDelta>,
    #[serde(rename = "growth_suspects")]
    pub growth: Vec<Suspect>,
}

/// What [`crate::jvm::heap::hprof`] reads: a saved dump's `suspects` largest classes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HprofOptions {
    pub path: String,
    pub suspects: i64,
}

/// What [`crate::jvm::heap::retained`] reads: the `limit` largest retained objects and classes
/// (all for 0).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RetainedOptions {
    pub path: String,
    pub limit: i64,
}

/// An object-graph read: the result, and the instances whose class layout was missing (Go
/// prints a note about them on stderr).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GraphRead<T> {
    pub unresolved: i64,
    pub result: T,
}

/// What [`crate::jvm::heap::leaks`] reads.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LeaksOptions {
    pub path: String,
    pub threshold_percent: f64,
    pub limit: i64,
}

/// One finding to file (Go's `rules.Finding`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Finding {
    pub rule_id: String,
    pub severity: String,
    pub message: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub fix: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub subject: String,
}

/// `heap-hprof --leak-suspects --json` (Go's `heapLeakReport`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LeakJson {
    pub report: LeakReport,
    pub findings: Vec<Finding>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub issue_ids: Vec<String>,
}

/// What [`crate::jvm::heap::paths`] reads: paths to GC roots for an object id (`0x…`, octal or
/// decimal, as Go's `strconv.ParseUint(s, 0, 64)` reads it) or every instance of a class.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PathsOptions {
    pub path: String,
    pub query: String,
    pub max_paths: i64,
}

/// `heap-hprof --paths --json` (Go's `heapPathsReport`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct PathsReport {
    pub query: String,
    pub targets: i64,
    #[serde(serialize_with = "goio::null_if_empty")]
    pub paths: Vec<RootPath>,
}

/// Why a paths read failed: the dump, or a query that matched nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathsError {
    /// The text Go prints for a dump it cannot parse.
    Parse(String),
    /// No object or class matches; `unresolved` is the parsed graph's.
    NoMatch { unresolved: i64 },
}

/// Go's `ReadHeapHistogram`; `Err` is the text Go prints.
pub fn histogram(ctx: &Ctx, opts: HistogramOptions) -> Result<HeapHistogramReport, String> {
    reads::read_heap_histogram(opts.pid, opts.suspects, ctx.runner.as_ref())
}

/// Go's `readHistogramFile`: a saved capture, a binary `.hprof` (magic `JAVA PROFILE`, streamed)
/// or a `GC.class_histogram` text.
pub fn read_histogram_file(ctx: &Ctx, path: &str) -> Result<Histogram, String> {
    const MAGIC: &[u8] = b"JAVA PROFILE";
    let mut f = goio::open(ctx.fs.as_ref(), path)?;
    let mut head = [0u8; MAGIC.len()];
    let n = read_up_to(&mut f, &mut head);
    if &head[..n] == MAGIC {
        f.seek_to(0);
        return heap::parse_hprof(f);
    }
    let mut data = head[..n].to_vec();
    f.read_to_end(&mut data).map_err(|e| e.to_string())?;
    heap::parse_histogram(&goio::go_string(&data))
}

/// `io.ReadFull`'s count, its error ignored.
fn read_up_to(f: &mut impl Read, buf: &mut [u8]) -> usize {
    let mut n = 0;
    while n < buf.len() {
        match f.read(&mut buf[n..]) {
            Ok(0) | Err(_) => break,
            Ok(k) => n += k,
        }
    }
    n
}

fn compare_report(before: &Histogram, after: &Histogram, limit: i64) -> CompareReport {
    CompareReport { deltas: heap::compare_histograms(before, after), growth: heap::rank_growth_suspects(before, after, limit) }
}

/// Go's `runJVMHeapHistogramCompare` without its output; `Err` is the text Go prints.
pub fn histogram_compare(ctx: &Ctx, opts: &CompareOptions) -> Result<CompareReport, String> {
    let read = |p: &str| read_histogram_file(ctx, p).map_err(|e| format!("reading {}: {e}", goconv::quote(p)));
    let before = read(&opts.before)?;
    let after = read(&opts.after)?;
    Ok(compare_report(&before, &after, opts.limit))
}

/// Go's `heap.ParseHPROFFile` with the CLI's error text.
fn parse_hprof(ctx: &Ctx, path: &str) -> Result<Histogram, String> {
    heap::parse_hprof_file(ctx.fs.as_ref(), path).map_err(|e| format!("parsing {}: {e}", goconv::quote(path)))
}

/// Go's `runJVMHeapHPROF` histogram path: the dump's largest classes (`suspects <= 0` selects
/// 20).
pub fn hprof(ctx: &Ctx, opts: &HprofOptions) -> Result<HeapHistogramReport, String> {
    let hist = parse_hprof(ctx, &opts.path)?;
    let limit = if opts.suspects <= 0 { 20 } else { opts.suspects };
    let suspects = heap::rank_histogram_suspects(&hist, limit);
    Ok(HeapHistogramReport { histogram: hist, suspects })
}

/// Go's `runJVMHeapHPROFCompare` without its output.
pub fn hprof_compare(ctx: &Ctx, opts: &CompareOptions) -> Result<CompareReport, String> {
    let before = parse_hprof(ctx, &opts.before)?;
    let after = parse_hprof(ctx, &opts.after)?;
    Ok(compare_report(&before, &after, opts.limit))
}

/// Go's `loadObjectGraph` without its note.
fn load_graph(ctx: &Ctx, path: &str) -> Result<ObjectGraph, String> {
    parse_object_graph_file(ctx.fs.as_ref(), path, Limits::default()).map_err(|e| format!("parsing {}: {e}", goconv::quote(path)))
}

/// Go's `runRetainedAnalysis` without its output.
pub fn retained(ctx: &Ctx, opts: &RetainedOptions) -> Result<GraphRead<DominatorResult>, String> {
    let g = load_graph(ctx, &opts.path)?;
    let unresolved = g.unresolved;
    Ok(GraphRead { unresolved, result: heap::rank_retained(&heap::compute_retained(g), opts.limit) })
}

/// Go's `runLeakSuspects` without its output or filing: the report and its findings.
pub fn leaks(ctx: &Ctx, opts: &LeaksOptions) -> Result<GraphRead<LeakJson>, String> {
    let g = load_graph(ctx, &opts.path)?;
    let unresolved = g.unresolved;
    let report = heap::leak_suspects(
        &heap::compute_retained(g),
        LeakOptions { threshold_percent: opts.threshold_percent, max_suspects: opts.limit },
    );
    let findings = leak_suspect_findings(&opts.path, &report);
    Ok(GraphRead { unresolved, result: LeakJson { report, findings, issue_ids: Vec::new() } })
}

/// Go's `runPathsToRoots` without its output.
pub fn paths(ctx: &Ctx, opts: &PathsOptions) -> Result<GraphRead<PathsReport>, PathsError> {
    let g = load_graph(ctx, &opts.path).map_err(PathsError::Parse)?;
    let targets = resolve_path_targets(&g, &opts.query);
    if targets.is_empty() {
        return Err(PathsError::NoMatch { unresolved: g.unresolved });
    }
    let report =
        PathsReport { query: opts.query.clone(), targets: targets.len() as i64, paths: g.paths_to_gc_roots(&targets, opts.max_paths) };
    Ok(GraphRead { unresolved: g.unresolved, result: report })
}

/// Go's `resolvePathTargets`: an object id in the dump, else a class name's instances.
fn resolve_path_targets(g: &ObjectGraph, query: &str) -> Vec<u32> {
    if let Some(i) = parse_uint_base0(query).and_then(|id| g.index(id)) {
        return vec![i];
    }
    g.instances_of(query)
}

/// `strconv.ParseUint(s, 0, 64)`: `0x`, `0o`, `0b` and leading-`0` octal prefixes, `_`
/// separators between digits.
pub fn parse_uint_base0(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.is_empty() {
        return None;
    }
    let (base, digits): (u64, &[u8]) = match b {
        [b'0', p, ..] if b.len() >= 3 && p.eq_ignore_ascii_case(&b'b') => (2, &b[2..]),
        [b'0', p, ..] if b.len() >= 3 && p.eq_ignore_ascii_case(&b'o') => (8, &b[2..]),
        [b'0', p, ..] if b.len() >= 3 && p.eq_ignore_ascii_case(&b'x') => (16, &b[2..]),
        [b'0', ..] => (8, &b[1..]),
        _ => (10, b),
    };
    let mut n: u64 = 0;
    let mut underscores = false;
    for &c in digits {
        if c == b'_' {
            underscores = true;
            continue;
        }
        let d = u64::from((c as char).to_digit(36)?);
        if d >= base {
            return None;
        }
        n = n.checked_mul(base)?.checked_add(d)?;
    }
    if underscores && !underscore_ok(s) {
        return None;
    }
    Some(n)
}

/// Go's `underscoreOK`: underscores only between digits (or after the base prefix).
fn underscore_ok(s: &str) -> bool {
    let b = s.as_bytes();
    let mut saw = b'^';
    let mut i = 0;
    let mut hex = false;
    if b.len() >= 2 && b[0] == b'0' && matches!(b[1].to_ascii_lowercase(), b'b' | b'o' | b'x') {
        i = 2;
        saw = b'0';
        hex = b[1].eq_ignore_ascii_case(&b'x');
    }
    for &c in &b[i..] {
        if c.is_ascii_digit() || hex && c.is_ascii_hexdigit() {
            saw = b'0';
            continue;
        }
        if c == b'_' {
            if saw != b'0' {
                return false;
            }
            saw = b'_';
            continue;
        }
        if saw == b'_' {
            return false;
        }
        saw = b'!';
    }
    saw != b'_'
}

/// Go's `leakSuspectFindings`: one finding per suspect, its subject the suspect's class so a
/// later dump showing the same suspect refreshes the issue.
pub fn leak_suspect_findings(path: &str, rep: &LeakReport) -> Vec<Finding> {
    rep.suspects
        .iter()
        .map(|s| {
            let severity = if s.percent_of_heap >= 30.0 { "high" } else { "medium" };
            let target = s.accumulation.as_ref().map_or(s.id, |a| a.id);
            let query = if s.kind == LEAK_SUSPECT_CLASS { goconv::quote(&s.class_name) } else { format!("0x{target:x}") };
            Finding {
                rule_id: LEAK_SUSPECT_RULE_ID.into(),
                severity: severity.into(),
                subject: format!("heap leak suspect: {}", s.class_name),
                message: format!("{} (heap dump {path})", s.description),
                fix: format!(
                    "Release the references that keep the subtree alive or bound the collection; trace them with `spectra jvm heap-hprof --paths {query} {path}`."
                ),
            }
        })
        .collect()
}

// ---- CLI ----------------------------------------------------------------------------------------

fn fail(cli: &mut Cli<'_>, e: &str) -> i32 {
    let _ = writeln!(cli.stderr, "{e}");
    1
}

/// Go's `runJVMHeapHistogram`.
pub fn run_histogram(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    if args.first().is_some_and(|a| a == "compare") {
        return run_histogram_compare(cli, &args[1..]);
    }
    let mut fs = FlagSet::new("spectra jvm heap-histogram");
    let as_json = fs.bool("json", false, "Emit the parsed histogram and ranked suspects as JSON");
    let suspects = fs.int("suspects", 0, "Print the top-N largest classes (leak suspects); 0 disables");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 1 {
        let _ = writeln!(cli.stderr, "usage: spectra jvm heap-histogram [--json] [--suspects N] <pid>");
        let _ = writeln!(cli.stderr, "       spectra jvm heap-histogram compare [--json] [--suspects N] <before-file> <after-file>");
        return 2;
    }
    let Some(pid) = parse_pid(cli, fs.arg(0)) else { return 2 };
    if as_json.get() || suspects.get() > 0 {
        let report = match histogram(cli.ctx, HistogramOptions { pid, suspects: suspects.get() }) {
            Ok(r) => r,
            Err(e) => return fail(cli, &e),
        };
        if as_json.get() {
            encode(cli.stdout, &report);
            return 0;
        }
        let _ = write_suspects(cli.stdout, &format!("PID {pid}"), &report.suspects, &report.histogram.total);
        return 0;
    }
    match spectra_jvm::jvm::jcmd::heap_histogram(pid, cli.ctx.runner.as_ref()) {
        Ok(raw) => {
            let _ = cli.stdout.write_all(&raw);
            0
        }
        Err(e) => fail(cli, &format!("heap-histogram failed for PID {pid}: {e}")),
    }
}

/// The shared flags of the two compare subcommands.
fn compare_args(cli: &mut Cli<'_>, name: &str, usage: &str, args: &[String]) -> Option<(CompareOptions, bool)> {
    let mut fs = FlagSet::new(name);
    let as_json = fs.bool("json", false, "Emit deltas and growth suspects as JSON");
    let limit = fs.int("suspects", 20, "Number of growth suspects to rank");
    if fs.parse(args, cli.stderr).is_err() {
        return None;
    }
    if fs.narg() != 2 {
        let _ = writeln!(cli.stderr, "{usage}");
        return None;
    }
    Some((CompareOptions { before: fs.arg(0).into(), after: fs.arg(1).into(), limit: limit.get() }, as_json.get()))
}

fn emit_compare(cli: &mut Cli<'_>, r: Result<CompareReport, String>, as_json: bool) -> i32 {
    let report = match r {
        Ok(r) => r,
        Err(e) => return fail(cli, &e),
    };
    if as_json {
        encode(cli.stdout, &report);
    } else {
        let _ = write_growth(cli.stdout, &report.growth);
    }
    0
}

/// Go's `runJVMHeapHistogramCompare`.
fn run_histogram_compare(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let usage = "usage: spectra jvm heap-histogram compare [--json] [--suspects N] <before-file> <after-file>";
    let Some((opts, as_json)) = compare_args(cli, "spectra jvm heap-histogram compare", usage, args) else { return 2 };
    let r = histogram_compare(cli.ctx, &opts);
    emit_compare(cli, r, as_json)
}

/// Go's `heapGraphFlags`: the `heap-hprof` flags that need the object graph.
struct GraphFlags {
    leaks: Handle<bool>,
    threshold: Handle<f64>,
    file_issues: Handle<bool>,
    paths: Handle<String>,
    max_paths: Handle<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Histogram,
    Retained,
    Leaks,
    Paths,
}

impl GraphFlags {
    fn register(fs: &mut FlagSet) -> GraphFlags {
        GraphFlags {
            leaks: fs.bool(
                "leak-suspects",
                false,
                "Report leak suspects: dominator subtrees by retained size, accumulation points, and paths to GC roots",
            ),
            threshold: fs.float64(
                "threshold",
                DEFAULT_LEAK_THRESHOLD_PERCENT,
                "Leak-suspect threshold as a percentage of the reachable heap",
            ),
            file_issues: fs.bool("file-issues", false, "With --leak-suspects, file each suspect as a Spectra issue"),
            paths: fs.string(
                "paths",
                "",
                "Show shortest paths to GC roots for an object id (0x… or decimal) or every instance of a class name",
            ),
            max_paths: fs.int("max-paths", 3, "Maximum paths (from distinct GC roots) for --paths"),
        }
    }

    /// Go's `heapGraphFlags.mode`.
    fn mode(&self, fs: &FlagSet, retained: bool) -> Result<Mode, &'static str> {
        let mut modes = Vec::new();
        if retained {
            modes.push(Mode::Retained);
        }
        if self.leaks.get() {
            modes.push(Mode::Leaks);
        }
        if !self.paths.get().is_empty() {
            modes.push(Mode::Paths);
        }
        let threshold = self.threshold.get();
        if modes.len() > 1 {
            return Err("--retained, --leak-suspects, and --paths are mutually exclusive");
        }
        if self.file_issues.get() && !self.leaks.get() {
            return Err("--file-issues requires --leak-suspects");
        }
        if threshold <= 0.0 || threshold > 100.0 {
            return Err("--threshold must be in (0, 100]");
        }
        if self.max_paths.get() < 1 {
            return Err("--max-paths must be >= 1");
        }
        let mode = modes.first().copied().unwrap_or(Mode::Histogram);
        let set = |name: &str| {
            let mut found = false;
            fs.visit(|f| found |= f.name == name);
            found
        };
        if set("threshold") && mode != Mode::Leaks {
            return Err("--threshold only applies to --leak-suspects");
        }
        if set("max-paths") && mode != Mode::Paths {
            return Err("--max-paths requires --paths");
        }
        Ok(mode)
    }
}

/// Go's `runJVMHeapHPROF`.
pub fn run_hprof(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    if args.first().is_some_and(|a| a == "compare") {
        return run_hprof_compare(cli, &args[1..]);
    }
    let mut fs = FlagSet::new("spectra jvm heap-hprof");
    let as_json = fs.bool("json", false, "Emit the parsed histogram and ranked suspects as JSON");
    let suspects = fs.int("suspects", 20, "Number of largest classes (leak suspects) to rank");
    let retained = fs.bool("retained", false, "Rank objects and classes by retained size (builds the dominator tree)");
    let graph = GraphFlags::register(&mut fs);
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 1 {
        let _ = writeln!(
            cli.stderr,
            "usage: spectra jvm heap-hprof [--json] [--suspects N] [--retained | --leak-suspects [--threshold P] [--file-issues] | --paths <id|class> [--max-paths N]] <file.hprof>"
        );
        let _ = writeln!(cli.stderr, "       spectra jvm heap-hprof compare [--json] [--suspects N] <before.hprof> <after.hprof>");
        return 2;
    }
    let mode = match graph.mode(&fs, retained.get()) {
        Ok(m) => m,
        Err(e) => {
            let _ = writeln!(cli.stderr, "heap-hprof: {e}");
            return 2;
        }
    };
    let path = fs.arg(0).to_string();
    let limit = if suspects.get() <= 0 { 20 } else { suspects.get() };
    let as_json = as_json.get();
    match mode {
        Mode::Retained => run_retained(cli, &path, limit, as_json),
        Mode::Leaks => {
            run_leaks(cli, LeaksOptions { path, threshold_percent: graph.threshold.get(), limit }, graph.file_issues.get(), as_json)
        }
        Mode::Paths => run_paths(cli, PathsOptions { path, query: graph.paths.get(), max_paths: graph.max_paths.get() }, as_json),
        Mode::Histogram => {
            let report = match hprof(cli.ctx, &HprofOptions { path: path.clone(), suspects: limit }) {
                Ok(r) => r,
                Err(e) => return fail(cli, &e),
            };
            if as_json {
                encode(cli.stdout, &report);
            } else {
                let _ = write_suspects(cli.stdout, &path, &report.suspects, &report.histogram.total);
            }
            0
        }
    }
}

/// Go's `runJVMHeapHPROFCompare`.
fn run_hprof_compare(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let usage = "usage: spectra jvm heap-hprof compare [--json] [--suspects N] <before.hprof> <after.hprof>";
    let Some((opts, as_json)) = compare_args(cli, "spectra jvm heap-hprof compare", usage, args) else { return 2 };
    let r = hprof_compare(cli.ctx, &opts);
    emit_compare(cli, r, as_json)
}

/// Go's `runJVMDominators`.
pub fn run_dominators(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra jvm dominators");
    let as_json = fs.bool("json", false, "Emit the retained-size analysis as JSON");
    let top = fs.int("top", 20, "Number of top retained-size objects (leak suspects) to rank");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if top.get() < 0 {
        let _ = writeln!(cli.stderr, "dominators: --top must be >= 0");
        return 2;
    }
    if fs.narg() != 1 {
        let _ = writeln!(cli.stderr, "usage: spectra jvm dominators [--top N] [--json] <file.hprof>");
        return 2;
    }
    let path = fs.arg(0).to_string();
    run_retained(cli, &path, top.get(), as_json.get())
}

/// Go's `loadObjectGraph` note.
fn note_unresolved(cli: &mut Cli<'_>, unresolved: i64) {
    if unresolved > 0 {
        let _ = writeln!(cli.stderr, "note: {unresolved} instance(s) had no class layout; their references were not walked");
    }
}

/// Go's `runRetainedAnalysis`.
fn run_retained(cli: &mut Cli<'_>, path: &str, limit: i64, as_json: bool) -> i32 {
    let read = match retained(cli.ctx, &RetainedOptions { path: path.into(), limit }) {
        Ok(r) => r,
        Err(e) => return fail(cli, &e),
    };
    note_unresolved(cli, read.unresolved);
    if as_json {
        encode(cli.stdout, &read.result);
    } else {
        let _ = write_dominators(cli.stdout, path, &read.result);
    }
    0
}

/// Go's `runLeakSuspects`.
fn run_leaks(cli: &mut Cli<'_>, opts: LeaksOptions, file_issues: bool, as_json: bool) -> i32 {
    let path = opts.path.clone();
    let read = match leaks(cli.ctx, &opts) {
        Ok(r) => r,
        Err(e) => return fail(cli, &e),
    };
    note_unresolved(cli, read.unresolved);
    let mut result = read.result;
    if file_issues && !result.findings.is_empty() {
        let inputs: Vec<spectra_store::store::FindingInput> = result
            .findings
            .iter()
            .map(|f| spectra_store::store::FindingInput {
                rule_id: f.rule_id.clone(),
                subject: f.subject.clone(),
                severity: f.severity.clone(),
                message: f.message.clone(),
                fix: f.fix.clone(),
            })
            .collect();
        match file_leak_issues(cli.ctx, &inputs) {
            Ok(ids) => {
                let _ = writeln!(cli.stderr, "filed {} leak-suspect issue(s); see `spectra issues list`", ids.len());
                result.issue_ids = ids;
            }
            Err(e) => return fail(cli, &e),
        }
    }
    if as_json {
        encode(cli.stdout, &result);
    } else {
        let _ = write_leaks(cli.stdout, &path, &result.report);
    }
    0
}

/// `leaks --file-issues`: the suspects filed as issues, by id.
#[cfg(feature = "rules")]
fn file_leak_issues(ctx: &Ctx, inputs: &[spectra_store::store::FindingInput]) -> Result<Vec<String>, String> {
    crate::issues::file_leak_issues(ctx, inputs)
}

#[cfg(not(feature = "rules"))]
fn file_leak_issues(_: &Ctx, _: &[spectra_store::store::FindingInput]) -> Result<Vec<String>, String> {
    Err("--file-issues: spectra was built without rules".into())
}

/// Go's `runPathsToRoots`.
fn run_paths(cli: &mut Cli<'_>, opts: PathsOptions, as_json: bool) -> i32 {
    let query = opts.query.clone();
    let read = match paths(cli.ctx, &opts) {
        Ok(r) => r,
        Err(PathsError::Parse(e)) => return fail(cli, &e),
        Err(PathsError::NoMatch { unresolved }) => {
            note_unresolved(cli, unresolved);
            return fail(cli, &format!("no object or class matches {}", goconv::quote(&query)));
        }
    };
    note_unresolved(cli, read.unresolved);
    if as_json {
        encode(cli.stdout, &read.result);
        return 0;
    }
    let _ = write_paths(cli.stdout, &read.result);
    0
}

// ---- text ---------------------------------------------------------------------------------------

/// Go's `printHeapSuspectsFor`: a live pid (`PID n`) or a file path.
pub fn write_suspects(w: &mut dyn Write, source: &str, suspects: &[Suspect], total: &heap::ClassEntry) -> io::Result<()> {
    writeln!(w, "Heap histogram for {source} — {} instances, {} bytes total live", total.instances, total.bytes)?;
    writeln!(w, "Top {} largest classes:", suspects.len())?;
    for (i, s) in suspects.iter().enumerate() {
        writeln!(w, "  {:2}. {:<50} {:12} bytes  {:10} instances", i + 1, s.class_name, s.bytes, s.instances)?;
    }
    Ok(())
}

/// Go's `printGrowthSuspects`.
pub fn write_growth(w: &mut dyn Write, suspects: &[Suspect]) -> io::Result<()> {
    if suspects.is_empty() {
        return writeln!(w, "No positive class growth between the two histograms.");
    }
    writeln!(w, "Top {} growth suspects (before -> after):", suspects.len())?;
    for (i, s) in suspects.iter().enumerate() {
        writeln!(w, "  {:2}. {:<50} +{} bytes  (+{} instances)", i + 1, s.class_name, s.delta_bytes, s.delta_count)?;
    }
    Ok(())
}

/// Go's `humanSize` with IEC labels: `512 B`, `12 KiB`, `3 MiB`, `1.5 GiB`.
pub fn human_size(n: i64) -> String {
    crate::units::iec(n)
}

/// Go's `printDominators`.
pub fn write_dominators(w: &mut dyn Write, path: &str, res: &DominatorResult) -> io::Result<()> {
    writeln!(w, "=== retained-size analysis: {path} ===")?;
    writeln!(
        w,
        "total heap (shallow): {} | reachable: {} across {} objects",
        human_size(res.total_shallow_bytes),
        human_size(res.reachable_bytes),
        res.reachable_objects
    )?;
    if !res.classes.is_empty() {
        writeln!(w, "\nTop classes by retained size:")?;
        writeln!(w, "  {:>12}  {:>7}  {:>12}  {:>10}  CLASS", "RETAINED", "%HEAP", "SHALLOW", "INSTANCES")?;
        for c in &res.classes {
            writeln!(
                w,
                "  {:>12}  {:6.1}%  {:>12}  {:10}  {}",
                human_size(c.retained_bytes),
                c.percent_of_heap,
                human_size(c.shallow_bytes),
                c.instances,
                truncate(&c.class_name, 60)
            )?;
        }
    }
    writeln!(w, "\nTop objects by retained size:")?;
    writeln!(w, "  {:>12}  {:>7}  {:<40}", "RETAINED", "%HEAP", "CLASS (object id)")?;
    for s in &res.suspects {
        let label = format!("{} (0x{:x})", s.class_name, s.id);
        writeln!(w, "  {:>12}  {:6.1}%  {}", human_size(s.retained_bytes), s.percent_of_heap, truncate(&label, 72))?;
    }
    Ok(())
}

/// Go's `printLeakSuspects`.
pub fn write_leaks(w: &mut dyn Write, path: &str, rep: &LeakReport) -> io::Result<()> {
    writeln!(w, "=== leak suspects: {path} ===")?;
    writeln!(
        w,
        "reachable heap: {} across {} objects (threshold {:.1}%)",
        human_size(rep.reachable_bytes),
        rep.reachable_objects,
        rep.threshold_percent
    )?;
    if rep.suspects.is_empty() {
        return writeln!(w, "no leak suspects: no dominator subtree or class reaches the threshold");
    }
    for (i, s) in rep.suspects.iter().enumerate() {
        writeln!(w, "\nSuspect {}: {} — {} ({:.1}%)", i + 1, s.class_name, human_size(s.retained_bytes), s.percent_of_heap)?;
        writeln!(w, "  {}", s.description)?;
        if let Some(acc) = &s.accumulation {
            writeln!(
                w,
                "  accumulation point: {} (0x{:x}) retains {}, directly dominating {} objects",
                acc.class_name,
                acc.id,
                human_size(acc.retained_bytes),
                acc.direct_children
            )?;
        }
        if let Some(p) = &s.path_to_root {
            write_root_path(w, "  ", p)?;
        }
    }
    Ok(())
}

/// Go's `printRootPath`.
pub fn write_root_path(w: &mut dyn Write, indent: &str, p: &RootPath) -> io::Result<()> {
    let kinds: Vec<String> = p
        .roots
        .iter()
        .map(|r| if r.thread_id != 0 { format!("{} (thread 0x{:x})", r.kind.as_str(), r.thread_id) } else { r.kind.as_str().to_string() })
        .collect();
    writeln!(w, "{indent}path from GC root [{}]:", kinds.join(", "))?;
    for (i, st) in p.steps.iter().enumerate() {
        let arrow = if i > 0 { "→ " } else { "  " };
        writeln!(w, "{indent}  {arrow}{} (0x{:x})", st.class_name, st.id)?;
    }
    Ok(())
}

/// Go's `runPathsToRoots` text.
pub fn write_paths(w: &mut dyn Write, rep: &PathsReport) -> io::Result<()> {
    writeln!(w, "=== paths to GC roots: {} ({} target object(s)) ===", rep.query, rep.targets)?;
    if rep.paths.is_empty() {
        writeln!(w, "unreachable: no path from any GC root")?;
    }
    for p in &rep.paths {
        write_root_path(w, "", p)?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;
