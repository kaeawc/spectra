//! `spectra impact` (`cmd/spectra/impact.go`): the documented per-pid energy impact score, from
//! `--from-json` records (a file read through `ctx.fs`, or standard input) or from a live rusage
//! sample (the same source as `spectra power --top`). The sleep assertions that raise a pid's
//! score come from `pmset` through `ctx.runner`; the weights from `SPECTRA_IMPACT_WEIGHTS`.

use std::fmt;
use std::io::Write;
use std::path::Path;

use spectra_base::gojson::{Encoder, GoDuration};
use spectra_host::goerr::path_error;
use spectra_host::sysinfo::energy_impact::{self, ImpactInput, ImpactWeights};
use spectra_host::sysinfo::power::{PowerAssertion, collect_assertions};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::FlagSet;
use crate::process::truncate;

pub use spectra_host::sysinfo::energy_impact::ScoredImpact;

/// How many rows the live table shows by default; a host has hundreds of pids.
pub const DEFAULT_TOP: i64 = 10;

/// What [`crate::api::impact`] reads (the flags of `spectra impact`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// A file of records, or `-` for standard input; empty samples live instead.
    pub from_json: String,
    /// The live sampling window (ignored with `from_json`).
    pub interval: GoDuration,
    /// The N highest-impact rows: [`DEFAULT_TOP`] live and every row with `from_json` when 0.
    pub top: i64,
}

impl Default for Options {
    fn default() -> Options {
        Options { from_json: String::new(), interval: GoDuration(1_000_000_000), top: 0 }
    }
}

/// Why no scores were produced. [`Error::exit_code`] is the exit code and the display is the
/// line Go prints on stderr.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// `--interval` or `--top` out of range.
    Usage,
    /// The records could not be read or decoded.
    Input(String),
    /// The live sample failed.
    Sample(crate::power::Error),
}

impl Error {
    pub fn exit_code(&self) -> i32 {
        match self {
            Error::Usage => 2,
            Error::Input(_) => 1,
            Error::Sample(e) => e.exit_code(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Usage => f.write_str("impact: --interval must be > 0 and --top must be >= 0"),
            Error::Input(m) => f.write_str(m),
            Error::Sample(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

/// The scored rows, highest first, cut to the row limit.
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<Vec<ScoredImpact>, Error> {
    if opts.interval.0 <= 0 || opts.top < 0 {
        return Err(Error::Usage);
    }
    let weights = crate::power::weights(ctx);
    let (inputs, limit) = if opts.from_json.is_empty() {
        (live_inputs(ctx, opts.interval)?, if opts.top == 0 { DEFAULT_TOP } else { opts.top })
    } else {
        (read_inputs(ctx, &opts.from_json)?, opts.top)
    };
    let mut rows = energy_impact::score_impacts(&inputs, &assertions(ctx), &weights);
    if let Ok(n) = usize::try_from(limit)
        && n > 0
        && n < rows.len()
    {
        rows.truncate(n);
    }
    Ok(rows)
}

/// Go's `deps.assertions`: the active sleep assertions, none when `pmset` fails.
fn assertions(ctx: &Ctx) -> Vec<PowerAssertion> {
    collect_assertions(ctx.runner.as_ref())
}

/// Go's `liveImpactInputs`: per-pid rusage over `interval`, the source of
/// `spectra power --top` and the MCP power impact op.
fn live_inputs(ctx: &Ctx, interval: GoDuration) -> Result<Vec<ImpactInput>, Error> {
    let deltas = crate::power::sample_rusage(ctx, interval).map_err(Error::Sample)?;
    Ok(deltas.iter().map(energy_impact::from_rusage).collect())
}

/// Go's `readImpactInputs`.
fn read_inputs(ctx: &Ctx, path: &str) -> Result<Vec<ImpactInput>, Error> {
    let mut src: Box<dyn std::io::Read> = if path == "-" {
        ctx.stdin.reader()
    } else {
        match ctx.fs.read(Path::new(path)) {
            Ok(b) => Box::new(std::io::Cursor::new(b)),
            // Go wraps the *PathError os.Open returns, so the path appears twice.
            Err(e) => return Err(Error::Input(format!("open {path}: {}", path_error("open", path, &e)))),
        }
    };
    energy_impact::decode_inputs(&mut src).map_err(|e| Error::Input(format!("decode impact inputs: {e}")))
}

fn usage(w: &mut dyn Write, fs: &FlagSet, weights: &ImpactWeights) {
    let _ = writeln!(w, "Usage: spectra impact [--json] [--interval d] [--top n] [--from-json file|-] [--formula]");
    let _ = writeln!(w);
    fs.print_defaults(w);
    let _ = writeln!(w);
    let _ = w.write_all(energy_impact::impact_formula_help(weights).as_bytes());
}

/// The `impact` command.
pub const COMMAND: Command = Command::new("impact", 100, "Compute the documented per-pid energy impact score from delta records", run);

/// Go's `runImpactWithIO`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let ctx = cli.ctx;
    let weights = match energy_impact::load_weights(|k| ctx.env.var(k).unwrap_or_default()) {
        Ok(w) => w,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 2;
        }
    };
    let mut fs = FlagSet::new("spectra impact");
    fs.set_usage(Box::new(move |fs, out| usage(out, fs, &weights)));
    let as_json = fs.bool("json", false, "Emit JSON instead of a human table");
    let from_json = fs.string("from-json", "", "Score a JSON array of ImpactInput records (or '-' for stdin) instead of sampling live");
    let interval = fs.duration("interval", GoDuration(1_000_000_000), "Live sampling window (ignored with --from-json)");
    let top = fs.int("top", 0, "Show the N highest-impact pids (default 10 live, all rows with --from-json)");
    let formula = fs.bool("formula", false, "Print the impact formula and active weights, then exit");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if formula.get() {
        let _ = cli.stdout.write_all(energy_impact::impact_formula_help(&weights).as_bytes());
        return 0;
    }
    let opts = Options { from_json: from_json.get(), interval: interval.get(), top: top.get() };
    let rows = match crate::api::impact(ctx, opts) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return e.exit_code();
        }
    };
    if as_json.get() {
        // Go's json.NewEncoder(stdout) with SetIndent("", "  "); the error is ignored there.
        let _ = Encoder { indent: true, escape_html: true }.encode(&mut *cli.stdout, &rows);
        return 0;
    }
    write_table(cli.stdout, &rows);
    0
}

/// Go's `printImpactTable`.
pub fn write_table(w: &mut dyn Write, rows: &[ScoredImpact]) {
    let _ = writeln!(w, "{:<7}  {:<6}  {:<6}  {:<6}  {:<6}  {:<5}  {:<6}  COMMAND", "PID", "SCORE", "ENERGY", "WAKE", "GPU", "ASRT", "IO");
    for r in rows {
        let b = &r.breakdown;
        let _ = writeln!(
            w,
            "{:<7}  {:<6.1}  {:<6.1}  {:<6.1}  {:<6.1}  {:<5.1}  {:<6.1}  {}",
            r.input.pid,
            b.total,
            b.from_energy,
            b.from_wakeups,
            b.from_gpu,
            b.from_assertions,
            b.from_io,
            truncate(&r.input.command, 45)
        );
    }
}

#[cfg(test)]
mod tests;
