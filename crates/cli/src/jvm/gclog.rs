//! `spectra jvm gc-log` (`cmd/spectra/jvm.go`'s `runJVMGCLog`): a JDK unified-logging GC log
//! parsed into its pause summary ([`spectra_jvm::gclog`]), read through `ctx.fs`.

use std::io::{self, Write};

use spectra_jvm::gclog::{self, Summary};

use super::encode;
use crate::api::{Cli, Ctx};
use crate::flags::{FlagSet, goconv};

/// What [`crate::api::jvm_gc_log`] reads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// The log file, as given (relative to the working directory or absolute).
    pub path: String,
}

/// Go's `gclog.ParseFile` with the CLI's error text (`reading "<path>": <error>`).
pub fn parse(ctx: &Ctx, opts: &Options) -> Result<Summary, String> {
    gclog::parse_file(ctx.fs.as_ref(), &opts.path).map_err(|e| format!("reading {}: {e}", goconv::quote(&opts.path)))
}

/// Go's `runJVMGCLog`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra jvm gc-log");
    let as_json = fs.bool("json", false, "Emit the parsed GC pause summary as JSON");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 1 {
        let _ = writeln!(cli.stderr, "usage: spectra jvm gc-log [--json] <file>");
        return 2;
    }
    let path = fs.arg(0).to_string();
    let summary = match crate::api::jvm_gc_log(cli.ctx, Options { path: path.clone() }) {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    if as_json.get() {
        encode(cli.stdout, &summary);
        return 0;
    }
    let _ = write_summary(cli.stdout, &path, &summary);
    0
}

/// Go's `printGCLogSummary`: causes by count, then name.
pub fn write_summary(w: &mut dyn Write, source: &str, s: &Summary) -> io::Result<()> {
    writeln!(
        w,
        "GC log {source} — {} pauses, {:.1}ms total, {:.1}ms max, {:.2}ms avg",
        s.pauses, s.total_pause_ms, s.max_pause_ms, s.avg_pause_ms
    )?;
    writeln!(
        w,
        "  Young/Mixed: {}   Full: {}   System.gc(): {}   evacuation failures: {}",
        s.young_gc_count, s.full_gc_count, s.system_gc_count, s.evacuation_failures
    )?;
    if let Some(p) = &s.longest_pause {
        writeln!(w, "  Longest: GC({}) Pause {} {} {:.3}ms", p.id, p.kind, p.cause, p.pause_ms)?;
    }
    if s.causes.is_empty() {
        return Ok(());
    }
    let mut causes: Vec<(&String, &i64)> = s.causes.iter().collect();
    causes.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    writeln!(w, "  Causes:")?;
    for (cause, n) in causes {
        writeln!(w, "    {n:4}  {cause}")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
