//! `spectra du` (`cmd/spectra/du.go`): the largest directories and files under a path by
//! allocated size, read through `ctx.fs`. Ctrl-C ends the walk and prints what it found, marked
//! partial.

use std::io::Write;

use spectra_host::diskusage::{self, Env, Result as DuResult};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::{FlagSet, goconv};
use crate::process::{human_size_bytes, parse_process_size};

/// What [`crate::api::du`] reads (the flags and argument of `spectra du`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// The path to measure.
    pub path: String,
    /// Entries per list.
    pub top: i64,
    /// Deepest directory level reported; 0 is unlimited.
    pub depth: i64,
    /// Omit entries smaller than this many allocated bytes.
    pub min_size: u64,
    /// Descend into other filesystems.
    pub cross_mounts: bool,
}

/// Walks `opts.path` through `ctx.fs`, timed by `ctx.clock` and stopped by Ctrl-C. `Err` is the text
/// Go prints after `du: `.
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<DuResult, String> {
    let cwd = || ctx.load.cwd();
    let cancelled = || ctx.interrupt.raised();
    let env = Env { fs: ctx.fs.as_ref(), clock: ctx.clock.as_ref(), cwd: &cwd, cancelled: &cancelled };
    let walk = diskusage::Options { top: opts.top, depth: opts.depth, min_size: opts.min_size, cross_mounts: opts.cross_mounts };
    diskusage::walk(&env, &opts.path, &walk)
}

/// The `du` command.
pub const COMMAND: Command = Command::new("du", 140, "Show the largest directories and files under a path by allocated size", run);

/// Go's `runDUContext`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra du");
    let top = fs.int("top", 15, "Show the top N directories and files");
    let depth = fs.int("depth", 0, "Deepest directory level to report (0 = unlimited; totals always include everything)");
    let min_size = fs.string("min-size", "", "Omit entries smaller than this allocated size (e.g. 100M)");
    let cross = fs.bool("cross-mounts", false, "Descend into other filesystems");
    let as_json = fs.bool("json", false, "Emit JSON instead of a human summary");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 1 || top.get() < 1 || depth.get() < 0 {
        let _ = writeln!(cli.stderr, "usage: spectra du [--top N] [--depth N] [--min-size SIZE] [--cross-mounts] [--json] <path>");
        return 2;
    }
    let min_bytes = match parse_process_size(&min_size.get()) {
        Ok(b) => b,
        Err(e) => {
            let _ = writeln!(cli.stderr, "du: invalid --min-size {}: {e}", goconv::quote(&min_size.get()));
            return 2;
        }
    };
    // Go's signal.NotifyContext(os.Interrupt): Ctrl-C stops the walk instead of the process.
    cli.ctx.interrupt.catch();
    let opts = Options { path: fs.arg(0).to_string(), top: top.get(), depth: depth.get(), min_size: min_bytes, cross_mounts: cross.get() };
    let res = match crate::api::du(cli.ctx, &opts) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(cli.stderr, "du: {e}");
            return 1;
        }
    };
    if as_json.get() {
        if let Err(e) = (spectra_base::gojson::Encoder { indent: true, escape_html: true }).encode(&mut *cli.stdout, &res) {
            let _ = writeln!(cli.stderr, "du: {e}");
            return 1;
        }
        return 0;
    }
    let _ = write_du(cli.stdout, &res);
    0
}

/// Go's `printDU`.
pub fn write_du(w: &mut dyn Write, r: &DuResult) -> std::io::Result<()> {
    writeln!(
        w,
        "{}: {} allocated, {} files, {} directories, {}ms",
        r.root,
        human_size_bytes(r.total_bytes),
        r.file_count,
        r.dir_count,
        r.elapsed_ms
    )?;
    if r.partial {
        writeln!(w, "PARTIAL: interrupted before the walk finished")?;
    }
    writeln!(w, "\nTop directories (cumulative):")?;
    for d in &r.dirs {
        writeln!(w, "  {:>8}  {}", human_size_bytes(d.allocated_bytes), d.path)?;
    }
    writeln!(w, "\nTop files:")?;
    for f in &r.files {
        let note = if f.apparent_bytes == 0 { String::new() } else { format!("  (apparent {})", human_size_bytes(f.apparent_bytes)) };
        writeln!(w, "  {:>8}  {}{note}", human_size_bytes(f.allocated_bytes), f.path)?;
    }
    if !r.unreadable.is_empty() {
        writeln!(w, "\nUnreadable ({}):", r.unreadable.len())?;
        for u in &r.unreadable {
            writeln!(w, "  {}: {}", u.path, u.error)?;
        }
    }
    if !r.skipped.is_empty() {
        writeln!(
            w,
            "\n{} directories skipped (other filesystems or already visited); use --cross-mounts to descend into other filesystems",
            r.skipped.len()
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
