//! `spectra diff` (Go's `runSnapshotDiff` registered as `diff`): the same command as
//! `spectra snapshot diff`, which compares two stored snapshots, a stored one and a live capture,
//! the newest baseline and now, or the newest snapshot older than `--since` and now.

use std::io::{self, Write};

use spectra_store::diff::{Change, ChangeKind, Result as DiffResult};
use spectra_store::snapshotquery::DiffOptions;

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::snapshot::{self, Report};

/// The `diff` command.
pub const COMMAND: Command = Command::new("diff", 270, "Diff two stored snapshots (alias for snapshot diff)", run);

/// Go's `runSnapshotDiff` registered as `diff`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    snapshot::run_diff(cli, args)
}

/// Compares the two snapshots `opts` names (Go's `snapshotquery.Diff`). A `live` operand is
/// captured through [`Ctx::live_snapshot`]. `Err` is the text Go prints.
pub fn collect(ctx: &Ctx, opts: &DiffOptions) -> Result<DiffResult, snapshot::Error> {
    match snapshot::collect(ctx, &snapshot::Options::Diff(opts.clone()))? {
        Report::Diff(r) => Ok(r),
        _ => Err(snapshot::Error::Message("diff: unexpected report".into())),
    }
}

/// Go's `printDiff`: the changes as a table, or `no differences`.
pub fn write_text(w: &mut dyn Write, r: &DiffResult) -> io::Result<()> {
    if !r.has_changes() {
        return writeln!(w, "no differences");
    }
    writeln!(w, "diff  {}  \u{2192}  {}\n", r.a_id, r.b_id)?;
    for sec in r.sections.iter().filter(|s| !s.changes.is_empty()) {
        writeln!(w, "=== {} ===", sec.name)?;
        for c in &sec.changes {
            write_change(w, c)?;
        }
        writeln!(w)?;
    }
    Ok(())
}

fn write_change(w: &mut dyn Write, c: &Change) -> io::Result<()> {
    match c.kind {
        ChangeKind::Added => writeln!(w, "  + {:<40}  {}", c.key, c.after),
        ChangeKind::Removed => writeln!(w, "  - {:<40}  {}", c.key, c.before),
        ChangeKind::Changed => writeln!(w, "  ~ {:<40}  {}  \u{2192}  {}", c.key, c.before, c.after),
    }
}

#[cfg(test)]
mod tests;
