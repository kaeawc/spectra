//! `spectra baseline` (Go's `runSnapshotBaseline` registered as `baseline`): the same command as
//! `spectra snapshot baseline`, which lists the stored baseline snapshots and drops one by id.

use spectra_store::store::SnapshotRow;

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::snapshot;

/// The `baseline` command.
pub const COMMAND: Command = Command::new("baseline", 300, "Manage baseline snapshots (list, drop)", run);

/// Go's `runSnapshotBaseline` registered as `baseline`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    snapshot::run_baseline(cli, args)
}

/// What `spectra baseline` does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Options {
    /// The stored baselines, newest first.
    List,
    /// Delete one baseline by id.
    Drop { id: String },
}

/// What `spectra baseline` reports.
#[derive(Clone, Debug, PartialEq)]
pub enum Report {
    /// The stored baselines; Go prints a nil slice (`null`) when there are none.
    List(Vec<SnapshotRow>),
    /// The baseline that was deleted.
    Dropped { id: String },
}

/// Runs `opts` (Go's `runBaselineList` and `runBaselineDrop` without the printing). `Err` is the
/// text Go prints.
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<Report, snapshot::Error> {
    let opts = match opts {
        Options::List => snapshot::Options::BaselineList,
        Options::Drop { id } => snapshot::Options::BaselineDrop { id: id.clone() },
    };
    match snapshot::collect(ctx, &opts)? {
        snapshot::Report::Baselines(rows) => Ok(Report::List(rows)),
        snapshot::Report::Dropped { id } => Ok(Report::Dropped { id }),
        _ => Err(snapshot::Error::Message("baseline: unexpected report".into())),
    }
}
