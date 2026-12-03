//! - `vmmap/`, `vmregions/`, `lsmp/` and `malloc-history/`: the native-memory commands on recorded answers.

use super::{inspect_ctx, replay_cases};

/// `spectra vmregions` over recorded full `vmmap` answers: sharing, backing and protection
/// totals, RWX regions, ranking ties, `--top`, sanitized and non-UTF-8 details, no regions,
/// permission and tool failures, usage and flag errors, Linux.
#[test]
fn vmregions_matches_go_through_dispatch() {
    replay_cases("vmregions", 25, &inspect_ctx);
}

/// `spectra lsmp` over recorded `lsmp -p` answers: rights counts, `--sudo`, the leak note, an
/// empty table, permission and tool failures, usage and flag errors, Linux.
#[test]
fn lsmp_matches_go_through_dispatch() {
    replay_cases("lsmp", 25, &inspect_ctx);
}

/// `spectra malloc-history` over recorded `malloc_history` answers: the heaviest sites, one
/// address's backtraces, `--sudo`, the MallocStackLogging precondition, tool failures, address,
/// usage and flag errors, Linux.
#[test]
fn malloc_history_matches_go_through_dispatch() {
    replay_cases("malloc-history", 37, &inspect_ctx);
}
