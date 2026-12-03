//! - `owner/`: `spectra owner` on recorded macOS `ps`, `lsof` and `ss` answers and Linux `/proc` trees:
//!   pids, ports, paths and `--under` (exit 4 included).

use super::{host_ctx, replay_cases};

/// `spectra owner`, JSON and text, on macOS `lsof` and `ps` answers and Linux `/proc` trees: pids,
/// ports, paths and `--under` (exit 4 included), and its usage and flag errors.
#[test]
fn owner_matches_go_through_dispatch() {
    replay_cases("owner", 68, &host_ctx);
}
