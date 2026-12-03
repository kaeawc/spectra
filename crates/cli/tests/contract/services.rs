//! - `services/`, `startup/`, `updates/`, `timemachine/` and `logs/`: the macOS service commands
//!   over launchd plists, apps, a BTM store, install logs and preference plists (`tree.json`
//!   over `root/`) with recorded `launchctl`, `sfltool`, `codesign`, `system_profiler`, `tmutil`
//!   and `log` answers (launchctl replayed in order, so a change's re-read sees its effect).

use super::{inspect_ctx, replay_cases};

/// `spectra timemachine`, JSON and text, over recorded `tmutil` and `launchctl` answers and the
/// preferences plist: destinations of every shape, idle and running status, local snapshots,
/// every failure and Full Disk Access denial, flag errors and the Linux refusal.
#[test]
fn timemachine_matches_go_through_dispatch() {
    replay_cases("timemachine", 24, &inspect_ctx);
}

/// `spectra logs`, JSON and text, over recorded `log show` and `log stream` NDJSON: every filter
/// and the predicate it builds, windows and their limits, truncation, the wall-clock warning,
/// failures, the stream mode, flag errors and the Linux refusal.
#[test]
fn logs_matches_go_through_dispatch() {
    replay_cases("logs", 44, &inspect_ctx);
}
