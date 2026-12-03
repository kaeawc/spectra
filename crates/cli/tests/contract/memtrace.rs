//! - `memtrace/`: `spectra memtrace` over a sampled window.

use super::{memtrace_ctx, replay_cases};

/// `spectra memtrace`, JSON and text, over recorded sequences of macOS `ps` tables and Linux
/// `/proc` trees: growing, steady, shrinking and sawtooth traces, the subtree and its growers,
/// exits (gone, zombie, recycled pid), failed and slow polls, Ctrl-C, the too-few-samples hint,
/// and its usage errors.
#[test]
fn memtrace_matches_go_through_dispatch() {
    replay_cases("memtrace", 41, &memtrace_ctx);
}
