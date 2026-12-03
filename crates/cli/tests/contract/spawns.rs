//! - `spawns/`: live traces replayed from sequences of process tables.

use std::sync::Arc;

use spectra_base::clock::FakeClock;
use spectra_base::fs::Fs;
use spectra_cli::Ctx;
use spectra_contract::Case;

use super::{Poll, PollRunner, ProcessInput, ScriptedInterrupt, SnapshotFs, SpawnsInput, host_ctx, replay_cases};

/// A `spawns` case: each collection answers the next recorded table, moves the clock a recorded
/// step, and may be the one Ctrl-C arrives in.
fn spawns_ctx(case: &Case) -> (Ctx, Vec<String>) {
    let input: SpawnsInput = case.input();
    let (base, args) = host_ctx(case);
    let now: jiff::Timestamp = case.input::<ProcessInput>().now.expect("now").parse().expect("now");
    let clock = Arc::new(FakeClock::new(now));
    let poll =
        Arc::new(Poll { count: Default::default(), clock: Arc::clone(&clock), step: std::time::Duration::from_millis(input.step_ms) });
    let fs: Arc<dyn Fs> = if input.snapshots > 0 {
        Arc::new(SnapshotFs {
            dirs: (0..input.snapshots).map(|i| spectra_base::fs::RootedFs::new(case.dir.join(format!("s{i}")))).collect(),
            next: Default::default(),
            current: Default::default(),
            poll: Arc::clone(&poll),
        })
    } else {
        Arc::new(case.fs())
    };
    let ctx = Ctx {
        clock: Arc::clone(&clock) as Arc<dyn spectra_base::clock::Clock>,
        sleeper: Arc::new(spectra_base::clock::FakeSleeper::new()),
        runner: Arc::new(PollRunner { inner: case.sequenced_runner(), poll: Arc::clone(&poll) }),
        fs,
        interrupt: Arc::new(ScriptedInterrupt { poll, at: input.cancel_at }),
        ..base
    };
    (ctx, args)
}

/// `spectra spawns`, JSON lines and text, over recorded sequences of macOS `ps` tables and Linux
/// `/proc` trees: starts, exits and lifetimes, respawn loops, a scoped trace whose root exits,
/// slow collections that skip ticks, Ctrl-C, truncated tallies, and its flag errors.
#[test]
fn spawns_matches_go_through_dispatch() {
    replay_cases("spawns", 24, &spawns_ctx);
}
