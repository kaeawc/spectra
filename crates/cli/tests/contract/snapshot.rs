//! - `snapshot/`: `spectra snapshot` queries over a seeded store.

use std::sync::Arc;

use serde::Deserialize;
use spectra_base::clock::FakeClock;
use spectra_cli::Ctx;
use spectra_contract::Case;

use super::{SnapshotSeed, assert_case, run, snapshot_write_seed};

#[derive(Deserialize)]
struct SnapshotQueryInput {
    args: Vec<String>,
    env: std::collections::BTreeMap<String, String>,
    now: String,
    tz_offset: i32,
    seed: Option<SnapshotSeed>,
}

/// `spectra snapshot list|show|prune|baseline` and the `diff` operand and usage errors over a
/// seeded database (`seed` in case.json, written through the Rust store into a scratch directory
/// that `ctx.local` maps `$HOME/.spectra/spectra.db` into), an empty one, and a host without
/// `HOME`, with every subcommand's flag errors: stdout, stderr and exit code, byte for byte.
#[test]
fn snapshot_matches_go() {
    let cases: Vec<Case> = spectra_contract::cases("snapshot").into_iter().filter(|c| !c.name.starts_with("create-")).collect();
    assert_eq!(cases.len(), 78, "snapshot cases");
    for case in &cases {
        let input: SnapshotQueryInput = case.input();
        let scratch = std::env::temp_dir().join(format!("spectra-contract-snapshot-{}-{}", std::process::id(), case.name));
        let _ = std::fs::remove_dir_all(&scratch);
        std::fs::create_dir_all(&scratch).expect("scratch");
        if let (Some(seed), Some(home)) = (&input.seed, input.env.get("HOME")) {
            let db = scratch.join(home.trim_start_matches('/')).join(".spectra/spectra.db");
            std::fs::create_dir_all(db.parent().expect("parent")).expect("mkdir");
            snapshot_write_seed(&db, seed);
        }
        let offset = jiff::tz::Offset::from_seconds(input.tz_offset).expect("tz_offset");
        let ctx = Ctx {
            env: Arc::new(spectra_base::env::MapEnv(input.env.clone())),
            clock: Arc::new(FakeClock::new(input.now.parse().expect("now"))),
            tz: jiff::tz::TimeZone::fixed(offset),
            local: Arc::new(spectra_store::RootedDisk(scratch.clone())),
            ..Ctx::system("test")
        };
        let (code, out, err) = run(&ctx, &input.args);
        assert_case(case, code, &out, &err);
        let _ = std::fs::remove_dir_all(&scratch);
    }
}
