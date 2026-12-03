//! - `fleet/` and `reconcile/`: `spectra fleet` and `spectra reconcile` over a seeded store (the
//!   `snapshot/` cases' `seed`): rollups, drift matrices and toolchain plans.

use std::sync::Arc;

use serde::Deserialize;
use spectra_cli::Ctx;

use super::{SnapshotSeed, assert_case, run, snapshot_write_seed};

#[derive(Deserialize)]
struct FleetInput {
    args: Vec<String>,
    env: std::collections::BTreeMap<String, String>,
    /// This machine's name; "" when Go's `os.Hostname` failed.
    hostname: String,
    seed: Option<SnapshotSeed>,
}

/// `spectra fleet symptom|drift|issues` and `spectra reconcile`, JSON and text, over a seeded
/// fleet (written through the Rust store into a scratch directory `ctx.local` maps
/// `$HOME/.spectra/spectra.db` into): shared hostnames, an older snapshot behind the latest, hosts
/// without usable JSON, a fleet with no findings, an empty store, no `HOME`, this machine's name
/// (through `ctx.snapshot_host`), and the usage and flag errors: stdout, stderr and exit code.
#[test]
fn fleet_and_reconcile_match_go() {
    for (kind, want) in [("fleet", 35), ("reconcile", 20)] {
        let cases = spectra_contract::cases(kind);
        assert_eq!(cases.len(), want, "{kind} cases");
        for case in &cases {
            let input: FleetInput = case.input();
            let scratch = std::env::temp_dir().join(format!("spectra-contract-{kind}-{}-{}", std::process::id(), case.name));
            let _ = std::fs::remove_dir_all(&scratch);
            std::fs::create_dir_all(&scratch).expect("scratch");
            if let (Some(seed), Some(home)) = (&input.seed, input.env.get("HOME")) {
                let db = scratch.join(home.trim_start_matches('/')).join(".spectra/spectra.db");
                std::fs::create_dir_all(db.parent().expect("parent")).expect("mkdir");
                snapshot_write_seed(&db, seed);
            }
            let hostname = if input.hostname.is_empty() { Err("hostname unavailable".to_string()) } else { Ok(input.hostname.clone()) };
            let ctx = Ctx {
                env: Arc::new(spectra_base::env::MapEnv(input.env.clone())),
                // The rules that read the disk see nothing.
                fs: Arc::new(spectra_base::fs::RootedFs::new(scratch.join("no-root"))),
                local: Arc::new(spectra_store::RootedDisk(scratch.clone())),
                snapshot_host: Arc::new(spectra_store::snapshot::host::FixedHost {
                    hostname,
                    boot_time: Err("unused".into()),
                    load_averages: Err("unused".into()),
                }),
                ..Ctx::system("test")
            };
            let (code, out, err) = run(&ctx, &input.args);
            assert_case(case, code, &out, &err);
            let _ = std::fs::remove_dir_all(&scratch);
        }
    }
}
