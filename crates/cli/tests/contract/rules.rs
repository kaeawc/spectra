//! - `rules/` and `issues/`: `spectra rules` and `spectra issues` (and `jvm heap-hprof
//!   --file-issues`) over a seeded store with issues and fix history, rule files under `root/` and
//!   a fixed live snapshot; `crash-state/`: `spectra crash state` over `.ips` reports and the
//!   same seeded store.

use std::sync::Arc;

use serde::Deserialize;
use spectra_base::clock::FakeClock;
use spectra_base::fs::{Fs, OsFs};
use spectra_cli::Ctx;

use super::{SnapshotSeed, assert_case, rules_db_state, run, snapshot_write_seed};

#[derive(Deserialize)]
struct RulesInput {
    args: Vec<String>,
    env: std::collections::BTreeMap<String, String>,
    now: String,
    seed: Option<SnapshotSeed>,
    /// The snapshot a live capture returns.
    live: String,
}

#[derive(Deserialize)]
struct RulesSeedIssue {
    machine_uuid: String,
    snapshot_id: String,
    rule_id: String,
    subject: String,
    severity: String,
    message: String,
    fix: String,
    status: String,
    at: String,
}

#[derive(Deserialize)]
struct RulesSeedFix {
    issue: usize,
    applied_by: String,
    command: String,
    output: String,
    exit_code: i64,
    at: String,
}

#[derive(Deserialize)]
struct RulesIssuesSeed {
    issues: Option<Vec<RulesSeedIssue>>,
    fixes: Option<Vec<RulesSeedFix>>,
    /// The JVM and NMT history the trend rules read.
    jvm_samples: Option<Vec<spectra_store::snapshot::JvmSample>>,
}

#[derive(Deserialize)]
struct RulesSeedOnly {
    seed: Option<RulesIssuesSeed>,
}

/// Writes the seeded issues and fixes as the Go recorder did: each at its own time, with ids
/// from `Sequence::new("seed")`.
fn rules_write_issues(path: &std::path::Path, seed: &RulesIssuesSeed) {
    use spectra_store::store::{AppliedFixInput, Db, FindingInput, Options};
    let at = |s: &str| -> jiff::Timestamp { s.parse().expect("seed time") };
    let clock = Arc::new(FakeClock::new(at("2026-11-29T12:00:00Z")));
    let opts = Options { clock: Some(clock.clone()), ids: Some(Arc::new(spectra_base::idgen::Sequence::new("seed"))) };
    let db = Db::open_with_options(path, opts).expect("open seed db");
    let mut ids = Vec::new();
    for is in seed.issues.iter().flatten() {
        clock.set(at(&is.at));
        let finding = FindingInput {
            rule_id: is.rule_id.clone(),
            subject: is.subject.clone(),
            severity: is.severity.clone(),
            message: is.message.clone(),
            fix: is.fix.clone(),
        };
        let got = db.upsert_issues(&is.machine_uuid, &is.snapshot_id, &[finding]).expect("seed issue");
        if is.status != "open" {
            db.update_issue_status(&got[0], &is.status).expect("seed status");
        }
        ids.push(got[0].clone());
    }
    for f in seed.fixes.iter().flatten() {
        clock.set(at(&f.at));
        let fix = AppliedFixInput {
            issue_id: ids[f.issue].clone(),
            applied_by: f.applied_by.clone(),
            command: f.command.clone(),
            output: f.output.clone(),
            exit_code: f.exit_code,
        };
        db.record_applied_fix(&fix).expect("seed fix");
    }
    db.save_jvm_samples(seed.jvm_samples.as_deref().unwrap_or_default()).expect("seed jvm samples");
}

/// `spectra rules` (live and stored snapshots, YAML rules, globs, overrides) with `list`,
/// `explain` and `validate`, and `spectra issues` (every subcommand) with
/// `jvm heap-hprof --file-issues`, and `spectra crash state` over `.ips` reports: over a seeded
/// database (written through the Rust store into a
/// scratch directory `ctx.local` maps `$HOME/.spectra/spectra.db` into), rule files under
/// `root/` (the working directory), a fixed live snapshot, and the issues database stamped by the
/// case's clock and `Sequence::new("issue")`: stdout, stderr and exit code, byte for byte. The
/// `issues/go-db-*` cases start from `seed.db`, the database file the Go build wrote, so they
/// cover Rust reading and updating Go's issues store.
#[test]
fn rules_and_issues_match_go() {
    for (kind, want) in [("rules", 44), ("issues", 47), ("crash-state", 27)] {
        let cases = spectra_contract::cases(kind);
        assert_eq!(cases.len(), want, "{kind} cases");
        for case in &cases {
            let input: RulesInput = case.input();
            let issues: RulesSeedOnly = case.input();
            let scratch = std::env::temp_dir().join(format!("spectra-contract-{kind}-{}-{}", std::process::id(), case.name));
            let _ = std::fs::remove_dir_all(&scratch);
            std::fs::create_dir_all(&scratch).expect("scratch");
            if let (Some(seed), Some(home)) = (&input.seed, input.env.get("HOME")) {
                let db = scratch.join(home.trim_start_matches('/')).join(".spectra/spectra.db");
                std::fs::create_dir_all(db.parent().expect("parent")).expect("mkdir");
                snapshot_write_seed(&db, seed);
                if let Some(seed) = &issues.seed {
                    rules_write_issues(&db, seed);
                }
            }
            // `seed.db` is the database file the Go build wrote: the case starts from it as is.
            if let (Ok(go_db), Some(home)) = (OsFs.read(&case.dir.join("seed.db")), input.env.get("HOME")) {
                let db = scratch.join(home.trim_start_matches('/')).join(".spectra/spectra.db");
                std::fs::create_dir_all(db.parent().expect("parent")).expect("mkdir");
                spectra_base::fsutil::write_file_atomic(&db, &go_db, 0o600).expect("copy seed.db");
            }
            let live = spectra_store::snapshotquery::decode_snapshot(input.live.as_bytes()).expect("live snapshot");
            let ctx = Ctx {
                env: Arc::new(spectra_base::env::MapEnv(input.env.clone())),
                clock: Arc::new(FakeClock::new(input.now.parse().expect("now"))),
                fs: Arc::new(case.fs()),
                local: Arc::new(spectra_store::RootedDisk(scratch.clone())),
                live_snapshot: Arc::new(spectra_cli::snapshot::FixedLive(live)),
                ids: Arc::new(spectra_base::idgen::Sequence::new("issue")),
                // The recorder's `contractProcTZ`: the zone `--verbose` stamps its lines in.
                tz: jiff::tz::TimeZone::fixed(jiff::tz::Offset::from_seconds(-21_600).expect("offset")),
                ..Ctx::system("test")
            };
            let (code, out, err) = run(&ctx, &input.args);
            assert_case(case, code, &out, &err);
            if let (Ok(want), Some(home)) = (OsFs.read(&case.dir.join("state.json")), input.env.get("HOME")) {
                let db = scratch.join(home.trim_start_matches('/')).join(".spectra/spectra.db");
                let want: serde_json::Value = serde_json::from_slice(&want).expect("state.json");
                assert_eq!(rules_db_state(&db), want, "{}: database after the command", case.dir.display());
            }
            let _ = std::fs::remove_dir_all(&scratch);
        }
    }
}
