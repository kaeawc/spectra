//! Replays the `tool-issues-*` cases of `contract/cases/mcp/` (`internal/mcp/contract_issues_test.go`):
//! `issues` and `diagnose` over a database seeded from the case's host document, a canned live
//! snapshot, rule overrides under `root/` (the working directory), and the issues database
//! stamped by `Sequence::new("issue")` and the recording's clock. Besides every reply, the
//! database after the transcript must match `state.json`.

mod common;

use std::path::Path;
use std::sync::Arc;

use common::{Input, assert_case, fixture_ctx, tool_cases};
use serde::Deserialize;
use spectra_base::clock::FakeClock;
use spectra_base::env::MapEnv;
use spectra_base::fs::{Fs, OsFs};
use spectra_base::gojson::GoTime;
use spectra_base::hostos::Kind;
use spectra_base::idgen::Sequence;
use spectra_cli::api::Ctx;
use spectra_cli::snapshot::FixedLive;
use spectra_contract::Case;
use spectra_store::RootedDisk;
use spectra_store::store::{AppliedFixInput, Db, FindingInput, Options, SnapshotInput, default_path};

#[derive(Default, Deserialize)]
struct Host {
    #[serde(default)]
    home: String,
    seed: Option<Seed>,
    #[serde(default)]
    live: String,
}

#[derive(Deserialize)]
struct Seed {
    snapshots: Vec<Snap>,
    issues: Option<Vec<Issue>>,
    fixes: Option<Vec<Fix>>,
}

#[derive(Deserialize)]
struct Snap {
    id: String,
    machine_uuid: String,
    taken_at: String,
    kind: String,
    tag: String,
    name: String,
    spectra_ver: String,
    hostname: String,
    os_name: String,
    os_version: String,
    snapshot_json: String,
}

#[derive(Deserialize)]
struct Issue {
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
struct Fix {
    issue: usize,
    applied_by: String,
    command: String,
    output: String,
    exit_code: i64,
    at: String,
}

fn at(s: &str) -> jiff::Timestamp {
    s.parse().expect("seed time")
}

/// The recorder's `ctIssuesWriteSeed`: the stored snapshots, then each issue at its own time and
/// each fix attempt, with ids from `Sequence::new("seed")`.
fn write_seed(path: &Path, seed: &Seed) {
    let clock = Arc::new(FakeClock::new(at(common::NOW)));
    let opts = Options { clock: Some(clock.clone()), ids: Some(Arc::new(Sequence::new("seed"))) };
    let db = Db::open_with_options(path, opts).expect("open seed db");
    for r in &seed.snapshots {
        let input = SnapshotInput {
            id: r.id.clone(),
            machine_uuid: r.machine_uuid.clone(),
            taken_at: GoTime::parse_rfc3339(&r.taken_at).expect("taken_at"),
            kind: r.kind.clone(),
            tag: r.tag.clone(),
            name: r.name.clone(),
            spectra_ver: r.spectra_ver.clone(),
            hostname: r.hostname.clone(),
            os_name: r.os_name.clone(),
            os_version: r.os_version.clone(),
            snapshot_json: r.snapshot_json.clone().into_bytes(),
            ..SnapshotInput::default()
        };
        db.save_snapshot(&input).expect("seed snapshot");
    }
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
}

/// The recorder's `ctIssuesDBState`: every issue and fix by id, the snapshot ids newest first and
/// the hosts.
fn db_state(path: &Path) -> serde_json::Value {
    let db = Db::open(path).expect("open state db");
    let mut issues = Vec::new();
    let mut hosts = Vec::new();
    for h in db.list_hosts().expect("hosts") {
        issues.extend(db.list_issues(&h.machine_uuid, "").expect("issues"));
        hosts.push(h.machine_uuid);
    }
    hosts.sort();
    issues.sort_by(|a, b| a.id.cmp(&b.id));
    let mut fixes = Vec::new();
    for is in &issues {
        fixes.extend(db.list_applied_fixes(&is.id).expect("fixes"));
    }
    fixes.sort_by(|a, b| a.id.cmp(&b.id));
    let snapshots: Vec<String> = db.list_snapshots("").expect("snapshots").into_iter().map(|s| s.id).collect();
    let nil_or = |v: serde_json::Value| if v.as_array().is_some_and(Vec::is_empty) { serde_json::Value::Null } else { v };
    let raw = |v: Vec<u8>| -> serde_json::Value { serde_json::from_slice(&v).expect("json") };
    serde_json::json!({
        "issues": nil_or(raw(spectra_base::gojson::to_vec(&issues).expect("issues json"))),
        "fixes": nil_or(raw(spectra_base::gojson::to_vec(&fixes).expect("fixes json"))),
        "snapshots": nil_or(serde_json::json!(snapshots)),
        "hosts": nil_or(serde_json::json!(hosts)),
    })
}

fn ctx(case: &Case, host: &Host, scratch: &Path) -> Ctx {
    let mut env = MapEnv::default();
    if !host.home.is_empty() {
        env.0.insert("HOME".to_string(), host.home.clone());
    }
    let live = spectra_store::snapshotquery::decode_snapshot(host.live.as_bytes()).expect("live snapshot");
    Ctx {
        env: Arc::new(env),
        local: Arc::new(RootedDisk(scratch.to_path_buf())),
        live_snapshot: Arc::new(FixedLive(live)),
        ids: Arc::new(Sequence::new("issue")),
        ..fixture_ctx(case, Kind::Linux)
    }
}

fn run_case(case: &Case) {
    let input: Input = case.input();
    let host: Host = input.host.map(|h| serde_json::from_value(h).expect("host")).unwrap_or_default();
    let scratch = std::env::temp_dir().join(format!("spectra-mcp-issues-{}-{}", std::process::id(), case.name));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).expect("scratch");
    let ctx = ctx(case, &host, &scratch);
    let db = (!host.home.is_empty()).then(|| ctx.local.path(&default_path(ctx.env.as_ref()).expect("home")));
    if let (Some(path), Some(seed)) = (&db, &host.seed) {
        std::fs::create_dir_all(path.parent().expect("parent")).expect("database dir");
        write_seed(path, seed);
    }
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        assert_case(case, spectra_mcp::tools::registry(ctx));
        // Every case with a home leaves a database (the recorder writes state.json for it), so a
        // missing state.json is a case that would stop checking what its writes did.
        if let Some(path) = &db {
            let want = OsFs.read(&case.dir.join("state.json")).unwrap_or_else(|e| panic!("{}: no state.json: {e}", case.name));
            let want: serde_json::Value = serde_json::from_slice(&want).expect("state.json");
            assert_eq!(db_state(path), want, "{}: database after the transcript", case.name);
        }
    }));
    let _ = std::fs::remove_dir_all(&scratch);
    if let Err(e) = res {
        std::panic::resume_unwind(e);
    }
}

#[test]
fn issues_tools_match_go() {
    let cases = tool_cases("issues");
    let names: Vec<&str> = cases.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "tool-issues-check-fresh",
            "tool-issues-check-live",
            "tool-issues-check-local",
            "tool-issues-check-quiet",
            "tool-issues-check-stored",
            "tool-issues-diagnose-config",
            "tool-issues-diagnose-config-broken",
            "tool-issues-diagnose-job",
            "tool-issues-diagnose-live",
            "tool-issues-diagnose-persist",
            "tool-issues-diagnose-quiet",
            "tool-issues-lifecycle",
            "tool-issues-nohome"
        ]
    );
    for case in &cases {
        run_case(case);
    }
}
