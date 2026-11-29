//! The history views over stored snapshots and metrics, replayed through `spectra_cli::run` from
//! the Go build's recorded cases (`cmd/spectra/contract_history_test.go`):
//!
//! - `diff/`: `spectra diff` and `spectra snapshot diff` over a seeded database: two stored
//!   snapshots, the newest baseline or one by name, a `live` capture (a fixed snapshot) and
//!   `--since`, JSON and text, and the operand errors;
//! - `baseline/`: `spectra baseline list|drop`;
//! - `bisect/`: `spectra bisect` over a seeded series per host: the snapshot a rule first fired
//!   in and what changed with it, and every way the host or rule can be wrong;
//! - `anomalies/`: `spectra anomalies` over seeded 1-minute RSS aggregates, with the running
//!   processes' names from recorded `ps` answers or a Linux `/proc` tree;
//! - `timeline/`: `spectra timeline` over recorded `ps`, `log show` and `system_profiler`
//!   answers or a Linux `/proc` tree.
//!
//! Each compares stdout and the exit code with the Go build's, and stderr with `expected.stderr`.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::Deserialize;
use spectra_base::clock::FakeClock;
use spectra_base::env::MapEnv;
use spectra_base::fs::{Fs, OsFs};
use spectra_base::gojson::GoTime;
use spectra_base::hostos::Kind;
use spectra_cli::Ctx;
use spectra_cli::snapshot::FixedLive;
use spectra_contract::{Case, first_difference};
use spectra_store::snapshot::Snapshot;
use spectra_store::store::{AppInput, Db, ProcessMetricRow, ProcessSnapshotRow, SnapshotInput};

fn run(ctx: &Ctx, args: &[String]) -> (i32, Vec<u8>, Vec<u8>) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = spectra_cli::run(args, ctx, &mut out, &mut err);
    (code, out, err)
}

fn assert_case(case: &Case, code: i32, stdout: &[u8], stderr: &[u8]) {
    case.assert_stdout(stdout);
    assert_eq!(code, case.expected_exit(), "{}: exit code", case.dir.display());
    let want = OsFs.read(&case.dir.join("expected.stderr")).unwrap_or_else(|e| panic!("{}: expected.stderr: {e}", case.name));
    assert!(want == stderr, "{}: stderr differs from the Go build\n{}", case.dir.display(), first_difference(&want, stderr));
}

fn kind_of(os: &str) -> Kind {
    match os {
        "darwin" => Kind::Darwin,
        "linux" => Kind::Linux,
        other => panic!("unknown os {other}"),
    }
}

// ---- the seeded database -----------------------------------------------------------------------

#[derive(Deserialize)]
struct SeedApp {
    bundle_id: String,
    app_name: String,
    app_path: String,
    ui: String,
    runtime: String,
    packaging: String,
    confidence: String,
    app_version: String,
    architectures: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct SeedProc {
    pid: i64,
    ppid: i64,
    command: String,
    rss_kib: i64,
    cpu_pct: f64,
}

#[derive(Deserialize)]
struct SeedRow {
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
    apps: Option<Vec<SeedApp>>,
    processes: Option<Vec<SeedProc>>,
    snapshot_json: String,
}

#[derive(Deserialize)]
struct Seed {
    snapshots: Vec<SeedRow>,
}

#[derive(Deserialize)]
struct Metric {
    pid: i64,
    minute_at: String,
    avg_rss_kib: i64,
}

/// What the Go recorder wrote to case.json, beyond the process-table inputs.
#[derive(Deserialize)]
struct Input {
    args: Vec<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    now: String,
    tz_offset: i32,
    #[serde(default)]
    seed: Option<Seed>,
    #[serde(default)]
    metrics: Option<Vec<Metric>>,
    /// The JSON of the capture a `live` operand stands for.
    #[serde(default)]
    live_snapshot: Option<String>,
    // Process facts, for the cases that list running processes.
    #[serde(default)]
    os: Option<String>,
    #[serde(default)]
    page_size: u64,
    #[serde(default)]
    memory_bytes: u64,
    #[serde(default, deserialize_with = "spectra_base::gojson::null_as_zero")]
    details: BTreeMap<String, spectra_host::process::Details>,
}

/// Writes `seed` and `metrics` through the Rust store at `path`.
fn write_db(path: &std::path::Path, seed: Option<&Seed>, metrics: Option<&[Metric]>) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
    let db = Db::open(path).expect("open seed db");
    for r in seed.map_or(&[][..], |s| &s.snapshots[..]) {
        let apps = r.apps.iter().flatten().map(|a| AppInput {
            bundle_id: a.bundle_id.clone(),
            app_name: a.app_name.clone(),
            app_path: a.app_path.clone(),
            ui: a.ui.clone(),
            runtime: a.runtime.clone(),
            packaging: a.packaging.clone(),
            confidence: a.confidence.clone(),
            app_version: a.app_version.clone(),
            architectures: a.architectures.clone().unwrap_or_default(),
            result_json: spectra_base::gojson::to_vec(&spectra_macos::detect::Result {
                path: a.app_path.clone(),
                ui: a.ui.clone(),
                bundle_id: a.bundle_id.clone(),
                ..Default::default()
            })
            .expect("result json"),
        });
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
            apps: apps.collect(),
            snapshot_json: r.snapshot_json.clone().into_bytes(),
            ..SnapshotInput::default()
        };
        db.save_snapshot(&input).expect("save seed snapshot");
        let procs: Vec<ProcessSnapshotRow> = r
            .processes
            .iter()
            .flatten()
            .map(|p| ProcessSnapshotRow {
                pid: p.pid,
                ppid: p.ppid,
                command: p.command.clone(),
                rss_kib: p.rss_kib,
                cpu_pct: p.cpu_pct,
                app_path: String::new(),
            })
            .collect();
        db.save_snapshot_processes(&r.id, &procs).expect("save seed processes");
    }
    if let Some(metrics) = metrics {
        let rows: Vec<ProcessMetricRow> = metrics
            .iter()
            .map(|m| ProcessMetricRow {
                pid: m.pid,
                minute_at: GoTime::parse_rfc3339(&m.minute_at).expect("minute_at"),
                avg_rss_kib: m.avg_rss_kib,
                max_rss_kib: m.avg_rss_kib,
                sample_count: 60,
                ..Default::default()
            })
            .collect();
        db.save_process_metrics(&rows).expect("save seed metrics");
    }
}

/// Replays every case of `kind` (`count` of them) against its seeded database, and reports every
/// difference at once.
fn replay(kind: &str, count: usize) {
    let cases = spectra_contract::cases(kind);
    assert_eq!(cases.len(), count, "{kind}: a case was added or removed");
    let failed: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            let input: Input = case.input();
            let scratch = std::env::temp_dir().join(format!("spectra-contract-{kind}-{}-{}", std::process::id(), case.name));
            let _ = std::fs::remove_dir_all(&scratch);
            std::fs::create_dir_all(&scratch).expect("scratch");
            let seeded = input.seed.is_some() || input.metrics.is_some() || kind == "anomalies" && case.name != "no-home";
            if let Some(home) = input.env.get("HOME")
                && seeded
            {
                let db = scratch.join(home.trim_start_matches('/')).join(".spectra/spectra.db");
                write_db(&db, input.seed.as_ref(), input.metrics.as_deref());
            }
            let ctx = ctx(case, &input, &scratch);
            let (code, out, err) = run(&ctx, &input.args);
            let result = std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
                .err()
                .map(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()));
            let _ = std::fs::remove_dir_all(&scratch);
            result
        })
        .collect();
    assert!(failed.is_empty(), "{} of {} {kind} cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

/// The seams a case replays: its environment, clock, local zone and database directory, the
/// recorded tools and `/proc` tree of the process-listing cases, and the fixed live capture.
fn ctx(case: &Case, input: &Input, scratch: &std::path::Path) -> Ctx {
    let offset = jiff::tz::Offset::from_seconds(input.tz_offset).expect("tz_offset");
    let now: jiff::Timestamp = input.now.parse().expect("now");
    let live = input.live_snapshot.as_deref().map(|j| serde_json::from_str::<Snapshot>(j).expect("live snapshot"));
    let base = Ctx {
        env: Arc::new(MapEnv(input.env.clone())),
        clock: Arc::new(FakeClock::new(now)),
        tz: jiff::tz::TimeZone::fixed(offset),
        local: Arc::new(spectra_store::RootedDisk(scratch.to_path_buf())),
        live_snapshot: Arc::new(FixedLive(live.unwrap_or_default())),
        ..Ctx::system("test")
    };
    let Some(os) = &input.os else { return base };
    Ctx {
        os: kind_of(os),
        runner: Arc::new(case.runner()),
        fs: Arc::new(case.fs()),
        processes: Arc::new(spectra_host::process::FixedProcesses {
            details: input.details.iter().map(|(k, v)| (k.parse().expect("pid"), v.clone())).collect(),
            memory_bytes: input.memory_bytes,
            page_size: input.page_size,
            argv: BTreeMap::new(),
        }),
        ..base
    }
}

/// `spectra diff`, JSON and text, over two stored snapshots that differ in every section (host,
/// apps, JDKs, brew, runtimes, ports, VPN, `PATH`, limits, sysctls, install history), a `null`
/// blob, baselines by name or newest, a `live` operand and `--since`, and the operand errors.
#[test]
fn diff_matches_go() {
    replay("diff", 23);
}

/// `spectra baseline list|drop`, the alias of `snapshot baseline`.
#[test]
fn baseline_matches_go() {
    replay("baseline", 12);
}

/// `spectra bisect` over two hosts' series (a blobless row and a corrupt one skipped): the first
/// snapshot a rule fired in with the changes beside it, rules that never fire or already fire,
/// and the host, rule, usage and flag errors.
#[test]
fn bisect_matches_go() {
    replay("bisect", 16);
}

/// `spectra anomalies` over seeded RSS aggregates: spikes and drops flagged by z-score, the
/// thresholds, the process names (or `exited`) from recorded `ps` and a Linux `/proc` tree, an
/// empty store and the flag errors.
#[test]
fn anomalies_matches_go() {
    replay("anomalies", 16);
}

/// `spectra timeline` over recorded `ps`, `log show` and `system_profiler` answers and a Linux
/// `/proc` tree: windows, merging, failing sources, the Linux note and the flag errors.
#[test]
fn timeline_matches_go() {
    replay("timeline", 18);
}
