//! Replays the `tool-history-*` cases of `contract/cases/mcp/` (`internal/mcp/contract_history_test.go`):
//! `metrics` over a database seeded from `seed.json`, and `process operation=history` against a
//! daemon that answers from the case's host document (or none).

mod common;

use std::path::Path;
use std::sync::Arc;

use common::{Input, assert_case, fixture_ctx, tool_cases};
use serde::Deserialize;
use serde_json::value::RawValue;
use spectra_base::env::MapEnv;
use spectra_base::fs::{Fs, OsFs};
use spectra_base::gojson::GoTime;
use spectra_base::hostos::Kind;
use spectra_cli::api::Ctx;
use spectra_cli::daemon::FixedDaemon;
use spectra_contract::Case;
use spectra_store::RootedDisk;
use spectra_store::store::{AppChurnRow, Db, ProcessMetricRow, default_path};

#[derive(Default, Deserialize)]
struct Host {
    #[serde(default)]
    home: String,
    daemon: Option<Daemon>,
}

#[derive(Deserialize)]
struct Daemon {
    up: bool,
    #[serde(default)]
    reply: Option<String>,
}

#[derive(Deserialize)]
struct Proc {
    pid: i64,
    minute_at: String,
    avg_rss_kib: i64,
    max_rss_kib: i64,
    avg_cpu_pct: f64,
    max_cpu_pct: f64,
    sample_count: i64,
}

#[derive(Deserialize)]
struct Churn {
    minute_at: String,
    app_path: String,
    spawns: i64,
    exits: i64,
    failed_spawns: i64,
}

#[derive(Deserialize)]
struct Seed {
    process: Vec<Proc>,
    churn: Vec<Churn>,
}

fn minute(s: &str) -> GoTime {
    GoTime::parse_rfc3339(s).expect("minute_at")
}

fn write_seed(path: &Path, seed: &Seed) {
    let db = Db::open(path).expect("database");
    let procs: Vec<ProcessMetricRow> = seed
        .process
        .iter()
        .map(|r| ProcessMetricRow {
            pid: r.pid,
            minute_at: minute(&r.minute_at),
            avg_rss_kib: r.avg_rss_kib,
            max_rss_kib: r.max_rss_kib,
            avg_cpu_pct: r.avg_cpu_pct,
            max_cpu_pct: r.max_cpu_pct,
            sample_count: r.sample_count,
        })
        .collect();
    db.save_process_metrics(&procs).expect("process metrics");
    let churn: Vec<AppChurnRow> = seed
        .churn
        .iter()
        .map(|r| AppChurnRow {
            minute_at: minute(&r.minute_at),
            app_path: r.app_path.clone(),
            spawns: r.spawns,
            exits: r.exits,
            failed_spawns: r.failed_spawns,
        })
        .collect();
    db.save_app_churn(&churn).expect("app churn");
}

fn ctx(case: &Case, host: &Host, scratch: &Path) -> Ctx {
    let mut env = MapEnv::default();
    if !host.home.is_empty() {
        env.0.insert("HOME".to_string(), host.home.clone());
    }
    let mut daemon = FixedDaemon::default();
    if let Some(d) = &host.daemon {
        daemon.discover = vec![d.up];
        if let Some(reply) = &d.reply {
            daemon.replies.insert("process.history".to_string(), RawValue::from_string(reply.clone()).expect("reply"));
        }
    }
    Ctx {
        env: Arc::new(env),
        local: Arc::new(RootedDisk(scratch.to_path_buf())),
        daemon: Arc::new(daemon),
        ..fixture_ctx(case, Kind::Linux)
    }
}

fn run_case(case: &Case) {
    let input: Input = case.input();
    let host: Host = input.host.map(|h| serde_json::from_value(h).expect("host")).unwrap_or_default();
    let scratch = std::env::temp_dir().join(format!("spectra-mcp-history-{}-{}", std::process::id(), case.name));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).expect("scratch");
    let ctx = ctx(case, &host, &scratch);
    if !host.home.is_empty() {
        // Every case with a home has a database, empty unless the case seeds it.
        let path = ctx.local.path(&default_path(ctx.env.as_ref()).expect("home"));
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("database dir");
        }
        if let Ok(raw) = OsFs.read(&case.dir.join("seed.json")) {
            write_seed(&path, &serde_json::from_slice(&raw).expect("seed.json"));
        } else if case.name.contains("metrics") {
            Db::open(&path).expect("empty database");
        }
    }
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| assert_case(case, spectra_mcp::tools::registry(ctx))));
    let _ = std::fs::remove_dir_all(&scratch);
    if let Err(e) = res {
        std::panic::resume_unwind(e);
    }
}

#[test]
fn history_tools_match_go() {
    let cases = tool_cases("history");
    assert_eq!(cases.len(), 8, "{:?}", cases.iter().map(|c| &c.name).collect::<Vec<_>>());
    for case in &cases {
        run_case(case);
    }
}
