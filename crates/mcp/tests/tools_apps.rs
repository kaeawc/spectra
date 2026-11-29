//! Replays the `process`, `inspect_app` and `snapshot` tool cases of `contract/cases/mcp/`
//! (`tool-apps-*`, recorded by `internal/mcp/contract_apps_test.go`): every reply must be Go's
//! bytes.
//!
//! The recorder runs the real Go package functions over the fixtures the CLI recorders use (the
//! macOS `ps` table and synthetic `.app` bundles in `tree.json` over `root/`, the Linux `/proc`
//! tree, the snapshot host with its `/etc`, `/proc` and `df`), so each case builds the same `Ctx`
//! the matching CLI case does (`crates/cli/tests/contract.rs`): the recorded tools from
//! `calls.json`, the host facts from `host` in `case.json`, and for the snapshot store cases the
//! database seeded from `seed.json` into a scratch directory that `ctx.local` maps `$HOME` into.

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use common::{assert_case, fixture_ctx, tool_cases};
use serde::Deserialize;
use spectra_base::clock::FakeClock;
use spectra_base::env::MapEnv;
use spectra_base::fs::{Fs, OsFs, RootedFs};
use spectra_base::fsutil::write_file_atomic;
use spectra_base::gojson::GoTime;
use spectra_base::hostos::Kind;
use spectra_base::idgen::Sequence;
use spectra_base::proc::{FakeRunner, Output, match_prefix};
use spectra_cli::api::Ctx;
use spectra_contract::Case;
use spectra_host::memstate::{DarwinSample, FixedMemory};
use spectra_host::process::{Details, FixedProcesses};
use spectra_host::storagestate::FixedMounts;
use spectra_host::syslimits::FixedSystem;
use spectra_mcp::Registry;
use spectra_mcp::artifacts::{Artifacts, Config as ArtifactConfig, MemArtifactFs};
use spectra_mcp::tools::{Deps, register_all};
use spectra_store::snapshot::LoadAverages;
use spectra_store::snapshot::host::FixedHost;

#[derive(Deserialize, Default)]
#[serde(default)]
struct Memory {
    darwin_sample: Option<DarwinSample>,
    page_size: u64,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Processes {
    memory_bytes: u64,
    details: Option<BTreeMap<String, Details>>,
    page_size: u64,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Load {
    one_minute: f64,
    five_minute: f64,
    fifteen_minute: f64,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct HostFacts {
    ok: bool,
    hostname: String,
    boot_time: String,
    load_averages: Option<Load>,
}

/// What the Go recorder's sampling seam answered: the report `sample(1)` wrote, and the pids it
/// failed on with what it printed.
#[derive(Deserialize, Default)]
#[serde(default)]
struct Sampling {
    report: String,
    failures: BTreeMap<String, String>,
}

/// What the recorder put under `host` in `case.json`.
#[derive(Deserialize, Default)]
#[serde(default)]
struct Host {
    sample: Option<Sampling>,
    now: String,
    tz_offset: i32,
    env: BTreeMap<String, String>,
    arch: String,
    uid: i64,
    memory: Memory,
    processes: Processes,
    mounts: Option<FixedMounts>,
    host: HostFacts,
}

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

/// Writes `seed` through the Rust store at `path` (the recorder wrote the same rows through the
/// Go store).
fn write_seed(path: &Path, seed: &Seed) {
    use spectra_store::store::{AppInput, Db, ProcessSnapshotRow, SnapshotInput};
    std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
    let db = Db::open(path).expect("open seed db");
    for r in &seed.snapshots {
        let apps = r.apps.iter().flatten().map(|a| {
            let result = spectra_macos::detect::Result {
                path: a.app_path.clone(),
                ui: a.ui.clone(),
                bundle_id: a.bundle_id.clone(),
                ..Default::default()
            };
            AppInput {
                bundle_id: a.bundle_id.clone(),
                app_name: a.app_name.clone(),
                app_path: a.app_path.clone(),
                ui: a.ui.clone(),
                runtime: a.runtime.clone(),
                packaging: a.packaging.clone(),
                confidence: a.confidence.clone(),
                app_version: a.app_version.clone(),
                architectures: a.architectures.clone().unwrap_or_default(),
                result_json: spectra_base::gojson::to_vec(&result).expect("result json"),
            }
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
}

fn host_of(case: &Case) -> Host {
    let input: common::Input = case.input();
    input.host.map(|h| serde_json::from_value(h).expect("host")).unwrap_or_default()
}

/// The case's `Ctx`: the recorded tools and tree, the host facts the recorder pinned, and a
/// scratch directory for `~/.spectra` and the blob cache.
fn case_ctx(case: &Case, os: Kind, scratch: &Path) -> Ctx {
    let host = host_of(case);
    let now = if host.now.is_empty() { common::NOW } else { &host.now };
    let offset = jiff::tz::Offset::from_seconds(host.tz_offset).expect("tz_offset");
    let fs: Arc<dyn Fs> = if case.dir.join("tree.json").exists() { Arc::new(case.tree_fs()) } else { Arc::new(case.fs()) };
    let facts = &host.host;
    let snapshot_host = FixedHost {
        hostname: if facts.ok { Ok(facts.hostname.clone()) } else { Err("hostname: unavailable".into()) },
        boot_time: if facts.boot_time.is_empty() {
            Err("sysctl kern.boottime: unavailable".into())
        } else {
            Ok(GoTime::parse_rfc3339(&facts.boot_time).expect("boot_time"))
        },
        load_averages: facts
            .load_averages
            .as_ref()
            .map(|l| LoadAverages {
                one_minute: l.one_minute,
                five_minute: l.five_minute,
                fifteen_minute: l.fifteen_minute,
                at: GoTime::zero(),
            })
            .ok_or_else(|| "vm.loadavg: unavailable".to_string()),
    };
    Ctx {
        arch: host.arch,
        env: Arc::new(MapEnv(host.env)),
        clock: Arc::new(FakeClock::new(now.parse().expect("now"))),
        fs,
        tz: jiff::tz::TimeZone::fixed(offset),
        memory: Arc::new(FixedMemory { darwin: host.memory.darwin_sample, page_size: host.memory.page_size }),
        processes: Arc::new(FixedProcesses {
            details: host.processes.details.iter().flatten().map(|(k, v)| (k.parse().expect("pid"), v.clone())).collect(),
            memory_bytes: host.processes.memory_bytes,
            page_size: host.processes.page_size,
            ..Default::default()
        }),
        system: Arc::new(FixedSystem { uid: host.uid }),
        mounts: Arc::new(host.mounts.unwrap_or_default()),
        snapshot_host: Arc::new(snapshot_host),
        local: Arc::new(spectra_store::RootedDisk(scratch.to_path_buf())),
        ..fixture_ctx(case, os)
    }
}

/// The registry of a `process sample` case: `sample(1)` replayed through the runner and the
/// report file, and the artifact store on an in-memory filesystem with the recording's ids.
fn sample_registry(case: &Case, ctx: Ctx, scratch: &Path) -> Registry {
    const UID: u32 = 501;
    let sampling = host_of(case).sample.expect("a sample case has a sampling seam");
    let report = "/sample-report.txt";
    write_file_atomic(&scratch.join(report.trim_start_matches('/')), sampling.report.as_bytes(), 0o644).expect("report");
    let runner = FakeRunner::new();
    for (pid, printed) in &sampling.failures {
        let pid = pid.clone();
        runner.on(
            Box::new(move |c| c.name == "sample" && c.args.first() == Some(&pid)),
            Output { stderr: format!("{printed}\n").into_bytes(), exit_code: 1, ..Output::default() },
        );
    }
    runner.on(match_prefix("sample", &[]), Output::default());
    let files = spectra_macos::nativeprofile::FixtureFiles {
        reads: Box::new(RootedFs::new(scratch)),
        temp: report.to_string(),
        create_error: None,
        write_errors: BTreeMap::new(),
        log: Arc::default(),
    };
    let clock = Arc::clone(&ctx.clock);
    let mem = Arc::new(MemArtifactFs::new(UID, Arc::new(FakeClock::new(clock.now()))));
    mem.dir(Path::new("/art"), 0o700, UID);
    let artifacts = Artifacts::new(ArtifactConfig {
        fs: mem,
        env: Arc::new(MapEnv::default()),
        clock,
        ids: Arc::new(Sequence::new("abcdefgh")),
        uid: UID,
    })
    .with_dir("/art");
    let ctx = Ctx { runner: Arc::new(runner), native: Arc::new(files), ..ctx };
    let mut reg = Registry::new();
    register_all(&mut reg, &Deps::new(ctx).with_artifacts(artifacts));
    reg
}

/// Runs one case; `Err` is what differed.
fn run_case(case: &Case) -> Result<(), String> {
    let os = if case.name.contains("-darwin") { Kind::Darwin } else { Kind::Linux };
    let scratch = std::env::temp_dir().join(format!("spectra-mcp-apps-{}-{}", std::process::id(), case.name));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).expect("scratch");
    let ctx = case_ctx(case, os, &scratch);
    if let Ok(raw) = OsFs.read(&case.dir.join("seed.json")) {
        let seed: Seed = serde_json::from_slice(&raw).expect("seed.json");
        let home = host_of(case).env.get("HOME").cloned().expect("a seeded case has HOME");
        write_seed(&scratch.join(home.trim_start_matches('/')).join(".spectra/spectra.db"), &seed);
    }
    let registry = if host_of(case).sample.is_some() { sample_registry(case, ctx, &scratch) } else { spectra_mcp::tools::registry(ctx) };
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| assert_case(case, registry)))
        .map_err(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()));
    let _ = std::fs::remove_dir_all(&scratch);
    res
}

#[test]
fn apps_tools_match_go() {
    let cases = tool_cases("apps");
    let names: Vec<&str> = cases.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "tool-apps-inspect-darwin",
            "tool-apps-inspect-linux",
            "tool-apps-jobs",
            "tool-apps-process-darwin",
            "tool-apps-process-linux",
            "tool-apps-process-sample-darwin",
            "tool-apps-snapshot-diff",
            "tool-apps-snapshot-linux",
            "tool-apps-snapshot-nohome",
            "tool-apps-snapshot-store"
        ]
    );
    // Every case runs, so one report names every difference.
    let failed: Vec<String> = cases.iter().filter_map(|c| run_case(c).err()).collect();
    assert!(failed.is_empty(), "{} of {} apps cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}
