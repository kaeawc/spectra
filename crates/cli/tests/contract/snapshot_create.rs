//! - `snapshot-create/` and its collectors: `spectra snapshot create` on recorded signals.

use std::sync::Arc;

use serde::Deserialize;
use spectra_base::clock::FakeClock;
use spectra_base::fs::Fs;
use spectra_cli::Ctx;
use spectra_contract::Case;
use spectra_host::memstate::{DarwinSample, FixedMemory};

use super::{assert_case, ctx, kind_of, run};

#[derive(Deserialize, Default)]
#[serde(default)]
struct SnapshotCreateMemory {
    darwin_sample: Option<DarwinSample>,
    page_size: u64,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SnapshotCreateProcesses {
    memory_bytes: u64,
    details: Option<std::collections::BTreeMap<String, spectra_host::process::Details>>,
    page_size: u64,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SnapshotCreateLoad {
    one_minute: f64,
    five_minute: f64,
    fifteen_minute: f64,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SnapshotCreateHost {
    ok: bool,
    hostname: String,
    boot_time: String,
    load_averages: Option<SnapshotCreateLoad>,
}

#[derive(Deserialize)]
struct SnapshotCreateInput {
    args: Vec<String>,
    os: String,
    #[serde(default)]
    now: Option<String>,
    #[serde(default)]
    tz_offset: i32,
    #[serde(default)]
    env: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    arch: String,
    #[serde(default)]
    uid: i64,
    #[serde(default)]
    memory: SnapshotCreateMemory,
    #[serde(default)]
    processes: SnapshotCreateProcesses,
    #[serde(default)]
    mounts: Option<spectra_host::storagestate::FixedMounts>,
    #[serde(default)]
    host: SnapshotCreateHost,
}

/// The `snapshot create` seams: the recorded tools, `tree.json` over `root/`, the macOS memory
/// reading and process facts, the getfsstat table, the syscall host facts, and a scratch
/// directory for `~/.spectra` (and the blob cache).
fn snapshot_create_ctx(case: &Case, input: &SnapshotCreateInput, scratch: &std::path::Path) -> Ctx {
    use spectra_base::gojson::GoTime;
    use spectra_store::snapshot::LoadAverages;
    use spectra_store::snapshot::host::FixedHost;
    let now = input.now.as_deref().map_or(jiff::Timestamp::UNIX_EPOCH, |n| n.parse().expect("now"));
    let offset = jiff::tz::Offset::from_seconds(input.tz_offset).expect("tz_offset");
    let h = &input.host;
    let host = FixedHost {
        hostname: if h.ok { Ok(h.hostname.clone()) } else { Err("hostname: unavailable".into()) },
        boot_time: if h.boot_time.is_empty() {
            Err("sysctl kern.boottime: unavailable".into())
        } else {
            Ok(GoTime::parse_rfc3339(&h.boot_time).expect("boot_time"))
        },
        load_averages: h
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
    let fs: Arc<dyn Fs> = if case.dir.join("tree.json").exists() { Arc::new(case.tree_fs()) } else { Arc::new(case.fs()) };
    Ctx {
        arch: input.arch.clone(),
        env: Arc::new(spectra_base::env::MapEnv(input.env.clone())),
        clock: Arc::new(FakeClock::new(now)),
        fs,
        tz: jiff::tz::TimeZone::fixed(offset),
        memory: Arc::new(FixedMemory { darwin: input.memory.darwin_sample, page_size: input.memory.page_size }),
        processes: Arc::new(spectra_host::process::FixedProcesses {
            details: input.processes.details.iter().flatten().map(|(k, v)| (k.parse().expect("pid"), v.clone())).collect(),
            memory_bytes: input.processes.memory_bytes,
            page_size: input.processes.page_size,
            ..Default::default()
        }),
        system: Arc::new(spectra_host::syslimits::FixedSystem { uid: input.uid }),
        mounts: Arc::new(input.mounts.clone().unwrap_or_default()),
        snapshot_host: Arc::new(host),
        local: Arc::new(spectra_store::RootedDisk(scratch.to_path_buf())),
        ..ctx(case, kind_of(&input.os), "dev")
    }
}

fn snapshot_create_scratch(case: &Case) -> std::path::PathBuf {
    let scratch = std::env::temp_dir().join(format!("spectra-contract-snapshot-create-{}-{}", std::process::id(), case.name));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).expect("scratch");
    scratch
}

/// `collect::build` on a create case's seams, printed as `snapshot --json` prints it.
fn collected_json(case: &Case) -> Vec<u8> {
    let input: SnapshotCreateInput = case.input();
    let scratch = snapshot_create_scratch(case);
    let ctx = snapshot_create_ctx(case, &input, &scratch);
    let opts = spectra_cli::snapshot::collect::Options { skip_apps: input.args.iter().any(|a| a == "--no-apps"), ..Default::default() };
    let snap = spectra_cli::snapshot::collect::build(&ctx, &opts);
    let mut out = Vec::new();
    spectra_base::gojson::Encoder { indent: true, escape_html: true }.encode(&mut out, &snap).expect("encode");
    let _ = std::fs::remove_dir_all(&scratch);
    out
}

/// A `snapshot-collector` case: one top-level value of the snapshot `collect::build` makes on
/// another case's seams.
#[derive(Deserialize)]
struct CollectorInput {
    fixture_from: String,
    section: String,
}

/// One collector, one golden: each section of the Linux snapshot against its own case, which the
/// aggregate cases (`snapshot/create-json-linux`, `mcp/tool-apps-snapshot-linux`) refer to with
/// `"$section:..."`. A collector change re-records only its case.
#[test]
fn snapshot_collectors_match_their_cases() {
    let cases = spectra_contract::cases("snapshot-collector");
    assert_eq!(cases.len(), 11, "snapshot-collector cases");
    let failed: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            let input: CollectorInput = case.input();
            let fixture = Case { name: input.fixture_from.clone(), dir: spectra_contract::cases_dir().join(&input.fixture_from) };
            let section = spectra_contract::sections::section_of(&collected_json(&fixture), &input.section)
                .unwrap_or_else(|e| panic!("{}: {e}", case.dir.display()));
            std::panic::catch_unwind(|| case.assert_stdout(&section))
                .err()
                .map(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))
        })
        .collect();
    assert!(failed.is_empty(), "{} of {} collector cases differ:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

/// The collectors alone: `collect::build` on each `--json --no-store` create case's seams, printed
/// as `snapshot --json` prints it, against the Go build's stdout.
#[test]
fn snapshot_create_collectors_match_go() {
    let cases: Vec<Case> = spectra_contract::cases("snapshot")
        .into_iter()
        .filter(|c| c.name.starts_with("create-json-") && !c.name.contains("baseline"))
        .collect();
    assert_eq!(cases.len(), 4, "create json cases");
    let failed: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            let out = collected_json(case);
            std::panic::catch_unwind(|| case.assert_stdout(&out))
                .err()
                .map(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))
        })
        .collect();
    assert!(failed.is_empty(), "{} of {} create cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

/// `spectra snapshot` and `snapshot create`: JSON and text on a macOS host (host facts, memory,
/// processes, mounts and df, a `~/Library`), with synthetic bundles, with every tool missing, on a
/// Linux `/etc` and `/proc` tree, persisted live and as baselines, and the flag and usage errors:
/// stdout, stderr and exit code, byte for byte.
#[test]
fn snapshot_create_matches_go() {
    let cases: Vec<Case> = spectra_contract::cases("snapshot").into_iter().filter(|c| c.name.starts_with("create-")).collect();
    assert_eq!(cases.len(), 20, "create cases");
    let failed: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            let input: SnapshotCreateInput = case.input();
            let scratch = snapshot_create_scratch(case);
            let ctx = snapshot_create_ctx(case, &input, &scratch);
            let (code, out, err) = run(&ctx, &input.args);
            let _ = std::fs::remove_dir_all(&scratch);
            std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
                .err()
                .map(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))
        })
        .collect();
    assert!(failed.is_empty(), "{} of {} create cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}
