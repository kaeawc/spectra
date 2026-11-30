//! The host a `process`, `inspect_app`, `snapshot` or `triage` case recorded (`host` in
//! `case.json`) and the `Ctx` built from it: the recorded tools and tree, the host facts the
//! recorder pinned, and a scratch directory for `~/.spectra` and the blob cache.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use serde::Deserialize;
use spectra_base::clock::FakeClock;
use spectra_base::env::MapEnv;
use spectra_base::fs::Fs;
use spectra_base::gojson::GoTime;
use spectra_base::hostos::Kind;
use spectra_cli::api::Ctx;
use spectra_contract::Case;
use spectra_host::memstate::{DarwinSample, FixedMemory};
use spectra_host::process::{Details, FixedProcesses};
use spectra_host::storagestate::FixedMounts;
use spectra_host::syslimits::FixedSystem;
use spectra_store::snapshot::LoadAverages;
use spectra_store::snapshot::host::FixedHost;

use super::fixture_ctx;

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct Memory {
    pub darwin_sample: Option<DarwinSample>,
    pub page_size: u64,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct Processes {
    pub memory_bytes: u64,
    pub details: Option<BTreeMap<String, Details>>,
    pub page_size: u64,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct Load {
    pub one_minute: f64,
    pub five_minute: f64,
    pub fifteen_minute: f64,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct HostFacts {
    pub ok: bool,
    pub hostname: String,
    pub boot_time: String,
    pub load_averages: Option<Load>,
}

/// What the Go recorder's sampling seam answered: the report `sample(1)` wrote, and the pids it
/// failed on with what it printed.
#[derive(Deserialize, Default)]
#[serde(default)]
pub struct Sampling {
    pub report: String,
    pub failures: BTreeMap<String, String>,
}

/// What the recorder put under `host` in `case.json`.
#[derive(Deserialize, Default)]
#[serde(default)]
pub struct Host {
    pub sample: Option<Sampling>,
    pub now: String,
    pub tz_offset: i32,
    pub env: BTreeMap<String, String>,
    pub arch: String,
    pub uid: i64,
    pub memory: Memory,
    pub processes: Processes,
    pub mounts: Option<FixedMounts>,
    pub host: HostFacts,
    /// The live snapshot a rules evaluation captures (the `triage` cases), as Go marshaled it.
    pub live: String,
}
pub fn host_of(case: &Case) -> Host {
    let input: super::Input = case.input();
    input.host.map(|h| serde_json::from_value(h).expect("host")).unwrap_or_default()
}

/// The case's `Ctx`: the recorded tools and tree, the host facts the recorder pinned, and a
/// scratch directory for `~/.spectra` and the blob cache.
pub fn case_ctx(case: &Case, os: Kind, scratch: &Path) -> Ctx {
    let host = host_of(case);
    let now = if host.now.is_empty() { super::NOW } else { &host.now };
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
