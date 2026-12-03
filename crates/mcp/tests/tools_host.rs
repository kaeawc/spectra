//! Replays the `tool-host-*` cases of `contract/cases/mcp/`: the `power`, `memory`, `system`,
//! `storage`, `cache`, `core` and `toolchain` tools, recorded from the Go server
//! (`internal/mcp/contract_host_test.go`) over fixtures the CLI cases already use: recorded
//! `pmset`, `sysctl`, `ps`, `df` and `brew` answers (`calls.json`), `/proc` and `/sys` trees,
//! JDK and home-directory trees (`root/`, `tree.json`), raw macOS memory readings and rusage
//! snapshots (`case.json`), and a scratch cache directory for the cache tool.

mod common;

use std::collections::{BTreeMap, HashSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use common::{Input, assert_case, fixture_ctx, tool_cases};
use serde::Deserialize;
use spectra_base::clock::FakeSleeper;
use spectra_base::fs::{DirEntry, FileInfo, Fs, OsFs};
use spectra_base::hostos::Kind;
use spectra_cli::api::Ctx;
use spectra_contract::Case;
use spectra_host::memstate::{DarwinSample, FixedMemory};
use spectra_host::process::{Details, FixedProcesses};
use spectra_host::storagestate::FixedMounts;
use spectra_host::sysinfo::rusage::{FixedRusage, ProcRusage};
use spectra_host::syslimits::FixedSystem;

/// What the Go recorder put under `host` in `case.json`.
#[derive(Deserialize, Default)]
#[serde(default)]
struct Host {
    os: String,
    arch: Option<String>,
    page_size: u64,
    darwin_sample: Option<DarwinSample>,
    uid: i64,
    memory_bytes: u64,
    details: Option<BTreeMap<String, Details>>,
    rusage: Option<BTreeMap<String, Vec<RusageSnap>>>,
    rusage_unsupported: bool,
    mounts: Option<FixedMounts>,
    executables: Vec<String>,
    files: Vec<CacheFile>,
}

#[derive(Deserialize)]
struct Recorded {
    #[serde(default)]
    host: Host,
}

/// Go's `sysinfo.ProcRusage` as the CLI cases record it.
#[derive(Deserialize, Default)]
#[serde(default)]
struct RusageSnap {
    billed_energy_nj: u64,
    serviced_energy_nj: u64,
    energy_nj: u64,
    penergy_nj: u64,
    interrupt_wakeups: u64,
    pkg_idle_wakeups: u64,
    user_ns: u64,
    system_ns: u64,
    disk_bytes_read: u64,
    disk_bytes_written: u64,
}

#[derive(Deserialize, Clone)]
struct CacheFile {
    path: String,
    size: u64,
    mtime: String,
}

fn kind_of(os: &str) -> Kind {
    match os {
        "darwin" => Kind::Darwin,
        "linux" => Kind::Linux,
        "" => Kind::Linux,
        other => panic!("unknown os {other}"),
    }
}

/// A case's tree with the files Go treated as executable (the tree has no modes) reporting an
/// executable mode.
struct ModeFs {
    inner: Box<dyn Fs>,
    exec: HashSet<PathBuf>,
}

impl Fs for ModeFs {
    fn read(&self, path: &Path) -> std::io::Result<Vec<u8>> {
        self.inner.read(path)
    }
    fn read_dir(&self, path: &Path) -> std::io::Result<Vec<DirEntry>> {
        self.inner.read_dir(path)
    }
    fn metadata(&self, path: &Path) -> std::io::Result<FileInfo> {
        let mut fi = self.inner.metadata(path)?;
        if self.exec.contains(path) {
            fi.mode = 0o755;
        }
        Ok(fi)
    }
    fn symlink_metadata(&self, path: &Path) -> std::io::Result<FileInfo> {
        self.inner.symlink_metadata(path)
    }
    fn read_link(&self, path: &Path) -> std::io::Result<PathBuf> {
        self.inner.read_link(path)
    }
}

/// The case's cache files, written (sparse, with their mtimes) under a fresh scratch directory.
#[allow(clippy::disallowed_methods)] // reason: test fixture files in a temp dir
fn cache_scratch(case: &Case, files: &[CacheFile]) -> PathBuf {
    let scratch = std::env::temp_dir().join(format!("spectra-mcp-host-cache-{}-{}", std::process::id(), case.name));
    let _ = std::fs::remove_dir_all(&scratch);
    for f in files {
        let p = scratch.join(f.path.trim_start_matches('/'));
        std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
        let file = std::fs::File::create(&p).expect("create");
        file.set_len(f.size).expect("size");
        let at: jiff::Timestamp = f.mtime.parse().expect("mtime");
        let secs = u64::try_from(at.as_second()).expect("after 1970");
        file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs)).expect("mtime");
    }
    std::fs::create_dir_all(&scratch).expect("scratch");
    scratch
}

/// The regular files left under `dir`.
fn files_left(dir: &Path) -> Vec<String> {
    let Ok(entries) = OsFs.read_dir(dir) else { return Vec::new() };
    entries
        .into_iter()
        .flat_map(|e| {
            let p = dir.join(&e.name);
            if e.file_type == spectra_base::fs::FileType::Dir { files_left(&p) } else { vec![p.to_string_lossy().into_owned()] }
        })
        .collect()
}

/// The seams a case replays: [`fixture_ctx`] plus what the group's recorder put under `host`.
fn host_ctx(case: &Case, h: Host, scratch: Option<&Path>) -> Ctx {
    let snapshots = h
        .rusage
        .iter()
        .flatten()
        .map(|(pid, snaps)| {
            let snaps = snaps
                .iter()
                .map(|s| ProcRusage {
                    billed_energy_nj: s.billed_energy_nj,
                    serviced_energy_nj: s.serviced_energy_nj,
                    energy_nj: s.energy_nj,
                    p_energy_nj: s.penergy_nj,
                    interrupt_wakeups: s.interrupt_wakeups,
                    pkg_idle_wakeups: s.pkg_idle_wakeups,
                    user_ns: s.user_ns,
                    system_ns: s.system_ns,
                    disk_bytes_read: s.disk_bytes_read,
                    disk_bytes_written: s.disk_bytes_written,
                    ..ProcRusage::default()
                })
                .collect();
            (pid.parse().expect("pid"), snaps)
        })
        .collect();
    let os = kind_of(&h.os);
    let mut ctx = fixture_ctx(case, os);
    ctx.arch = h.arch.unwrap_or_default();
    ctx.sleeper = Arc::new(FakeSleeper::new());
    ctx.memory = Arc::new(FixedMemory { darwin: h.darwin_sample, page_size: h.page_size });
    ctx.system = Arc::new(FixedSystem { uid: h.uid });
    ctx.processes = Arc::new(FixedProcesses {
        details: h.details.iter().flatten().map(|(k, v)| (k.parse().expect("pid"), v.clone())).collect(),
        memory_bytes: h.memory_bytes,
        ..FixedProcesses::default()
    });
    ctx.rusage = Arc::new(FixedRusage::new(snapshots, h.rusage_unsupported));
    if let Some(m) = h.mounts {
        ctx.mounts = Arc::new(m);
    }
    // A fixture tree (with `tree.json`) serves the walks of `storage` and the cores of `core`.
    if case.dir.join("tree.json").exists() {
        let tree: Arc<dyn Fs> = Arc::new(case.tree_fs());
        ctx.fs = if h.executables.is_empty() {
            tree
        } else {
            Arc::new(ModeFs { inner: Box::new(case.tree_fs()), exec: h.executables.iter().map(PathBuf::from).collect() })
        };
    }
    if let Some(dir) = scratch {
        ctx.local = Arc::new(spectra_store::RootedDisk(dir.to_path_buf()));
    }
    ctx
}

/// Every recorded host case through the Rust server, one report naming each difference.
#[test]
fn host_tools_match_go() {
    let cases = tool_cases("host");
    let names: Vec<&str> = cases.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names.len(), 32, "tool-host-* cases: {names:?}");
    let mut failed = Vec::new();
    for case in &cases {
        let input: Recorded = case.input();
        let _: Input = case.input();
        let files = input.host.files.clone();
        let scratch = (!files.is_empty()).then(|| cache_scratch(case, &files));
        let ctx = host_ctx(case, input.host, scratch.as_deref());
        let run = catch_unwind(AssertUnwindSafe(|| assert_case(case, spectra_mcp::tools::registry(ctx))));
        if let Err(e) = run {
            failed.push(e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()));
        }
        if let Some(dir) = scratch {
            // The sequences end by clearing: every kind in one, the hprof entry in the other.
            let left = files_left(&dir);
            match case.name.as_str() {
                "tool-host-cache-linux" => assert!(left.is_empty(), "{}: left {left:?}", case.name),
                "tool-host-cache-darwin" => {
                    assert_eq!(left.len(), files.len() - 1, "{}: only hprof is cleared: {left:?}", case.name);
                    assert!(left.iter().all(|p| !p.contains("/hprof/")), "{}: left {left:?}", case.name);
                }
                _ => {}
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
    assert!(failed.is_empty(), "{} of {} host cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}
