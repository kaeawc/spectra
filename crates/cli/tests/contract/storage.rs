//! - `storage/`, `storage-cache-triage/` and `storage-growth/`: `spectra storage` and its subcommands.

use std::sync::Arc;

use serde::Deserialize;
use spectra_base::clock::FakeClock;
use spectra_base::fs::Fs;
use spectra_base::hostos::Kind;
use spectra_cli::Ctx;
use spectra_contract::Case;

use super::{StorageSubInput, assert_case, ctx, kind_of, run};

fn storage_sub_ctx(case: &Case, input: &StorageSubInput, tree: bool) -> Ctx {
    let fs: Arc<dyn Fs> = if tree { Arc::new(case.tree_fs()) } else { Arc::new(case.fs()) };
    let offset = jiff::tz::Offset::from_seconds(input.tz_offset).expect("tz_offset");
    Ctx {
        env: Arc::new(spectra_base::env::MapEnv(input.env.clone())),
        fs,
        tz: jiff::tz::TimeZone::fixed(offset),
        ..ctx(case, Kind::Darwin, "test")
    }
}

fn replay_storage_sub(kind: &str, tree: bool) {
    let cases = spectra_contract::cases(kind);
    let failed: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            let input: StorageSubInput = case.input();
            assert!(case.expected_stderr().is_some(), "{}: no expected.stderr", case.name);
            let (code, out, err) = run(&storage_sub_ctx(case, &input, tree), &input.args);
            std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
                .err()
                .map(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))
        })
        .collect();
    assert!(failed.is_empty(), "{} of {} {kind} cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

/// `spectra storage cache-triage`, JSON and text, over a fixture cache root (`tree.json`): the
/// default root under `$HOME`, an explicit or empty one, held-back and risky entries, and its
/// errors.
#[test]
fn storage_cache_triage_matches_go_through_dispatch() {
    replay_storage_sub("storage-cache-triage", true);
}

/// `spectra storage growth`, JSON and text, on snapshot files in `root/`: ranking and rates, a
/// footprint on its own clock, shrinking and tied snapshots, `--top`, offset time stamps, and every
/// way a file or its JSON can be wrong.
#[test]
fn storage_growth_matches_go_through_dispatch() {
    replay_storage_sub("storage-growth", false);
}

/// A `storage` case: what Go injected (`cmd/spectra/contract_storage_test.go`).
#[derive(Deserialize)]
struct StorageInput {
    args: Vec<String>,
    os: String,
    now: String,
    tz_offset: i32,
    #[serde(default)]
    env: std::collections::BTreeMap<String, String>,
    mounts: spectra_host::storagestate::FixedMounts,
    /// Linux `statvfs` answers by mount point; absent, the case replays its recorded `df`.
    #[serde(default)]
    statvfs: Option<std::collections::BTreeMap<String, StatvfsInput>>,
}

/// One recorded `statvfs`, in fragment-size units.
#[derive(Deserialize)]
struct StatvfsInput {
    blocks: u64,
    bfree: u64,
    bavail: u64,
    frsize: u64,
}

/// The case's kernel seam: its `statvfs` answers when it has them, else nothing (so `df` runs).
fn statvfs_kernel(statvfs: Option<&std::collections::BTreeMap<String, StatvfsInput>>) -> Arc<dyn spectra_sys::kernel::Kernel> {
    use spectra_sys::kernel::{FixedKernel, FsStat};
    let Some(m) = statvfs else { return Arc::new(spectra_sys::kernel::NoKernel) };
    let statvfs =
        m.iter().map(|(k, v)| (k.clone(), FsStat { blocks: v.blocks, bfree: v.bfree, bavail: v.bavail, frsize: v.frsize })).collect();
    Arc::new(FixedKernel { sockets: None, statvfs: Some(statvfs) })
}

/// `spectra storage`, JSON and text: a macOS host (getfsstat table, `df`, `mount`, `diskutil`
/// roles and snapshots, `mdutil`, a `~/Library` and the log directories) and a Linux one
/// (`/proc/mounts` sized by `statvfs`, or `df` where a case records no `statvfs`, the XDG
/// directories) on `tree.json` fixtures, failing tools, and flag errors.
#[test]
fn storage_matches_go_through_dispatch() {
    let cases = spectra_contract::cases("storage");
    assert_eq!(cases.len(), 25, "the recorded storage cases");
    for case in &cases {
        let input: StorageInput = case.input();
        let offset = jiff::tz::Offset::from_seconds(input.tz_offset).expect("tz_offset");
        let c = Ctx {
            env: Arc::new(spectra_base::env::MapEnv(input.env.clone())),
            clock: Arc::new(FakeClock::new(input.now.parse().expect("now"))),
            fs: Arc::new(case.tree_fs()),
            tz: jiff::tz::TimeZone::fixed(offset),
            mounts: Arc::new(input.mounts.clone()),
            kernel: statvfs_kernel(input.statvfs.as_ref()),
            ..ctx(case, kind_of(&input.os), "test")
        };
        let (code, out, err) = run(&c, &input.args);
        assert_case(case, code, &out, &err);
    }
}
