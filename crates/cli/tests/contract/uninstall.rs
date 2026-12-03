//! - `uninstall/` and `schedule/`: `spectra uninstall plan` and `apply` over fixture trees with
//!   owners (`tree.json`, `owners.json`), recorded tools and process tables, and `spectra schedule`
//!   with recorded writes; each also checks `mutations.json`, the renames, `mkdir`s, writes and
//!   `kill`/`launchctl` calls in Go's order.

use std::sync::Arc;

use serde::Deserialize;
use spectra_base::clock::FakeClock;
use spectra_base::fs::{Fs, OsFs};
use spectra_cli::Ctx;
use spectra_contract::Case;

use super::{AdvanceSleeper, UninstallProc, assert_case, ctx, expected_mutations, kind_of, run};

/// A path's owner and permission bits (`owners.json`).
#[derive(Deserialize)]
struct UninstallOwner {
    uid: i64,
    gid: i64,
    perm: u32,
}

#[derive(Deserialize)]
struct UninstallInput {
    args: Vec<String>,
    os: String,
    now: String,
    uid: i64,
    gids: Vec<i64>,
    self_pid: i64,
    #[serde(default)]
    env: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    procs: Option<Vec<Option<Vec<UninstallProc>>>>,
    #[serde(default)]
    fail_rename: Option<Vec<String>>,
}

/// The case's tree (`tree.json`, `owners.json` and the file contents under `root/`) as the
/// mutable fixture filesystem Go's `ctUninstallFS` ran on.
fn uninstall_fs(case: &Case) -> spectra_macos::uninstall::memfs::MemFs {
    use spectra_base::fs::FileType;
    use spectra_macos::uninstall::memfs::{MemFs, Node};
    #[derive(Deserialize)]
    struct Manifest {
        nodes: Vec<spectra_contract::treefs::Node>,
    }
    let read = |name: &str| OsFs.read(&case.dir.join(name)).unwrap_or_else(|e| panic!("{}/{name}: {e}", case.dir.display()));
    let manifest: Manifest = serde_json::from_slice(&read("tree.json")).expect("tree.json");
    let owners: std::collections::BTreeMap<String, UninstallOwner> = serde_json::from_slice(&read("owners.json")).expect("owners.json");
    let fs = MemFs::new(501, 20);
    for n in manifest.nodes {
        let o = owners.get(&n.path).unwrap_or_else(|| panic!("{}: no owner for {}", case.name, n.path));
        let file_type = match n.kind.as_str() {
            "dir" => FileType::Dir,
            "symlink" => FileType::Symlink,
            _ => FileType::File,
        };
        let content = if file_type == FileType::File {
            OsFs.read(&case.dir.join("root").join(n.path.trim_start_matches('/'))).unwrap_or_default()
        } else {
            Vec::new()
        };
        let node = Node {
            file_type,
            size: n.size,
            blocks: n.blocks,
            nlink: n.nlink.max(1),
            dev: n.dev,
            ino: n.ino,
            mtime: n.mtime,
            target: n.target.clone(),
            denied: n.denied,
            uid: o.uid,
            gid: o.gid,
            perm: o.perm,
            content,
        };
        fs.insert(&n.path, node);
    }
    fs
}

/// Runs one uninstall case: the fixture filesystem, groups and process tables through
/// `ctx.uninstall` (and the plan file through `ctx.fs`), recorded tools with every `kill` and
/// `launchctl` logged, a clock that sleeps by moving, and the invoking user.
fn run_uninstall_case(case: &Case) -> Result<(), String> {
    use spectra_macos::uninstall::{FixedUninstall, ProcInfo};
    let input: UninstallInput = case.input();
    let mut fs = uninstall_fs(case);
    fs.fail_rename = input.fail_rename.clone().unwrap_or_default().into_iter().collect();
    let fs = Arc::new(fs);
    let log = fs.log.clone();
    let tables = input
        .procs
        .unwrap_or_default()
        .into_iter()
        .map(|t| {
            t.unwrap_or_default()
                .into_iter()
                .map(|p| ProcInfo {
                    pid: p.pid,
                    command: p.command,
                    executable_path: p.executable_path,
                    full_command_line: p.full_command_line,
                    start_time: spectra_base::gojson::GoTime::parse_rfc3339(&p.start_time).expect("start_time"),
                })
                .collect()
        })
        .collect();
    let clock = Arc::new(FakeClock::new(input.now.parse().expect("now")));
    let ctx = Ctx {
        env: Arc::new(spectra_base::env::MapEnv(input.env)),
        clock: Arc::clone(&clock) as Arc<dyn spectra_base::clock::Clock>,
        sleeper: Arc::new(AdvanceSleeper(Arc::clone(&clock))),
        runner: Arc::new(spectra_macos::mutlog::LoggingRunner { inner: case.runner(), log: log.clone() }),
        fs: Arc::clone(&fs) as Arc<dyn Fs>,
        system: Arc::new(spectra_host::syslimits::FixedIdentity { uid: input.uid, euid: input.uid, pid: input.self_pid }),
        load: Arc::new(spectra_host::hostload::FixedLoad { cwd: "/".into(), ..Default::default() }),
        uninstall: Arc::new(FixedUninstall::new(Arc::clone(&fs) as Arc<dyn spectra_macos::uninstall::fs::Fs>, input.gids, tables)),
        tz: jiff::tz::TimeZone::fixed(jiff::tz::Offset::from_seconds(-21600).expect("tz")),
        ..ctx(case, kind_of(&input.os), "test")
    };
    let (code, out, err) = run(&ctx, &input.args);
    std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
        .map_err(|e| e.downcast_ref::<String>().cloned().unwrap_or_default())?;
    let (want, got) = (expected_mutations(case), log.entries());
    if want != got {
        return Err(format!("{}: mutations differ from the Go build\n  go:   {want:?}\n  rust: {got:?}", case.name));
    }
    Ok(())
}

/// `spectra uninstall plan` and `apply`, JSON and text, over fixture trees with recorded
/// `codesign`, `mdfind`, `pkgutil`, `kill` and `launchctl` answers and process tables: every
/// match kind and refusal, dry runs and applies (the same renames, `mkdir` and launchctl/kill
/// calls in the same order as Go), `--quit`, drift, tampered and broken plans, `--leftovers`,
/// `--data-only`, failed moves and bootouts, root, usage and flag errors and the Linux refusal.
#[test]
fn uninstall_matches_go_through_dispatch() {
    let cases = spectra_contract::cases("uninstall");
    assert_eq!(cases.len(), 87, "uninstall: a case was added or removed");
    let failed: Vec<String> = cases.iter().filter_map(|case| run_uninstall_case(case).err()).collect();
    assert!(failed.is_empty(), "{} of {} uninstall cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}
