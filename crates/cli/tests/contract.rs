//! The Go build's recorded cases, replayed through `spectra_cli::run` (the real dispatch).
//!
//! This file is the harness: the helpers two or more families share (`ctx`, `run`, `assert_case`,
//! `kind_of` and the fixtures and context builders they reuse) and one `mod` line per family.
//! Each family lives in `contract/<family>.rs` with its replay functions, input structs, `*_ctx`
//! helper and tests, and documents the case directories it replays in its own `//!` header.
//! A new family is one new file plus one `mod` line, kept sorted.
//!
//! Each case compares stdout, stderr and the exit code with the Go build's: stderr with
//! `expected.stderr` (`cmd/spectra/contract_cases_test.go`), or with nothing when the case
//! recorded none.

use std::sync::Arc;

use serde::Deserialize;
use spectra_base::clock::FakeClock;
use spectra_base::fs::{Fs, OsFs};
use spectra_base::hostos::Kind;
use spectra_cli::Ctx;
use spectra_contract::Case;

#[path = "contract/cache.rs"]
mod cache;
#[path = "contract/capabilities.rs"]
mod capabilities;
#[path = "contract/cli.rs"]
mod cli;
#[path = "contract/crash.rs"]
mod crash;
#[path = "contract/daemon.rs"]
mod daemon;
#[path = "contract/db.rs"]
mod db;
#[path = "contract/du.rs"]
mod du;
#[path = "contract/fleet.rs"]
mod fleet;
#[path = "contract/fswatch.rs"]
mod fswatch;
#[path = "contract/idle.rs"]
mod idle;
#[path = "contract/inspect.rs"]
mod inspect;
#[path = "contract/install_helper.rs"]
mod install_helper;
#[path = "contract/jvm.rs"]
mod jvm;
#[path = "contract/jvm_rest.rs"]
mod jvm_rest;
#[path = "contract/load.rs"]
mod load;
#[path = "contract/memory.rs"]
mod memory;
#[path = "contract/memtrace.rs"]
mod memtrace;
#[path = "contract/native.rs"]
mod native;
#[path = "contract/network.rs"]
mod network;
#[path = "contract/orphans.rs"]
mod orphans;
#[path = "contract/owner.rs"]
mod owner;
#[path = "contract/playbook.rs"]
mod playbook;
#[path = "contract/power.rs"]
mod power;
#[path = "contract/pressure.rs"]
mod pressure;
#[path = "contract/procdiag.rs"]
mod procdiag;
#[path = "contract/process.rs"]
mod process;
#[path = "contract/rules.rs"]
mod rules;
#[path = "contract/schedule.rs"]
mod schedule;
#[path = "contract/services.rs"]
mod services;
#[path = "contract/snapshot.rs"]
mod snapshot;
#[path = "contract/snapshot_create.rs"]
mod snapshot_create;
#[path = "contract/spawns.rs"]
mod spawns;
#[path = "contract/startup.rs"]
mod startup;
#[path = "contract/storage.rs"]
mod storage;
#[path = "contract/toolchain.rs"]
mod toolchain;
#[path = "contract/uninstall.rs"]
mod uninstall;
#[path = "contract/unsupported.rs"]
mod unsupported;
#[path = "contract/vmmap.rs"]
mod vmmap;
#[path = "contract/whatswrong.rs"]
mod whatswrong;

/// The seams a case replays: its env, clock, runner and filesystem, on `os`.
fn ctx(case: &Case, os: Kind, version: &str) -> Ctx {
    Ctx {
        os,
        env: Arc::new(case.env()),
        clock: Arc::new(case.clock()),
        runner: Arc::new(case.runner()),
        fs: Arc::new(case.fs()),
        // Recorded commands measure in-process, as the recordings did.
        reports: Arc::new(spectra_cli::reports::NoDaemon),
        // No focused app: the recordings predate focus reporting (#864).
        focus: Arc::new(spectra_host::focus::FixedFocus::default()),
        // The recordings hold `ss` and `df` calls: replay them, not this host's sockets.
        kernel: Arc::new(spectra_sys::kernel::NoKernel),
        ..Ctx::system(version)
    }
}

fn run(ctx: &Ctx, args: &[String]) -> (i32, Vec<u8>, Vec<u8>) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = spectra_cli::run(args, ctx, &mut out, &mut err);
    (code, out, err)
}

/// Stdout, exit code and stderr against the Go build's. A case with no `expected.stderr` is one
/// whose Go run wrote nothing on stderr, so the Rust run must write nothing either.
fn assert_case(case: &Case, code: i32, stdout: &[u8], stderr: &[u8]) {
    case.assert_stdout(stdout);
    case.assert_exit(code);
    case.assert_stderr(stderr);
}

fn kind_of(os: &str) -> Kind {
    match os {
        "darwin" => Kind::Darwin,
        "linux" => Kind::Linux,
        other => panic!("unknown os {other}"),
    }
}

/// Serves the case's `before/` tree (the first sample) until [`ProcdiagSleeper`] runs, then its
/// `root/` tree (the second sample, which the analysis also reads).
struct ProcdiagFs {
    before: spectra_base::fs::RootedFs,
    after: spectra_base::fs::RootedFs,
    slept: Arc<std::sync::atomic::AtomicBool>,
}

impl ProcdiagFs {
    fn current(&self) -> &spectra_base::fs::RootedFs {
        if self.slept.load(std::sync::atomic::Ordering::SeqCst) { &self.after } else { &self.before }
    }
}

impl Fs for ProcdiagFs {
    fn read(&self, path: &std::path::Path) -> std::io::Result<Vec<u8>> {
        self.current().read(path)
    }
    fn read_dir(&self, path: &std::path::Path) -> std::io::Result<Vec<spectra_base::fs::DirEntry>> {
        self.current().read_dir(path)
    }
    fn metadata(&self, path: &std::path::Path) -> std::io::Result<spectra_base::fs::FileInfo> {
        self.current().metadata(path)
    }
    fn symlink_metadata(&self, path: &std::path::Path) -> std::io::Result<spectra_base::fs::FileInfo> {
        self.current().symlink_metadata(path)
    }
    fn read_link(&self, path: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
        self.current().read_link(path)
    }
}

/// The wait between samples: switches [`ProcdiagFs`] to the second tree and moves the clock by
/// the slept duration, as the Go recording's `Sleep` re-points its symlink and advances `Now`.
struct ProcdiagSleeper {
    slept: Arc<std::sync::atomic::AtomicBool>,
    clock: Arc<FakeClock>,
}

impl spectra_base::clock::Sleeper for ProcdiagSleeper {
    fn sleep(&self, d: std::time::Duration) {
        self.slept.store(true, std::sync::atomic::Ordering::SeqCst);
        self.clock.advance(d);
    }
}

/// A `process` or `lineage` case: the collection inputs Go injected (`cmd/spectra/contract_process_test.go`).
#[derive(Deserialize)]
struct ProcessInput {
    args: Vec<String>,
    os: String,
    #[serde(default)]
    now: Option<String>,
    /// `time.Local` while recording: a fixed zone this many seconds east of UTC.
    #[serde(default)]
    tz_offset: i32,
    #[serde(default)]
    page_size: u64,
    #[serde(default)]
    memory_bytes: u64,
    /// libproc details per decimal pid.
    #[serde(default)]
    details: std::collections::BTreeMap<String, spectra_host::process::Details>,
    /// The invoking user (`spectra system`); 0 when the case has none.
    #[serde(default)]
    uid: i64,
    /// Raw `kern.procargs2` argv per decimal pid.
    #[serde(default)]
    argv: std::collections::BTreeMap<String, Vec<String>>,
}

/// The case's OS, collection time, local zone and recorded macOS process facts, with `ps`,
/// `lsof` and `codesign` from `calls.json` and the Linux `/proc` tree (and classified bundles)
/// from `root/`.
fn process_ctx(case: &Case, input: &ProcessInput) -> Ctx {
    let now = input.now.as_deref().map_or(jiff::Timestamp::UNIX_EPOCH, |n| n.parse().expect("now"));
    let offset = jiff::tz::Offset::from_seconds(input.tz_offset).expect("tz_offset");
    Ctx {
        clock: Arc::new(FakeClock::new(now)),
        system: Arc::new(spectra_host::syslimits::FixedSystem { uid: input.uid }),
        tz: jiff::tz::TimeZone::fixed(offset),
        processes: Arc::new(spectra_host::process::FixedProcesses {
            details: input.details.iter().map(|(k, v)| (k.parse().expect("pid"), v.clone())).collect(),
            memory_bytes: input.memory_bytes,
            page_size: input.page_size,
            argv: input.argv.iter().map(|(k, v)| (k.parse().expect("pid"), v.clone())).collect(),
        }),
        ..ctx(case, kind_of(&input.os), "test")
    }
}

/// A `load` case: what Go injected (`cmd/spectra/contract_load_test.go`).
#[derive(Deserialize)]
struct LoadInput {
    args: Vec<String>,
    os: String,
    now: String,
    tz_offset: i32,
    #[serde(default)]
    cpus: usize,
    #[serde(default)]
    cwd: String,
    /// Paths Lstat finds that the case tree cannot hold (`.git` entries, Spotlight markers).
    #[serde(default)]
    exists: Vec<String>,
    #[serde(default)]
    sizes: std::collections::BTreeMap<String, spectra_host::hostload::SizeAnswer>,
    /// Free bytes on the volume holding each path.
    #[serde(default)]
    disk_free: std::collections::BTreeMap<String, spectra_host::hostload::DiskAnswer>,
    /// macOS host CPU ticks, in `from_mach` order (user, system, idle, nice), read once each.
    #[serde(default)]
    host_cpu_ticks: Vec<[u32; 4]>,
    #[serde(default)]
    page_size: u64,
    #[serde(default)]
    memory_bytes: u64,
    /// Linux: the CPU window is measured between `before/` and `root/`.
    #[serde(default)]
    window: bool,
}

/// An [`Fs`] that also finds `extra` paths, as directories, wherever they are asked for.
struct OverlayFs {
    inner: Box<dyn Fs>,
    extra: std::collections::HashSet<std::path::PathBuf>,
}

impl OverlayFs {
    fn found(&self, path: &std::path::Path) -> Option<spectra_base::fs::FileInfo> {
        self.extra.contains(path).then_some(spectra_base::fs::FileInfo {
            file_type: spectra_base::fs::FileType::Dir,
            len: 0,
            mode: 0o755,
            modified: None,
            dev: 0,
            ino: 0,
            ctime: None,
            uid: 0,
            nlink: 1,
            blocks: 0,
        })
    }
}

impl Fs for OverlayFs {
    fn read(&self, path: &std::path::Path) -> std::io::Result<Vec<u8>> {
        self.inner.read(path)
    }
    fn read_dir(&self, path: &std::path::Path) -> std::io::Result<Vec<spectra_base::fs::DirEntry>> {
        self.inner.read_dir(path)
    }
    fn metadata(&self, path: &std::path::Path) -> std::io::Result<spectra_base::fs::FileInfo> {
        self.found(path).map_or_else(|| self.inner.metadata(path), Ok)
    }
    fn symlink_metadata(&self, path: &std::path::Path) -> std::io::Result<spectra_base::fs::FileInfo> {
        self.found(path).map_or_else(|| self.inner.symlink_metadata(path), Ok)
    }
    fn read_link(&self, path: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
        self.inner.read_link(path)
    }
}

/// The case's OS, clock, local zone, host facts, and its `calls.json`, `root/` (and `before/`)
/// trees.
fn load_ctx(case: &Case, input: &LoadInput) -> Ctx {
    let now: jiff::Timestamp = input.now.parse().expect("now");
    let clock = Arc::new(FakeClock::new(now));
    let (sleeper, inner): (Arc<dyn spectra_base::clock::Sleeper>, Box<dyn Fs>) = if input.window {
        let slept = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fs = ProcdiagFs {
            before: spectra_base::fs::RootedFs::new(case.dir.join("before")),
            after: spectra_base::fs::RootedFs::new(case.dir.join("root")),
            slept: Arc::clone(&slept),
        };
        (Arc::new(ProcdiagSleeper { slept, clock: Arc::clone(&clock) }), Box::new(fs))
    } else if !input.host_cpu_ticks.is_empty() {
        (Arc::new(AdvanceSleeper(Arc::clone(&clock))), Box::new(case.fs()))
    } else {
        (Arc::new(spectra_base::clock::FakeSleeper::new()), Box::new(case.fs()))
    };
    let fs = OverlayFs { inner, extra: input.exists.iter().map(std::path::PathBuf::from).collect() };
    let offset = jiff::tz::Offset::from_seconds(input.tz_offset).expect("tz_offset");
    Ctx {
        clock: Arc::clone(&clock) as Arc<dyn spectra_base::clock::Clock>,
        sleeper,
        fs: Arc::new(fs),
        tz: jiff::tz::TimeZone::fixed(offset),
        processes: Arc::new(spectra_host::process::FixedProcesses {
            memory_bytes: input.memory_bytes,
            page_size: input.page_size,
            ..Default::default()
        }),
        load: Arc::new(spectra_host::hostload::FixedLoad {
            cpus: input.cpus,
            cwd: input.cwd.clone(),
            sizes: input.sizes.clone(),
            disk_free: input.disk_free.clone(),
            host_cpu_ticks: input.host_cpu_ticks.clone(),
            ..Default::default()
        }),
        ..ctx(case, kind_of(&input.os), "test")
    }
}

/// What a `thermal`, `power`, `powerlog` or `impact` case injected
/// (`cmd/spectra/contract_power_test.go`, `contract_impact_test.go`); `args` follow the
/// subcommand.
#[derive(Deserialize)]
struct PowerInput {
    args: Vec<String>,
    os: String,
    now: String,
    #[serde(default)]
    tz_offset: i32,
    #[serde(default)]
    page_size: u64,
    #[serde(default)]
    memory_bytes: u64,
    /// Go's nil map is `null`.
    #[serde(default)]
    details: Option<std::collections::BTreeMap<String, spectra_host::process::Details>>,
    /// `proc_pid_rusage` snapshots per decimal pid: before, then after.
    #[serde(default)]
    rusage: std::collections::BTreeMap<String, Vec<RusageSnap>>,
    #[serde(default)]
    rusage_unsupported: bool,
    #[serde(default)]
    soc: Option<SocInput>,
    #[serde(default)]
    helper: Option<HelperInput>,
    #[serde(default)]
    env: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    stdin: String,
    /// A thermal `--watch`: the first sample reads `before/`, later ones `root/`.
    #[serde(default)]
    window: bool,
}

/// Go's `sysinfo.ProcRusage` as the case records it.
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

#[derive(Deserialize)]
struct SocInput {
    power: Option<SocJson>,
    error: Option<String>,
}

/// Go's `sysinfo.SoCPower` as the case records it.
#[derive(Deserialize)]
struct SocJson {
    interval_ns: i64,
    cpu_p_joules: f64,
    cpu_e_joules: f64,
    gpu_joules: f64,
    ane_joules: f64,
    dram_joules: f64,
    package_joules: f64,
}

#[derive(Deserialize)]
struct HelperInput {
    plist: Option<String>,
    error: Option<String>,
}

/// What a `network`, `network-connections` or `network-capture` case injected
/// (`cmd/spectra/contract_network_test.go`); `args` start with `network`.
#[derive(Deserialize)]
struct NetworkInput {
    args: Vec<String>,
    os: String,
    #[serde(default)]
    env: std::collections::BTreeMap<String, String>,
}

/// The recorded helper of a helper-client case (`helper.json`).
fn recorded_helper(case: &Case) -> Arc<spectra_host::helperclient::RecordedHelper> {
    let raw = OsFs.read(&case.dir.join("helper.json")).unwrap_or_else(|e| panic!("{}: helper.json: {e}", case.name));
    let exchanges: Vec<spectra_host::helperclient::Exchange> = serde_json::from_slice(&raw).expect("helper.json");
    Arc::new(spectra_host::helperclient::RecordedHelper::new(exchanges))
}

/// The requests the Go build made (`helper.json`) against those `helper` was asked.
fn check_helper_requests(case: &Case, helper: &spectra_host::helperclient::RecordedHelper) -> Result<(), String> {
    let raw = OsFs.read(&case.dir.join("helper.json")).map_err(|e| format!("{}: helper.json: {e}", case.name))?;
    let want: Vec<spectra_host::helperclient::Exchange> = serde_json::from_slice(&raw).expect("helper.json");
    let want: Vec<(String, serde_json::Value)> = want.into_iter().map(|e| (e.method, e.params)).collect();
    let got = helper.sent();
    if want != got {
        return Err(format!("{}: helper requests differ from the Go build\n  go:   {want:?}\n  rust: {got:?}", case.name));
    }
    Ok(())
}

/// A sleep that moves the fake clock.
struct AdvanceSleeper(Arc<FakeClock>);

impl spectra_base::clock::Sleeper for AdvanceSleeper {
    fn sleep(&self, d: std::time::Duration) {
        self.0.advance(d);
    }
}

/// Ctrl-C already pressed.
struct Interrupted;

impl spectra_cli::api::Interrupt for Interrupted {
    fn catch(&self) {}

    fn raised(&self) -> bool {
        true
    }
}

/// Replays every case of `kind` through `make`'s context and reports every difference at once.
fn replay_cases(kind: &str, count: usize, make: &dyn Fn(&Case) -> (Ctx, Vec<String>)) {
    let cases = spectra_contract::cases(kind);
    assert_eq!(cases.len(), count, "{kind}: a case was added or removed");
    let failed: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            assert!(case.expected_stderr().is_some(), "{}: no expected.stderr", case.name);
            let (ctx, args) = make(case);
            let (code, out, err) = run(&ctx, &args);
            std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
                .err()
                .map(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))
        })
        .collect();
    assert!(failed.is_empty(), "{} of {} {kind} cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

/// Who runs the command and where, on top of a [`ProcessInput`].
#[derive(Deserialize)]
struct HostInput {
    #[serde(default)]
    euid: i64,
    #[serde(default)]
    self_pid: i64,
    #[serde(default)]
    cwd: String,
    /// Paths the case tree cannot hold (`.git`): git never commits them.
    #[serde(default)]
    exists: Vec<String>,
}

/// A process-table case plus its invoking identity and working directory.
fn host_ctx(case: &Case) -> (Ctx, Vec<String>) {
    let input: ProcessInput = case.input();
    let host: HostInput = case.input();
    let base = process_ctx(case, &input);
    let fs = OverlayFs { inner: Box::new(case.fs()), extra: host.exists.iter().map(std::path::PathBuf::from).collect() };
    let ctx = Ctx {
        fs: Arc::new(fs),
        system: Arc::new(spectra_host::syslimits::FixedIdentity { uid: host.euid, euid: host.euid, pid: host.self_pid }),
        load: Arc::new(spectra_host::hostload::FixedLoad { cwd: host.cwd, ..Default::default() }),
        ..base
    };
    (ctx, input.args)
}

/// The daemon's recorded answer a case replays (Go's `orphans.OriginSource`, with the response in
/// its wire form).
#[derive(Deserialize)]
struct OriginsInput {
    response: spectra_host::spawnorigin::Response,
    unavailable: String,
}

/// An `idle` case: a host context whose clock starts where the Go recording's did, whose waits
/// move that clock (and, on Linux, switch from `before/` to `root/`), and whose repeated commands
/// answer in recorded order.
fn idle_ctx(case: &Case) -> (Ctx, Vec<String>) {
    #[derive(Deserialize)]
    struct Window {
        #[serde(default)]
        window: bool,
    }
    let w: Window = case.input();
    let (base, args) = host_ctx(case);
    let clock = Arc::new(FakeClock::new(case.input::<ProcessInput>().now.expect("now").parse().expect("now")));
    let (sleeper, fs): (Arc<dyn spectra_base::clock::Sleeper>, Arc<dyn Fs>) = if w.window {
        let slept = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fs = ProcdiagFs {
            before: spectra_base::fs::RootedFs::new(case.dir.join("before")),
            after: spectra_base::fs::RootedFs::new(case.dir.join("root")),
            slept: Arc::clone(&slept),
        };
        (Arc::new(ProcdiagSleeper { slept, clock: Arc::clone(&clock) }), Arc::new(fs))
    } else {
        (Arc::new(AdvanceSleeper(Arc::clone(&clock))), Arc::new(case.fs()))
    };
    let ctx = Ctx {
        clock: Arc::clone(&clock) as Arc<dyn spectra_base::clock::Clock>,
        sleeper,
        fs,
        runner: Arc::new(case.sequenced_runner()),
        load: Arc::new(spectra_host::hostload::FixedLoad { cpus: 1, cwd: case.input::<HostInput>().cwd, ..Default::default() }),
        ..base
    };
    (ctx, args)
}

/// Runs `ps` for the process table and counts it as one poll: the clock moves by the recorded
/// step per collection, as the Go recording's `Collect` moves its clock.
struct PollRunner {
    inner: spectra_contract::SequencedRunner,
    poll: Arc<Poll>,
}

/// The poll count and the clock it moves.
struct Poll {
    count: std::sync::atomic::AtomicUsize,
    clock: Arc<FakeClock>,
    step: std::time::Duration,
}

impl Poll {
    fn tick(&self) {
        self.count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.clock.advance(self.step);
    }
}

impl spectra_base::proc::Runner for PollRunner {
    fn run(&self, cmd: &spectra_base::proc::Cmd) -> Result<spectra_base::proc::Output, spectra_base::proc::RunError> {
        if cmd.name == "ps" && cmd.args.get(1).map(String::as_str) == Some(spectra_host::process::PS_COLUMNS) {
            self.poll.tick();
        }
        self.inner.run(cmd)
    }
}

/// Linux: serves the snapshot tree `s<n>/` the poll the trace is on reads, moving to the next on
/// each listing of `/proc`.
struct SnapshotFs {
    dirs: Vec<spectra_base::fs::RootedFs>,
    next: std::sync::atomic::AtomicUsize,
    current: std::sync::atomic::AtomicUsize,
    poll: Arc<Poll>,
}

impl SnapshotFs {
    fn cur(&self) -> &spectra_base::fs::RootedFs {
        &self.dirs[self.current.load(std::sync::atomic::Ordering::SeqCst)]
    }
}

impl Fs for SnapshotFs {
    fn read(&self, path: &std::path::Path) -> std::io::Result<Vec<u8>> {
        self.cur().read(path)
    }
    fn read_dir(&self, path: &std::path::Path) -> std::io::Result<Vec<spectra_base::fs::DirEntry>> {
        if path == std::path::Path::new("/proc") {
            let i = self.next.fetch_add(1, std::sync::atomic::Ordering::SeqCst).min(self.dirs.len() - 1);
            self.current.store(i, std::sync::atomic::Ordering::SeqCst);
            self.poll.tick();
        }
        self.cur().read_dir(path)
    }
    fn metadata(&self, path: &std::path::Path) -> std::io::Result<spectra_base::fs::FileInfo> {
        self.cur().metadata(path)
    }
    fn symlink_metadata(&self, path: &std::path::Path) -> std::io::Result<spectra_base::fs::FileInfo> {
        self.cur().symlink_metadata(path)
    }
    fn read_link(&self, path: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
        self.cur().read_link(path)
    }
}

/// Ctrl-C that arrives during the `at`th collection (never when 0).
struct ScriptedInterrupt {
    poll: Arc<Poll>,
    at: usize,
}

impl spectra_cli::api::Interrupt for ScriptedInterrupt {
    fn catch(&self) {}

    fn raised(&self) -> bool {
        self.at > 0 && self.poll.count.load(std::sync::atomic::Ordering::SeqCst) >= self.at
    }
}

#[derive(Deserialize)]
struct SpawnsInput {
    #[serde(default)]
    step_ms: u64,
    #[serde(default)]
    cancel_at: usize,
    #[serde(default)]
    snapshots: usize,
}

/// A clock that advances `step` after every reading, as the Go recordings' stepping `Now` does.
struct SteppingClock {
    next: std::sync::Mutex<jiff::Timestamp>,
    step: std::time::Duration,
}

impl spectra_base::clock::Clock for SteppingClock {
    fn now(&self) -> jiff::Timestamp {
        let mut next = self.next.lock().expect("clock");
        let at = *next;
        *next = at.checked_add(jiff::SignedDuration::try_from(self.step).expect("step")).expect("clock overflow");
        at
    }
}

/// A `storage` subcommand case: what Go injected (`cmd/spectra/contract_storage_sub_test.go`).
#[derive(Deserialize)]
struct StorageSubInput {
    args: Vec<String>,
    #[serde(default)]
    env: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    tz_offset: i32,
}

/// A case that records its OS, `runtime.GOARCH` and environment in `case.json`.
#[derive(Deserialize)]
struct EnvInput {
    args: Vec<String>,
    os: String,
    #[serde(default)]
    arch: String,
    #[serde(default)]
    env: std::collections::BTreeMap<String, String>,
}

/// A `memtrace` case: as a `spawns` case (each collection answers the next recorded table, moves
/// the clock a recorded step and may be the one Ctrl-C arrives in), but waits move the clock too.
fn memtrace_ctx(case: &Case) -> (Ctx, Vec<String>) {
    let input: SpawnsInput = case.input();
    let (base, args) = host_ctx(case);
    let now: jiff::Timestamp = case.input::<ProcessInput>().now.expect("now").parse().expect("now");
    let clock = Arc::new(FakeClock::new(now));
    let poll =
        Arc::new(Poll { count: Default::default(), clock: Arc::clone(&clock), step: std::time::Duration::from_millis(input.step_ms) });
    let fs: Arc<dyn Fs> = if input.snapshots > 0 {
        Arc::new(SnapshotFs {
            dirs: (0..input.snapshots).map(|i| spectra_base::fs::RootedFs::new(case.dir.join(format!("s{i}")))).collect(),
            next: Default::default(),
            current: Default::default(),
            poll: Arc::clone(&poll),
        })
    } else {
        Arc::new(case.fs())
    };
    let ctx = Ctx {
        clock: Arc::clone(&clock) as Arc<dyn spectra_base::clock::Clock>,
        sleeper: Arc::new(AdvanceSleeper(Arc::clone(&clock))),
        runner: Arc::new(PollRunner { inner: case.sequenced_runner(), poll: Arc::clone(&poll) }),
        fs,
        interrupt: Arc::new(ScriptedInterrupt { poll, at: input.cancel_at }),
        ..base
    };
    (ctx, args)
}

/// One scripted directory entry of an `fswatch` case.
#[derive(Clone, Deserialize)]
struct WatchEntry {
    name: String,
    kind: String,
    size: u64,
    #[serde(default)]
    mtime: String,
}

/// An `inspect` or `list` case: what Go injected (`cmd/spectra/contract_inspect_test.go`).
#[derive(Deserialize)]
struct InspectInput {
    args: Vec<String>,
    os: String,
    now: String,
    tz_offset: i32,
    env: std::collections::BTreeMap<String, String>,
}

/// Synthetic bundles under `/Applications` (`tree.json` over `root/`), with the recorded
/// `plutil`, `otool`, `file`, `codesign`, `spctl`, `ps` and `sqlite3` answers.
fn inspect_ctx(case: &Case) -> (Ctx, Vec<String>) {
    let input: InspectInput = case.input();
    let offset = jiff::tz::Offset::from_seconds(input.tz_offset).expect("tz_offset");
    let ctx = Ctx {
        env: Arc::new(spectra_base::env::MapEnv(input.env)),
        clock: Arc::new(FakeClock::new(input.now.parse().expect("now"))),
        fs: Arc::new(case.tree_fs()),
        tz: jiff::tz::TimeZone::fixed(offset),
        ..ctx(case, kind_of(&input.os), "test")
    };
    (ctx, input.args)
}

/// The identity a `startup` case was recorded with (`cmd/spectra/contract_macos_startup_test.go`).
#[derive(Deserialize)]
struct StartupInput {
    accounts: AccountsInput,
}

#[derive(Deserialize)]
struct AccountsInput {
    euid: i64,
    homes: std::collections::BTreeMap<i64, String>,
    users: std::collections::BTreeMap<i64, String>,
    file_uid: Option<u32>,
    uuids: std::collections::BTreeMap<i64, String>,
    uuid_error: String,
}

/// One process of a recorded table (Go's `ctProc`).
#[derive(Deserialize)]
struct UninstallProc {
    pid: i64,
    command: String,
    executable_path: String,
    #[serde(default)]
    full_command_line: String,
    start_time: String,
}

/// The mutations the Go build made (`mutations.json`).
fn expected_mutations(case: &Case) -> Vec<spectra_macos::mutlog::Mutation> {
    let raw = OsFs.read(&case.dir.join("mutations.json")).unwrap_or_else(|e| panic!("{}: mutations.json: {e}", case.name));
    let got: Option<Vec<spectra_macos::mutlog::Mutation>> = serde_json::from_slice(&raw).expect("mutations.json");
    got.unwrap_or_default()
}

/// The environment a `jvm`, `jvm-thread-dump` or `runtime` case recorded in `case.json`.
#[derive(Deserialize)]
struct CaseEnvInput {
    #[serde(default)]
    env: std::collections::BTreeMap<String, String>,
}

/// A JVM or runtime case: the process-table seams (argv, details, clock, zone) with the case's
/// own environment; JDK tools, `ps` and `lsof` from `calls.json`, jars, JDKs and `/proc` from
/// `root/`.
fn jvm_case_ctx(case: &Case) -> (Ctx, Vec<String>) {
    let input: ProcessInput = case.input();
    let env: CaseEnvInput = case.input();
    let ctx = Ctx { arch: "arm64".into(), env: Arc::new(spectra_base::env::MapEnv(env.env)), ..process_ctx(case, &input) };
    (ctx, input.args)
}

/// The RLIMIT_CORE a readiness case read (Go's `ctCrashLimit`).
#[derive(Deserialize)]
struct CrashLimitInput {
    soft: u64,
    hard: u64,
    error: String,
}

/// One directory or manifest write the Go build made (`mutations.json`).
#[derive(Debug, Default, PartialEq, Deserialize)]
#[serde(default)]
struct ArtifactWrite {
    op: String,
    path: String,
    mode: String,
    data: String,
}

/// What a native case recorded beyond `inspect`'s inputs (`cmd/spectra/contract_native_test.go`).
#[derive(Deserialize)]
struct NativeInput {
    temp: String,
    #[serde(default)]
    create_error: String,
    /// Go's nil map is `null`.
    #[serde(default)]
    write_errors: Option<std::collections::BTreeMap<String, String>>,
}

/// One scripted lock-probe answer (Go's `ctDaemonProbe`).
#[derive(Deserialize)]
struct DaemonProbe {
    running: bool,
    pid: i64,
    #[serde(default)]
    error: String,
}

#[derive(Deserialize)]
struct SnapshotSeedApp {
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
struct SnapshotSeedProc {
    pid: i64,
    ppid: i64,
    command: String,
    rss_kib: i64,
    cpu_pct: f64,
}

#[derive(Deserialize)]
struct SnapshotSeedRow {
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
    apps: Option<Vec<SnapshotSeedApp>>,
    processes: Option<Vec<SnapshotSeedProc>>,
    snapshot_json: String,
}

#[derive(Deserialize)]
struct SnapshotSeed {
    /// Go's nil slice is `null`: a seed that only carries history.
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    snapshots: Vec<SnapshotSeedRow>,
}

/// Writes `seed` through the Rust store at `path` (the Go recorder wrote the same rows through
/// the Go store).
fn snapshot_write_seed(path: &std::path::Path, seed: &SnapshotSeed) {
    use spectra_store::store::{AppInput, Db, ProcessSnapshotRow, SnapshotInput};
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
            taken_at: spectra_base::gojson::GoTime::parse_rfc3339(&r.taken_at).expect("taken_at"),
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

/// The recorder's `ctRulesDBState`: every issue and fix by ID and the snapshot IDs newest first.
fn rules_db_state(path: &std::path::Path) -> serde_json::Value {
    let db = spectra_store::store::Db::open(path).expect("open state db");
    let mut issues = Vec::new();
    for h in db.list_hosts().expect("hosts") {
        issues.extend(db.list_issues(&h.machine_uuid, "").expect("issues"));
    }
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
    })
}

/// The scripted helper client (Go's `ctInstallHelperStatus`).
#[derive(Deserialize)]
struct InstallHelperStatus {
    available: bool,
    #[serde(default)]
    health: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default)]
    health_error: String,
}

fn darwin_os() -> String {
    "darwin".to_string()
}
