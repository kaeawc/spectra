//! The Go build's recorded cases, replayed through `spectra_cli::run` (the real dispatch):
//!
//! - `cli/`: `spectra help`, `spectra version` with the version injected, and a bare `spectra`;
//! - `unsupported/`: `spectra <macOS-only command> --json` on Linux;
//! - `unsupported-text/`: the same commands without `--json`, which report on stderr;
//! - `capabilities/`: the manifest, JSON and text, per OS;
//! - `memory/`: `spectra memory` from a recorded macOS reading or a Linux `/proc` tree, and its
//!   flag errors;
//! - `pressure/`: `spectra pressure` on Linux PSI and cgroup v2 trees, its errors, and the
//!   refusal on macOS.
//! - `system/`: `spectra system limits` on recorded `sysctl`, `lsof` and `ps` answers (with a
//!   process table for `--top`), its usage and flag errors, and the same commands on a Linux host.
//! - `load/`: `spectra load` on recorded macOS `ps`, `sysctl`, `vm_stat`, `lsof`, `df` and `mdutil`
//!   answers and Linux `/proc` trees (sampled twice for the CPU window): verdicts, worktree
//!   attribution under `--root`, devices, CI runners, Spotlight state, cgroup limits, and its
//!   flag errors.
//! - `procdiag/`: `spectra procdiag` on Linux `/proc` trees sampled twice (`before/`, then
//!   `root/`), its errors, and the refusal on macOS.
//! - `thermal/`: `spectra thermal` on recorded `pmset -g therm` output and Linux `/sys` trees (a
//!   `--watch` window reads `before/`, then `root/`): verdicts, exit codes and flag errors.
//! - `power/`, `powerlog/` and `impact/`: `spectra power`, `spectra power log` and
//!   `spectra impact` on recorded `pmset`, `top` and `ps` answers, Linux `/sys` trees, rusage
//!   snapshots, an IOReport sample and a helper plist: every mode, fallback and flag error.
//! - `network/`, `network-connections/`, `network-captive/`, `network-top/`,
//!   `network-capture/` and `network-diagnose/`: `spectra network` and its subcommands on
//!   recorded macOS tools, Linux `/proc`, `/sys` and `/etc` trees, probe responses, scripted
//!   `nettop`/`ss` runs (replayed in order, advancing the clock), pcap files, and recorded TCP
//!   dials and TLS handshakes verified against recorded roots (the certificate reader's own
//!   accept and reject set, `x509-parse/`, replays in `crates/host/tests/x509_parse.rs`).
//! - `network-firewall/`, `network-capture-helper/` and `startup-system/`: the commands that go
//!   through the privileged helper, with each helper-client call answered from `helper.json`
//!   (and the requests checked against it), artifact-manifest writes in `mutations.json`, and
//!   for `startup-system` the startup cases' launchd world, a terminal and its input.
//! - `owner/`, `orphans/`, `idle/` and `spawns/`: the worktree-hygiene commands on recorded macOS
//!   `ps`, `lsof` and `ss` answers and Linux `/proc` trees: pids, ports, paths and `--under`
//!   (exit 4 included), leftovers by worktree with the daemon's recorded origins, long-idle
//!   holders over a CPU window, and live traces replayed from sequences of process tables.
//! - `inspect/` and `list/`: `spectra inspect` and `spectra list` over synthetic `.app` bundles
//!   (`tree.json` over `root/`) with recorded `plutil`, `otool`, `file`, `codesign`, `spctl`, `ps`
//!   and `sqlite3` answers: one bundle per framework layer, JSON and text, and their errors.
//! - `services/`, `startup/`, `updates/`, `timemachine/` and `logs/`: the macOS service commands
//!   over launchd plists, apps, a BTM store, install logs and preference plists (`tree.json`
//!   over `root/`) with recorded `launchctl`, `sfltool`, `codesign`, `system_profiler`, `tmutil`
//!   and `log` answers (launchctl replayed in order, so a change's re-read sees its effect).
//! - `uninstall/` and `schedule/`: `spectra uninstall plan` and `apply` over fixture trees with
//!   owners (`tree.json`, `owners.json`), recorded tools and process tables, and `spectra schedule`
//!   with recorded writes; each also checks `mutations.json`, the renames, `mkdir`s, writes and
//!   `kill`/`launchctl` calls in Go's order.
//! - `jvm/`, `jvm-thread-dump/` and `runtime/`: `spectra jvm` (the list and one pid),
//!   `spectra jvm thread-dump` (raw, summary and JSON with code sources over fixture jars) and
//!   `spectra runtime` on recorded `jps`, `jcmd`, `jstat`, `ps` and `lsof` answers, macOS argv,
//!   Linux `/proc` trees and JDK, Go-binary and .NET-socket fixtures, and their flag errors.
//! - `jvm-gc-log/`, `jvm-heap-histogram/`, `jvm-heap-hprof/`, `jvm-dominators/` and `jvm-nmt/`:
//!   the JVM memory commands on GC logs, saved histograms, synthetic `.hprof` dumps and NMT
//!   captures under `root/` (the working directory, so arguments are relative paths) and
//!   recorded `jcmd GC.class_histogram` and `VM.native_memory` answers.
//!
//! - `crash-list/`, `crash-signatures/`, `crash-oom/`, `crash-inspect/`, `crash-readiness/`,
//!   `core/` and `symbolicate/`: `spectra crash` over a synthetic DiagnosticReports tree, `.ips`
//!   reports and Mach-O fixtures (`tree.json` over `root/`) with recorded `atos`, `mdfind`,
//!   `sysctl` and `defaults` answers and an RLIMIT_CORE, `spectra core` over synthetic cores
//!   with recorded `jhsdb` runs, and `spectra symbolicate` over recorded `atos` answers and stdin.
//!
//! - `fleet/` and `reconcile/`: `spectra fleet` and `spectra reconcile` over a seeded store (the
//!   `snapshot/` cases' `seed`): rollups, drift matrices and toolchain plans.
//! - `rules/` and `issues/`: `spectra rules` and `spectra issues` (and `jvm heap-hprof
//!   --file-issues`) over a seeded store with issues and fix history, rule files under `root/` and
//!   a fixed live snapshot; `crash-state/`: `spectra crash state` over `.ips` reports and the
//!   same seeded store.
//! - `playbook/`: `spectra playbook` over the built-in catalog, and the fseventsd-leak analysis
//!   over recorded snapshots, backupd log answers and stdin.
//! - `whatswrong/`: `spectra whatswrong --no-daemon` over recorded load, power and process
//!   signals.
//!
//! Each compares stdout, stderr and the exit code with the Go build's: stderr with
//! `expected.stderr` (`cmd/spectra/contract_cases_test.go`), or with nothing when the case
//! recorded none.

use std::sync::Arc;

use serde::Deserialize;
use spectra_base::clock::FakeClock;
use spectra_base::fs::{Fs, OsFs};
use spectra_base::hostos::Kind;
use spectra_cli::Ctx;
use spectra_contract::Case;
use spectra_host::memstate::{DarwinSample, FixedMemory};

#[path = "contract/db.rs"]
mod db;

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

#[derive(Deserialize)]
struct CliInput {
    args: Vec<String>,
    #[serde(default)]
    version: Option<String>,
}

#[test]
fn help_version_and_no_args_match_go() {
    let cases = spectra_contract::cases("cli");
    let names: Vec<&str> = cases.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["help", "no-args", "version"]);
    for case in &cases {
        let input: CliInput = case.input();
        // Help and version print the same on every OS.
        for os in [Kind::Linux, Kind::Darwin] {
            let ctx = ctx(case, os, input.version.as_deref().unwrap_or("not-the-injected-version"));
            let (code, out, err) = run(&ctx, &input.args);
            assert_case(case, code, &out, &err);
        }
    }
}

#[test]
fn version_prints_the_injected_version() {
    let case = spectra_contract::cases("cli").into_iter().find(|c| c.name == "version").expect("cli/version");
    let input: CliInput = case.input();
    let version = input.version.expect("the case injects a version");
    let (code, out, _) = run(&ctx(&case, Kind::Linux, &version), &input.args);
    assert_eq!((code, String::from_utf8(out).expect("utf8")), (0, format!("{version}\n")));
    let (_, out, _) = run(&ctx(&case, Kind::Linux, "v9.9.9"), &input.args);
    assert_eq!(out, b"v9.9.9\n", "version comes from the Ctx, not the case");
}

#[derive(Deserialize)]
struct JsonInput {
    command: String,
    os: String,
}

#[test]
fn unsupported_json_matches_go_through_dispatch() {
    let cases = spectra_contract::cases("unsupported");
    assert_eq!(cases.len(), 19);
    for case in &cases {
        let input: JsonInput = case.input();
        assert_eq!(input.os, "linux");
        if let Some(cmd) = ungated(&input.command) {
            assert!(spectra_cli::api::unsupported(cmd, Kind::Linux).is_none(), "{}: {cmd} is gated on Linux again", case.name);
            continue;
        }
        let ctx = ctx(case, Kind::Linux, "test");
        for args in [vec![input.command.clone(), "--json".to_string()], vec![input.command.clone(), "-json".into(), "1234".into()]] {
            let (code, out, err) = run(&ctx, &args);
            assert_case(case, code, &out, &err);
            assert!(err.is_empty(), "{}: JSON mode writes nothing on stderr", case.name);
        }
    }
}

/// Commands Go gated off macOS that now run on Linux: `logs` reads the systemd journal (#1028).
/// Their recorded unsupported answers stay as the record of the Go build; the replay checks that
/// the gate lets them through instead (`logs/linux-*` cover what they print now).
fn ungated(command: &str) -> Option<&str> {
    (command == "logs").then_some(command)
}

#[derive(Deserialize)]
struct TextInput {
    args: Vec<String>,
    os: String,
}

#[test]
fn unsupported_text_matches_go_through_dispatch() {
    let cases = spectra_contract::cases("unsupported-text");
    assert_eq!(cases.len(), 19);
    for case in &cases {
        let input: TextInput = case.input();
        assert_eq!(input.os, "linux");
        assert!(case.expected_stderr().is_some_and(|e| !e.is_empty()), "{}: no expected.stderr", case.name);
        if let Some(cmd) = input.args.first().and_then(|c| ungated(c)) {
            assert!(spectra_cli::api::unsupported(cmd, Kind::Linux).is_none(), "{}: {cmd} is gated on Linux again", case.name);
            continue;
        }
        let (code, out, err) = run(&ctx(case, Kind::Linux, "test"), &input.args);
        assert_case(case, code, &out, &err);
    }
}

#[derive(Deserialize)]
struct CapabilitiesInput {
    args: Vec<String>,
    os: String,
    arch: String,
    version: String,
}

fn kind_of(os: &str) -> Kind {
    match os {
        "darwin" => Kind::Darwin,
        "linux" => Kind::Linux,
        other => panic!("unknown os {other}"),
    }
}

/// `capabilities` and `capabilities --json` on each OS, byte for byte (the interface list
/// differs by OS). The host running the test does not matter: the OS comes from the `Ctx`.
#[test]
fn capabilities_match_go_through_dispatch() {
    let cases = spectra_contract::cases("capabilities");
    let names: Vec<&str> = cases.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["json-darwin", "json-linux", "text-darwin", "text-linux"]);
    for case in &cases {
        let input: CapabilitiesInput = case.input();
        let ctx = Ctx { arch: input.arch.clone(), ..ctx(case, kind_of(&input.os), &input.version) };
        let (code, out, err) = run(&ctx, &input.args);
        assert_case(case, code, &out, &err);
        assert!(err.is_empty(), "{}: nothing on stderr", case.name);
    }
}

/// The protocol crate accepts what the Rust build prints, and the OS-specific interfaces are
/// where the cases say.
#[test]
fn capabilities_json_decodes_with_the_protocol_crate() {
    for case in spectra_contract::cases("capabilities").iter().filter(|c| c.name.starts_with("json-")) {
        let input: CapabilitiesInput = case.input();
        let ctx = Ctx { arch: input.arch.clone(), ..ctx(case, kind_of(&input.os), &input.version) };
        let (_, out, _) = run(&ctx, &input.args);
        let m = spectra_protocol::decode_spectra_capabilities(&out).unwrap_or_else(|e| panic!("{}: {e}", case.name));
        assert_eq!((m.os.as_str(), m.arch.as_str(), m.spectra_version.as_str()), (input.os.as_str(), "arm64", input.version.as_str()));
        assert_eq!(m.interface("inspect").is_some(), input.os == "darwin", "{}", case.name);
        assert_eq!(m.interface("startup").is_some(), input.os == "darwin", "{}", case.name);
    }
}

#[derive(Deserialize)]
struct MemoryInput {
    args: Vec<String>,
    os: String,
    #[serde(default)]
    now: Option<String>,
    #[serde(default)]
    page_size: u64,
    #[serde(default)]
    darwin_sample: Option<DarwinSample>,
}

/// The case's OS, its collection time, and its recorded macOS reading or Linux page size.
fn memory_ctx(case: &Case, input: &MemoryInput) -> Ctx {
    let now = input.now.as_deref().map_or(jiff::Timestamp::UNIX_EPOCH, |n| n.parse().expect("now"));
    Ctx {
        clock: Arc::new(FakeClock::new(now)),
        memory: Arc::new(FixedMemory { darwin: input.darwin_sample, page_size: input.page_size }),
        ..ctx(case, kind_of(&input.os), "test")
    }
}

/// `spectra memory`, JSON and text, on macOS readings and Linux trees, and its flag errors: stdout,
/// stderr and exit code, byte for byte.
#[test]
fn memory_matches_go_through_dispatch() {
    let cases = spectra_contract::cases("memory");
    let names: Vec<&str> = cases.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "flag-help",
            "flag-unknown",
            "flag-watch-invalid",
            "flag-watch-zero",
            "json-darwin",
            "json-darwin-fallback",
            "json-linux",
            "json-linux-inf-psi",
            "json-linux-long-line",
            "json-linux-nopsi",
            "linux-no-meminfo",
            "linux-no-memtotal",
            "text-darwin",
            "text-darwin-fallback",
            "text-linux",
            "text-linux-inf-psi",
            "text-linux-long-line",
            "text-linux-nopsi",
        ]
    );
    for case in &cases {
        let input: MemoryInput = case.input();
        assert!(case.expected_stderr().is_some(), "{}: no expected.stderr", case.name);
        let (code, out, err) = run(&memory_ctx(case, &input), &input.args);
        assert_case(case, code, &out, &err);
    }
}

/// PR #755: on macOS `pressure_free_percent` is `kern.memorystatus_level` when it reads as at
/// most 100, else the page fraction, which `free_pages_percent` always holds; Linux has no
/// `free_pages_percent`. A case whose report Go could not encode (non-finite PSI) has no JSON.
#[test]
fn memory_pressure_free_percent_follows_memorystatus_level() {
    for case in spectra_contract::cases("memory").iter().filter(|c| c.name.starts_with("json-") && !c.expected_stdout().is_empty()) {
        let input: MemoryInput = case.input();
        let (_, out, _) = run(&memory_ctx(case, &input), &input.args);
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap_or_else(|e| panic!("{}: {e}", case.name));
        let free = v["pressure_free_percent"].as_f64().expect("pressure_free_percent");
        match input.darwin_sample {
            Some(s) => {
                let pages = v["free_pages_percent"].as_f64().expect("free_pages_percent");
                let want = s.memorystatus_level.filter(|&l| l <= 100).map_or(pages, f64::from);
                assert_eq!(free, want, "{}", case.name);
            }
            None => assert!(v.get("free_pages_percent").is_none(), "{}: Linux omits free_pages_percent", case.name),
        }
    }
}

#[derive(Deserialize)]
struct PressureInput {
    args: Vec<String>,
    os: String,
}

/// `spectra pressure`, JSON and text, on Linux fixture trees (served from the case's `root/` at
/// `/proc` and `/sys/fs/cgroup`), its errors, and the macOS refusal.
#[test]
fn pressure_matches_go_through_dispatch() {
    let cases = spectra_contract::cases("pressure");
    let names: Vec<&str> = cases.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "flag-invalid-pid",
            "json-darwin",
            "json-linux-healthy",
            "json-linux-hex-psi",
            "json-linux-nopsi",
            "json-linux-pid",
            "linux-bad-psi",
            "text-darwin",
            "text-linux-healthy",
            "text-linux-hex-psi",
            "text-linux-nopsi",
            "text-linux-pid",
        ]
    );
    for case in &cases {
        let input: PressureInput = case.input();
        assert!(case.expected_stderr().is_some(), "{}: no expected.stderr", case.name);
        let (code, out, err) = run(&ctx(case, kind_of(&input.os), "test"), &input.args);
        assert_case(case, code, &out, &err);
    }
}

#[derive(Deserialize)]
struct ProcdiagInput {
    args: Vec<String>,
    os: String,
    arch: String,
    now: String,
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

/// `spectra procdiag`, JSON and text, on Linux trees sampled twice, its errors, and the macOS
/// refusal: stdout, stderr and exit code, byte for byte.
#[test]
fn procdiag_matches_go_through_dispatch() {
    let cases = spectra_contract::cases("procdiag");
    let names: Vec<&str> = cases.iter().map(|c| c.name.as_str()).collect();
    let mut want = vec![
        "darwin-json",
        "darwin-text",
        "flag-help",
        "flag-unknown",
        "interval-invalid",
        "interval-zero",
        "invalid-pid",
        "invalid-pid-zero",
    ];
    let scenarios = [
        "blocked-connect",
        "blocked-read",
        "cgroup-context",
        "cpu-spin",
        "fd-exhaustion",
        "fd-growth",
        "idle",
        "lock-wait",
        "many-threads",
        "memory-growth",
        "missing-files",
        "stopped",
        "uninterruptible",
        "zombie",
    ];
    let json: Vec<String> = scenarios.iter().map(|s| format!("json-{s}")).collect();
    let text: Vec<String> = scenarios.iter().map(|s| format!("text-{s}")).collect();
    want.extend(json.iter().map(String::as_str));
    want.push("no-such-process");
    want.extend(text.iter().map(String::as_str));
    want.extend(["usage-no-pid", "usage-two-pids"]);
    assert_eq!(names, want);
    for case in &cases {
        let input: ProcdiagInput = case.input();
        assert!(case.expected_stderr().is_some(), "{}: no expected.stderr", case.name);
        let slept = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let clock = Arc::new(FakeClock::new(input.now.parse().expect("now")));
        let fs = ProcdiagFs {
            before: spectra_base::fs::RootedFs::new(case.dir.join("before")),
            after: spectra_base::fs::RootedFs::new(case.dir.join("root")),
            slept: Arc::clone(&slept),
        };
        let ctx = Ctx {
            arch: input.arch.clone(),
            fs: Arc::new(fs),
            clock: Arc::clone(&clock) as Arc<dyn spectra_base::clock::Clock>,
            sleeper: Arc::new(ProcdiagSleeper { slept, clock }),
            ..ctx(case, kind_of(&input.os), "test")
        };
        let (code, out, err) = run(&ctx, &input.args);
        assert_case(case, code, &out, &err);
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

fn replay_process_kind(kind: &str, want: &[&str]) {
    let cases = spectra_contract::cases(kind);
    let names: Vec<&str> = cases.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, want);
    // Every case runs, so one report names every difference.
    let failed: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            let input: ProcessInput = case.input();
            assert!(case.expected_stderr().is_some(), "{}: no expected.stderr", case.name);
            let (code, out, err) = run(&process_ctx(case, &input), &input.args);
            std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
                .err()
                .map(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))
        })
        .collect();
    assert!(failed.is_empty(), "{} of {} {kind} cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

/// `spectra process`: rows, trees, families, `--deep`, `--fd-breakdown`, every sort key, filters
/// and `--classify`, JSON and text, on macOS `ps` listings and Linux `/proc` trees, and its flag
/// errors: stdout, stderr and exit code, byte for byte.
#[test]
fn process_matches_go_through_dispatch() {
    replay_process_kind(
        "process",
        &[
            "flag-group-by-bogus",
            "flag-group-by-conflict",
            "flag-help",
            "flag-min-elapsed",
            "flag-min-rss",
            "flag-min-vsz-negative",
            "flag-top",
            "flag-unknown",
            "json-darwin",
            "json-darwin-classify",
            "json-darwin-deep",
            "json-darwin-family",
            "json-darwin-filters",
            "json-darwin-top-cpu",
            "json-darwin-tree",
            "json-linux",
            "json-linux-classify",
            "json-linux-comm-non-utf8",
            "json-linux-elf-classify",
            "json-linux-tree",
            "text-darwin",
            "text-darwin-bad-sort",
            "text-darwin-classify",
            "text-darwin-classify-tree",
            "text-darwin-deep",
            "text-darwin-family",
            "text-darwin-family-top",
            "text-darwin-fd-breakdown",
            "text-darwin-min-elapsed",
            "text-darwin-min-rss",
            "text-darwin-min-vsz",
            "text-darwin-no-match",
            "text-darwin-ppid",
            "text-darwin-ppid-tree",
            "text-darwin-ps-error",
            "text-darwin-sort-cmd",
            "text-darwin-sort-cpu",
            "text-darwin-sort-elapsed",
            "text-darwin-sort-mem",
            "text-darwin-sort-pid",
            "text-darwin-sort-rss",
            "text-darwin-sort-startedat",
            "text-darwin-sort-vsz",
            "text-darwin-top-cpu",
            "text-darwin-tree",
            "text-linux",
            "text-linux-classify",
            "text-linux-comm-non-utf8",
            "text-linux-elf-classify",
            "text-linux-tree",
        ],
    );
}

/// `spectra lineage <pid>`: ancestors, the descendant subtree, zombie and reparented flags, JSON
/// and text, on macOS and Linux, and its usage and lookup errors.
#[test]
fn lineage_matches_go_through_dispatch() {
    replay_process_kind(
        "lineage",
        &[
            "flag-bad-pid",
            "flag-help",
            "flag-no-pid",
            "flag-two-pids",
            "flag-unknown",
            "flag-zero-pid",
            "json-darwin",
            "json-darwin-reparented",
            "json-linux",
            "no-such-pid",
            "text-darwin",
            "text-darwin-reparented",
            "text-linux",
        ],
    );
}

/// `spectra system limits`: limits against usage, saturated hosts (exit 1), partial failures,
/// `--top` attribution from a deep process table, JSON and text, on macOS and on a Linux host
/// (where Go still asks the macOS tools), and its usage and flag errors.
#[test]
fn system_matches_go_through_dispatch() {
    replay_process_kind(
        "system",
        &[
            "flag-bad-bool",
            "flag-help",
            "flag-top-bad-value",
            "flag-unknown",
            "json-darwin",
            "json-darwin-lsof-exit1",
            "json-darwin-partial",
            "json-darwin-saturated",
            "json-darwin-top",
            "json-darwin-top-healthy",
            "json-linux",
            "json-linux-top",
            "text-darwin",
            "text-darwin-lsof-exit1",
            "text-darwin-partial",
            "text-darwin-positional-stops-flags",
            "text-darwin-saturated",
            "text-darwin-top",
            "text-darwin-top-healthy",
            "text-linux",
            "text-linux-top",
            "usage-flag-first",
            "usage-none",
            "usage-unknown",
        ],
    );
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
        load: Arc::new(spectra_host::hostload::FixedLoad { cpus: input.cpus, cwd: input.cwd.clone(), sizes: input.sizes.clone() }),
        ..ctx(case, kind_of(&input.os), "test")
    }
}

/// `spectra load`, JSON and text: verdicts and exit codes, worktree attribution under `--root`
/// (typed, relative, symlinked), simulators and emulators, CI runners, Spotlight state, cgroup v1
/// and v2 limits, the Linux CPU window, memory that cannot be read, and every flag error:
/// stdout, stderr and exit code, byte for byte.
#[test]
fn load_matches_go_through_dispatch() {
    let cases = spectra_contract::cases("load");
    let mut want: Vec<String> = [
        "flag-backoff-negative",
        "flag-boot-window-zero",
        "flag-help",
        "flag-json-bad-bool",
        "flag-max-load-zero",
        "flag-min-free-negative",
        "flag-positional",
        "flag-root-missing-arg",
        "flag-sample-bad",
        "flag-sample-negative",
        "flag-top-bad",
        "flag-top-zero",
        "flag-unknown",
    ]
    .map(String::from)
    .to_vec();
    let scenarios = [
        "darwin-admit",
        "darwin-backoff",
        "darwin-ci-runner",
        "darwin-flags",
        "darwin-hold-load",
        "darwin-hold-memory",
        "darwin-idle",
        "darwin-indexing",
        "darwin-indexing-disabled",
        "darwin-indexing-noindex-dir",
        "darwin-indexing-volume-error",
        "darwin-loadavg-error",
        "darwin-memory-unreadable",
        "darwin-relative-root",
        "darwin-roots",
        "darwin-roots-two",
        "linux-admit",
        "linux-backoff",
        "linux-cgroup-v1",
        "linux-cgroup-v2",
        "linux-cgroup-v2-pressure",
        "linux-cgroup-v2-throttled",
        "linux-ci-runner-hosted",
        "linux-ci-runner-hosted-exe",
        "linux-ci-runner-hosted-no-cwd",
        "linux-ci-runner-hosted-no-root",
        "linux-hold-load",
        "linux-hold-memory",
        "linux-lifetime",
        "linux-memory-unreadable",
        "linux-spotlight-unsupported",
        "linux-window",
        "linux-window-long",
    ];
    for mode in ["json", "text"] {
        want.extend(scenarios.iter().map(|s| format!("{mode}-{s}")));
    }
    want.sort();
    let names: Vec<String> = cases.iter().map(|c| c.name.clone()).collect();
    assert_eq!(names, want);
    let failed: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            let input: LoadInput = case.input();
            assert!(case.expected_stderr().is_some(), "{}: no expected.stderr", case.name);
            let (code, out, err) = run(&load_ctx(case, &input), &input.args);
            std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
                .err()
                .map(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))
        })
        .collect();
    assert!(failed.is_empty(), "{} of {} load cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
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

/// The IOReport answer the Go recording gave, whatever the interval.
fn soc_source(soc: Option<&SocInput>) -> spectra_host::sysinfo::ioreport::FixedSoc {
    use spectra_host::sysinfo::ioreport::{FixedSoc, SocError, SocPower};
    let Some(soc) = soc else { return FixedSoc(Err(SocError::UnsupportedHardware)) };
    FixedSoc(match (soc.error.as_deref(), &soc.power) {
        (Some("unsupported"), _) => Err(SocError::UnsupportedHardware),
        (Some("failed"), _) => Err(SocError::Other("IOReport sampling failed (code=5)".to_string())),
        (Some(other), _) => panic!("unknown soc error {other}"),
        (None, Some(p)) => Ok(SocPower {
            interval: spectra_base::gojson::GoDuration(p.interval_ns),
            cpu_p_joules: p.cpu_p_joules,
            cpu_e_joules: p.cpu_e_joules,
            gpu_joules: p.gpu_joules,
            ane_joules: p.ane_joules,
            dram_joules: p.dram_joules,
            package_joules: p.package_joules,
        }),
        (None, None) => Err(SocError::UnsupportedHardware),
    })
}

/// The helper answer the Go recording gave, whatever the duration.
fn helper_source(h: Option<&HelperInput>) -> spectra_host::helperclient::FixedHelper {
    use spectra_host::helperclient::{FixedHelper, HelperError};
    let Some(h) = h else { return FixedHelper(Ok(Vec::new())) };
    FixedHelper(match h.error.as_deref() {
        Some("unavailable") => Err(HelperError::Unavailable),
        Some("rpc") => Err(HelperError::Rpc { code: -32001, message: "rate limited".to_string() }),
        Some("other") => Err(HelperError::Other("helper: read header: EOF".to_string())),
        Some(other) => panic!("unknown helper error {other}"),
        None => Ok(h.plist.clone().unwrap_or_default().into_bytes()),
    })
}

/// The case's OS, clock, local zone, recorded host facts and seams (`calls.json`, `root/`, and
/// for a watch `before/`), with sleeps that never wait.
fn power_ctx(case: &Case, input: &PowerInput) -> Ctx {
    use spectra_host::sysinfo::rusage::{FixedRusage, ProcRusage};
    let now: jiff::Timestamp = input.now.parse().expect("now");
    let clock = Arc::new(FakeClock::new(now));
    let (sleeper, fs): (Arc<dyn spectra_base::clock::Sleeper>, Arc<dyn Fs>) = if input.window {
        let slept = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fs = ProcdiagFs {
            before: spectra_base::fs::RootedFs::new(case.dir.join("before")),
            after: spectra_base::fs::RootedFs::new(case.dir.join("root")),
            slept: Arc::clone(&slept),
        };
        (Arc::new(ProcdiagSleeper { slept, clock: Arc::clone(&clock) }), Arc::new(fs))
    } else {
        (Arc::new(spectra_base::clock::FakeSleeper::new()), Arc::new(case.fs()))
    };
    let snapshots = input
        .rusage
        .iter()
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
    let offset = jiff::tz::Offset::from_seconds(input.tz_offset).expect("tz_offset");
    Ctx {
        clock: Arc::clone(&clock) as Arc<dyn spectra_base::clock::Clock>,
        sleeper,
        fs,
        env: Arc::new(spectra_base::env::MapEnv::new(input.env.iter().map(|(k, v)| (k.as_str(), v.as_str())))),
        tz: jiff::tz::TimeZone::fixed(offset),
        processes: Arc::new(spectra_host::process::FixedProcesses {
            details: input.details.iter().flatten().map(|(k, v)| (k.parse().expect("pid"), v.clone())).collect(),
            memory_bytes: input.memory_bytes,
            page_size: input.page_size,
            ..Default::default()
        }),
        rusage: Arc::new(FixedRusage::new(snapshots, input.rusage_unsupported)),
        soc: Arc::new(soc_source(input.soc.as_ref())),
        helper: Arc::new(helper_source(input.helper.as_ref())),
        stdin: Arc::new(spectra_cli::api::FixedStdin(input.stdin.clone().into_bytes())),
        interrupt: Arc::new(spectra_cli::api::NoInterrupt),
        ..ctx(case, kind_of(&input.os), "test")
    }
}

/// Replays every case of `kind` as `spectra <subcommand> <args>`, one report naming every
/// difference, and checks how many there are.
fn replay_power_kind(kind: &str, subcommand: &[&str], count: usize) {
    let cases = spectra_contract::cases(kind);
    assert_eq!(cases.len(), count, "{kind}: cases recorded");
    let failed: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            let input: PowerInput = case.input();
            assert!(case.expected_stderr().is_some(), "{}: no expected.stderr", case.name);
            let args: Vec<String> = subcommand.iter().map(|s| (*s).to_string()).chain(input.args.iter().cloned()).collect();
            let (code, out, err) = run(&power_ctx(case, &input), &args);
            std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
                .err()
                .map(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))
        })
        .collect();
    assert!(failed.is_empty(), "{} of {} {kind} cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

/// `spectra thermal`: `pmset -g therm` and Linux `/sys` verdicts with their exit codes (0, 3, 4),
/// cooling devices, frequency caps, throttle counters, a `--watch` window, and every flag error.
#[test]
fn thermal_matches_go_through_dispatch() {
    replay_power_kind("thermal", &["thermal"], 33);
}

/// `spectra power`: baseline `pmset` and `top` on macOS and `/sys/class/power_supply` on Linux,
/// `--top` rusage deltas, `--joules`, `--deep` and its fallbacks, JSON and text, and every flag
/// error.
#[test]
fn power_matches_go_through_dispatch() {
    replay_power_kind("power", &["power"], 68);
}

/// `spectra power log`: sleep and wake events, blockers, the `-n` window, unparseable times,
/// command failures and flag errors.
#[test]
fn power_log_matches_go_through_dispatch() {
    replay_power_kind("powerlog", &["power", "log"], 19);
}

/// `spectra impact`: records from a file or stdin, weights from the environment, assertions, the
/// live rusage sample, the formula, and its input errors.
#[test]
fn impact_matches_go_through_dispatch() {
    replay_power_kind("impact", &["impact"], 53);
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

/// Replays every case of `kind` through dispatch with its `calls.json`, `root/` and environment.
fn replay_network_kind(kind: &str, count: usize) {
    let cases = spectra_contract::cases(kind);
    assert_eq!(cases.len(), count, "{kind}: cases recorded");
    let failed: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            let input: NetworkInput = case.input();
            assert!(case.expected_stderr().is_some(), "{}: no expected.stderr", case.name);
            let env = spectra_base::env::MapEnv::new(input.env.iter().map(|(k, v)| (k.as_str(), v.as_str())));
            let ctx = Ctx { env: Arc::new(env), ..ctx(case, kind_of(&input.os), "test") };
            let (code, out, err) = run(&ctx, &input.args);
            std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
                .err()
                .map(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))
        })
        .collect();
    assert!(failed.is_empty(), "{} of {} {kind} cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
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

/// Runs one `network-firewall` or `network-capture-helper` case: `inspect`'s inputs (tree, env,
/// clock, zone), the recorded helper and the artifact manifest through a `MemWriter`. Stdout,
/// stderr, the exit code, the helper requests and the manifest writes, in order, match Go's.
fn run_network_helper_case(case: &Case) -> Result<(), String> {
    use spectra_macos::nativeprofile::FileOp;
    let (base, args) = inspect_ctx(case);
    let helper = recorded_helper(case);
    let writer = Arc::new(spectra_host::artifact::MemWriter::default());
    let ctx = Ctx {
        helper: Arc::clone(&helper) as Arc<dyn spectra_host::helperclient::HelperSource>,
        artifacts: Arc::clone(&writer) as Arc<dyn spectra_host::artifact::ManifestWriter>,
        ..base
    };
    let (code, out, err) = run(&ctx, &args);
    std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
        .map_err(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))?;
    check_helper_requests(case, &helper)?;
    let got: Vec<FileOp> =
        writer.writes().into_iter().map(|w| FileOp { op: w.op, path: w.path, mode: w.mode, data: w.data, ..FileOp::default() }).collect();
    let raw = OsFs.read(&case.dir.join("mutations.json")).map_err(|e| format!("{}: mutations.json: {e}", case.name))?;
    let want: Option<Vec<FileOp>> = serde_json::from_slice(&raw).map_err(|e| format!("{}: mutations.json: {e}", case.name))?;
    let want = want.unwrap_or_default();
    if want != got {
        return Err(format!("{}: manifest writes differ from the Go build\n  go:   {want:?}\n  rust: {got:?}", case.name));
    }
    Ok(())
}

fn replay_network_helper(kind: &str, count: usize) {
    let cases = spectra_contract::cases(kind);
    assert_eq!(cases.len(), count, "{kind}: a case was added or removed");
    let failed: Vec<String> = cases.iter().filter_map(|c| run_network_helper_case(c).err()).collect();
    assert!(failed.is_empty(), "{} of {} {kind} cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

/// `spectra network firewall`, raw and JSON, through the helper client: rules with and without a
/// trailing newline, none, a null, missing or non-object result, Go's float64 numbers, a
/// missing, rate-limited and failing helper, and flag errors.
#[test]
fn network_firewall_matches_go_through_dispatch() {
    replay_network_helper("network-firewall", 15);
}

/// `spectra network capture start|stop` through the helper client: the parameters sent, every
/// result field the text prints, the artifact manifest (new, appended, sized from the capture,
/// unreadable, no home), `stop --summarize` over a pcap in the tree, helper failures, usage and
/// flag errors.
#[test]
fn network_capture_start_stop_match_go_through_dispatch() {
    replay_network_helper("network-capture-helper", 30);
}

/// `spectra network`: routes, DNS, proxies, hosts overrides, listening ports, VPN tunnels and
/// throughput on macOS, the netstat fallback and failing tools, the Linux backend, flag errors.
#[test]
fn network_matches_go_through_dispatch() {
    replay_network_kind("network", 13);
}

/// `spectra network connections`: every socket, protocol and state filters, no match, the netstat
/// fallback, no source, flag errors.
#[test]
fn network_connections_match_go_through_dispatch() {
    replay_network_kind("network-connections", 20);
}

/// `spectra network capture`: pcap summaries (DNS, TLS, HTTP, WebSocket, decode errors, the event
/// limit, Linux cooked captures), unreadable files and usage errors.
#[test]
fn network_capture_matches_go_through_dispatch() {
    replay_network_kind("network-capture", 22);
}

#[derive(Deserialize)]
struct CaptiveResponse {
    status_code: i64,
    location: String,
    via: String,
    server: String,
    body: String,
    elapsed_ms: i64,
}

#[derive(Deserialize)]
struct CaptiveInput {
    /// Go's nil slice is `null`.
    args: Option<Vec<String>>,
    #[serde(default)]
    response: Option<CaptiveResponse>,
    #[serde(default)]
    error: Option<String>,
}

/// `spectra network captive`: every verdict on recorded probe responses, a failed fetch, and the
/// usage errors, through `Ctx.captive`.
#[test]
fn network_captive_matches_go_through_dispatch() {
    use spectra_host::captiveportal::{FixedFetcher, Response};
    let cases = spectra_contract::cases("network-captive");
    assert_eq!(cases.len(), 23);
    for case in &cases {
        let input: CaptiveInput = case.input();
        let answer = match (&input.response, &input.error) {
            (Some(r), _) => Ok(Response {
                status_code: r.status_code,
                location: r.location.clone(),
                via: r.via.clone(),
                server: r.server.clone(),
                body: r.body.clone(),
                elapsed_ms: r.elapsed_ms,
            }),
            (None, Some(e)) => Err(e.clone()),
            (None, None) => Err("a usage error must not probe".to_string()),
        };
        let ctx = Ctx { captive: Arc::new(FixedFetcher(answer)), ..ctx(case, Kind::Darwin, "test") };
        let args: Vec<String> = ["network", "captive"].iter().map(|s| (*s).to_string()).chain(input.args.into_iter().flatten()).collect();
        let (code, out, err) = run(&ctx, &args);
        assert_case(case, code, &out, &err);
    }
}

/// One recorded call: name, arguments, the output (`None` when it failed to start) and the error.
type SeqCall = (String, Vec<String>, Option<spectra_base::proc::Output>, String);

/// Replays `calls.json` in order: each call takes the next recorded call with its name and
/// arguments (so repeated `nettop` runs answer in turn), and advances the clock by what the run
/// cost in the recording: a `nettop` run its `-s` delay, an `ss -tinpeH` poll 40ms.
struct SeqRunner {
    calls: std::sync::Mutex<Vec<SeqCall>>,
    clock: Arc<FakeClock>,
}

impl SeqRunner {
    fn new(case: &Case, clock: Arc<FakeClock>) -> SeqRunner {
        let raw = OsFs.read(&case.dir.join("calls.json")).unwrap_or_else(|_| b"null".to_vec());
        let calls: Option<Vec<serde_json::Value>> = serde_json::from_slice(&raw).expect("calls.json");
        let text = |v: &serde_json::Value, k: &str| v[k].as_str().unwrap_or_default().to_string();
        let calls = calls
            .into_iter()
            .flatten()
            .map(|c| {
                let args = c["args"]
                    .as_array()
                    .map(|a| a.iter().map(|x| x.as_str().unwrap_or_default().to_string()).collect())
                    .unwrap_or_default();
                let error = text(&c, "error");
                let out = spectra_base::proc::Output {
                    stdout: text(&c, "stdout").into_bytes(),
                    stderr: text(&c, "stderr").into_bytes(),
                    exit_code: i32::try_from(c["exit_code"].as_i64().unwrap_or(0)).expect("exit"),
                };
                (text(&c, "name"), args, error.is_empty().then_some(out), error)
            })
            .collect();
        SeqRunner { calls: std::sync::Mutex::new(calls), clock }
    }
}

impl spectra_base::proc::Runner for SeqRunner {
    fn run(&self, cmd: &spectra_base::proc::Cmd) -> Result<spectra_base::proc::Output, spectra_base::proc::RunError> {
        use spectra_base::proc::RunError;
        let mut calls = self.calls.lock().expect("calls");
        let Some(i) = calls.iter().position(|(n, a, _, _)| *n == cmd.name && *a == cmd.args) else {
            return Err(RunError::Unmatched { cmd: cmd.display() });
        };
        let (name, args, out, error) = calls.remove(i);
        let tool_run = name == "nettop" || (name == "ss" && args == ["-tinpeH"]);
        if tool_run && error.is_empty() {
            let cost = if name == "ss" {
                std::time::Duration::from_millis(40)
            } else {
                let secs = args.iter().position(|a| a == "-s").and_then(|i| args.get(i + 1)).and_then(|s| s.parse().ok()).unwrap_or(1);
                std::time::Duration::from_secs(secs)
            };
            self.clock.advance(cost);
        }
        out.ok_or_else(|| RunError::Spawn { cmd: cmd.display(), source: std::io::Error::other(error) })
    }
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

#[derive(Deserialize)]
struct DiagnoseHandshake {
    #[serde(default)]
    duration_ms: i64,
    #[serde(default)]
    error: String,
    #[serde(default)]
    unverified: bool,
    #[serde(default)]
    version: u16,
    #[serde(default)]
    alpn: String,
    #[serde(default)]
    chain: Vec<String>,
}

#[derive(Deserialize)]
struct DiagnoseInput {
    /// Go's nil slice is `null`.
    args: Option<Vec<String>>,
    os: String,
    now: String,
    tz_offset: i32,
    #[serde(default)]
    page_size: u64,
    /// Go's nil slice is `null`.
    roots: Option<Vec<String>>,
    #[serde(default)]
    dials: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    handshakes: std::collections::BTreeMap<String, DiagnoseHandshake>,
    #[serde(default)]
    certs: std::collections::BTreeMap<String, String>,
}

/// `spectra network diagnose`, JSON and text: explicit targets and inferred app endpoints,
/// recorded dig/traceroute answers, TCP dials and TLS handshakes whose chains are verified
/// against recorded roots at a pinned clock and zone (valid, expiring, expired, not yet valid,
/// self-signed, intercepted, hostname and IP mismatches, legacy CN, expired intermediate), the
/// macOS and Linux trust-store checks, and the usage errors, through `Ctx.netdiag`.
#[test]
fn network_diagnose_matches_go_through_dispatch() {
    use spectra_host::netdiag::{FixedProbes, Handshake, x509::pem_certificates};
    let cases = spectra_contract::cases("network-diagnose");
    assert_eq!(cases.len(), 24);
    let failed: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            let input: DiagnoseInput = case.input();
            let der = |name: &String| {
                let pem = input.certs.get(name).unwrap_or_else(|| panic!("{}: no certificate {name}", case.name));
                pem_certificates(pem.as_bytes()).into_iter().next().expect("a CERTIFICATE block")
            };
            let probes = FixedProbes {
                dials: input.dials.clone(),
                handshakes: input
                    .handshakes
                    .iter()
                    .map(|(k, h)| {
                        let hs = Handshake {
                            duration_ms: h.duration_ms,
                            error: h.error.clone(),
                            unverified: h.unverified,
                            version: h.version,
                            alpn: h.alpn.clone(),
                            chain: h.chain.iter().map(der).collect(),
                        };
                        (k.clone(), hs)
                    })
                    .collect(),
                roots: input.roots.iter().flatten().map(der).collect(),
            };
            let offset = jiff::tz::Offset::from_seconds(input.tz_offset).expect("tz_offset");
            let ctx = Ctx {
                clock: Arc::new(FakeClock::new(input.now.parse().expect("now"))),
                tz: jiff::tz::TimeZone::fixed(offset),
                processes: Arc::new(spectra_host::process::FixedProcesses { page_size: input.page_size, ..Default::default() }),
                netdiag: Arc::new(probes),
                ..ctx(case, kind_of(&input.os), "test")
            };
            let args: Vec<String> =
                ["network", "diagnose"].iter().map(|s| (*s).to_string()).chain(input.args.iter().flatten().cloned()).collect();
            let (code, out, err) = run(&ctx, &args);
            std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
                .err()
                .map(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))
        })
        .collect();
    assert!(failed.is_empty(), "{} of {} network-diagnose cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

#[derive(Deserialize)]
struct TopInput {
    /// Go's nil slice is `null`.
    args: Option<Vec<String>>,
    os: String,
    now: String,
    tz_offset: i32,
    #[serde(default)]
    page_size: u64,
    #[serde(default)]
    interrupted: bool,
}

/// `spectra network top`: ranking, `--top`, `--pid` subtrees, rounding, idle and flaky windows,
/// Ctrl-C before the first interval, the Linux socket diff, failing and missing tools, usage
/// errors: stdout, stderr and exit code, byte for byte.
#[test]
fn network_top_matches_go_through_dispatch() {
    let cases = spectra_contract::cases("network-top");
    assert_eq!(cases.len(), 31);
    let failed: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            let input: TopInput = case.input();
            let clock = Arc::new(FakeClock::new(input.now.parse().expect("now")));
            let offset = jiff::tz::Offset::from_seconds(input.tz_offset).expect("tz_offset");
            let interrupt: Arc<dyn spectra_cli::api::Interrupt> =
                if input.interrupted { Arc::new(Interrupted) } else { Arc::new(spectra_cli::api::NoInterrupt) };
            let ctx = Ctx {
                clock: Arc::clone(&clock) as Arc<dyn spectra_base::clock::Clock>,
                sleeper: Arc::new(AdvanceSleeper(Arc::clone(&clock))),
                runner: Arc::new(SeqRunner::new(case, Arc::clone(&clock))),
                tz: jiff::tz::TimeZone::fixed(offset),
                processes: Arc::new(spectra_host::process::FixedProcesses { page_size: input.page_size, ..Default::default() }),
                interrupt,
                ..ctx(case, kind_of(&input.os), "test")
            };
            let args: Vec<String> = ["network", "top"].iter().map(|s| (*s).to_string()).chain(input.args.into_iter().flatten()).collect();
            let (code, out, err) = run(&ctx, &args);
            std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
                .err()
                .map(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))
        })
        .collect();
    assert!(failed.is_empty(), "{} of {} network-top cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

// ---- owner, idle, orphans and spawns (w4.6) ----------------------------------------------------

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

/// `spectra owner`, JSON and text, on macOS `lsof` and `ps` answers and Linux `/proc` trees: pids,
/// ports, paths and `--under` (exit 4 included), and its usage and flag errors.
#[test]
fn owner_matches_go_through_dispatch() {
    replay_cases("owner", 68, &host_ctx);
}

/// The daemon's recorded answer a case replays (Go's `orphans.OriginSource`, with the response in
/// its wire form).
#[derive(Deserialize)]
struct OriginsInput {
    response: spectra_host::spawnorigin::Response,
    unavailable: String,
}

/// A case's recorded daemon answer, or Go's "no daemon" when it recorded none.
fn origins_ctx(case: &Case) -> (Ctx, Vec<String>) {
    #[derive(Deserialize)]
    struct Recorded {
        #[serde(default)]
        origins: Option<OriginsInput>,
    }
    let recorded: Recorded = case.input();
    let source = match recorded.origins {
        Some(mut o) => {
            o.response.resolve();
            spectra_host::orphans::OriginSource { response: o.response, unavailable: o.unavailable }
        }
        None => spectra_host::orphans::OriginSource {
            unavailable: spectra_host::orphans::origin::ORIGIN_NO_DAEMON.to_string(),
            ..Default::default()
        },
    };
    let (ctx, args) = host_ctx(case);
    (Ctx { origins: Arc::new(spectra_host::orphans::origin::FixedOrigins(source)), ..ctx }, args)
}

/// `spectra orphans`, JSON and text, on macOS `ps` and `lsof` answers and Linux `/proc` trees:
/// worktree grouping, removed worktrees and cwds, daemonize-by-design tools, `--pids`, the
/// daemon's recorded origins (and their absence), and its flag errors.
#[test]
fn orphans_matches_go_through_dispatch() {
    replay_cases("orphans", 27, &origins_ctx);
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

/// What a `load-daemon` or `idle-daemon` case scripted: the daemon's answer and the one request
/// it expects (`cmd/spectra/contract_report_daemon_test.go`).
#[derive(Deserialize)]
struct ReportDaemonInput {
    daemon: ScriptedReports,
}

#[derive(Deserialize)]
struct ScriptedReports {
    answer: spectra_cli::reports::Answer,
    #[serde(default)]
    expect: Option<spectra_cli::reports::Expect>,
}

/// The pid the recordings gave the command (Go's `ctReportPID`).
const REPORT_PID: i64 = 4242;

fn scripted_reports(case: &Case) -> Arc<spectra_cli::reports::FixedReports> {
    let d: ReportDaemonInput = case.input();
    Arc::new(spectra_cli::reports::FixedReports::new(d.daemon.answer, d.daemon.expect))
}

/// `spectra load` asking a daemon first: the request it sends (roots made absolute, the flags in
/// milliseconds, the caller's pid), a report it takes as it is, text and JSON, and the ways it
/// falls back to measuring: no daemon, a failed call (with its note on stderr), `--no-daemon`.
#[test]
fn load_asks_the_daemon_first_like_go() {
    let cases = spectra_contract::cases("load-daemon");
    assert_eq!(cases.len(), 11, "load-daemon: a case was added or removed");
    let failed: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            let input: LoadInput = case.input();
            let daemon = scripted_reports(case);
            let ctx = Ctx {
                reports: daemon.clone(),
                system: Arc::new(spectra_host::syslimits::FixedIdentity { uid: 0, euid: 0, pid: REPORT_PID }),
                ..load_ctx(case, &input)
            };
            let (code, out, err) = run(&ctx, &input.args);
            std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
                .err()
                .map(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))
        })
        .collect();
    assert!(failed.is_empty(), "{} of {} load-daemon cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

/// `spectra idle` asking a daemon first, on the same footing.
#[test]
fn idle_asks_the_daemon_first_like_go() {
    let cases = spectra_contract::cases("idle-daemon");
    assert_eq!(cases.len(), 9, "idle-daemon: a case was added or removed");
    let failed: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            assert!(case.expected_stderr().is_some(), "{}: no expected.stderr", case.name);
            let (base, args) = idle_ctx(case);
            let ctx = Ctx { reports: scripted_reports(case), ..base };
            let (code, out, err) = run(&ctx, &args);
            std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
                .err()
                .map(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))
        })
        .collect();
    assert!(failed.is_empty(), "{} of {} idle-daemon cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

/// `spectra idle`, JSON and text, on macOS `ps` CPU times sampled twice and Linux `/proc` trees
/// sampled twice: scope by root and pid, busy and young and unmeasured processes, wait evidence,
/// the root checks, and its flag errors.
#[test]
fn idle_matches_go_through_dispatch() {
    replay_cases("idle", 27, &idle_ctx);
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

/// A `spawns` case: each collection answers the next recorded table, moves the clock a recorded
/// step, and may be the one Ctrl-C arrives in.
fn spawns_ctx(case: &Case) -> (Ctx, Vec<String>) {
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
        sleeper: Arc::new(spectra_base::clock::FakeSleeper::new()),
        runner: Arc::new(PollRunner { inner: case.sequenced_runner(), poll: Arc::clone(&poll) }),
        fs,
        interrupt: Arc::new(ScriptedInterrupt { poll, at: input.cancel_at }),
        ..base
    };
    (ctx, args)
}

/// `spectra spawns`, JSON lines and text, over recorded sequences of macOS `ps` tables and Linux
/// `/proc` trees: starts, exits and lifetimes, respawn loops, a scoped trace whose root exits,
/// slow collections that skip ticks, Ctrl-C, truncated tallies, and its flag errors.
#[test]
fn spawns_matches_go_through_dispatch() {
    replay_cases("spawns", 24, &spawns_ctx);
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

/// A `du` case: what Go injected (`cmd/spectra/contract_du_test.go`).
#[derive(Deserialize)]
struct DuInput {
    args: Vec<String>,
    cwd: String,
    now: String,
    step_ms: u64,
    interrupted: bool,
}

/// `spectra du`, JSON and text, on a fixture tree (`tree.json` over `root/`): allocated against
/// apparent sizes, hard links, symlinks, unreadable and other-filesystem directories, limits,
/// relative and symlinked roots, an interrupted walk, and every flag and usage error: stdout,
/// stderr and exit code, byte for byte.
#[test]
fn du_matches_go_through_dispatch() {
    let cases = spectra_contract::cases("du");
    assert_eq!(cases.len(), 36, "the recorded du cases");
    for case in &cases {
        let input: DuInput = case.input();
        let now: jiff::Timestamp = input.now.parse().expect("now");
        let mut c = ctx(case, Kind::Linux, "test");
        c.fs = Arc::new(case.tree_fs());
        c.clock = Arc::new(SteppingClock { next: std::sync::Mutex::new(now), step: std::time::Duration::from_millis(input.step_ms) });
        c.load = Arc::new(spectra_host::hostload::FixedLoad { cwd: input.cwd.clone(), ..Default::default() });
        if input.interrupted {
            c.interrupt = Arc::new(Interrupted);
        }
        let (code, out, err) = run(&c, &input.args);
        assert_case(case, code, &out, &err);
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

// ---- toolchain, devices, memtrace and fswatch (w4.9) -------------------------------------------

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

/// A toolchain case: its machine's environment and architecture, `root/` tree and command answers.
fn toolchain_ctx(case: &Case) -> (Ctx, Vec<String>) {
    let input: EnvInput = case.input();
    let ctx = Ctx { arch: input.arch, env: Arc::new(spectra_base::env::MapEnv(input.env)), ..ctx(case, kind_of(&input.os), "test") };
    (ctx, input.args)
}

/// `spectra toolchain`, `toolchain brew` and `toolchain jdks`, JSON and text, on a macOS and a
/// Linux machine (JDK release files, version-manager trees, brew Cellars, version probes and
/// `which` answers) and an empty one, and their flag errors.
#[test]
fn toolchain_matches_go_through_dispatch() {
    replay_cases("toolchain", 29, &toolchain_ctx);
}

/// A process-table case plus the environment it recorded.
fn devices_ctx(case: &Case) -> (Ctx, Vec<String>) {
    let input: ProcessInput = case.input();
    let env: EnvInput = case.input();
    let base = process_ctx(case, &input);
    (Ctx { env: Arc::new(spectra_base::env::MapEnv(env.env)), ..base }, input.args)
}

/// `spectra devices`, JSON and text, on macOS `adb`, `simctl`, `ps` and `lsof` answers and a Linux
/// `/proc` tree: emulators named by console port or by asking the console, remote and USB
/// devices, booted and all simulators, devices by `--root`, adb without a server, missing and
/// failing tools, and its flag errors.
#[test]
fn devices_matches_go_through_dispatch() {
    replay_cases("devices", 43, &devices_ctx);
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

/// `spectra memtrace`, JSON and text, over recorded sequences of macOS `ps` tables and Linux
/// `/proc` trees: growing, steady, shrinking and sawtooth traces, the subtree and its growers,
/// exits (gone, zombie, recycled pid), failed and slow polls, Ctrl-C, the too-few-samples hint,
/// and its usage errors.
#[test]
fn memtrace_matches_go_through_dispatch() {
    replay_cases("memtrace", 41, &memtrace_ctx);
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

/// One directory's answer in a snapshot: its entries, or an errno.
#[derive(Clone, Deserialize)]
struct WatchListing {
    #[serde(default)]
    entries: Option<Vec<WatchEntry>>,
    #[serde(default)]
    errno: i32,
}

#[derive(Deserialize)]
struct WatchTree {
    root: String,
    snapshots: Vec<std::collections::BTreeMap<String, WatchListing>>,
}

/// Serves an `fswatch` case's snapshots: each listing of the watched root moves to the next (the
/// last repeats), and every other path is found in the current snapshot's listings.
struct WatchFs {
    tree: WatchTree,
    reads: Arc<std::sync::atomic::AtomicUsize>,
    /// Metadata the scripted entries are built from (`FileInfo` has fields beyond these).
    template: spectra_base::fs::FileInfo,
}

impl WatchFs {
    fn current(&self) -> &std::collections::BTreeMap<String, WatchListing> {
        let reads = self.reads.load(std::sync::atomic::Ordering::SeqCst);
        &self.tree.snapshots[reads.saturating_sub(1).min(self.tree.snapshots.len() - 1)]
    }

    fn entry(&self, path: &std::path::Path) -> std::io::Result<spectra_base::fs::FileInfo> {
        let not_found = || std::io::Error::from_raw_os_error(2);
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else { return Err(not_found()) };
        let listing = self.current().get(&parent.to_string_lossy().into_owned()).ok_or_else(not_found)?;
        let e = listing.entries.iter().flatten().find(|e| std::ffi::OsStr::new(&e.name) == name).ok_or_else(not_found)?;
        let modified = (!e.mtime.is_empty()).then(|| {
            let t: jiff::Timestamp = e.mtime.parse().expect("mtime");
            (t.as_second(), u32::try_from(t.subsec_nanosecond()).expect("nanos"))
        });
        Ok(spectra_base::fs::FileInfo { file_type: watch_kind(&e.kind), len: e.size, modified, ..self.template.clone() })
    }
}

fn watch_kind(kind: &str) -> spectra_base::fs::FileType {
    match kind {
        "dir" => spectra_base::fs::FileType::Dir,
        "symlink" => spectra_base::fs::FileType::Symlink,
        "other" => spectra_base::fs::FileType::Other,
        _ => spectra_base::fs::FileType::File,
    }
}

impl Fs for WatchFs {
    fn read(&self, _: &std::path::Path) -> std::io::Result<Vec<u8>> {
        Err(std::io::Error::from_raw_os_error(2))
    }
    fn read_dir(&self, path: &std::path::Path) -> std::io::Result<Vec<spectra_base::fs::DirEntry>> {
        let p = path.to_string_lossy().into_owned();
        if p == self.tree.root {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        let listing = self.current().get(&p).ok_or_else(|| std::io::Error::from_raw_os_error(2))?;
        if listing.errno != 0 {
            return Err(std::io::Error::from_raw_os_error(listing.errno));
        }
        let mut out: Vec<spectra_base::fs::DirEntry> = listing
            .entries
            .iter()
            .flatten()
            .map(|e| spectra_base::fs::DirEntry { name: e.name.clone(), file_type: watch_kind(&e.kind) })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }
    fn metadata(&self, path: &std::path::Path) -> std::io::Result<spectra_base::fs::FileInfo> {
        self.entry(path)
    }
    fn symlink_metadata(&self, path: &std::path::Path) -> std::io::Result<spectra_base::fs::FileInfo> {
        self.entry(path)
    }
    fn read_link(&self, _: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
        Err(std::io::Error::from_raw_os_error(2))
    }
}

/// Ctrl-C during the `at`th listing of the watched root (never when 0).
struct WatchInterrupt {
    reads: Arc<std::sync::atomic::AtomicUsize>,
    at: usize,
}

impl spectra_cli::api::Interrupt for WatchInterrupt {
    fn catch(&self) {}

    fn raised(&self) -> bool {
        self.at > 0 && self.reads.load(std::sync::atomic::Ordering::SeqCst) >= self.at
    }
}

/// An `fswatch` case: its scripted snapshots, a clock its waits move, Ctrl-C where it was
/// recorded, and holders from the recorded `ps` and `lsof` answers.
fn fswatch_ctx(case: &Case) -> (Ctx, Vec<String>) {
    #[derive(Deserialize)]
    struct Input {
        tree: WatchTree,
        #[serde(default)]
        cancel_at: usize,
    }
    let input: Input = case.input();
    let (base, args) = host_ctx(case);
    let now: jiff::Timestamp = case.input::<ProcessInput>().now.expect("now").parse().expect("now");
    let clock = Arc::new(FakeClock::new(now));
    let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let template = OsFs.symlink_metadata(&case.dir).expect("case dir metadata");
    let ctx = Ctx {
        clock: Arc::clone(&clock) as Arc<dyn spectra_base::clock::Clock>,
        sleeper: Arc::new(AdvanceSleeper(clock)),
        fs: Arc::new(WatchFs { tree: input.tree, reads: Arc::clone(&reads), template }),
        interrupt: Arc::new(WatchInterrupt { reads, at: input.cancel_at }),
        ..base
    };
    (ctx, args)
}

/// `spectra fswatch`, JSON and text, over scripted tree snapshots with holders from recorded `ps`
/// and `lsof` answers: changes of every kind, unreadable and vanishing directories, a root that
/// fails or disappears, truncation, `--top`, Ctrl-C, holder lookup on and off, and its usage
/// errors.
#[test]
fn fswatch_matches_go_through_dispatch() {
    replay_cases("fswatch", 34, &fswatch_ctx);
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

/// `spectra inspect`, JSON and verbose text, on one synthetic bundle per framework layer the
/// classifier tells apart (Electron, Flutter, Qt with Python, React Native, Compose, Eclipse RCP,
/// install4j, NetBeans, Swing, SwiftUI, AppKit+Swift, Catalyst, AppKit, WKWebView wrapper,
/// Tauri, Rust, Wails, Go+WebKit, Go, a framework shim, unknown) with their metadata, signing,
/// Gatekeeper prediction and sub-detections; `--network`, `--assess-gatekeeper`, failures, the
/// flag-only default dispatch, flag errors and the Linux refusal.
#[test]
fn inspect_matches_go_through_dispatch() {
    replay_cases("inspect", 68, &inspect_ctx);
}

/// `spectra list` (`inspect --all` over `/Applications` and `/Applications/Utilities`), JSON and
/// text, with an extra path, an empty `/Applications`, flag errors and the Linux refusal.
#[test]
fn list_matches_go_through_dispatch() {
    replay_cases("list", 11, &inspect_ctx);
}

/// The JSON `spectra inspect` prints is the `data` of a `spectra.inspect` v1 result, as the
/// protocol crate decodes it.
#[test]
fn inspect_result_validates_with_the_protocol_crate() {
    for case in spectra_contract::cases("inspect").iter().filter(|c| c.name.starts_with("json-") && c.expected_exit() == 0) {
        let data = String::from_utf8(case.expected_stdout()).expect("utf8");
        let result = format!(r#"{{"schema":{{"name":"spectra.inspect","version":1}},"spectra_version":"test","data":{}}}"#, data.trim());
        let resp = format!(r#"{{"protocol_version":"v1","request_id":"r","result":{result}}}"#);
        let resp: spectra_protocol::Response = serde_json::from_str(&resp).unwrap_or_else(|e| panic!("{}: {e}", case.name));
        let decoded =
            spectra_protocol::decode_result(&resp, &spectra_protocol::Operation::INSPECT).unwrap_or_else(|e| panic!("{}: {e}", case.name));
        assert_eq!(decoded.schema.name, spectra_protocol::SCHEMA_INSPECT);
    }
}

/// A process-table case: its recorded `ps` and libproc answers (or Linux `/proc` tree) and the
/// tools scripted beside them.
fn process_input_ctx(case: &Case) -> (Ctx, Vec<String>) {
    let input: ProcessInput = case.input();
    (process_ctx(case, &input), input.args)
}

/// `spectra xattr-inspect`, JSON and text, over a fixture tree with recorded `xattr` answers:
/// single files, a directory walk (symlinks skipped, an unreadable subdirectory tolerated),
/// unparseable values, failing calls, missing and unreadable roots, usage and flag errors, and
/// Linux without `xattr`.
#[test]
fn xattr_inspect_matches_go_through_dispatch() {
    replay_cases("xattr-inspect", 22, &inspect_ctx);
}

/// `spectra whois`, JSON and text, on a synthetic macOS process table with recorded `sample`
/// and `lsmp` answers: queue PIDs, the lsmp fallback, no clients, sudo, permission hints, tool
/// failures, duration rounding, usage and flag errors, and the Linux refusal.
#[test]
fn whois_matches_go_through_dispatch() {
    replay_cases("whois", 34, &process_input_ctx);
}

/// `spectra web asar-diff`, `fuses`, `symbolicate` and `leveldb-health`, JSON and text, over
/// fixture trees (synthetic Electron bundles inspected with recorded tools, framework binaries,
/// source maps, LevelDB stores), with their failures, usage and flag errors and the Linux paths.
#[test]
fn web_matches_go_through_dispatch() {
    replay_cases("web", 93, &inspect_ctx);
}

/// `spectra web processes`, JSON and text, on synthetic macOS process tables (every Chromium
/// role, renderer outliers, a tie in role memory) and a Linux `/proc` tree, and its errors.
#[test]
fn web_processes_matches_go_through_dispatch() {
    replay_cases("web-processes", 18, &process_input_ctx);
}

// ---- services, startup, updates, timemachine and logs (w5.3) ----------------------------------

/// `spectra services`, JSON and text, over launchd plists in every domain (`tree.json` over
/// `root/`) and a recorded `launchctl list`: domains, filters, a failing launchctl, no home,
/// flag errors and the Linux refusal. The cases carry `inspect`'s inputs.
#[test]
fn services_matches_go_through_dispatch() {
    replay_cases("services", 18, &inspect_ctx);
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

/// `inspect`'s inputs plus the recorded identity; launchctl answers replay in order, so a
/// change's re-read sees the state its commands left.
fn startup_ctx(case: &Case) -> (Ctx, Vec<String>) {
    let (base, args) = inspect_ctx(case);
    let a: StartupInput = case.input();
    let a = a.accounts;
    let accounts = spectra_macos::startup::FixedAccounts {
        euid: a.euid,
        homes: a.homes,
        users: a.users,
        file_uid: a.file_uid,
        uuids: a.uuids,
        uuid_error: a.uuid_error,
    };
    let ctx = Ctx { runner: Arc::new(case.sequenced_runner()), accounts: Arc::new(accounts), ..base };
    (ctx, args)
}

/// `spectra startup` list, disable and enable over launchd plists, apps and a BTM store
/// (`tree.json` over `root/`) with launchctl, sfltool and codesign answers recorded from a
/// stateful launchd model: every source and its failures, owners, scopes, every refusal, the
/// launchctl outcomes of a change, usage errors and the Linux refusal.
#[test]
fn startup_matches_go_through_dispatch() {
    replay_cases("startup", 56, &startup_ctx);
}

/// A `startup-system` case's terminal and its input.
#[derive(Deserialize)]
struct StartupSystemInput {
    tty: bool,
    stdin: String,
}

/// `spectra startup disable|enable --scope system` through the helper client, over the startup
/// cases' launchd world: the plan, the prompt (yes, no, end of input), `--yes`, no terminal, JSON
/// with the plan on stderr, helper refusals and outcomes, rate limits and errors at either step,
/// and the `sudo launchctl` fallback without a helper or with one too old.
#[test]
fn startup_system_matches_go_through_dispatch() {
    let cases = spectra_contract::cases("startup-system");
    assert_eq!(cases.len(), 31, "startup-system: a case was added or removed");
    let failed: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            let (base, args) = startup_ctx(case);
            let input: StartupSystemInput = case.input();
            let stdin: Arc<dyn spectra_cli::api::Stdin> = if input.tty {
                Arc::new(spectra_cli::api::TerminalStdin(input.stdin.into_bytes()))
            } else {
                Arc::new(spectra_cli::api::FixedStdin(input.stdin.into_bytes()))
            };
            let helper = recorded_helper(case);
            let ctx = Ctx { helper: Arc::clone(&helper) as Arc<dyn spectra_host::helperclient::HelperSource>, stdin, ..base };
            let (code, out, err) = run(&ctx, &args);
            std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
                .map_err(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))
                .and_then(|()| check_helper_requests(case, &helper))
                .err()
        })
        .collect();
    assert!(failed.is_empty(), "{} of {} startup-system cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

/// `spectra updates`, JSON and text, over install logs (`tree.json` over `root/`: plain, rotated
/// `.gz`, corrupt and denied) and a recorded `system_profiler` for `--history`: the window,
/// filters, truncation, Go's tie order, failures, flag errors and the Linux refusal.
#[test]
fn updates_matches_go_through_dispatch() {
    replay_cases("updates", 31, &inspect_ctx);
}

/// `spectra timemachine`, JSON and text, over recorded `tmutil` and `launchctl` answers and the
/// preferences plist: destinations of every shape, idle and running status, local snapshots,
/// every failure and Full Disk Access denial, flag errors and the Linux refusal.
#[test]
fn timemachine_matches_go_through_dispatch() {
    replay_cases("timemachine", 24, &inspect_ctx);
}

/// `spectra logs`, JSON and text, over recorded `log show` and `log stream` NDJSON: every filter
/// and the predicate it builds, windows and their limits, truncation, the wall-clock warning,
/// failures, the stream mode, flag errors and the Linux refusal.
#[test]
fn logs_matches_go_through_dispatch() {
    replay_cases("logs", 44, &inspect_ctx);
}

// ---- uninstall and schedule (w5.4) ---------------------------------------------------------------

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

/// The mutations the Go build made (`mutations.json`).
fn expected_mutations(case: &Case) -> Vec<spectra_macos::mutlog::Mutation> {
    let raw = OsFs.read(&case.dir.join("mutations.json")).unwrap_or_else(|e| panic!("{}: mutations.json: {e}", case.name));
    let got: Option<Vec<spectra_macos::mutlog::Mutation>> = serde_json::from_slice(&raw).expect("mutations.json");
    got.unwrap_or_default()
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

#[derive(Deserialize)]
struct ScheduleInput {
    args: Vec<String>,
    os: String,
    uid: i64,
    #[serde(default)]
    env: std::collections::BTreeMap<String, String>,
    exe: String,
    exe_error: String,
    #[serde(default)]
    mkdir_errors: Option<std::collections::BTreeMap<String, String>>,
    write_error: String,
    remove_error: String,
    remove_missing: bool,
}

/// Runs one schedule case: the plist writes through a logging `ctx.schedule`, recorded
/// `launchctl` answers with every call logged.
fn run_schedule_case(case: &Case) -> Result<(), String> {
    use spectra_macos::schedule::FixedSchedule;
    let input: ScheduleInput = case.input();
    let mut source = FixedSchedule::new(&input.exe);
    if !input.exe_error.is_empty() {
        source.executable = Err(input.exe_error.clone());
    }
    source.mkdir_errors = input.mkdir_errors.unwrap_or_default().into_iter().collect();
    source.write_error = (!input.write_error.is_empty()).then(|| input.write_error.clone());
    if input.remove_missing {
        source.remove_error = Some((
            format!(
                "remove {}/Library/LaunchAgents/dev.spectra.snapshot.plist: no such file or directory",
                input.env.get("HOME").cloned().unwrap_or_default()
            ),
            true,
        ));
    } else if !input.remove_error.is_empty() {
        source.remove_error = Some((input.remove_error.clone(), false));
    }
    let log = source.log.clone();
    let ctx = Ctx {
        env: Arc::new(spectra_base::env::MapEnv(input.env)),
        runner: Arc::new(spectra_macos::mutlog::LoggingRunner { inner: case.runner(), log: log.clone() }),
        system: Arc::new(spectra_host::syslimits::FixedSystem { uid: input.uid }),
        schedule: Arc::new(source),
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

/// `spectra schedule` install (loaded, `--no-load`, every failure), uninstall, status,
/// print-plist, interval and flag errors, a missing `$HOME` and the Linux refusal: stdout,
/// stderr, exit code and the same writes and launchctl calls in the same order as Go.
#[test]
fn schedule_matches_go_through_dispatch() {
    let cases = spectra_contract::cases("schedule");
    assert_eq!(cases.len(), 33, "schedule: a case was added or removed");
    let failed: Vec<String> = cases.iter().filter_map(|case| run_schedule_case(case).err()).collect();
    assert!(failed.is_empty(), "{} of {} schedule cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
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

/// `spectra jvm`, JSON and text: the JVM list and one pid on macOS and Linux (attributed, vanished
/// and deleted JDKs, failing jcmd and jstat, no JVMs, no jps) and its flag errors.
#[test]
fn jvm_matches_go_through_dispatch() {
    replay_cases("jvm", 21, &jvm_case_ctx);
}

/// `spectra jvm thread-dump`: raw, `--summary` and `--json` with code sources from macOS argv and
/// `lsof` and Linux `/proc`, a dump without threads, a failing jcmd, and its flag errors.
#[test]
fn jvm_thread_dump_matches_go_through_dispatch() {
    replay_cases("jvm-thread-dump", 17, &jvm_case_ctx);
}

/// `spectra runtime`, JSON and text: JVM, Node, Electron, Python, .NET (executable and socket), Go
/// (build info) and native processes on macOS and Linux tables, the attach verb, a missing pid and
/// its flag errors.
#[test]
fn runtime_matches_go_through_dispatch() {
    replay_cases("runtime", 33, &jvm_case_ctx);
}

// ---- w6.2: GC logs, heap histograms, HPROF, dominators and NMT ----------------------------------

/// `spectra jvm gc-log`, JSON and text: G1 pause kinds, causes, units, CRLF, a missing final
/// newline, odd lines, a directory and a missing file, on macOS and Linux, and its flag errors.
#[test]
fn jvm_gc_log_matches_go_through_dispatch() {
    replay_cases("jvm-gc-log", 22, &jvm_case_ctx);
}

/// `spectra jvm heap-histogram`: the raw capture, JSON, ranked suspects, failing and missing jcmd,
/// an unparsable row, `compare` over saved text and `.hprof` captures, and its flag errors.
#[test]
fn jvm_heap_histogram_matches_go_through_dispatch() {
    replay_cases("jvm-heap-histogram", 31, &jvm_case_ctx);
}

/// `spectra jvm heap-hprof`: histograms and compares of saved dumps, `--retained`,
/// `--leak-suspects` (object and class suspects, thresholds), `--paths` by id and class, the
/// unresolved-instance note, parse errors and every flag rule.
#[test]
fn jvm_heap_hprof_matches_go_through_dispatch() {
    replay_cases("jvm-heap-hprof", 63, &jvm_case_ctx);
}

/// `spectra jvm dominators`: retained sizes, `--top` limits, an empty dump, parse and flag errors.
#[test]
fn jvm_dominators_matches_go_through_dispatch() {
    replay_cases("jvm-dominators", 20, &jvm_case_ctx);
}

/// `spectra jvm nmt`: summary, detail, baseline and diff on recorded jcmd answers (NMT off, no
/// baseline, failing jcmd), `compare` over saved captures, and its usage errors.
#[test]
fn jvm_nmt_matches_go_through_dispatch() {
    replay_cases("jvm-nmt", 48, &jvm_case_ctx);
}

// ---- crash, core and symbolicate (w6.3) --------------------------------------------------------

/// The RLIMIT_CORE a readiness case read (Go's `ctCrashLimit`).
#[derive(Deserialize)]
struct CrashLimitInput {
    soft: u64,
    hard: u64,
    error: String,
}

/// What a crash, core or symbolicate case recorded beyond `inspect`'s inputs.
#[derive(Deserialize)]
struct CrashInput {
    #[serde(default)]
    core_limit: Option<CrashLimitInput>,
    #[serde(default)]
    executables: Vec<String>,
    #[serde(default)]
    stdin: String,
}

/// A case's tree with the files Go treated as executable (`executables` in `case.json`; the
/// tree has no modes) reporting an executable mode.
struct ModeFs {
    inner: Box<dyn Fs>,
    exec: std::collections::HashSet<std::path::PathBuf>,
}

impl Fs for ModeFs {
    fn read(&self, path: &std::path::Path) -> std::io::Result<Vec<u8>> {
        self.inner.read(path)
    }
    fn read_dir(&self, path: &std::path::Path) -> std::io::Result<Vec<spectra_base::fs::DirEntry>> {
        self.inner.read_dir(path)
    }
    fn metadata(&self, path: &std::path::Path) -> std::io::Result<spectra_base::fs::FileInfo> {
        let mut fi = self.inner.metadata(path)?;
        if self.exec.contains(path) {
            fi.mode = 0o755;
        }
        Ok(fi)
    }
    fn symlink_metadata(&self, path: &std::path::Path) -> std::io::Result<spectra_base::fs::FileInfo> {
        self.inner.symlink_metadata(path)
    }
    fn read_link(&self, path: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
        self.inner.read_link(path)
    }
}

/// `inspect`'s inputs (tree, calls, env, clock, zone) plus the recorded RLIMIT_CORE, the
/// executables and stdin.
fn crash_ctx(case: &Case) -> (Ctx, Vec<String>) {
    let (base, args) = inspect_ctx(case);
    let input: CrashInput = case.input();
    let limit = input.core_limit.map_or(Ok((0, 0)), |l| if l.error.is_empty() { Ok((l.soft, l.hard)) } else { Err(l.error) });
    let fs = ModeFs { inner: Box::new(case.tree_fs()), exec: input.executables.iter().map(std::path::PathBuf::from).collect() };
    let ctx = Ctx {
        fs: Arc::new(fs),
        core_limit: Arc::new(spectra_macos::crashready::FixedCoreLimit(limit)),
        stdin: Arc::new(spectra_cli::api::FixedStdin(input.stdin.into_bytes())),
        ..base
    };
    (ctx, args)
}

/// `spectra crash list`, JSON and text, over a DiagnosticReports tree (repeats, resource kills,
/// jetsam, hangs, `Retired/`, dotfiles, Unicode names, unparseable times, legacy, broken and
/// dangling reports, an unreadable directory): limits, `--dir`, empty and missing directories,
/// no home, flag errors and Linux.
#[test]
fn crash_list_matches_go_through_dispatch() {
    replay_cases("crash-list", 20, &crash_ctx);
}

/// `spectra crash signatures` over the same tree: grouping, ranking and samples.
#[test]
fn crash_signatures_matches_go_through_dispatch() {
    replay_cases("crash-signatures", 20, &crash_ctx);
}

/// `spectra crash oom` over the same tree: memory and jetsam kills (`null` when none, as Go).
#[test]
fn crash_oom_matches_go_through_dispatch() {
    replay_cases("crash-oom", 20, &crash_ctx);
}

/// `spectra crash inspect` and `resource`, JSON and text: every image-on-disk verdict over
/// Mach-O fixtures, `--all`, `--source-lines` through recorded `atos` and `mdfind` (and its
/// refusal on Linux), resource kills, legacy, missing, broken and mistyped reports, flag errors.
#[test]
fn crash_inspect_matches_go_through_dispatch() {
    replay_cases("crash-inspect", 66, &crash_ctx);
}

/// `spectra crash readiness`, JSON and text, over recorded `sysctl` and `defaults` answers, an
/// RLIMIT_CORE and `/cores`: cores disabled and enabled, failing reads, apps of each signing shape
/// (inspected as `spectra inspect` does), an uninspectable path, flag errors and Linux.
#[test]
fn crash_readiness_matches_go_through_dispatch() {
    replay_cases("crash-readiness", 26, &crash_ctx);
}

/// `spectra core inspect` and `core run`, JSON and text, over synthetic cores: every format,
/// auto-resolved, explicit and missing executables, recorded `jhsdb` output and failures,
/// unsupported actions, usage and flag errors, macOS and Linux.
#[test]
fn core_matches_go_through_dispatch() {
    replay_cases("core", 44, &crash_ctx);
}

/// `spectra symbolicate`, JSON and text, over recorded `atos` answers: arguments and stdin,
/// architectures, unresolved and blank lines, failures, bad load addresses, missing flags and
/// addresses, flag errors and the Linux refusal.
#[test]
fn symbolicate_matches_go_through_dispatch() {
    replay_cases("symbolicate", 18, &crash_ctx);
}

// ---- w6.1b: the rest of `spectra jvm` ------------------------------------------------------------

/// One directory or manifest write the Go build made (`mutations.json`).
#[derive(Debug, Default, PartialEq, Deserialize)]
#[serde(default)]
struct ArtifactWrite {
    op: String,
    path: String,
    mode: String,
    data: String,
}

/// A case that makes its directories for real (Go's recorder did too): its `$HOME` sits under a
/// non-directory, so nothing is ever created.
#[derive(Deserialize)]
struct RealMkdirInput {
    #[serde(default)]
    real_mkdir: bool,
}

/// The manifest writer of a `real_mkdir` case: every write is logged in the `MemWriter`, and the
/// directory is then really made, so its error is the operating system's, in Go's text.
struct OsMkdir {
    log: Arc<spectra_host::artifact::MemWriter>,
}

impl spectra_host::artifact::ManifestWriter for OsMkdir {
    fn mkdir_all(&self, path: &str, mode: u32) -> Result<(), String> {
        self.log.mkdir_all(path, mode)?;
        spectra_host::artifact::OsWriter.mkdir_all(path, mode)
    }

    fn write_atomic(&self, path: &str, data: &[u8], mode: u32) -> std::io::Result<()> {
        self.log.write_atomic(path, data, mode)
    }
}

/// Runs one case of the rest of `spectra jvm`: the JVM seams of [`jvm_case_ctx`] with JDK tools
/// replayed in order, manifest and directory writes logged in a `MemWriter`, and the agent's
/// HTTP answers replayed from `agent.json`; stdout, stderr, the exit code, every write and every
/// agent request must match the Go build's.
fn run_jvm_rest_case(case: &Case) -> Result<(), String> {
    use spectra_jvm::jvm::agent::client::{Exchange, FixedTransport};
    let read = |name: &str| OsFs.read(&case.dir.join(name)).unwrap_or_else(|e| panic!("{}/{name}: {e}", case.dir.display()));
    let recorded: Option<Vec<Exchange>> = serde_json::from_slice(&read("agent.json")).expect("agent.json");
    let recorded = recorded.unwrap_or_default();
    let mutations: Option<Vec<ArtifactWrite>> = serde_json::from_slice(&read("mutations.json")).expect("mutations.json");
    let writer = Arc::new(spectra_host::artifact::MemWriter::default());
    let real_mkdir = OsMkdir { log: Arc::clone(&writer) };
    let agent = Arc::new(spectra_jvm::jvm::agent::FixedAgent { executable: None, transport: FixedTransport::new(recorded.clone()) });
    let (base, args) = jvm_case_ctx(case);
    let input: RealMkdirInput = case.input();
    let artifacts: Arc<dyn spectra_host::artifact::ManifestWriter> =
        if input.real_mkdir { Arc::new(real_mkdir) } else { Arc::clone(&writer) as Arc<dyn spectra_host::artifact::ManifestWriter> };
    let ctx = Ctx {
        runner: Arc::new(case.sequenced_runner()),
        artifacts,
        jvm_agent: Arc::clone(&agent) as Arc<dyn spectra_jvm::jvm::agent::AgentSource>,
        ..base
    };
    let (code, out, err) = run(&ctx, &args);
    std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
        .map_err(|e| e.downcast_ref::<String>().cloned().unwrap_or_default())?;
    let got: Vec<ArtifactWrite> =
        writer.writes().into_iter().map(|w| ArtifactWrite { op: w.op, path: w.path, mode: w.mode, data: w.data }).collect();
    let want = mutations.unwrap_or_default();
    if want != got {
        return Err(format!("{}: writes differ from the Go build\n  go:   {want:?}\n  rust: {got:?}", case.name));
    }
    let sent = agent.transport.log();
    if recorded != sent {
        return Err(format!("{}: agent requests differ from the Go build\n  go:   {recorded:?}\n  rust: {sent:?}", case.name));
    }
    Ok(())
}

fn replay_jvm_rest(kind: &str, count: usize) {
    let cases = spectra_contract::cases(kind);
    assert_eq!(cases.len(), count, "{kind}: a case was added or removed");
    let failed: Vec<String> = cases.iter().filter_map(|case| run_jvm_rest_case(case).err()).collect();
    assert!(failed.is_empty(), "{} of {} {kind} cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

/// `spectra jvm gc-stats`, JSON and text: rounding, a failing, missing and truncated jstat, Linux,
/// and its flag errors.
#[test]
fn jvm_gc_stats_matches_go_through_dispatch() {
    replay_jvm_rest("jvm-gc-stats", 13);
}

/// `spectra jvm vm-memory`: every section, NMT off and on, an unreachable JVM (exit 1 after the
/// report), a missing jcmd, Linux, and its flag errors.
#[test]
fn jvm_vm_memory_matches_go_through_dispatch() {
    replay_jvm_rest("jvm-vm-memory", 12);
}

/// `spectra jvm jmx status|start-local`, JSON and text, failures, an unknown subcommand and its
/// usage and flag errors.
#[test]
fn jvm_jmx_matches_go_through_dispatch() {
    replay_jvm_rest("jvm-jmx", 14);
}

/// `spectra jvm explain`: every observation, soft references, NMT on and off, trends over sampled
/// `jstat` answers (growing, flat, failing), a gone JVM, Linux, and its flag errors.
#[test]
fn jvm_explain_matches_go_through_dispatch() {
    replay_jvm_rest("jvm-explain", 21);
}

/// `spectra jvm jfr`: start, dump (to `--out` and the default path, with the manifest record) and
/// stop, jcmd refusals, `summary`, `analyze` and `view` over recorded `jfr` output, and every
/// usage and flag error.
#[test]
fn jvm_jfr_matches_go_through_dispatch() {
    replay_jvm_rest("jvm-jfr", 37);
}

/// `spectra jvm heap-dump`: `--out` (sized from the fixture) and the default path with the
/// manifest appended (to an existing one too), no `$HOME`, jcmd refusals and failures, flag errors.
#[test]
fn jvm_heap_dump_matches_go_through_dispatch() {
    replay_jvm_rest("jvm-heap-dump", 17);
}

/// `spectra jvm flamegraph`: the default path and `--out`, events, async-profiler failures, no
/// `$HOME`, and its flag errors.
#[test]
fn jvm_flamegraph_matches_go_through_dispatch() {
    replay_jvm_rest("jvm-flamegraph", 14);
}

/// `spectra jvm attach`: the jar from `--agent`, `SPECTRA_AGENT_JAR` or `./agent/`, HTTP and Unix
/// transports with counters and workflows, java failures, an unpublished status, flag errors.
#[test]
fn jvm_attach_matches_go_through_dispatch() {
    replay_jvm_rest("jvm-attach", 19);
}

/// `spectra jvm mbeans` over replayed agent answers: the catalog, the Unix socket, not attached,
/// refused, unauthorized, non-JSON and mistyped answers, and its flag errors.
#[test]
fn jvm_mbeans_matches_go_through_dispatch() {
    replay_jvm_rest("jvm-mbeans", 16);
}

/// `spectra jvm mbean-read`: scalar, composite, array and null values, attribute errors, escaped
/// object names, a 404, a control character, not attached, and its usage errors.
#[test]
fn jvm_mbean_read_matches_go_through_dispatch() {
    replay_jvm_rest("jvm-mbean-read", 15);
}

/// `spectra jvm mbean-invoke` over replayed agent answers (nothing invoked on a live JVM): results,
/// operation errors, the POST body's HTML escaping, a 405, not attached, usage errors.
#[test]
fn jvm_mbean_invoke_matches_go_through_dispatch() {
    replay_jvm_rest("jvm-mbean-invoke", 12);
}

/// `spectra jvm probe`: runtime, threads, counters and workflows (values and errors), the Unix
/// socket, not attached, refused, a 500, a mistyped answer, Linux, and its flag errors.
#[test]
fn jvm_probe_matches_go_through_dispatch() {
    replay_jvm_rest("jvm-probe", 14);
}

// ---- vmmap, vmregions, lsmp and malloc-history (w6.5) ------------------------------------------

/// `spectra vmmap`, JSON and text, over recorded `vmmap --summary` answers (combined stdout and
/// stderr, as Go's `CombinedOutput`): ranking and `--top`, numeric and annotated type names, an
/// empty table, odd size tokens, permission and tool failures, usage and flag errors, Linux.
#[test]
fn vmmap_matches_go_through_dispatch() {
    replay_cases("vmmap", 31, &inspect_ctx);
}

/// `spectra vmregions` over recorded full `vmmap` answers: sharing, backing and protection
/// totals, RWX regions, ranking ties, `--top`, sanitized and non-UTF-8 details, no regions,
/// permission and tool failures, usage and flag errors, Linux.
#[test]
fn vmregions_matches_go_through_dispatch() {
    replay_cases("vmregions", 25, &inspect_ctx);
}

/// `spectra lsmp` over recorded `lsmp -p` answers: rights counts, `--sudo`, the leak note, an
/// empty table, permission and tool failures, usage and flag errors, Linux.
#[test]
fn lsmp_matches_go_through_dispatch() {
    replay_cases("lsmp", 25, &inspect_ctx);
}

/// `spectra malloc-history` over recorded `malloc_history` answers: the heaviest sites, one
/// address's backtraces, `--sudo`, the MallocStackLogging precondition, tool failures, address,
/// usage and flag errors, Linux.
#[test]
fn malloc_history_matches_go_through_dispatch() {
    replay_cases("malloc-history", 37, &inspect_ctx);
}

// ---- native sampling, flamegraphs, hang classification and spindump (w6.4) ---------------------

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

/// Runs one native case: `inspect`'s inputs (tree, calls, env, clock, zone), `sample(1)`'s report
/// file and the written files through a logging `FixtureFiles`, and the artifact manifest through
/// a `MemWriter`. Stdout, stderr, the exit code and every file operation, in order, match Go's.
fn run_native_case(case: &Case) -> Result<(), String> {
    use spectra_macos::nativeprofile::{FileOp, FixtureFiles};
    let (base, args) = inspect_ctx(case);
    let input: NativeInput = case.input();
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let files = FixtureFiles {
        reads: Box::new(case.tree_fs()),
        temp: input.temp,
        create_error: (!input.create_error.is_empty()).then_some(input.create_error),
        write_errors: input.write_errors.unwrap_or_default(),
        log: Arc::clone(&log),
    };
    let writer = Arc::new(spectra_host::artifact::MemWriter::default());
    let ctx = Ctx { native: Arc::new(files), artifacts: Arc::clone(&writer) as Arc<dyn spectra_host::artifact::ManifestWriter>, ..base };
    let (code, out, err) = run(&ctx, &args);
    std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
        .map_err(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))?;
    let mut got: Vec<FileOp> = log.lock().expect("log").clone();
    got.extend(writer.writes().into_iter().map(|w| FileOp { op: w.op, path: w.path, mode: w.mode, data: w.data, ..FileOp::default() }));
    let raw = OsFs.read(&case.dir.join("mutations.json")).map_err(|e| format!("{}: mutations.json: {e}", case.name))?;
    let want: Option<Vec<FileOp>> = serde_json::from_slice(&raw).map_err(|e| format!("{}: mutations.json: {e}", case.name))?;
    let want = want.unwrap_or_default();
    if want != got {
        return Err(format!("{}: file operations differ from the Go build\n  go:   {want:?}\n  rust: {got:?}", case.name));
    }
    Ok(())
}

fn replay_native(kind: &str, count: usize) {
    let cases = spectra_contract::cases(kind);
    assert_eq!(cases.len(), count, "{kind}: a case was added or removed");
    let failed: Vec<String> = cases.iter().filter_map(|c| run_native_case(c).err()).collect();
    assert!(failed.is_empty(), "{} of {} {kind} cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

/// `spectra sample --no-cache`, JSON and text, over recorded `sample(1)` answers and the report
/// it wrote: stack caps, flag values and their defaults, the artifact manifest (new, appended,
/// unreadable, no home), refusals, a missing tool, lost reports, usage and flag errors, Linux.
#[test]
fn sample_matches_go_through_dispatch() {
    replay_native("sample", 34);
}

/// `spectra flamegraph`: inputs and captures, default and explicit outputs, JSON with frame
/// details, thin frames, clipped (mid-character) and escaped labels, byte-identical SVGs in
/// `mutations.json`, failures, usage and flag errors, Linux.
#[test]
fn flamegraph_matches_go_through_dispatch() {
    replay_native("flamegraph", 27);
}

/// `spectra hang`, JSON and text: every verdict and its exit code, long frames, captures and
/// their failures, unreadable inputs, usage and flag errors, Linux.
#[test]
fn hang_matches_go_through_dispatch() {
    replay_native("hang", 28);
}

/// `spectra spindump`, JSON and text: saved reports, scripted captures (plain, `--sudo`,
/// `--out`), every root refusal, failed and missing tools, refused writes, usage and flag
/// errors, Linux. spindump needs root, so no capture ran live.
#[test]
fn spindump_matches_go_through_dispatch() {
    replay_native("spindump", 29);
}

// ---- daemon (w8.1) -------------------------------------------------------------------------------

/// One scripted lock-probe answer (Go's `ctDaemonProbe`).
#[derive(Deserialize)]
struct DaemonProbe {
    running: bool,
    pid: i64,
    #[serde(default)]
    error: String,
}

#[derive(Deserialize)]
struct DaemonInput {
    args: Vec<String>,
    goos: String,
    uid: i64,
    #[serde(default)]
    env: std::collections::BTreeMap<String, String>,
    version: String,
    exe: String,
    exe_error: String,
    #[serde(default)]
    mkdir_errors: Option<std::collections::BTreeMap<String, String>>,
    write_error: String,
    remove_error: String,
    remove_missing: bool,
    #[serde(default)]
    files: Option<std::collections::BTreeMap<String, String>>,
    #[serde(default)]
    read_errors: Option<std::collections::BTreeMap<String, String>>,
    pid_gone: bool,
    #[serde(default)]
    probes: Option<Vec<DaemonProbe>>,
    #[serde(default)]
    discover: Option<Vec<bool>>,
    #[serde(default)]
    replies: Option<std::collections::BTreeMap<String, Box<serde_json::value::RawValue>>>,
    #[serde(default)]
    signal_errors: Option<std::collections::BTreeMap<String, String>>,
    spawn_error: String,
}

/// Runs one daemon case: the recorded host through `ctx.daemon` (canned daemon replies over a
/// socket pair, scripted probe, signals and spawn), recorded `launchctl`/`systemctl` answers,
/// and every change logged.
fn run_daemon_case(case: &Case) -> Result<(), String> {
    use spectra_cli::daemon::{FixedDaemon, LoggingRunner, ProbeAnswer};
    let input: DaemonInput = case.input();
    let remove_error = if input.remove_missing {
        Some((String::new(), true))
    } else {
        (!input.remove_error.is_empty()).then(|| (input.remove_error.clone(), false))
    };
    let mut source = FixedDaemon::default();
    source.executable = Some(if input.exe_error.is_empty() { Ok(input.exe.clone()) } else { Err(input.exe_error.clone()) });
    source.mkdir_errors = input.mkdir_errors.unwrap_or_default();
    source.write_error = (!input.write_error.is_empty()).then(|| input.write_error.clone());
    source.remove_error = remove_error;
    source.files = input.files.unwrap_or_default().into_iter().map(|(k, v)| (k, v.into_bytes())).collect();
    source.read_errors = input.read_errors.unwrap_or_default();
    source.pid_gone = input.pid_gone;
    source.probes =
        input.probes.unwrap_or_default().into_iter().map(|p| ProbeAnswer { running: p.running, pid: p.pid, error: p.error }).collect();
    source.discover = input.discover.unwrap_or_default();
    source.replies = input.replies.unwrap_or_default();
    source.signal_errors = input.signal_errors.unwrap_or_default();
    source.spawn_error = (!input.spawn_error.is_empty()).then(|| input.spawn_error.clone());
    let log = source.log.clone();
    let ctx = Ctx {
        env: Arc::new(spectra_base::env::MapEnv(input.env)),
        runner: Arc::new(LoggingRunner { inner: case.runner(), log: log.clone() }),
        system: Arc::new(spectra_host::syslimits::FixedSystem { uid: input.uid }),
        daemon: Arc::new(source),
        ..ctx(case, kind_of(&input.goos), &input.version)
    };
    let (code, out, err) = run(&ctx, &input.args);
    std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
        .map_err(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))?;
    let (want, got) = (expected_mutations(case), log.entries());
    if want != got {
        return Err(format!("{}: mutations differ from the Go build\n  go:   {want:?}\n  rust: {got:?}", case.name));
    }
    Ok(())
}

/// `spectra daemon` on darwin and linux: usage and flag errors (run's too; run itself never
/// starts), paths errors, status text and JSON (running, starting, socketless, version and
/// protocol mismatches, RPC errors), stop by RPC and by signal (every liveness answer, timeouts,
/// unknown pids), start (running, spawned, failures), install and uninstall on launchd and
/// systemd with every tool and file failure, print-plist escaping, log tails and profile
/// replies: stdout, stderr, exit code and the same writes, tool calls, signals and spawns in the
/// same order as Go.
#[test]
fn daemon_matches_go_through_dispatch() {
    let cases = spectra_contract::cases("daemon");
    assert_eq!(cases.len(), 102, "daemon: a case was added or removed");
    let failed: Vec<String> = cases.iter().filter_map(|case| run_daemon_case(case).err()).collect();
    assert!(failed.is_empty(), "{} of {} daemon cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

#[derive(Deserialize)]
struct CacheFile {
    path: String,
    size: u64,
    mtime: String,
}

#[derive(Deserialize)]
struct CacheInput {
    args: Vec<String>,
    os: String,
    tz_offset: i32,
    env: std::collections::BTreeMap<String, String>,
    files: Vec<CacheFile>,
}

/// The case's cache files, written (sparse, with their mtimes) under a fresh scratch directory.
#[allow(clippy::disallowed_methods)] // reason: test fixture files in a temp dir
fn cache_scratch(case: &Case, files: &[CacheFile]) -> std::path::PathBuf {
    let scratch = std::env::temp_dir().join(format!("spectra-contract-cache-{}-{}", std::process::id(), case.name));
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
fn cache_files_left(dir: &std::path::Path) -> Vec<String> {
    let Ok(entries) = OsFs.read_dir(dir) else { return Vec::new() };
    entries
        .into_iter()
        .flat_map(|e| {
            let p = dir.join(&e.name);
            if e.file_type == spectra_base::fs::FileType::Dir { cache_files_left(&p) } else { vec![p.to_string_lossy().into_owned()] }
        })
        .collect()
}

/// `spectra cache stats` (JSON and text) and `spectra cache clear` over a seeded cache on macOS
/// and Linux (`XDG_CACHE_HOME` included), an empty cache, a host without `HOME`, and the usage
/// and flag errors, replayed from a scratch copy through `ctx.local`; a clear also leaves the
/// files Go's leaves.
#[test]
fn cache_matches_go_through_dispatch() {
    let cases = spectra_contract::cases("cache");
    assert_eq!(cases.len(), 27, "cache cases");
    for case in &cases {
        let input: CacheInput = case.input();
        let scratch = cache_scratch(case, &input.files);
        let offset = jiff::tz::Offset::from_seconds(input.tz_offset).expect("tz_offset");
        let ctx = Ctx {
            os: kind_of(&input.os),
            env: Arc::new(spectra_base::env::MapEnv(input.env.clone())),
            tz: jiff::tz::TimeZone::fixed(offset),
            local: Arc::new(spectra_store::RootedDisk(scratch.clone())),
            ..Ctx::system("test")
        };
        let (code, out, err) = run(&ctx, &input.args);
        assert_case(case, code, &out, &err);
        let left = cache_files_left(&scratch);
        let cleared = |kind: &str| left.iter().all(|p| !p.contains(&format!("/spectra/v1/{kind}/")));
        match case.name.as_str() {
            "clear-all-darwin" | "clear-all-linux" => assert!(left.is_empty(), "{}: left {left:?}", case.name),
            "clear-kind-darwin" => {
                assert!(cleared("detect"), "{}: left {left:?}", case.name);
                assert_eq!(left.len(), input.files.len() - 3, "{}: only detect is cleared", case.name);
            }
            _ => assert_eq!(left.len(), input.files.len(), "{}: files untouched", case.name),
        }
        let _ = std::fs::remove_dir_all(&scratch);
    }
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

#[derive(Deserialize)]
struct SnapshotQueryInput {
    args: Vec<String>,
    env: std::collections::BTreeMap<String, String>,
    now: String,
    tz_offset: i32,
    seed: Option<SnapshotSeed>,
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

/// `spectra snapshot list|show|prune|baseline` and the `diff` operand and usage errors over a
/// seeded database (`seed` in case.json, written through the Rust store into a scratch directory
/// that `ctx.local` maps `$HOME/.spectra/spectra.db` into), an empty one, and a host without
/// `HOME`, with every subcommand's flag errors: stdout, stderr and exit code, byte for byte.
#[test]
fn snapshot_matches_go() {
    let cases: Vec<Case> = spectra_contract::cases("snapshot").into_iter().filter(|c| !c.name.starts_with("create-")).collect();
    assert_eq!(cases.len(), 78, "snapshot cases");
    for case in &cases {
        let input: SnapshotQueryInput = case.input();
        let scratch = std::env::temp_dir().join(format!("spectra-contract-snapshot-{}-{}", std::process::id(), case.name));
        let _ = std::fs::remove_dir_all(&scratch);
        std::fs::create_dir_all(&scratch).expect("scratch");
        if let (Some(seed), Some(home)) = (&input.seed, input.env.get("HOME")) {
            let db = scratch.join(home.trim_start_matches('/')).join(".spectra/spectra.db");
            std::fs::create_dir_all(db.parent().expect("parent")).expect("mkdir");
            snapshot_write_seed(&db, seed);
        }
        let offset = jiff::tz::Offset::from_seconds(input.tz_offset).expect("tz_offset");
        let ctx = Ctx {
            env: Arc::new(spectra_base::env::MapEnv(input.env.clone())),
            clock: Arc::new(FakeClock::new(input.now.parse().expect("now"))),
            tz: jiff::tz::TimeZone::fixed(offset),
            local: Arc::new(spectra_store::RootedDisk(scratch.clone())),
            ..Ctx::system("test")
        };
        let (code, out, err) = run(&ctx, &input.args);
        assert_case(case, code, &out, &err);
        let _ = std::fs::remove_dir_all(&scratch);
    }
}

// ---- fleet and reconcile (w7.4) ----------------------------------------------------------------

#[derive(Deserialize)]
struct FleetInput {
    args: Vec<String>,
    env: std::collections::BTreeMap<String, String>,
    /// This machine's name; "" when Go's `os.Hostname` failed.
    hostname: String,
    seed: Option<SnapshotSeed>,
}

/// `spectra fleet symptom|drift|issues` and `spectra reconcile`, JSON and text, over a seeded
/// fleet (written through the Rust store into a scratch directory `ctx.local` maps
/// `$HOME/.spectra/spectra.db` into): shared hostnames, an older snapshot behind the latest, hosts
/// without usable JSON, a fleet with no findings, an empty store, no `HOME`, this machine's name
/// (through `ctx.snapshot_host`), and the usage and flag errors: stdout, stderr and exit code.
#[test]
fn fleet_and_reconcile_match_go() {
    for (kind, want) in [("fleet", 35), ("reconcile", 20)] {
        let cases = spectra_contract::cases(kind);
        assert_eq!(cases.len(), want, "{kind} cases");
        for case in &cases {
            let input: FleetInput = case.input();
            let scratch = std::env::temp_dir().join(format!("spectra-contract-{kind}-{}-{}", std::process::id(), case.name));
            let _ = std::fs::remove_dir_all(&scratch);
            std::fs::create_dir_all(&scratch).expect("scratch");
            if let (Some(seed), Some(home)) = (&input.seed, input.env.get("HOME")) {
                let db = scratch.join(home.trim_start_matches('/')).join(".spectra/spectra.db");
                std::fs::create_dir_all(db.parent().expect("parent")).expect("mkdir");
                snapshot_write_seed(&db, seed);
            }
            let hostname = if input.hostname.is_empty() { Err("hostname unavailable".to_string()) } else { Ok(input.hostname.clone()) };
            let ctx = Ctx {
                env: Arc::new(spectra_base::env::MapEnv(input.env.clone())),
                // The rules that read the disk see nothing.
                fs: Arc::new(spectra_base::fs::RootedFs::new(scratch.join("no-root"))),
                local: Arc::new(spectra_store::RootedDisk(scratch.clone())),
                snapshot_host: Arc::new(spectra_store::snapshot::host::FixedHost {
                    hostname,
                    boot_time: Err("unused".into()),
                    load_averages: Err("unused".into()),
                }),
                ..Ctx::system("test")
            };
            let (code, out, err) = run(&ctx, &input.args);
            assert_case(case, code, &out, &err);
            let _ = std::fs::remove_dir_all(&scratch);
        }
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

// ---- snapshot create (w7.1) --------------------------------------------------------------------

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
            let input: SnapshotCreateInput = case.input();
            let scratch = snapshot_create_scratch(case);
            let ctx = snapshot_create_ctx(case, &input, &scratch);
            let opts =
                spectra_cli::snapshot::collect::Options { skip_apps: input.args.iter().any(|a| a == "--no-apps"), ..Default::default() };
            let snap = spectra_cli::snapshot::collect::build(&ctx, &opts);
            let mut out = Vec::new();
            spectra_base::gojson::Encoder { indent: true, escape_html: true }.encode(&mut out, &snap).expect("encode");
            let _ = std::fs::remove_dir_all(&scratch);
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

// ---- install-helper (w8.3) -----------------------------------------------------------------------

/// The scripted helper client (Go's `ctInstallHelperStatus`).
#[derive(Deserialize)]
struct InstallHelperStatus {
    available: bool,
    #[serde(default)]
    health: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default)]
    health_error: String,
}

#[derive(Deserialize)]
struct InstallHelperInput {
    args: Option<Vec<String>>,
    goos: String,
    exe: String,
    exe_error: String,
    #[serde(default)]
    env: Option<std::collections::BTreeMap<String, String>>,
    #[serde(default)]
    stat_errors: Option<std::collections::BTreeMap<String, String>>,
    #[serde(default)]
    root_errors: Option<std::collections::BTreeMap<String, String>>,
    #[serde(default)]
    check_out: Option<std::collections::BTreeMap<String, String>>,
    #[serde(default)]
    check_errors: Option<std::collections::BTreeMap<String, String>>,
    temp_error: String,
    status: InstallHelperStatus,
}

/// Runs one install-helper case: the recorded host through `ctx.helper_install` (every check,
/// sudo command, temp write and cleanup logged), the case's environment and OS.
fn run_install_helper_case(case: &Case) -> Result<(), String> {
    use spectra_cli::install_helper::FixedInstallHelper;
    let input: InstallHelperInput = case.input();
    let src = FixedInstallHelper {
        executable: if input.exe_error.is_empty() { Ok(input.exe.clone()) } else { Err(input.exe_error.clone()) },
        stat_errors: input.stat_errors.unwrap_or_default(),
        root_errors: input.root_errors.unwrap_or_default(),
        check_out: input.check_out.unwrap_or_default(),
        check_errors: input.check_errors.unwrap_or_default(),
        temp_error: (!input.temp_error.is_empty()).then(|| input.temp_error.clone()),
        available: input.status.available,
        health: if input.status.health_error.is_empty() { Ok(input.status.health.clone()) } else { Err(input.status.health_error.clone()) },
        ..FixedInstallHelper::default()
    };
    let log = src.log.clone();
    let ctx = Ctx {
        env: Arc::new(spectra_base::env::MapEnv(input.env.unwrap_or_default())),
        helper_install: Arc::new(src),
        ..ctx(case, kind_of(&input.goos), "dev")
    };
    let args: Vec<String> = std::iter::once("install-helper".to_string()).chain(input.args.unwrap_or_default()).collect();
    let (code, out, err) = run(&ctx, &args);
    std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
        .map_err(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))?;
    let (want, got) = (expected_mutations(case), log.entries());
    if want != got {
        return Err(format!("{}: mutations differ from the Go build\n  go:   {want:?}\n  rust: {got:?}", case.name));
    }
    Ok(())
}

/// `spectra install-helper` on darwin and linux: install (the LaunchDaemon plist, newsyslog and
/// denylist text, or the systemd unit), every group, user and signing branch, step failures,
/// uninstall, `--status` against a scripted helper, and flag errors: stdout, stderr, the exit
/// code, and the same checks, sudo commands, temp writes and cleanups in the same order as Go.
#[test]
fn install_helper_matches_go_through_dispatch() {
    let cases = spectra_contract::cases("install-helper");
    assert_eq!(cases.len(), 40, "install-helper: a case was added or removed");
    let failed: Vec<String> = cases.iter().filter_map(|case| run_install_helper_case(case).err()).collect();
    assert!(failed.is_empty(), "{} of {} install-helper cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

// ---- rules and issues (w7.2) -------------------------------------------------------------------

#[derive(Deserialize)]
struct RulesInput {
    args: Vec<String>,
    env: std::collections::BTreeMap<String, String>,
    now: String,
    seed: Option<SnapshotSeed>,
    /// The snapshot a live capture returns.
    live: String,
}

#[derive(Deserialize)]
struct RulesSeedIssue {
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
struct RulesSeedFix {
    issue: usize,
    applied_by: String,
    command: String,
    output: String,
    exit_code: i64,
    at: String,
}

#[derive(Deserialize)]
struct RulesIssuesSeed {
    issues: Option<Vec<RulesSeedIssue>>,
    fixes: Option<Vec<RulesSeedFix>>,
    /// The JVM and NMT history the trend rules read.
    jvm_samples: Option<Vec<spectra_store::snapshot::JvmSample>>,
}

#[derive(Deserialize)]
struct RulesSeedOnly {
    seed: Option<RulesIssuesSeed>,
}

/// Writes the seeded issues and fixes as the Go recorder did: each at its own time, with ids
/// from `Sequence::new("seed")`.
fn rules_write_issues(path: &std::path::Path, seed: &RulesIssuesSeed) {
    use spectra_store::store::{AppliedFixInput, Db, FindingInput, Options};
    let at = |s: &str| -> jiff::Timestamp { s.parse().expect("seed time") };
    let clock = Arc::new(FakeClock::new(at("2026-11-29T12:00:00Z")));
    let opts = Options { clock: Some(clock.clone()), ids: Some(Arc::new(spectra_base::idgen::Sequence::new("seed"))) };
    let db = Db::open_with_options(path, opts).expect("open seed db");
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
    db.save_jvm_samples(seed.jvm_samples.as_deref().unwrap_or_default()).expect("seed jvm samples");
}

/// `spectra rules` (live and stored snapshots, YAML rules, globs, overrides) with `list`,
/// `explain` and `validate`, and `spectra issues` (every subcommand) with
/// `jvm heap-hprof --file-issues`, and `spectra crash state` over `.ips` reports: over a seeded
/// database (written through the Rust store into a
/// scratch directory `ctx.local` maps `$HOME/.spectra/spectra.db` into), rule files under
/// `root/` (the working directory), a fixed live snapshot, and the issues database stamped by the
/// case's clock and `Sequence::new("issue")`: stdout, stderr and exit code, byte for byte. The
/// `issues/go-db-*` cases start from `seed.db`, the database file the Go build wrote, so they
/// cover Rust reading and updating Go's issues store.
#[test]
fn rules_and_issues_match_go() {
    for (kind, want) in [("rules", 44), ("issues", 47), ("crash-state", 27)] {
        let cases = spectra_contract::cases(kind);
        assert_eq!(cases.len(), want, "{kind} cases");
        for case in &cases {
            let input: RulesInput = case.input();
            let issues: RulesSeedOnly = case.input();
            let scratch = std::env::temp_dir().join(format!("spectra-contract-{kind}-{}-{}", std::process::id(), case.name));
            let _ = std::fs::remove_dir_all(&scratch);
            std::fs::create_dir_all(&scratch).expect("scratch");
            if let (Some(seed), Some(home)) = (&input.seed, input.env.get("HOME")) {
                let db = scratch.join(home.trim_start_matches('/')).join(".spectra/spectra.db");
                std::fs::create_dir_all(db.parent().expect("parent")).expect("mkdir");
                snapshot_write_seed(&db, seed);
                if let Some(seed) = &issues.seed {
                    rules_write_issues(&db, seed);
                }
            }
            // `seed.db` is the database file the Go build wrote: the case starts from it as is.
            if let (Ok(go_db), Some(home)) = (OsFs.read(&case.dir.join("seed.db")), input.env.get("HOME")) {
                let db = scratch.join(home.trim_start_matches('/')).join(".spectra/spectra.db");
                std::fs::create_dir_all(db.parent().expect("parent")).expect("mkdir");
                spectra_base::fsutil::write_file_atomic(&db, &go_db, 0o600).expect("copy seed.db");
            }
            let live = spectra_store::snapshotquery::decode_snapshot(input.live.as_bytes()).expect("live snapshot");
            let ctx = Ctx {
                env: Arc::new(spectra_base::env::MapEnv(input.env.clone())),
                clock: Arc::new(FakeClock::new(input.now.parse().expect("now"))),
                fs: Arc::new(case.fs()),
                local: Arc::new(spectra_store::RootedDisk(scratch.clone())),
                live_snapshot: Arc::new(spectra_cli::snapshot::FixedLive(live)),
                ids: Arc::new(spectra_base::idgen::Sequence::new("issue")),
                // The recorder's `contractProcTZ`: the zone `--verbose` stamps its lines in.
                tz: jiff::tz::TimeZone::fixed(jiff::tz::Offset::from_seconds(-21_600).expect("offset")),
                ..Ctx::system("test")
            };
            let (code, out, err) = run(&ctx, &input.args);
            assert_case(case, code, &out, &err);
            if let (Ok(want), Some(home)) = (OsFs.read(&case.dir.join("state.json")), input.env.get("HOME")) {
                let db = scratch.join(home.trim_start_matches('/')).join(".spectra/spectra.db");
                let want: serde_json::Value = serde_json::from_slice(&want).expect("state.json");
                assert_eq!(rules_db_state(&db), want, "{}: database after the command", case.dir.display());
            }
            let _ = std::fs::remove_dir_all(&scratch);
        }
    }
}

#[derive(Deserialize)]
struct PlaybookInput {
    args: Vec<String>,
    /// The catalog's list depends on the OS; recorded cases are macOS unless they say otherwise.
    #[serde(default = "darwin_os")]
    os: String,
    snapshot: String,
    logs: String,
    logs_error: String,
    stdin: String,
}

/// `spectra playbook`: the catalog listed, shown, as JSON and as a command plan, and the
/// fseventsd-leak analysis over a recorded snapshot and backupd log answer (or its error), with
/// the `--auto-fix` confirmation read from the recorded stdin: stdout, stderr and exit code.
#[test]
fn playbook_matches_go() {
    let cases = spectra_contract::cases("playbook");
    assert_eq!(cases.len(), 37, "playbook cases");
    for case in &cases {
        let input: PlaybookInput = case.input();
        let snapshot = spectra_store::snapshotquery::decode_snapshot(input.snapshot.as_bytes()).expect("snapshot");
        let logs =
            if input.logs_error.is_empty() { Ok(serde_json::from_str(&input.logs).expect("logs")) } else { Err(input.logs_error.clone()) };
        let ctx = Ctx {
            playbook: Arc::new(spectra_cli::playbook::FixedSource { snapshot, logs }),
            stdin: Arc::new(spectra_cli::api::FixedStdin(input.stdin.clone().into_bytes())),
            os: kind_of(&input.os),
            ..Ctx::system("test")
        };
        let (code, out, err) = run(&ctx, &input.args);
        assert_case(case, code, &out, &err);
    }
}

fn darwin_os() -> String {
    "darwin".to_string()
}

#[derive(Deserialize)]
struct WhatswrongLoad {
    memory_pressure: String,
    pressure_level: i64,
    swap_used_mb: f64,
    swap_total_mb: f64,
}

#[derive(Deserialize)]
struct WhatswrongHost {
    load: WhatswrongLoad,
    power: spectra_host::sysinfo::power::PowerState,
    procs: Option<Vec<spectra_host::process::Info>>,
    cpus: i64,
    self_pid: i64,
    xpc: Option<spectra_cli::whatswrong::FixedXpc>,
    watch: Option<spectra_cli::whatswrong::FixedWatch>,
}

#[derive(Deserialize)]
struct WhatswrongInput {
    args: Vec<String>,
    os: String,
    now: String,
    host: WhatswrongHost,
}

/// `spectra whatswrong`, JSON and text, over recorded load, power and process signals on Darwin
/// and Linux, its flag errors, the enrichment from a scripted daemon, and the XPC attribution
/// of a busy service from scripted `sample` and `lsmp` output.
#[test]
fn whatswrong_matches_go() {
    let cases = spectra_contract::cases("whatswrong");
    assert_eq!(cases.len(), 23, "whatswrong cases");
    for case in &cases {
        let input: WhatswrongInput = case.input();
        let h = input.host;
        let source = spectra_cli::whatswrong::FixedSource {
            load: spectra_host::sysload::Load {
                memory_pressure: h.load.memory_pressure,
                pressure_level: h.load.pressure_level,
                swap_used_mb: h.load.swap_used_mb,
                swap_total_mb: h.load.swap_total_mb,
            },
            power: h.power,
            procs: h.procs.unwrap_or_default(),
            cpus: h.cpus,
            self_pid: h.self_pid,
            xpc: h.xpc,
            watch: h.watch,
        };
        let os = if input.os == "darwin" { Kind::Darwin } else { Kind::Linux };
        let ctx = Ctx {
            os,
            clock: Arc::new(FakeClock::new(input.now.parse().expect("now"))),
            whatswrong: Arc::new(source),
            ..Ctx::system("test")
        };
        let (code, out, err) = run(&ctx, &input.args);
        assert_case(case, code, &out, &err);
    }
}
