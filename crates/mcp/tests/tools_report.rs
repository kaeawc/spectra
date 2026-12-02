//! Replays the report tools' cases (`tool-report-*`, `internal/mcp/contract_report_test.go`):
//! `load`, `orphans`, `lineage`, `devices`, `owner`, `spawns` and `idle` through the registry,
//! each on the seams the Go recording ran against: its `calls.json` and `root/` tree (with
//! `before/` for a CPU window), one fake clock that sleeps and polls move, and the host facts
//! `case.json` records. Every reply must be Go's bytes.

mod common;

use std::collections::{BTreeMap, HashSet};
use std::io::{BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::NOW;
use serde::Deserialize;
use serde_json::value::RawValue;
use spectra_base::clock::{Clock, FakeClock, FakeSleeper, Sleeper, SystemSleeper};
use spectra_base::env::MapEnv;
use spectra_base::fs::{DirEntry, FileInfo, FileType, Fs, RootedFs};
use spectra_base::hostos::Kind;
use spectra_base::proc::{Cmd, Output, RunError, Runner};
use spectra_cli::api::Ctx;
use spectra_contract::{Case, SequencedRunner};
use spectra_host::hostload::FixedLoad;
use spectra_host::orphans::OriginSource;
use spectra_host::orphans::origin::{FixedOrigins, ORIGIN_NO_DAEMON};
use spectra_host::process::{Details, FixedProcesses, PS_COLUMNS};
use spectra_host::syslimits::FixedIdentity;
use spectra_mcp::ctx::{Progress, ProgressUpdate};
use spectra_mcp::protocol::Protocol;
use spectra_mcp::tools::{self, Deps};
use spectra_mcp::{CallCtx, Cancel, Registry};

/// What the Go recorder put under `host` in `case.json` (`ctReportInput`).
#[derive(Deserialize, Default)]
#[serde(default)]
struct Host {
    os: String,
    cpus: usize,
    cwd: String,
    /// Paths `root/` cannot hold (`.git` entries).
    exists: Vec<String>,
    page_size: u64,
    memory_bytes: u64,
    details: BTreeMap<i64, Details>,
    euid: i64,
    self_pid: i64,
    env: BTreeMap<String, String>,
    /// Linux CPU windows read `before/` until the first sleep, then `root/`.
    window: bool,
    /// How far each poll of a trace moves the clock.
    step_ms: u64,
    origins: Option<Origins>,
}

#[derive(Deserialize)]
struct Origins {
    response: spectra_host::spawnorigin::Response,
    unavailable: String,
}

#[derive(Deserialize)]
struct Recorded {
    #[serde(default)]
    host: Host,
}

/// An [`Fs`] that also finds `extra` paths, as directories, wherever they are asked for.
struct OverlayFs {
    inner: Arc<dyn Fs>,
    extra: HashSet<PathBuf>,
}

impl OverlayFs {
    fn found(&self, path: &Path) -> Option<FileInfo> {
        self.extra.contains(path).then_some(FileInfo {
            file_type: FileType::Dir,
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
    fn read(&self, path: &Path) -> std::io::Result<Vec<u8>> {
        self.inner.read(path)
    }
    fn read_dir(&self, path: &Path) -> std::io::Result<Vec<DirEntry>> {
        self.inner.read_dir(path)
    }
    fn metadata(&self, path: &Path) -> std::io::Result<FileInfo> {
        self.found(path).map_or_else(|| self.inner.metadata(path), Ok)
    }
    fn symlink_metadata(&self, path: &Path) -> std::io::Result<FileInfo> {
        self.found(path).map_or_else(|| self.inner.symlink_metadata(path), Ok)
    }
    fn read_link(&self, path: &Path) -> std::io::Result<PathBuf> {
        self.inner.read_link(path)
    }
}

/// Serves the case's `before/` tree (the first sample) until [`WindowSleeper`] runs, then its
/// `root/` tree (the second sample, which the analysis also reads).
struct WindowFs {
    before: RootedFs,
    after: RootedFs,
    slept: Arc<AtomicBool>,
}

impl WindowFs {
    fn current(&self) -> &RootedFs {
        if self.slept.load(Ordering::SeqCst) { &self.after } else { &self.before }
    }
}

impl Fs for WindowFs {
    fn read(&self, path: &Path) -> std::io::Result<Vec<u8>> {
        self.current().read(path)
    }
    fn read_dir(&self, path: &Path) -> std::io::Result<Vec<DirEntry>> {
        self.current().read_dir(path)
    }
    fn metadata(&self, path: &Path) -> std::io::Result<FileInfo> {
        self.current().metadata(path)
    }
    fn symlink_metadata(&self, path: &Path) -> std::io::Result<FileInfo> {
        self.current().symlink_metadata(path)
    }
    fn read_link(&self, path: &Path) -> std::io::Result<PathBuf> {
        self.current().read_link(path)
    }
}

/// The wait between samples: switches [`WindowFs`] to the second tree and moves the clock by the
/// slept duration, as the Go recording's `Sleep` does.
struct WindowSleeper {
    slept: Arc<AtomicBool>,
    clock: Arc<FakeClock>,
}

impl Sleeper for WindowSleeper {
    fn sleep(&self, d: Duration) {
        self.slept.store(true, Ordering::SeqCst);
        self.clock.advance(d);
    }
}

/// A sleep that moves the fake clock.
struct AdvanceSleeper(Arc<FakeClock>);

impl Sleeper for AdvanceSleeper {
    fn sleep(&self, d: Duration) {
        self.0.advance(d);
    }
}

/// Runs `ps` for the process table and counts it as one poll: the clock moves by the recorded
/// step per collection, as the Go recording's `Collect` moves its clock.
struct PollRunner {
    inner: SequencedRunner,
    clock: Arc<FakeClock>,
    step: Duration,
    polls: Arc<AtomicUsize>,
}

impl Runner for PollRunner {
    fn run(&self, cmd: &Cmd) -> Result<Output, RunError> {
        if cmd.name == "ps" && cmd.args.get(1).map(String::as_str) == Some(PS_COLUMNS) {
            self.polls.fetch_add(1, Ordering::SeqCst);
            self.clock.advance(self.step);
        }
        self.inner.run(cmd)
    }
}

/// The registry of every served tool over `ctx`, as the recording's server had it: the Go recorder
/// leaves the completion caches cold at start (`skipWarm`), so a session does not list the
/// processes before the case's first call.
fn registry(ctx: Ctx) -> Registry {
    let deps = Deps::new(ctx);
    let mut reg = Registry::new();
    tools::register_all(&mut reg, &deps);
    reg.set_protocol(Arc::new(Protocol::new(&deps).with_warm(false)));
    reg
}

/// The seams a report case replays.
fn report_ctx(case: &Case) -> Ctx {
    let host = case.input::<Recorded>().host;
    let os = if host.os == "darwin" { Kind::Darwin } else { Kind::Linux };
    let base = common::fixture_ctx(case, os);
    let clock = Arc::new(FakeClock::new(NOW.parse().expect("now")));
    let name = case.name.as_str();
    let (sleeper, inner): (Arc<dyn Sleeper>, Arc<dyn Fs>) = if host.window {
        let slept = Arc::new(AtomicBool::new(false));
        let fs = WindowFs {
            before: RootedFs::new(case.dir.join("before")),
            after: RootedFs::new(case.dir.join("root")),
            slept: Arc::clone(&slept),
        };
        (Arc::new(WindowSleeper { slept, clock: Arc::clone(&clock) }), Arc::new(fs))
    } else if name.contains("-idle-") {
        (Arc::new(AdvanceSleeper(Arc::clone(&clock))), Arc::new(case.fs()))
    } else {
        (Arc::new(FakeSleeper::new()), Arc::new(case.fs()))
    };
    let runner: Arc<dyn Runner> = if name.contains("-spawns-") {
        let step = Duration::from_millis(host.step_ms);
        Arc::new(PollRunner { inner: case.sequenced_runner(), clock: Arc::clone(&clock), step, polls: Arc::default() })
    } else if name.contains("-idle-") {
        Arc::new(case.sequenced_runner())
    } else {
        Arc::new(case.runner())
    };
    let origins = match host.origins {
        Some(mut o) => {
            o.response.resolve();
            OriginSource { response: o.response, unavailable: o.unavailable }
        }
        None => OriginSource { unavailable: ORIGIN_NO_DAEMON.to_string(), ..Default::default() },
    };
    Ctx {
        clock: Arc::clone(&clock) as Arc<dyn Clock>,
        sleeper,
        runner,
        fs: Arc::new(OverlayFs { inner, extra: host.exists.iter().map(PathBuf::from).collect() }),
        env: Arc::new(MapEnv(host.env)),
        processes: Arc::new(FixedProcesses {
            details: host.details,
            memory_bytes: host.memory_bytes,
            page_size: host.page_size,
            ..Default::default()
        }),
        load: Arc::new(FixedLoad { cpus: host.cpus, cwd: host.cwd, ..Default::default() }),
        system: Arc::new(FixedIdentity { uid: host.euid, euid: host.euid, pid: host.self_pid }),
        origins: Arc::new(FixedOrigins(origins)),
        ..base
    }
}

#[test]
fn report_tools_match_go() {
    let cases = common::tool_cases("report");
    assert!(cases.len() >= 20, "expected the recorded report cases, found {}", cases.len());
    let failed: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            let registry = registry(report_ctx(case));
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| common::assert_case(case, registry)))
                .err()
                .map(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))
        })
        .collect();
    assert!(failed.is_empty(), "{} of {} report cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

// --- progress ----------------------------------------------------------------------------

/// A clock that moves a second on every reading, so no progress update is rate limited.
struct StepClock(Mutex<jiff::Timestamp>);

impl Clock for StepClock {
    fn now(&self) -> jiff::Timestamp {
        let mut t = self.0.lock().expect("clock");
        *t = t.checked_add(jiff::SignedDuration::from_secs(1)).expect("clock");
        *t
    }
}

/// A call that reports progress, and what it reported.
fn reporting_call() -> (CallCtx, Arc<Mutex<Vec<ProgressUpdate>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    let progress = Progress::new(
        Box::new(move |u| sink.lock().expect("sink").push(u)),
        Arc::new(StepClock(Mutex::new(jiff::Timestamp::UNIX_EPOCH))),
        Duration::from_millis(5),
    );
    (CallCtx { cancel: Cancel::new(), progress: Some(Arc::new(progress)) }, seen)
}

fn call(name: &str, case: &str, args: &str, ctx: &CallCtx) -> spectra_mcp::ToolResult {
    let case = common::tool_cases("report").into_iter().find(|c| c.name == case).expect("case");
    let registry = registry(report_ctx(&case));
    let raw = RawValue::from_string(args.to_string()).expect("json");
    registry.handler(name)(ctx, Some(&raw))
}

fn messages(seen: &Mutex<Vec<ProgressUpdate>>) -> Vec<String> {
    seen.lock().expect("seen").iter().map(|u| format!("{}/{}: {}", u.progress, u.total, u.message)).collect()
}

/// Go's `loadProgress`: the call announces its phases as they start.
#[test]
fn load_reports_its_phases_on_linux() {
    let (ctx, seen) = reporting_call();
    let res = call("load", "tool-report-load-linux-backoff", r#"{"top":2,"backoff_free_gb":17}"#, &ctx);
    assert!(!res.is_error, "{}", res.text());
    assert_eq!(
        messages(&seen),
        ["1/0: reading load and memory", "2/0: collecting processes", "3/0: sampling CPU for 500ms", "4/0: collecting processes"]
    );
}

#[test]
fn load_reports_its_phases_on_macos() {
    let (ctx, seen) = reporting_call();
    let res = call("load", "tool-report-load-darwin", "{}", &ctx);
    assert!(!res.is_error, "{}", res.text());
    // macOS reads its CPU from one listing: no window to sleep through.
    assert_eq!(messages(&seen), ["1/0: reading load and memory", "2/0: collecting processes"]);
}

/// Go's `toolSpawns` progress: elapsed out of the trace length, and how many events so far.
#[test]
fn spawns_reports_how_far_the_trace_is() {
    let (ctx, seen) = reporting_call();
    let res = call("spawns", "tool-report-spawns-darwin", r#"{"duration_seconds":4,"interval_millis":1000}"#, &ctx);
    assert!(!res.is_error, "{}", res.text());
    assert_eq!(
        messages(&seen),
        [
            "1/4: traced 1s of 4s; 0 event(s)",
            "2/4: traced 2s of 4s; 2 event(s)",
            "3/4: traced 3s of 4s; 4 event(s)",
            "4/4: traced 4s of 4s; 6 event(s)"
        ]
    );
}

/// A sleep that takes real time (so the progress ticker fires) and moves the fake clock.
struct SlowAdvance(Arc<FakeClock>);

impl Sleeper for SlowAdvance {
    fn sleep(&self, d: Duration) {
        SystemSleeper.sleep(d);
        self.0.advance(d);
    }
}

/// Go's `progressReporter.elapsed`: while `idle` blocks for its window it reports how much of it
/// has passed, rounded to a tenth of a second.
#[test]
fn idle_reports_the_window_as_it_passes() {
    let case = common::tool_cases("report").into_iter().find(|c| c.name == "tool-report-idle-darwin").expect("case");
    let clock = Arc::new(FakeClock::new(NOW.parse().expect("now")));
    let ctx = Ctx { clock: Arc::clone(&clock) as Arc<dyn Clock>, sleeper: Arc::new(SlowAdvance(clock)), ..report_ctx(&case) };
    let (call, seen) = reporting_call();
    let raw = RawValue::from_string(r#"{"roots":["/Users/user/wts/lane1"],"window":"300ms"}"#.to_string()).expect("json");
    let res = registry(ctx).handler("idle")(&call, Some(&raw));
    assert!(!res.is_error, "{}", res.text());
    let got = messages(&seen);
    // The progress clock moves a second a reading, so the first tick is already at the window's end.
    assert_eq!(got.first().map(String::as_str), Some("0.3/0.3: sampling CPU: 300ms of 300ms"), "{got:?}");
}

// --- jobs --------------------------------------------------------------------------------

/// A live server session over pipes: calls go out one at a time and their replies come back.
struct Wire {
    w: std::io::PipeWriter,
    rx: mpsc::Receiver<Vec<u8>>,
    done: std::thread::JoinHandle<Result<(), String>>,
    next: u64,
}

struct Lines(mpsc::Sender<Vec<u8>>, Vec<u8>);

impl Write for Lines {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.1.extend_from_slice(b);
        while let Some(i) = self.1.iter().position(|&c| c == b'\n') {
            let _ = self.0.send(self.1.drain(..=i).collect());
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Wire {
    fn start(registry: spectra_mcp::Registry) -> Wire {
        let server = spectra_mcp::Server::new(registry, common::config());
        let (r, w) = std::io::pipe().expect("pipe");
        let (tx, rx) = mpsc::channel();
        let done = std::thread::spawn(move || server.run(BufReader::new(r), Lines(tx, Vec::new())));
        let mut wire = Wire { w, rx, done, next: 1 };
        let init = r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"contract","version":"0"}}}"#;
        wire.send(init);
        wire.reply(0);
        wire.send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        wire
    }

    fn send(&mut self, line: &str) {
        self.w.write_all(format!("{line}\n").as_bytes()).expect("write");
    }

    fn reply(&mut self, id: u64) -> serde_json::Value {
        loop {
            let line = self.rx.recv_timeout(Duration::from_secs(10)).expect("a reply");
            let v: serde_json::Value = serde_json::from_slice(&line).expect("json");
            if v["id"] == id {
                return v;
            }
        }
    }

    /// The reply to one `tools/call`.
    fn call(&mut self, tool: &str, args: &str) -> serde_json::Value {
        let id = self.next;
        self.next += 1;
        self.send(&format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"{tool}","arguments":{args}}}}}"#));
        self.reply(id)
    }

    /// The text of the reply to one `tools/call`.
    fn text(&mut self, tool: &str, args: &str) -> String {
        self.call(tool, args)["result"]["content"][0]["text"].as_str().expect("text").to_string()
    }

    fn close(self) {
        drop(self.w);
        self.done.join().expect("server thread").expect("clean end");
    }
}

fn job_id(wire: &mut Wire, tool: &str, args: &str) -> String {
    let rec: serde_json::Value =
        serde_json::from_str(&wire.text("job_start", &format!(r#"{{"tool":"{tool}","arguments":{args}}}"#))).expect("record");
    rec["jobId"].as_str().expect("job id").to_string()
}

fn wait_until(what: &str, mut ok: impl FnMut() -> bool) {
    for _ in 0..1000 {
        if ok() {
            return;
        }
        SystemSleeper.sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for {what}");
}

/// `job_start` of a fast tool: the job's result is the text Go answered a direct call with.
#[test]
fn a_job_answers_what_go_answered_a_direct_call() {
    let case = common::tool_cases("report").into_iter().find(|c| c.name == "tool-report-orphans-darwin").expect("case");
    let go = String::from_utf8(case.expected_stdout()).expect("utf8");
    let first: serde_json::Value = serde_json::from_str(go.lines().nth(1).expect("first reply")).expect("json");
    let want = first["result"]["content"][0]["text"].as_str().expect("text").to_string();
    let mut wire = Wire::start(registry(report_ctx(&case)));
    let args = r#"{"roots":["/Users/user/wts"]}"#;
    let id = job_id(&mut wire, "orphans", args);
    wait_until("the job to finish", || wire.text("job_status", &format!(r#"{{"job_id":"{id}"}}"#)).contains(r#""status": "completed""#));
    assert_eq!(wire.text("job_result", &format!(r#"{{"job_id":"{id}"}}"#)), want);
    assert_eq!(wire.text("orphans", args), want);
    wire.close();
}

/// A sleeper that really waits and counts its sleeps.
struct CountingSleeper(Arc<AtomicUsize>);

impl Sleeper for CountingSleeper {
    fn sleep(&self, d: Duration) {
        self.0.fetch_add(1, Ordering::SeqCst);
        SystemSleeper.sleep(d);
    }
}

/// `job_cancel` ends a running trace: the handler stops polling instead of running out its
/// duration (the clock never moves, so only the cancel can end it).
#[test]
fn cancelling_a_spawns_job_stops_its_trace() {
    let case = common::tool_cases("report").into_iter().find(|c| c.name == "tool-report-spawns-darwin").expect("case");
    let sleeps = Arc::new(AtomicUsize::new(0));
    let ctx = Ctx {
        clock: Arc::new(FakeClock::new(NOW.parse().expect("now"))),
        sleeper: Arc::new(CountingSleeper(Arc::clone(&sleeps))),
        runner: Arc::new(case.sequenced_runner()),
        ..report_ctx(&case)
    };
    let mut wire = Wire::start(registry(ctx));
    let id = job_id(&mut wire, "spawns", r#"{"duration_seconds":30,"interval_millis":50}"#);
    let arg = format!(r#"{{"job_id":"{id}"}}"#);
    wait_until("the trace to poll", || sleeps.load(Ordering::SeqCst) > 2);
    assert!(wire.text("job_status", &arg).contains(r#""status": "working""#));
    assert!(wire.text("job_cancel", &arg).contains(r#""status": "cancelled""#));
    SystemSleeper.sleep(Duration::from_millis(300));
    let seen = sleeps.load(Ordering::SeqCst);
    SystemSleeper.sleep(Duration::from_millis(300));
    assert_eq!(sleeps.load(Ordering::SeqCst), seen, "the cancelled trace kept polling");
    wire.close();
}
