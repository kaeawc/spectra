#![allow(clippy::disallowed_methods)] // real sockets, threads, files and waits

use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc;

use serde_json::Value;
use spectra_base::clock::{FakeClock, SystemClock};
use spectra_base::fs::OsFs;
use spectra_base::idgen::Sequence;

use super::*;
use crate::client::{CallError, Client};
use crate::protocol::{CODE_INTERNAL_ERROR, CODE_INVALID_PARAMS};
use crate::testutil::{RunningServer, ShortDir};

const T: Duration = Duration::from_secs(10);

fn raw(text: &str) -> Box<RawValue> {
    RawValue::from_string(text.to_string()).expect("json")
}

const SAMPLE_JSON: &str = "{\"pid\":412,\"process\":\"Finder\"}";
const SPINDUMP_JSON: &str = "{\"process\":\"Foo\"}";

/// A sample capture that answers at once with a fixed report.
fn fixed_sample() -> SampleFn {
    Arc::new(|_, _| Ok(raw(SAMPLE_JSON)))
}

fn flamegraph_out(report: &str, svg: &str) -> FlamegraphOutput {
    FlamegraphOutput { report: raw(report), min_json_len: report.len() / 2, svg: Some((String::new(), svg.as_bytes().to_vec())) }
}

fn options(collectors: Collectors) -> Options {
    Options {
        collectors,
        clock: Arc::new(SystemClock),
        fs: Arc::new(OsFs),
        ids: Arc::new(Sequence::new("job")),
        os: OsKind::Darwin,
        max_running: 0,
        max_finished: 0,
        max_result_bytes: 0,
        max_input_bytes: 0,
        create_perm: 0,
        result_ttl: Duration::ZERO,
        slack: Duration::ZERO,
        poll_interval: Duration::ZERO,
        sweep_interval: Duration::ZERO,
    }
}

fn sample_only(f: SampleFn) -> Collectors {
    Collectors { sample: Some(f), ..Collectors::default() }
}

struct Rig {
    _running: RunningServer,
    client: Client,
    svc: Arc<Service>,
}

fn serve(opts: Options) -> Rig {
    let svc = Arc::new(Service::new(opts));
    let dir = ShortDir::new();
    let server = Server::new(RunningServer::options(&dir));
    svc.register(&server);
    let running = RunningServer::start(dir, &server);
    let client = running.client();
    Rig { _running: running, client, svc }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.svc.close(Duration::from_secs(5));
    }
}

impl Rig {
    fn call(&self, method: &str, params: Option<&str>) -> Result<Value, CallError> {
        let p = params.map(raw);
        self.client.call_raw(method, p.as_deref(), T).map(|r| r.map_or(Value::Null, |r| serde_json::from_str(r.get()).expect("json")))
    }

    fn start(&self, params: &str) -> Value {
        self.call(METHOD_START, Some(params)).expect("start")
    }

    fn id_of(job: &Value) -> String {
        job["id"].as_str().expect("an id").to_string()
    }

    /// Polls until the job leaves `working`.
    fn done(&self, id: &str) -> Value {
        for _ in 0..1000 {
            let rec = self.call(METHOD_STATUS, Some(&format!("{{\"id\":\"{id}\"}}"))).expect("status");
            if rec["status"] != STATUS_WORKING {
                return rec;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("job {id} did not finish");
    }
}

fn rpc_error(e: CallError) -> (i64, String, Option<Value>) {
    match e {
        CallError::Rpc(e) => (e.code, e.message, e.data.map(|d| serde_json::from_str(d.get()).expect("data"))),
        other => panic!("not an rpc error: {other}"),
    }
}

/// Captures that block until their token is cancelled, recording how each started and ended.
fn gate() -> (SampleFn, mpsc::Receiver<()>, mpsc::Receiver<()>) {
    let ((started_tx, started), (ended_tx, ended)) = (mpsc::channel(), mpsc::channel());
    let f: SampleFn = Arc::new(move |_, t| {
        let _ = started_tx.send(());
        while !t.is_cancelled() {
            std::thread::sleep(Duration::from_millis(2));
        }
        let _ = ended_tx.send(());
        Err("context canceled".into())
    });
    (f, started, ended)
}

// Go: TestDurationOverflowRejected.
#[test]
fn a_duration_is_whole_seconds_within_the_cap_and_cannot_overflow() {
    for ms in [288_230_376_151_711_744_i64, 1 << 62, 999, 60_001, -1000, 1500] {
        assert!(duration(ms, Duration::from_secs(1)).is_err(), "duration_ms {ms}");
    }
    assert_eq!(duration(0, Duration::from_secs(7)).expect("default"), Duration::from_secs(7));
    assert_eq!(duration(60_000, Duration::from_secs(1)).expect("max"), Duration::from_secs(60));
}

// Go: TestInvalidParamsRejected.
#[test]
fn bad_params_are_invalid_params() {
    let rig = serve(options(Collectors {
        sample: Some(fixed_sample()),
        spindump: Some(Arc::new(|_, _| Ok(raw("{}")))),
        flamegraph: Some(Arc::new(|_, _| Ok(flamegraph_out("{}", "<svg/>")))),
    }));
    let cases = [
        ("start no kind", METHOD_START, "{}"),
        ("start null", METHOD_START, "null"),
        ("start bad kind", METHOD_START, r#"{"kind":"hang","pid":1}"#),
        ("start wrong type", METHOD_START, r#"{"kind":"sample","pid":"1"}"#),
        ("sample no pid", METHOD_START, r#"{"kind":"sample"}"#),
        ("sample negative pid", METHOD_START, r#"{"kind":"sample","pid":-1}"#),
        ("sample input", METHOD_START, r#"{"kind":"sample","pid":1,"input":"/r.txt"}"#),
        ("sample out", METHOD_START, r#"{"kind":"sample","pid":1,"out":"/g.svg"}"#),
        ("sample fractional duration", METHOD_START, r#"{"kind":"sample","pid":1,"duration_ms":1500}"#),
        ("sample long duration", METHOD_START, r#"{"kind":"sample","pid":1,"duration_ms":61000}"#),
        ("sample negative duration", METHOD_START, r#"{"kind":"sample","pid":1,"duration_ms":-1000}"#),
        ("sample big interval", METHOD_START, r#"{"kind":"sample","pid":1,"interval_ms":5000}"#),
        ("sample negative interval", METHOD_START, r#"{"kind":"sample","pid":1,"interval_ms":-1}"#),
        ("spindump nothing", METHOD_START, r#"{"kind":"spindump"}"#),
        ("spindump both", METHOD_START, r#"{"kind":"spindump","pid":1,"input":"/r.txt"}"#),
        ("spindump relative input", METHOD_START, r#"{"kind":"spindump","input":"r.txt"}"#),
        ("spindump input duration", METHOD_START, r#"{"kind":"spindump","input":"/r.txt","duration_ms":1000}"#),
        ("spindump out", METHOD_START, r#"{"kind":"spindump","pid":1,"out":"/raw.txt"}"#),
        ("spindump interval", METHOD_START, r#"{"kind":"spindump","pid":1,"interval_ms":10}"#),
        ("flamegraph no out", METHOD_START, r#"{"kind":"flamegraph","pid":1}"#),
        ("flamegraph relative out", METHOD_START, r#"{"kind":"flamegraph","pid":1,"out":"g.svg"}"#),
        ("flamegraph relative input", METHOD_START, r#"{"kind":"flamegraph","input":"s.txt","out":"/g.svg"}"#),
        ("flamegraph interval", METHOD_START, r#"{"kind":"flamegraph","pid":1,"out":"/g.svg","interval_ms":10}"#),
        ("status no id", METHOD_STATUS, "{}"),
        ("status unknown id", METHOD_STATUS, r#"{"id":"nope"}"#),
        ("result unknown id", METHOD_RESULT, r#"{"id":"nope"}"#),
        ("cancel unknown id", METHOD_CANCEL, r#"{"id":"nope"}"#),
        ("cancel wrong type", METHOD_CANCEL, r#"{"id":7}"#),
        ("list wrong type", METHOD_LIST, "[1]"),
    ];
    for (name, method, params) in cases {
        let (code, ..) = rpc_error(rig.call(method, Some(params)).expect_err(name));
        assert_eq!(code, CODE_INVALID_PARAMS, "{name}");
    }
    let (_, message, _) = rpc_error(rig.call(METHOD_STATUS, Some(r#"{"id":"nope"}"#)).expect_err("unknown"));
    assert_eq!(message, "unknown profile job \"nope\" (finished jobs expire after 10m0s)");
}

// Go: TestUnsupportedOffDarwinStartsNothing.
#[test]
fn off_macos_a_start_is_the_unsupported_error_and_starts_nothing() {
    let ran = Arc::new(AtomicBool::new(false));
    let r = Arc::clone(&ran);
    let capture: SampleFn = Arc::new(move |_, _| {
        r.store(true, Ordering::SeqCst);
        Ok(raw("{}"))
    });
    let mut opts = options(Collectors {
        sample: Some(capture),
        spindump: Some(Arc::new(|_, _| Ok(raw("{}")))),
        flamegraph: Some(Arc::new(|_, _| Ok(flamegraph_out("{}", "<svg/>")))),
    });
    opts.os = OsKind::Linux;
    let rig = serve(opts);
    for (kind, params, feature) in [
        (KIND_SAMPLE, r#"{"kind":"sample","pid":1}"#, "process sampling (sample(1))"),
        (KIND_SPINDUMP, r#"{"kind":"spindump","input":"/r.txt"}"#, "spindump stack reports"),
        (KIND_FLAMEGRAPH, r#"{"kind":"flamegraph","pid":1,"out":"/g.svg"}"#, "native flamegraphs (sample(1))"),
    ] {
        let (code, message, data) = rpc_error(rig.call(METHOD_START, Some(params)).expect_err(kind));
        assert_eq!((code, message.as_str()), (CODE_INTERNAL_ERROR, format!("{feature}: unsupported on host OS (linux)").as_str()));
        let data = data.expect("the unsupported report");
        assert_eq!(
            (data["command"].as_str(), data["error"].as_str(), data["os"].as_str()),
            (Some(kind), Some("unsupported_platform"), Some("linux"))
        );
        assert_eq!((data["feature"].as_str(), data["hint"].as_str()), (Some(feature), Some(OFF_DARWIN_HINT)));
    }
    assert_eq!(rig.call(METHOD_LIST, None).expect("list"), serde_json::json!({"jobs": []}));
    assert!(!ran.load(Ordering::SeqCst), "a capture ran off macOS");
}

// Go: TestSampleJobLifecycle.
#[test]
fn a_sample_job_runs_with_the_clis_defaults_and_answers_the_captures_json() {
    let seen: Arc<Mutex<Vec<SampleRequest>>> = Arc::default();
    let s = Arc::clone(&seen);
    let rig = serve(options(sample_only(Arc::new(move |req, _| {
        s.lock().expect("lock").push(req.clone());
        Ok(raw(SAMPLE_JSON))
    }))));
    let rec = rig.start(r#"{"kind":"sample","pid":412}"#);
    assert_eq!((rec["status"].as_str(), rec["poll_interval_ms"].as_i64()), (Some(STATUS_WORKING), Some(1000)));
    assert_eq!(rec["kind"], "sample");
    assert_eq!(rec["pid"], 412);
    let created = GoTime::parse_rfc3339(rec["created_at"].as_str().expect("created")).expect("time").instant;
    let deadline = GoTime::parse_rfc3339(rec["deadline_at"].as_str().expect("deadline")).expect("time").instant;
    assert_eq!(deadline.as_nanosecond() - created.as_nanosecond(), 31_000_000_000, "one second and the slack");
    let done = rig.done(&Rig::id_of(&rec));
    assert!(done["status"] == STATUS_COMPLETED && done["result_available"] == true && done["expires_at"].is_string(), "{done}");
    assert_eq!(*seen.lock().expect("lock"), [SampleRequest { pid: 412, duration: Duration::from_secs(1), interval_ms: 10 }]);
    let result = rig.call(METHOD_RESULT, Some(&format!("{{\"id\":\"{}\"}}", Rig::id_of(&rec)))).expect("result");
    assert_eq!(result, serde_json::from_str::<Value>(SAMPLE_JSON).expect("json"));
    assert_eq!(rec["id"], "job-1");
}

// Go: TestResultWhileWorkingAndCancel.
#[test]
fn a_result_is_refused_while_working_and_cancel_kills_the_capture() {
    let (capture, started, ended) = gate();
    let rig = serve(options(sample_only(capture)));
    let id = Rig::id_of(&rig.start(r#"{"kind":"sample","pid":1}"#));
    let q = format!("{{\"id\":\"{id}\"}}");
    started.recv_timeout(T).expect("the capture started");
    let (code, message, data) = rpc_error(rig.call(METHOD_RESULT, Some(&q)).expect_err("still working"));
    assert_eq!(code, CODE_INTERNAL_ERROR);
    assert_eq!(message, format!("profile job {id} is still working; poll profile.status"));
    assert_eq!(data.expect("the record")["status"], STATUS_WORKING);
    let cancelled = rig.call(METHOD_CANCEL, Some(&q)).expect("cancel");
    assert_eq!(cancelled["status"], STATUS_CANCELLED);
    ended.recv_timeout(T).expect("the capture saw the cancel");
    let (_, message, data) = rpc_error(rig.call(METHOD_RESULT, Some(&q)).expect_err("cancelled"));
    assert_eq!(message, format!("profile job {id} was cancelled"));
    assert_eq!(data.expect("the record")["status"], STATUS_CANCELLED);
    // Cancelling a finished job is a no-op that returns its record.
    assert_eq!(rig.call(METHOD_CANCEL, Some(&q)).expect("again")["status"], STATUS_CANCELLED);
}

// Go: TestJobDeadlineFailsJob.
#[test]
fn a_job_past_its_deadline_fails_with_a_timeout() {
    let (started_tx, started) = mpsc::channel();
    let (ended_tx, ended) = mpsc::channel();
    let mut opts = options(Collectors {
        flamegraph: Some(Arc::new(move |_, t| {
            let _ = started_tx.send(());
            while !t.is_cancelled() {
                std::thread::sleep(Duration::from_millis(2));
            }
            let _ = ended_tx.send(());
            Err("context deadline exceeded".into())
        })),
        ..Collectors::default()
    });
    opts.slack = Duration::from_millis(20);
    let rig = serve(opts);
    let dir = ShortDir::new();
    let params = format!("{{\"kind\":\"flamegraph\",\"pid\":1,\"duration_ms\":1000,\"out\":\"{}\"}}", dir.join("g.svg").display());
    let id = Rig::id_of(&rig.start(&params));
    started.recv_timeout(T).expect("started");
    ended.recv_timeout(T).expect("the capture saw the deadline");
    let rec = rig.done(&id);
    assert_eq!(rec["status"], STATUS_FAILED);
    assert!(rec["error"].as_str().expect("error").contains("timed out after 1.02s"), "{rec}");
    assert_eq!(rec["error"], "profile flamegraph: timed out after 1.02s: context deadline exceeded");
}

// Go: TestFailedJobCarriesCLIError.
#[test]
fn a_failed_job_carries_the_clis_error() {
    let rig = serve(options(sample_only(Arc::new(|_, _| Err("sample failed for PID 9: sample: no such process".into())))));
    let id = Rig::id_of(&rig.start(r#"{"kind":"sample","pid":9}"#));
    let rec = rig.done(&id);
    assert_eq!(
        (rec["status"].as_str(), rec["error"].as_str()),
        (Some(STATUS_FAILED), Some("sample failed for PID 9: sample: no such process"))
    );
    let (_, message, data) = rpc_error(rig.call(METHOD_RESULT, Some(&format!("{{\"id\":\"{id}\"}}"))).expect_err("failed"));
    assert_eq!(message, "sample failed for PID 9: sample: no such process");
    assert_eq!(data.expect("the record")["status"], STATUS_FAILED);
}

// Go: TestMaxRunningBoundsJobs.
#[test]
fn the_running_limit_bounds_jobs_and_frees_when_a_capture_returns() {
    let (capture, started, ended) = gate();
    let mut opts = options(sample_only(capture));
    opts.max_running = 1;
    let rig = serve(opts);
    let id = Rig::id_of(&rig.start(r#"{"kind":"sample","pid":1}"#));
    started.recv_timeout(T).expect("started");
    let (_, message, _) = rpc_error(rig.call(METHOD_START, Some(r#"{"kind":"sample","pid":2}"#)).expect_err("limit"));
    assert_eq!(message, "profile: 1 jobs already running (the limit); wait for one or cancel it with profile.cancel");
    rig.call(METHOD_CANCEL, Some(&format!("{{\"id\":\"{id}\"}}"))).expect("cancel");
    ended.recv_timeout(T).expect("ended");
    // The slot frees once the cancelled capture has returned.
    let mut freed = false;
    for _ in 0..500 {
        if rig.call(METHOD_START, Some(r#"{"kind":"sample","pid":3}"#)).is_ok() {
            freed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(freed, "the slot never freed");
}

// Go: TestFinishedJobsExpireAndAreCapped.
#[test]
fn finished_jobs_expire_and_are_capped_to_the_newest() {
    // Anchored to the real time: job deadlines are real waits computed from this clock.
    let clock = Arc::new(FakeClock::new(SystemClock.now()));
    let mut opts = options(sample_only(fixed_sample()));
    opts.clock = clock.clone();
    opts.max_finished = 2;
    opts.result_ttl = Duration::from_secs(60);
    let rig = serve(opts);
    let mut ids = Vec::new();
    for _ in 0..3 {
        let id = Rig::id_of(&rig.start(r#"{"kind":"sample","pid":1}"#));
        assert_eq!(rig.done(&id)["status"], STATUS_COMPLETED);
        ids.push(id);
        clock.advance(Duration::from_secs(1));
    }
    let list = rig.call(METHOD_LIST, None).expect("list");
    let listed: Vec<&str> = list["jobs"].as_array().expect("jobs").iter().map(|j| j["id"].as_str().expect("id")).collect();
    assert_eq!(listed, [ids[2].as_str(), ids[1].as_str()], "the two newest");
    clock.advance(Duration::from_secs(60));
    assert!(rig.call(METHOD_STATUS, Some(&format!("{{\"id\":\"{}\"}}", ids[2]))).is_err(), "a job outlived its TTL");
}

// Go: TestPanicAndOversizedResultFailJob.
#[test]
fn a_panic_and_an_oversized_result_fail_the_job() {
    let rig = serve(options(sample_only(Arc::new(|_, _| panic!("boom")))));
    let id = Rig::id_of(&rig.start(r#"{"kind":"sample","pid":1}"#));
    assert_eq!(rig.done(&id)["error"], "profile sample: panicked: boom");
    let mut opts = options(sample_only(fixed_sample()));
    opts.max_result_bytes = 10;
    let rig = serve(opts);
    let id = Rig::id_of(&rig.start(r#"{"kind":"sample","pid":1}"#));
    let rec = rig.done(&id);
    assert_eq!(rec["status"], STATUS_FAILED);
    assert_eq!(rec["error"], format!("profile sample: result is {} bytes, over the 10-byte limit", SAMPLE_JSON.len()));
}

// Go: TestCloseCancelsJobs.
#[test]
fn close_cancels_the_jobs_and_refuses_new_ones() {
    let (capture, started, ended) = gate();
    let rig = serve(options(sample_only(capture)));
    let id = Rig::id_of(&rig.start(r#"{"kind":"sample","pid":1}"#));
    started.recv_timeout(T).expect("started");
    rig.svc.close(Duration::from_secs(5));
    ended.recv_timeout(T).expect("the capture saw the cancel");
    assert_eq!(rig.svc.job(&id).expect("the job").status, STATUS_CANCELLED);
    let (_, message, _) = rpc_error(rig.call(METHOD_START, Some(r#"{"kind":"sample","pid":1}"#)).expect_err("closed"));
    assert_eq!(message, "profile: daemon is shutting down");
}

// Go: TestMaxFinishedEnforcedOnFinish.
#[test]
fn the_finished_cap_is_enforced_as_a_job_finishes() {
    let mut opts = options(sample_only(fixed_sample()));
    opts.max_finished = 1;
    let rig = serve(opts);
    for _ in 0..2 {
        rig.start(r#"{"kind":"sample","pid":1}"#);
    }
    // No further RPC: the second job to finish must evict the first.
    for _ in 0..500 {
        let (active, n) = {
            let st = lock(&rig.svc.0.state);
            (st.active, st.jobs.len())
        };
        if active == 0 {
            assert_eq!(n, 1, "finished jobs held");
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("jobs did not finish");
}

// Go: TestExpiredResultsReleasedWithoutRPC and TestCloseStopsSweep.
#[test]
fn expired_results_are_swept_and_close_stops_the_sweep() {
    let mut opts = options(sample_only(fixed_sample()));
    opts.result_ttl = Duration::from_millis(50);
    opts.sweep_interval = Duration::from_millis(10);
    let rig = serve(opts);
    rig.start(r#"{"kind":"sample","pid":1}"#);
    let mut held = true;
    for _ in 0..500 {
        if lock(&rig.svc.0.state).jobs.is_empty() {
            held = false;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!held, "an expired result is still held");
    let mut opts = options(Collectors::default());
    opts.sweep_interval = Duration::from_millis(1);
    let idle = Service::new(opts);
    let started = std::time::Instant::now();
    idle.close(Duration::from_secs(1));
    assert!(started.elapsed() < Duration::from_millis(900), "close waited out its bound for the sweep");
    assert!(lock(&idle.0.sweeper).is_none());
}

// Go: TestDeadlineWhileCommittingIsTimeout.
#[test]
fn a_deadline_that_passes_while_the_worker_waits_to_commit_is_a_timeout() {
    let mut opts = options(Collectors { spindump: Some(Arc::new(|_, _| Ok(raw(SPINDUMP_JSON)))), ..Collectors::default() });
    opts.slack = Duration::from_millis(200);
    let rig = serve(opts);
    let (at_commit_tx, at_commit) = mpsc::channel();
    let (proceed_tx, proceed) = mpsc::channel::<()>();
    let proceed = Mutex::new(proceed);
    rig.svc.set_before_commit(move || {
        let _ = at_commit_tx.send(());
        let _ = proceed.lock().expect("lock").recv();
    });
    let id = Rig::id_of(&rig.start(r#"{"kind":"spindump","input":"/report.txt"}"#));
    at_commit.recv_timeout(T).expect("the worker reached the commit");
    {
        let _held = lock(&rig.svc.0.state);
        drop(proceed_tx);
        std::thread::sleep(Duration::from_millis(400)); // the deadline passes while the worker waits for the lock
    }
    let rec = rig.done(&id);
    assert_eq!(rec["status"], STATUS_FAILED);
    assert!(rec["error"].as_str().expect("error").contains("timed out"), "{rec}");
}

// ---- publishing a flamegraph's SVG ----

fn flamegraph_collector(release: Option<mpsc::Receiver<()>>, started: Option<mpsc::Sender<()>>) -> Collectors {
    let release = Mutex::new(release);
    Collectors {
        flamegraph: Some(Arc::new(move |req, _| {
            if let Some(s) = &started {
                let _ = s.send(());
            }
            if let Some(rx) = release.lock().expect("lock").take() {
                let _ = rx.recv(); // ignores the token, as a capture finishing its last read might
            }
            let report = "{\"svg\":\"x\",\"stack_count\":1,\"stacks\":[]}";
            Ok(FlamegraphOutput { report: raw(report), min_json_len: 10, svg: Some((req.out.clone(), b"<svg>new</svg>".to_vec())) })
        })),
        ..Collectors::default()
    }
}

fn run_flamegraph(rig: &Rig, out: &std::path::Path) -> Value {
    let id = Rig::id_of(&rig.start(&format!("{{\"kind\":\"flamegraph\",\"pid\":1,\"out\":\"{}\"}}", out.display())));
    rig.done(&id)
}

fn mode(p: &std::path::Path) -> u32 {
    std::fs::metadata(p).expect("stat").permissions().mode() & 0o777
}

// Go: TestPublishedSVGModes.
#[test]
fn a_published_svg_gets_the_create_mode_or_keeps_the_replaced_files_mode() {
    let dir = ShortDir::new();
    let mut opts = options(flamegraph_collector(None, None));
    opts.create_perm = 0o640;
    let rig = serve(opts);
    let fresh = dir.join("new.svg");
    assert_eq!(run_flamegraph(&rig, &fresh)["status"], STATUS_COMPLETED);
    assert_eq!(mode(&fresh), 0o640);
    let private = dir.join("private.svg");
    std::fs::write(&private, "old").expect("write");
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    assert_eq!(run_flamegraph(&rig, &private)["status"], STATUS_COMPLETED);
    assert_eq!((mode(&private), std::fs::read_to_string(&private).expect("read")), (0o600, "<svg>new</svg>".to_string()));
    let mut names: Vec<String> =
        std::fs::read_dir(dir.join("")).expect("dir").map(|e| e.expect("entry").file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    assert_eq!(names, ["new.svg", "private.svg"], "no staging file is left behind");
}

// Go: TestOversizedResultNeverReplacesSVG.
#[test]
fn an_oversized_result_never_replaces_the_svg() {
    for limit in [10, 20] {
        let dir = ShortDir::new();
        let out = dir.join("keep.svg");
        std::fs::write(&out, "previous").expect("write");
        let mut opts = options(Collectors {
            flamegraph: Some(Arc::new(move |req, _| {
                let report = "{\"svg\":\"x\",\"stack_count\":1,\"stacks\":[]}";
                // The first limit is under the cheap estimate, the second over the real encoding.
                let min = if limit == 10 { 50 } else { 5 };
                if min > limit {
                    return Err(format!("profile flamegraph: result is at least {min} bytes, over the {limit}-byte limit"));
                }
                Ok(FlamegraphOutput { report: raw(report), min_json_len: min, svg: Some((req.out.clone(), b"<svg>new</svg>".to_vec())) })
            })),
            ..Collectors::default()
        });
        opts.max_result_bytes = limit;
        let rig = serve(opts);
        let rec = run_flamegraph(&rig, &out);
        assert_eq!(rec["status"], STATUS_FAILED, "limit {limit}: {rec}");
        assert!(rec["error"].as_str().expect("error").contains("limit"), "{rec}");
        assert_eq!(std::fs::read_to_string(&out).expect("read"), "previous", "limit {limit}");
        assert_eq!(std::fs::read_dir(dir.join("")).expect("dir").count(), 1, "staging left behind");
    }
}

// Go: TestRenameFailureFailsJob.
#[test]
fn a_write_that_fails_after_the_reservation_fails_the_job() {
    let dir = ShortDir::new();
    let out = dir.join("out.svg");
    std::fs::create_dir(&out).expect("dir"); // a non-empty directory cannot be replaced
    std::fs::write(out.join("x"), "").expect("write");
    let rig = serve(options(flamegraph_collector(None, None)));
    let rec = run_flamegraph(&rig, &out);
    assert_eq!(rec["status"], STATUS_FAILED);
    assert!(rec["error"].as_str().expect("error").starts_with(&format!("flamegraph: write {}", out.display())), "{rec}");
}

// Go: TestCancelBeforePublishLeavesOutUntouched.
#[test]
fn a_cancel_that_wins_leaves_out_untouched() {
    let (release_tx, release) = mpsc::channel::<()>();
    let (started_tx, started) = mpsc::channel();
    let rig = serve(options(flamegraph_collector(Some(release), Some(started_tx))));
    let dir = ShortDir::new();
    let out = dir.join("g.svg");
    let id = Rig::id_of(&rig.start(&format!("{{\"kind\":\"flamegraph\",\"pid\":1,\"out\":\"{}\"}}", out.display())));
    started.recv_timeout(T).expect("the capture started");
    assert_eq!(rig.call(METHOD_CANCEL, Some(&format!("{{\"id\":\"{id}\"}}"))).expect("cancel")["status"], STATUS_CANCELLED);
    drop(release_tx);
    rig.svc.close(Duration::from_secs(5));
    assert_eq!(std::fs::read_dir(dir.join("")).expect("dir").count(), 0, "the dir holds something after a cancel");
}

// Go: TestPublishLosesToCancel and TestCancelAfterReservationIsRefused.
#[test]
fn publishing_loses_to_a_cancel_and_a_reserved_publication_cannot_be_cancelled() {
    let rig = serve(options(Collectors::default()));
    let inner = &rig.svc.0;
    let add = |id: &str| {
        let scope = Arc::new(JobScope { stop: inner.base.child(), cause: AtomicU8::new(NO_CAUSE) });
        let rec = Job {
            id: id.into(),
            kind: KIND_FLAMEGRAPH.into(),
            pid: 0,
            input: String::new(),
            status: STATUS_WORKING.into(),
            error: String::new(),
            created_at: GoTime::zero(),
            updated_at: GoTime::zero(),
            deadline_at: GoTime::zero(),
            expires_at: None,
            poll_interval_ms: 0,
            result_available: false,
        };
        lock(&inner.state).jobs.insert(id.into(), Entry { rec, scope: Arc::clone(&scope), result: None, reserved: false });
        scope
    };
    let dir = ShortDir::new();
    // A cancel first: publishing is refused and nothing is written.
    let scope = add("lost");
    rig.call(METHOD_CANCEL, Some(r#"{"id":"lost"}"#)).expect("cancel");
    assert_eq!(inner.publish("lost", &scope, &dir.join("g.svg").to_string_lossy(), b"<svg/>"), Err(PUBLISH_LOST.to_string()));
    assert_eq!(std::fs::read_dir(dir.join("")).expect("dir").count(), 0);
    // Publishing first: the job is reserved, so a cancel is refused and the file is in place.
    let scope = add("kept");
    let out = dir.join("k.svg");
    assert_eq!(inner.publish("kept", &scope, &out.to_string_lossy(), b"<svg/>"), Ok(()));
    let rec = rig.call(METHOD_CANCEL, Some(r#"{"id":"kept"}"#)).expect("cancel");
    assert_eq!(rec["status"], STATUS_WORKING);
    assert!(scope.err().is_none(), "a reserved job was cancelled");
    assert!(out.exists());
    let _ = AtomicU32::new(0);
}

// Go's stage fails with `open <dir>/<tmp>: no such file or directory` when out's directory is gone.
#[test]
fn an_svg_that_cannot_be_written_fails_the_job_in_gos_words() {
    let dir = ShortDir::new();
    let out = dir.join("missing").join("g.svg").display().to_string();
    let staged = out.clone();
    let rig = serve(options(Collectors {
        flamegraph: Some(Arc::new(move |_, _| {
            Ok(FlamegraphOutput { svg: Some((staged.clone(), b"<svg/>".to_vec())), ..flamegraph_out("{}", "") })
        })),
        ..Collectors::default()
    }));
    let id = Rig::id_of(&rig.start(&format!("{{\"kind\":\"flamegraph\",\"pid\":1,\"out\":\"{out}\"}}")));
    let rec = rig.done(&id);
    assert_eq!(rec["status"], STATUS_FAILED);
    assert_eq!(rec["error"], format!("flamegraph: write {out}: open {out}: no such file or directory"));
}
