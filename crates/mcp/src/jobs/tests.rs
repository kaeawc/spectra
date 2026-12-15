//! Go's `jobs_test.go` and `jobs_release_test.go`, on the store.

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};

use spectra_base::clock::FakeClock;

use super::*;
use crate::result::tool_text;

fn now() -> Timestamp {
    "2026-11-20T12:00:00Z".parse().expect("timestamp")
}

fn store(cfg: JobConfig) -> Arc<JobStore> {
    JobStore::new(cfg)
}

/// Waits (up to 10s) for `cond`.
fn wait_for(what: &str, cond: impl Fn() -> bool) {
    let c = Cancel::new();
    for _ in 0..2000 {
        if cond() {
            return;
        }
        c.wait_timeout(Duration::from_millis(5));
    }
    panic!("timed out waiting for {what}");
}

/// A handler that runs until released or cancelled (Go's `blockingHandler`).
#[derive(Default)]
struct Blocking {
    running: AtomicUsize,
    max_running: AtomicUsize,
    calls: AtomicUsize,
    ctx_done: AtomicUsize,
    release: Cancel,
}

impl Blocking {
    fn handler(self: &Arc<Self>) -> ToolHandler {
        let b = Arc::clone(self);
        Arc::new(move |ctx: &CallCtx, _: Option<&RawValue>| {
            b.calls.fetch_add(1, Ordering::SeqCst);
            let n = b.running.fetch_add(1, Ordering::SeqCst) + 1;
            b.max_running.fetch_max(n, Ordering::SeqCst);
            loop {
                if b.release.is_cancelled() {
                    break;
                }
                if ctx.cancel.wait_timeout(Duration::from_millis(5)) {
                    b.ctx_done.fetch_add(1, Ordering::SeqCst);
                    break;
                }
            }
            b.running.fetch_sub(1, Ordering::SeqCst);
            tool_text(&BTreeMap::from([("ok", "yes")]))
        })
    }
}

fn quick(text: &'static str) -> ToolHandler {
    Arc::new(move |_: &CallCtx, _: Option<&RawValue>| tool_text(&BTreeMap::from([("n", text)])))
}

fn start(st: &Arc<JobStore>, run: ToolHandler) -> JobRecord {
    st.start(&Cancel::new(), 1, "spawns", "", None, run).expect("start")
}

fn status(st: &JobStore, id: &str) -> JobRecord {
    st.status(1, id).expect("status")
}

#[test]
fn concurrency_limit_queues_then_refuses() {
    let st = store(JobConfig { max_concurrent: 2, max_live: 3, ..JobConfig::default() });
    let b = Arc::new(Blocking::default());
    let ids: Vec<String> = (0..3).map(|_| start(&st, b.handler()).job_id).collect();
    wait_for("two jobs running", || b.running.load(Ordering::SeqCst) == 2);
    Cancel::new().wait_timeout(Duration::from_millis(50));
    assert_eq!(b.calls.load(Ordering::SeqCst), 2, "the third job must stay queued");
    let third = status(&st, &ids[2]);
    assert_eq!(third.status, JobStatus::Working);
    assert_eq!(third.status_message, "queued behind 2 job(s); at most 2 run at once");
    let err = st.start(&Cancel::new(), 1, "spawns", "", None, b.handler()).expect_err("fourth live job");
    assert_eq!(err, "3 jobs are already working (the limit); wait for one to finish or cancel one");
    b.release.cancel();
    wait_for("every job to complete", || ids.iter().all(|id| status(&st, id).status == JobStatus::Completed));
    assert_eq!(b.max_running.load(Ordering::SeqCst), 2);
    st.close();
}

#[test]
fn cancel_while_queued_never_runs() {
    let st = store(JobConfig { max_concurrent: 1, ..JobConfig::default() });
    let b = Arc::new(Blocking::default());
    let first = start(&st, b.handler());
    let queued = start(&st, b.handler());
    wait_for("first job running", || b.running.load(Ordering::SeqCst) == 1);
    st.cancel(1, &queued.job_id).expect("cancel");
    b.release.cancel();
    wait_for("first job done", || status(&st, &first.job_id).status == JobStatus::Completed);
    assert_eq!(b.calls.load(Ordering::SeqCst), 1, "the cancelled queued job must not run");
    st.close();
}

#[test]
fn ttl_expiry() {
    let clk = Arc::new(FakeClock::new(now()));
    let st = store(JobConfig { clock: clk.clone(), ttl: Duration::from_secs(60), ..JobConfig::default() });
    let r = start(&st, quick("1"));
    wait_for("completion", || status(&st, &r.job_id).status == JobStatus::Completed);
    clk.advance(Duration::from_secs(59));
    st.result(1, &r.job_id).expect("result before the ttl");
    clk.advance(Duration::from_secs(1));
    assert_eq!(st.status(1, &r.job_id).expect_err("expired"), UNKNOWN_JOB);
    assert!(st.list(1).jobs.is_empty(), "an expired job is still listed");
    st.close();
}

#[test]
fn finished_retention_is_bounded() {
    let st = store(JobConfig { max_finished: 2, ..JobConfig::default() });
    let mut ids = Vec::new();
    for _ in 0..3 {
        let r = start(&st, quick("1"));
        wait_for("completion", || st.status(1, &r.job_id).is_ok_and(|s| s.status == JobStatus::Completed));
        ids.push(r.job_id);
    }
    assert_eq!(st.status(1, &ids[0]).expect_err("evicted"), UNKNOWN_JOB);
    assert_eq!(st.list(1).jobs.len(), 2);
    st.close();
}

#[test]
fn result_size_cap() {
    let st = store(JobConfig { max_result_bytes: 64, ..JobConfig::default() });
    let big: ToolHandler = Arc::new(|_: &CallCtx, _: Option<&RawValue>| tool_text(&"x".repeat(100)));
    let r = start(&st, big);
    wait_for("failure", || status(&st, &r.job_id).status == JobStatus::Failed);
    let rec = status(&st, &r.job_id);
    assert!(!rec.result_available);
    assert_eq!(rec.status_message, "result is 102 bytes, over the 64-byte job limit; narrow the arguments or call spawns directly");
    let err = st.result(1, &r.job_id).expect_err("no result");
    assert!(
        err.ends_with(
            "is failed with no result: result is 102 bytes, over the 64-byte job limit; narrow the arguments or call spawns directly"
        ),
        "{err}"
    );
    st.close();
}

#[test]
fn tool_error_is_failed_with_result() {
    let st = store(JobConfig::default());
    let r = start(&st, Arc::new(|_: &CallCtx, _: Option<&RawValue>| tool_error("boom")));
    wait_for("failure", || status(&st, &r.job_id).status == JobStatus::Failed);
    assert_eq!(status(&st, &r.job_id).status_message, "the tool returned an error; job_result has it");
    let res = st.result(1, &r.job_id).expect("the tool's error result");
    assert!(res.is_error);
    assert_eq!(res.text(), "boom");
    st.close();
}

#[test]
fn jobs_are_scoped_to_their_owner() {
    let st = store(JobConfig::default());
    let b = Arc::new(Blocking::default());
    let rec = start(&st, b.handler());
    assert_eq!(st.status(2, &rec.job_id).expect_err("other owner"), UNKNOWN_JOB);
    assert_eq!(st.result(2, &rec.job_id).expect_err("other owner"), UNKNOWN_JOB);
    assert_eq!(st.cancel(2, &rec.job_id).expect_err("other owner"), UNKNOWN_JOB);
    assert!(st.list(2).jobs.is_empty());
    assert_eq!(st.list(1).jobs.len(), 1);
    assert_eq!(st.cancel(1, &rec.job_id).expect("owner cancel").status, JobStatus::Cancelled);
    st.close();
}

#[test]
fn cancel_stops_the_tool() {
    let st = store(JobConfig::default());
    let b = Arc::new(Blocking::default());
    let rec = start(&st, b.handler());
    wait_for("the tool to start", || b.running.load(Ordering::SeqCst) == 1);
    let cancelled = st.cancel(1, &rec.job_id).expect("cancel");
    assert_eq!((cancelled.status, cancelled.result_available), (JobStatus::Cancelled, false));
    assert!(cancelled.expires_at.is_some());
    wait_for("the tool's context to end", || b.ctx_done.load(Ordering::SeqCst) == 1);
    assert_eq!(status(&st, &rec.job_id).status, JobStatus::Cancelled, "the tool's late result must not replace cancelled");
    let err = st.result(1, &rec.job_id).expect_err("no result");
    assert_eq!(err, format!("job {} is cancelled with no result: cancelled by the client", rec.job_id));
    assert_eq!(st.cancel(1, &rec.job_id).expect_err("again"), format!("job {} is already cancelled", rec.job_id));
    st.close();
}

#[test]
fn result_while_working_names_the_poll_interval() {
    let st = store(JobConfig { poll_interval: Duration::from_millis(1500), ..JobConfig::default() });
    let b = Arc::new(Blocking::default());
    let rec = start(&st, b.handler());
    assert_eq!(
        st.result(1, &rec.job_id).expect_err("working"),
        format!("job {} is still working; poll job_status (every 1.5s)", rec.job_id)
    );
    b.release.cancel();
    st.close();
}

#[test]
fn shutdown_cancels_jobs() {
    let st = store(JobConfig { max_concurrent: 1, ..JobConfig::default() });
    let b = Arc::new(Blocking::default());
    let running = start(&st, b.handler());
    let queued = start(&st, b.handler());
    wait_for("the tool to start", || b.running.load(Ordering::SeqCst) == 1);
    st.close();
    assert_eq!(b.ctx_done.load(Ordering::SeqCst), 1, "close must cancel the running job and wait for it");
    for id in [&running.job_id, &queued.job_id] {
        let rec = status(&st, id);
        assert_eq!((rec.status, rec.status_message.as_str()), (JobStatus::Cancelled, "cancelled: the server shut down"));
    }
    assert_eq!(b.calls.load(Ordering::SeqCst), 1, "the queued job must not run");
    assert_eq!(st.start(&Cancel::new(), 1, "spawns", "", None, b.handler()).expect_err("closed"), "the server is shutting down");
}

#[test]
fn start_refuses_a_cancelled_request() {
    let st = store(JobConfig::default());
    let req = Cancel::new();
    req.cancel();
    assert_eq!(st.start(&req, 1, "triage", "", None, quick("1")).expect_err("cancelled"), "context canceled");
    assert!(st.list(1).jobs.is_empty());
    st.close();
}

#[test]
fn accepted_job_outlives_its_request() {
    let st = store(JobConfig::default());
    let b = Arc::new(Blocking::default());
    let req = Cancel::new();
    let rec = st.start(&req, 1, "spawns", "", None, b.handler()).expect("start");
    wait_for("job running", || b.running.load(Ordering::SeqCst) == 1);
    req.cancel();
    b.release.cancel();
    wait_for("job completion", || status(&st, &rec.job_id).status == JobStatus::Completed);
    assert_eq!(b.ctx_done.load(Ordering::SeqCst), 0, "cancelling the request cancelled the accepted job");
    st.close();
}

#[test]
fn jobs_release_arguments_once_running() {
    let st = store(JobConfig { max_concurrent: 1, ..JobConfig::default() });
    let b = Arc::new(Blocking::default());
    let args = || Some(RawValue::from_string(format!(r#"{{"padding":"{}"}}"#, "x".repeat(4096))).expect("json"));
    let running = st.start(&Cancel::new(), 1, "spawns", "", args(), b.handler()).expect("start");
    let queued = st.start(&Cancel::new(), 1, "spawns", "", args(), b.handler()).expect("start");
    wait_for("first job running", || b.running.load(Ordering::SeqCst) == 1);
    assert_eq!(st.holds(&running.job_id), (false, false), "a running job's worker has its args and handler");
    assert_eq!(st.holds(&queued.job_id), (true, true), "a queued job still needs both");
    st.cancel(1, &queued.job_id).expect("cancel");
    assert_eq!(st.holds(&queued.job_id), (false, false));
    b.release.cancel();
    wait_for("first job done", || status(&st, &running.job_id).status == JobStatus::Completed);
    assert_eq!(st.holds(&running.job_id), (false, false));
    st.close();
}

#[test]
fn job_arguments_are_bounded() {
    let st = store(JobConfig { max_args_bytes: 64, ..JobConfig::default() });
    let big = RawValue::from_string(format!(r#"{{"padding":"{}"}}"#, "x".repeat(64))).expect("json");
    let err = st.start(&Cancel::new(), 1, "spawns", "", Some(big), quick("1")).expect_err("oversized");
    assert_eq!(err, "arguments are 78 bytes, over the 64-byte job limit");
    st.start(&Cancel::new(), 1, "spawns", "", Some(RawValue::from_string("{}".into()).expect("json")), quick("1"))
        .expect("small arguments");
    st.close();
}

#[test]
fn cancel_while_queued_leaves_the_queue_in_order() {
    let st = store(JobConfig { max_concurrent: 1, ..JobConfig::default() });
    let b = Arc::new(Blocking::default());
    start(&st, b.handler());
    let ids: Vec<String> = (0..3).map(|_| start(&st, b.handler()).job_id).collect();
    wait_for("first job running", || b.running.load(Ordering::SeqCst) == 1);
    st.cancel(1, &ids[1]).expect("cancel");
    assert_eq!(st.queued(), vec![ids[0].clone(), ids[2].clone()]);
    assert_eq!(st.raw_status(&ids[1]), Some(JobStatus::Cancelled));
    b.release.cancel();
    st.close();
}

#[test]
fn progress_is_recorded_on_the_job() {
    let st = store(JobConfig::default());
    let b = Arc::new(Blocking::default());
    let inner = b.handler();
    let reporting: ToolHandler = Arc::new(move |ctx: &CallCtx, args: Option<&RawValue>| {
        ctx.report(0.5, 1.5, "half");
        inner(ctx, args)
    });
    let rec = start(&st, reporting);
    wait_for("progress", || status(&st, &rec.job_id).progress.is_some());
    assert_eq!(status(&st, &rec.job_id).progress, Some(JobProgress { progress: 0.5, total: 1.5, message: "half".into() }));
    b.release.cancel();
    st.close();
}

#[test]
fn a_panicking_tool_fails_its_job() {
    let st = store(JobConfig::default());
    let r = start(&st, Arc::new(|_: &CallCtx, _: Option<&RawValue>| panic!("kaboom")));
    wait_for("failure", || status(&st, &r.job_id).status == JobStatus::Failed);
    assert_eq!(st.result(1, &r.job_id).expect("result").text(), "spawns panicked: kaboom");
    st.close();
}

#[test]
fn job_ids_are_unguessable() {
    let ids = UuidGen::<spectra_base::idgen::OsRandom>::default();
    let mut seen = HashSet::new();
    for _ in 0..100 {
        let id = ids.next();
        assert_eq!(id.len(), 32);
        assert!(seen.insert(id), "id repeated");
    }
}

#[test]
fn snapshot_peeks_without_consuming() {
    let st = store(JobConfig::default());
    let b = Arc::new(Blocking::default());
    let rec = start(&st, b.handler());
    // While working, a snapshot is a record with no result (where `result()` errors), and
    // taking it leaves the job untouched.
    let (working, stored) = st.snapshot(1, &rec.job_id).expect("snapshot");
    assert_eq!((working.status, working.result_available, stored.is_none()), (JobStatus::Working, false, true));
    assert_eq!(st.snapshot(2, &rec.job_id).expect_err("other owner"), UNKNOWN_JOB);
    b.release.cancel();
    wait_for("completion", || status(&st, &rec.job_id).status == JobStatus::Completed);
    let (done, stored) = st.snapshot(1, &rec.job_id).expect("snapshot");
    assert!(done.result_available);
    assert_eq!(stored.expect("stored result").text(), status_text());
    // Peeking again, and `result()` itself, still find the result.
    assert!(st.snapshot(1, &rec.job_id).expect("again").1.is_some());
    assert!(st.result(1, &rec.job_id).expect("result").text().contains("\"ok\""));
    st.close();
}

fn status_text() -> String {
    tool_text(&BTreeMap::from([("ok", "yes")])).text()
}

#[test]
fn records_serialize_as_go() {
    let clk = Arc::new(FakeClock::new(now()));
    let st = store(JobConfig { clock: clk, ids: Arc::new(spectra_base::idgen::Sequence::new("job")), ..JobConfig::default() });
    let b = Arc::new(Blocking::default());
    let rec = st.start(&Cancel::new(), 1, "snapshot", "create", None, b.handler()).expect("start");
    let text = tool_text(&rec).text();
    assert_eq!(
        text,
        "{\n  \"jobId\": \"job-1\",\n  \"tool\": \"snapshot\",\n  \"operation\": \"create\",\n  \"status\": \"working\",\n  \"statusMessage\": \"running\",\n  \"createdAt\": \"2026-11-20T12:00:00Z\",\n  \"lastUpdatedAt\": \"2026-11-20T12:00:00Z\",\n  \"ttl\": 900000,\n  \"pollInterval\": 1000,\n  \"resultAvailable\": false\n}"
    );
    b.release.cancel();
    st.close();
}
