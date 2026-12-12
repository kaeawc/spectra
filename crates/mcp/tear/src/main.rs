//! tear model test of the MCP server's detached jobs (#1289), served to `tear test` (`make tear`).
//!
//! The host runs a real [`JobStore`] on a fake clock. Every job runs a gated tool that returns
//! only when the model finishes it (with a result or a tool error) or its cancellation ends it.
//! Jobs start, finish, cancel, are polled and are read in any order, two actions per step on
//! scoped threads, with the store's default limits (two jobs run at once, the rest queue).
//!
//! Invariants, over everything the host observed:
//! - `one-terminal-state`: once a job reports `completed`, `failed` or `cancelled`, it reports
//!   that status from then on.
//! - `cancelled-never-succeeds`: a job whose cancel was accepted never reports `completed` and
//!   `job_result` never hands back its tool's result.
//! - `results-kept-until-read`: a finished job's result is there for `job_result`, every time it
//!   is read, carrying what its tool returned.
//!
//! The planted bug `evict-early` keeps one finished job instead of 32, so an unread result goes.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use spectra_base::clock::{Clock, FakeClock, Sleeper, SystemClock, SystemSleeper};
use spectra_base::idgen::IdGen;
use spectra_mcp::jobs::{JobConfig, JobStore};
use spectra_mcp::{CallCtx, Cancel, ToolHandler, ToolResult, tool_error, tool_text};
use tear_host::{Choice, Failure, Host, HostCtx, Hosts, Sent, Test, TestInfo, World, parallel_round};

const BUG: &str = "evict-early";
const HOST: &str = "jobs";
const OWNER: u64 = 1;
const TOOL: &str = "test.gated";
/// How long quiet waits for the workers that can finish to finish.
const SETTLE: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Action {
    /// `job` is filled in by the model's `act`, so concurrent starts stay deterministic.
    Start {
        job: u32,
    },
    Finish {
        job: u32,
        ok: bool,
    },
    Cancel {
        job: u32,
    },
    Status {
        job: u32,
    },
    Result {
        job: u32,
    },
}

/// Every reply is the same: what the store answered is recorded by the host and judged at quiet
/// (a racing worker makes a single answer timing-dependent), so replays compare equal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Ack {
    Ok,
}

/// One answer the store gave about a job, in the order the job's actions ran.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
enum Seen {
    /// The job's worker had returned by then, so the job had its terminal status.
    WorkerReturned,
    Status(String),
    CancelAccepted,
    CancelRefused(String),
    Result {
        is_error: bool,
        text: String,
    },
    NoResult(String),
    /// `job_status` did not know the job: the store dropped a record it must keep.
    NoStatus(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
enum Gate {
    Closed,
    Done { ok: bool },
}

/// What a [`ToolHandler`] points at.
type ToolFn = dyn Fn(&CallCtx, Option<&serde_json::value::RawValue>) -> ToolResult + Send + Sync;

struct Job {
    id: String,
    gate: Gate,
    /// The job's tool, alive while the store holds it (queued) or a worker runs it.
    handler: Weak<ToolFn>,
    seen: Vec<Seen>,
}

#[derive(Default)]
struct Jobs {
    jobs: BTreeMap<u32, Job>,
    /// Starts the store refused (at its live limit, say), which are not jobs.
    refused: Vec<String>,
}

struct Sequential(Mutex<u64>);

impl IdGen for Sequential {
    fn next(&self) -> String {
        let mut n = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        *n += 1;
        format!("job-{n}")
    }
}

struct JobsApp {
    store: Arc<JobStore>,
    jobs: Arc<Mutex<Jobs>>,
    /// One action per job at a time, so each job's answers are recorded in the order given.
    per_job: Mutex<BTreeMap<u32, Arc<Mutex<()>>>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn expected_text(job: u32) -> String {
    tool_text(&serde_json::json!({ "job": job })).text()
}

impl JobsApp {
    fn open(bug: bool) -> JobsApp {
        let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(Timestamp::from_second(1_767_225_600).unwrap_or(Timestamp::UNIX_EPOCH)));
        let mut cfg = JobConfig {
            clock: Arc::clone(&clock),
            progress_clock: clock,
            ids: Arc::new(Sequential(Mutex::new(0))),
            ..JobConfig::default()
        };
        if bug {
            cfg.max_finished = 1;
        }
        JobsApp { store: JobStore::new(cfg), jobs: Arc::default(), per_job: Mutex::default() }
    }

    fn job_lock(&self, job: u32) -> Arc<Mutex<()>> {
        Arc::clone(lock(&self.per_job).entry(job).or_default())
    }

    fn id(&self, job: u32) -> Option<String> {
        lock(&self.jobs).jobs.get(&job).map(|j| j.id.clone())
    }

    fn see(&self, job: u32, seen: Seen) {
        if let Some(j) = lock(&self.jobs).jobs.get_mut(&job) {
            j.seen.push(seen);
        }
    }

    /// The gated tool for `job`: it returns once the model finishes the job or the job's
    /// cancellation fires.
    fn handler(&self, job: u32) -> ToolHandler {
        let jobs = Arc::downgrade(&self.jobs);
        Arc::new(move |ctx: &CallCtx, _args| {
            loop {
                // The worker may start before `start` has recorded the job: that is a closed gate.
                let gate = jobs.upgrade().map(|j| lock(&j).jobs.get(&job).map_or(Gate::Closed, |j| j.gate));
                match gate {
                    Some(Gate::Done { ok: true }) => return tool_text(&serde_json::json!({ "job": job })),
                    Some(Gate::Done { ok: false }) => return tool_error(format!("job {job} failed")),
                    None => return tool_error("the model is gone"),
                    Some(Gate::Closed) => {}
                }
                if ctx.cancel.wait_timeout(Duration::from_millis(2)) {
                    return tool_error(format!("job {job} cancelled"));
                }
            }
        })
    }

    fn apply(&self, action: Action) -> Ack {
        match action {
            Action::Start { job } => self.start(job),
            Action::Finish { job, ok } => {
                if let Some(j) = lock(&self.jobs).jobs.get_mut(&job)
                    && j.gate == Gate::Closed
                {
                    j.gate = Gate::Done { ok };
                }
            }
            Action::Cancel { job } => self.on_job(job, |id| match self.store.cancel(OWNER, id) {
                Ok(rec) => vec![Seen::CancelAccepted, Seen::Status(rec.status.as_str().to_string())],
                Err(e) => vec![Seen::CancelRefused(e)],
            }),
            Action::Status { job } => self.status(job),
            Action::Result { job } => self.on_job(job, |id| match self.store.result(OWNER, id) {
                Ok(r) => vec![Seen::Result { is_error: r.is_error, text: r.text() }],
                Err(e) => vec![Seen::NoResult(e)],
            }),
        }
        Ack::Ok
    }

    fn status(&self, job: u32) {
        self.on_job(job, |id| match self.store.status(OWNER, id) {
            Ok(rec) => vec![Seen::Status(rec.status.as_str().to_string())],
            Err(e) => vec![Seen::NoStatus(e)],
        });
    }

    fn start(&self, job: u32) {
        let run = self.handler(job);
        let handler = Arc::downgrade(&run);
        let guard = self.job_lock(job);
        let _g = lock(&guard);
        match self.store.start(&Cancel::new(), OWNER, TOOL, "", None, run) {
            Ok(rec) => {
                let seen = vec![Seen::Status(rec.status.as_str().to_string())];
                lock(&self.jobs).jobs.insert(job, Job { id: rec.job_id, gate: Gate::Closed, handler, seen });
            }
            Err(e) => lock(&self.jobs).refused.push(e),
        }
    }

    fn on_job(&self, job: u32, f: impl FnOnce(&str) -> Vec<Seen>) {
        let Some(id) = self.id(job) else { return };
        let guard = self.job_lock(job);
        let _g = lock(&guard);
        if let Some(j) = lock(&self.jobs).jobs.get_mut(&job)
            && j.gate != Gate::Closed
            && j.handler.strong_count() == 0
            && !j.seen.contains(&Seen::WorkerReturned)
        {
            j.seen.push(Seen::WorkerReturned);
        }
        for seen in f(&id) {
            self.see(job, seen);
        }
    }

    /// How many holders each job's tool has, to tell whether a worker ended during a scan.
    fn holders(&self) -> Vec<usize> {
        lock(&self.jobs).jobs.values().map(|j| j.handler.strong_count()).collect()
    }

    /// Whether every worker that can finish has: a live tool is one still gated and not
    /// cancelled, or one queued behind such workers. A worker that ends during the scan may
    /// have just launched a queued job the scan already passed, so that scan doesn't count.
    fn quiet(&self) -> bool {
        let before = self.holders();
        self.scan() && self.holders() == before
    }

    fn scan(&self) -> bool {
        let jobs = lock(&self.jobs);
        jobs.jobs.values().all(|j| {
            if j.handler.strong_count() == 0 {
                return true;
            }
            let cancelled = j.seen.contains(&Seen::CancelAccepted);
            if j.gate == Gate::Closed && !cancelled {
                return true;
            }
            !cancelled && self.store.status(OWNER, &j.id).is_ok_and(|r| r.status_message.starts_with("queued"))
        })
    }

    /// Waits for quiet, then polls every job once, so a record the store dropped is seen at the
    /// same point whatever order the step's actions ran in. A worker that never stops (a cancel
    /// that did not reach its tool) is a `no-quiet` failure.
    fn settle(&self) -> Result<(), String> {
        let clock = SystemClock;
        let start = clock.now();
        while !self.quiet() {
            if clock.now().duration_since(start) > jiff::SignedDuration::try_from(SETTLE).unwrap_or(jiff::SignedDuration::MAX) {
                return Err(format!("a job's worker was still running after {SETTLE:?}"));
            }
            SystemSleeper.sleep(Duration::from_millis(2));
        }
        let jobs: Vec<u32> = lock(&self.jobs).jobs.keys().copied().collect();
        for job in jobs {
            self.status(job);
        }
        Ok(())
    }

    fn shut_down(&self) {
        for j in lock(&self.jobs).jobs.values_mut() {
            if j.gate == Gate::Closed {
                j.gate = Gate::Done { ok: false };
            }
        }
        self.store.close();
    }
}

fn terminal(status: &str) -> bool {
    matches!(status, "completed" | "failed" | "cancelled")
}

/// The invariants over one job's answers.
fn check_job(job: u32, gate: Gate, seen: &[Seen]) -> Result<(), Failure> {
    let mut settled: Option<&str> = None;
    let mut cancelled = false;
    let mut returned = false;
    for s in seen {
        match s {
            Seen::WorkerReturned => returned = true,
            Seen::Status(status) if returned && !terminal(status) => {
                return Err(Failure::assert("one-terminal-state", format!("job {job} is {status} after its worker returned")));
            }
            Seen::Status(status) => {
                if let Some(t) = settled
                    && t != status
                {
                    return Err(Failure::mismatch("one-terminal-state", t, status));
                }
                if cancelled && status == "completed" {
                    return Err(Failure::assert("cancelled-never-succeeds", format!("job {job} completed after its cancel was accepted")));
                }
                if terminal(status) {
                    settled = Some(status);
                }
            }
            Seen::CancelAccepted => {
                if let Some(t) = settled {
                    return Err(Failure::assert("one-terminal-state", format!("job {job} was cancelled after it was {t}")));
                }
                cancelled = true;
            }
            Seen::Result { is_error, text } => {
                if cancelled {
                    return Err(Failure::assert("cancelled-never-succeeds", format!("job {job} handed back a result after its cancel")));
                }
                let expected = match gate {
                    Gate::Done { ok: true } => (false, expected_text(job)),
                    Gate::Done { ok: false } => (true, format!("job {job} failed")),
                    Gate::Closed => (true, "a result before the job finished".to_string()),
                };
                if (*is_error, text.clone()) != expected {
                    return Err(Failure::mismatch("results-kept-until-read", expected, (is_error, text)));
                }
            }
            // One message whichever job was dropped and whichever read saw it first (a racing
            // read or quiet's poll), so a replay reports the same failure every time.
            Seen::NoResult(_) if !cancelled && (returned || settled.is_some_and(|t| t != "cancelled")) => return Err(dropped()),
            Seen::NoStatus(_) => return Err(dropped()),
            Seen::NoResult(_) | Seen::CancelRefused(_) => {}
        }
    }
    Ok(())
}

fn dropped() -> Failure {
    Failure::assert("results-kept-until-read", "the store dropped a finished job it must keep")
}

fn check_jobs(jobs: &Jobs) -> Result<(), Failure> {
    for (job, j) in &jobs.jobs {
        check_job(*job, j.gate, &j.seen)?;
    }
    if let Some(e) = jobs.refused.first() {
        return Err(Failure::assert("start", format!("a start was refused well under the limits: {e}")));
    }
    Ok(())
}

struct JobsHost;

impl Host for JobsHost {
    type App = JobsApp;
    type Action = Action;
    type Reply = Ack;
    type Snap = Value;

    fn open(&self, ctx: &HostCtx) -> Result<JobsApp, Failure> {
        Ok(JobsApp::open(ctx.bug.as_deref() == Some(BUG)))
    }

    fn act(&self, app: &mut JobsApp, action: Action, _ctx: &HostCtx) -> Result<Ack, Failure> {
        Ok(app.apply(action))
    }

    fn round(&self, app: &mut JobsApp, actions: Vec<Action>, _ctx: &HostCtx) -> Result<Vec<Ack>, Failure> {
        parallel_round(app, actions, |app: &JobsApp, action| Ok(app.apply(action)))
    }

    fn settle(&self, app: &mut JobsApp, _ctx: &HostCtx) -> Result<(), String> {
        app.settle()
    }

    fn close(&self, app: JobsApp, _ctx: &HostCtx) {
        app.shut_down();
    }
}

#[derive(Debug, Default, Serialize)]
struct JobsState {
    started: u32,
    finished: Vec<u32>,
}

struct JobsTest;

impl Test for JobsTest {
    type State = JobsState;
    type Action = Action;

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "mcp-jobs".to_owned(),
            description: Some("detached jobs: start, finish, cancel, poll and read in any order".to_owned()),
            max_steps: Some(12),
            bug: Some(BUG.to_owned()),
            services: None,
            hosts: vec![HOST.to_owned()],
            concurrency: Some(2),
            allow_pending: None,
            processes: None,
        }
    }

    fn hosts(&self) -> Hosts {
        Hosts::new().host(HOST, JobsHost)
    }

    fn state(&self) -> JobsState {
        JobsState::default()
    }

    fn choices(&self, w: &World<'_, JobsState>) -> Vec<Choice<Action>> {
        let mut out = vec![Choice::exact(Action::Start { job: 0 }).weight(3)];
        for job in 1..=w.state.started {
            if !w.state.finished.contains(&job) {
                out.push(Choice::exact(Action::Finish { job, ok: true }).weight(2));
                out.push(Choice::exact(Action::Finish { job, ok: false }));
            }
            out.push(Choice::exact(Action::Cancel { job }));
            out.push(Choice::exact(Action::Status { job }));
            out.push(Choice::exact(Action::Result { job }).weight(2));
        }
        out
    }

    fn act(&self, w: &mut World<'_, JobsState>, action: Action) -> Result<(), Failure> {
        let action = match action {
            Action::Start { .. } => {
                w.state.started += 1;
                Action::Start { job: w.state.started }
            }
            Action::Finish { job, ok } => {
                w.state.finished.push(job);
                Action::Finish { job, ok }
            }
            other => other,
        };
        w.send(HOST, action);
        Ok(())
    }

    fn reply(&self, _w: &mut World<'_, JobsState>, _sent: &Sent, reply: Value) -> Result<(), Failure> {
        let _: Ack = serde_json::from_value(reply).map_err(|e| Failure::assert("reply", format!("not an ack: {e}")))?;
        Ok(())
    }

    fn check(&self, w: &World<'_, JobsState>) -> Result<(), Failure> {
        check_jobs(&lock(&w.app::<JobsApp>(HOST).jobs))
    }
}

fn main() {
    let tests: Vec<Box<dyn tear_host::ErasedTest>> = vec![Box::new(JobsTest)];
    if let Err(err) = tear_host::serve_tests(tests) {
        eprintln!("spectra-mcp-tear: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(app: &JobsApp, actions: &[Action]) -> Result<(), Failure> {
        for a in actions {
            app.apply(*a);
            app.settle().map_err(|e| Failure::assert("no-quiet", e))?;
            check_jobs(&lock(&app.jobs))?;
        }
        Ok(())
    }

    #[test]
    fn jobs_finish_cancel_and_keep_their_results() {
        let app = JobsApp::open(false);
        run(
            &app,
            &[
                Action::Start { job: 1 },
                Action::Start { job: 2 },
                Action::Start { job: 3 },
                Action::Status { job: 3 },
                Action::Cancel { job: 1 },
                Action::Finish { job: 2, ok: true },
                Action::Finish { job: 3, ok: false },
                Action::Status { job: 2 },
                Action::Result { job: 2 },
                Action::Result { job: 2 },
                Action::Result { job: 3 },
                Action::Status { job: 1 },
                Action::Result { job: 1 },
                Action::Finish { job: 1, ok: true },
                Action::Status { job: 1 },
            ],
        )
        .expect("the store keeps its promises");
        let jobs = lock(&app.jobs);
        // Quiet polls every job after each action, so the last answer is a status.
        assert!(jobs.jobs[&2].seen.contains(&Seen::Result { is_error: false, text: expected_text(2) }));
        assert_eq!(jobs.jobs[&2].seen.last(), Some(&Seen::Status("completed".into())));
        assert_eq!(jobs.jobs[&1].seen.last(), Some(&Seen::Status("cancelled".into())));
        drop(jobs);
        app.shut_down();
    }

    #[test]
    fn the_planted_bug_drops_an_unread_result() {
        let app = JobsApp::open(true);
        let err = run(
            &app,
            &[
                Action::Start { job: 1 },
                Action::Start { job: 2 },
                Action::Finish { job: 1, ok: true },
                Action::Finish { job: 2, ok: true },
                Action::Status { job: 1 },
                Action::Result { job: 1 },
            ],
        )
        .expect_err("the first result is evicted unread");
        assert_eq!(err.name.as_deref(), Some("results-kept-until-read"));
        assert_eq!(err.message, dropped().message);
        app.shut_down();
    }

    #[test]
    fn a_completed_job_after_its_cancel_is_caught() {
        let seen = [Seen::Status("working".into()), Seen::CancelAccepted, Seen::Status("completed".into())];
        let err = check_job(1, Gate::Done { ok: true }, &seen).expect_err("a cancelled job never completes");
        assert_eq!(err.name.as_deref(), Some("cancelled-never-succeeds"));
    }
}
