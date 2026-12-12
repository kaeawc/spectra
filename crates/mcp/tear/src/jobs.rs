//! Model 2: the MCP server's detached jobs (`job_start`, `job_status`, `job_cancel`,
//! `job_result`) on the real `JobStore`, with a fake clock and one owner. Every job's tool blocks
//! until the test finishes it (with a result or an error) or it is cancelled, so starts, cancels,
//! polls and finishes land in any order, and queued jobs (two run at once) start as slots free.
//!
//! The oracle keeps what the store reports only one job at a time: each job's status, whether its
//! tool has been released, which jobs hold a slot and the queue order. Invariants: a job reaches
//! one terminal state and keeps it; a cancelled job never reports success; queued jobs run in
//! start order; a finished job's result stays readable, read after read, until its ttl.
//!
//! Planted bug `result-dropped`: the store runs with a zero ttl, the regression where a config
//! change makes finished jobs vanish before `job_result` reads them.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use spectra_base::clock::FakeClock;
use spectra_base::idgen::Sequence;
use spectra_mcp::jobs::{JobConfig, JobStore, UNKNOWN_JOB};
use spectra_mcp::result::Content;
use spectra_mcp::{Cancel, ToolHandler, ToolResult, tool_error};
use tear_host::{Choice, Failure, Host, HostCtx, Hosts, Sent, Test, TestInfo, World, expect_eq};

const HOST: &str = "jobs";
const OWNER: u64 = 1;
const MAX_LIVE: usize = 4;
const MAX_CONCURRENT: usize = 2;
const TTL_SECS: u64 = 60;
const BUG: &str = "result-dropped";
/// How long `settle` waits for released and cancelled tools to return.
const SETTLE_DEADLINE: Duration = Duration::from_secs(5);
/// How often a blocked tool looks for its release.
const TOOL_POLL: Duration = Duration::from_millis(1);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Action {
    Start,
    /// Let job `job`'s tool return: a result when `ok`, else a tool error.
    Finish {
        job: usize,
        ok: bool,
    },
    Cancel {
        job: usize,
    },
    Status {
        job: usize,
    },
    Result {
        job: usize,
    },
    Advance {
        secs: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reply {
    Started {
        job: usize,
    },
    Refused,
    Released,
    Status {
        status: String,
    },
    Unknown,
    /// `job_cancel` on a job that already finished.
    Already {
        status: String,
    },
    Result {
        text: String,
        is_error: bool,
    },
    /// `job_result` before there is a result (still working, or cancelled).
    NoResult {
        status: String,
    },
    Advanced,
}

/// One job's tool: blocks until released or cancelled.
#[derive(Default)]
struct Gate {
    release: Mutex<Option<bool>>,
    entered: AtomicBool,
    exited: AtomicBool,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn result_text(job: usize, ok: bool) -> String {
    if ok { format!("job {job} done") } else { format!("job {job} failed") }
}

fn tool(job: usize, gate: Arc<Gate>) -> ToolHandler {
    Arc::new(move |ctx, _args| {
        gate.entered.store(true, Ordering::SeqCst);
        let res = loop {
            if let Some(ok) = *lock(&gate.release) {
                let text = result_text(job, ok);
                break if ok { ToolResult { content: vec![Content::Text(text)], ..ToolResult::default() } } else { tool_error(text) };
            }
            if ctx.cancel.wait_timeout(TOOL_POLL) {
                break tool_error("cancelled");
            }
        };
        gate.exited.store(true, Ordering::SeqCst);
        res
    })
}

pub struct App {
    store: Arc<JobStore>,
    clock: Arc<FakeClock>,
    /// Started jobs' ids and gates, in start order.
    jobs: Vec<(String, Arc<Gate>)>,
}

impl App {
    fn apply(&mut self, action: Action) -> Reply {
        match action {
            Action::Start => {
                let job = self.jobs.len();
                let gate = Arc::new(Gate::default());
                match self.store.start(&Cancel::new(), OWNER, "tear", "", None, tool(job, Arc::clone(&gate))) {
                    Ok(rec) => {
                        self.jobs.push((rec.job_id, gate));
                        Reply::Started { job }
                    }
                    Err(_) => Reply::Refused,
                }
            }
            Action::Finish { job, ok } => {
                if let Some((_, gate)) = self.jobs.get(job) {
                    *lock(&gate.release) = Some(ok);
                }
                Reply::Released
            }
            Action::Cancel { job } => match self.store.cancel(OWNER, self.id(job)) {
                Ok(rec) => Reply::Status { status: rec.status.as_str().to_string() },
                Err(e) if e == UNKNOWN_JOB => Reply::Unknown,
                Err(e) => Reply::Already { status: e.rsplit(' ').next().unwrap_or_default().to_string() },
            },
            Action::Status { job } => self.status(job),
            Action::Result { job } => match self.store.result(OWNER, self.id(job)) {
                Ok(r) => Reply::Result { text: r.text(), is_error: r.is_error },
                Err(e) if e == UNKNOWN_JOB => Reply::Unknown,
                Err(_) => match self.status(job) {
                    Reply::Status { status } => Reply::NoResult { status },
                    other => other,
                },
            },
            Action::Advance { secs } => {
                self.clock.advance(Duration::from_secs(secs));
                Reply::Advanced
            }
        }
    }

    fn id(&self, job: usize) -> &str {
        self.jobs.get(job).map_or("", |(id, _)| id.as_str())
    }

    fn status(&self, job: usize) -> Reply {
        match self.store.status(OWNER, self.id(job)) {
            Ok(rec) => Reply::Status { status: rec.status.as_str().to_string() },
            Err(_) => Reply::Unknown,
        }
    }

    /// Whether every released or cancelled tool has returned and every free slot has taken the
    /// next queued job: what the store looks like once its workers are idle.
    fn settled(&self) -> bool {
        let mut running = 0;
        let mut queued = 0;
        for (id, gate) in &self.jobs {
            let Ok(rec) = self.store.status(OWNER, id) else { continue };
            let released = lock(&gate.release).is_some();
            let entered = gate.entered.load(Ordering::SeqCst);
            let exited = gate.exited.load(Ordering::SeqCst);
            match (rec.status.as_str(), rec.status_message.starts_with("queued")) {
                ("working", true) => queued += 1,
                ("working", false) => {
                    if released || !entered {
                        return false;
                    }
                    running += 1;
                }
                _ => {
                    if entered && !exited {
                        return false;
                    }
                }
            }
        }
        queued == 0 || running == MAX_CONCURRENT
    }
}

pub struct JobsHost;

impl Host for JobsHost {
    type App = App;
    type Action = Action;
    type Reply = Reply;
    type Snap = Value;

    fn open(&self, ctx: &HostCtx) -> Result<App, Failure> {
        let start = jiff::Timestamp::from_second(1_767_225_600).map_err(|e| Failure::assert("open", e.to_string()))?;
        let clock = Arc::new(FakeClock::new(start));
        let ttl = if ctx.bug.as_deref() == Some(BUG) { Duration::ZERO } else { Duration::from_secs(TTL_SECS) };
        let store = JobStore::new(JobConfig {
            clock: clock.clone(),
            progress_clock: clock.clone(),
            ids: Arc::new(Sequence::new("job")),
            max_live: MAX_LIVE,
            max_concurrent: MAX_CONCURRENT,
            ttl,
            shutdown_wait: Duration::from_secs(2),
            ..JobConfig::default()
        });
        Ok(App { store, clock, jobs: Vec::new() })
    }

    fn act(&self, app: &mut App, action: Action, _ctx: &HostCtx) -> Result<Reply, Failure> {
        Ok(app.apply(action))
    }

    fn observe(&self, app: &App, _ctx: &HostCtx) -> Option<Value> {
        let jobs: Vec<Value> = app.jobs.iter().map(|(id, _)| json!(id)).collect();
        Some(json!({ "jobs": jobs }))
    }

    fn settle(&self, app: &mut App, _ctx: &HostCtx) -> Result<(), String> {
        let start = Instant::now();
        while !app.settled() {
            if start.elapsed() > SETTLE_DEADLINE {
                return Err("job workers did not go idle".to_string());
            }
            std::thread::sleep(TOOL_POLL);
        }
        Ok(())
    }

    fn close(&self, app: App, _ctx: &HostCtx) {
        app.store.close();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Status {
    Working,
    Completed,
    Failed,
    Cancelled,
}

impl Status {
    fn as_str(self) -> &'static str {
        match self {
            Status::Working => "working",
            Status::Completed => "completed",
            Status::Failed => "failed",
            Status::Cancelled => "cancelled",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Job {
    pub status: Status,
    pub released: Option<bool>,
    pub running: bool,
    /// Clock seconds when it reached its terminal status.
    pub finished: u64,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct State {
    pub now: u64,
    pub jobs: Vec<Job>,
    pub running: usize,
    pub queue: VecDeque<usize>,
    pub expected: Option<Reply>,
}

impl State {
    /// Whether `job` has expired: finished and its ttl has passed (the store sweeps it then).
    fn gone(&self, job: usize) -> bool {
        self.jobs.get(job).is_none_or(|j| j.status != Status::Working && j.finished + TTL_SECS <= self.now)
    }

    fn visible(&self, job: usize) -> Option<&Job> {
        if self.gone(job) { None } else { self.jobs.get(job) }
    }

    fn finish(&mut self, job: usize, status: Status) {
        let now = self.now;
        let j = &mut self.jobs[job];
        j.status = status;
        j.finished = now;
        if j.running {
            j.running = false;
            self.running -= 1;
            self.launch_next();
        }
    }

    /// Fills free slots from the queue, in start order; a job already released finishes at once.
    fn launch_next(&mut self) {
        while self.running < MAX_CONCURRENT {
            let Some(next) = self.queue.pop_front() else { return };
            self.jobs[next].running = true;
            self.running += 1;
            if let Some(ok) = self.jobs[next].released {
                self.finish(next, if ok { Status::Completed } else { Status::Failed });
            }
        }
    }

    fn start(&mut self) -> Reply {
        let live = self.jobs.iter().filter(|j| j.status == Status::Working).count();
        if live >= MAX_LIVE {
            return Reply::Refused;
        }
        let job = self.jobs.len();
        let running = self.running < MAX_CONCURRENT;
        self.jobs.push(Job { status: Status::Working, released: None, running, finished: 0 });
        if running {
            self.running += 1;
        } else {
            self.queue.push_back(job);
        }
        Reply::Started { job }
    }

    fn release(&mut self, job: usize, ok: bool) -> Reply {
        let j = &mut self.jobs[job];
        j.released = Some(ok);
        if j.running {
            self.finish(job, if ok { Status::Completed } else { Status::Failed });
        }
        Reply::Released
    }

    fn cancel(&mut self, job: usize) -> Reply {
        let Some(j) = self.visible(job) else { return Reply::Unknown };
        if j.status != Status::Working {
            return Reply::Already { status: j.status.as_str().to_string() };
        }
        self.queue.retain(|q| *q != job);
        self.finish(job, Status::Cancelled);
        Reply::Status { status: Status::Cancelled.as_str().to_string() }
    }

    fn result(&self, job: usize) -> Reply {
        let Some(j) = self.visible(job) else { return Reply::Unknown };
        match (j.status, j.released) {
            (Status::Completed | Status::Failed, Some(ok)) => Reply::Result { text: result_text(job, ok), is_error: !ok },
            (s, _) => Reply::NoResult { status: s.as_str().to_string() },
        }
    }

    fn status(&self, job: usize) -> Reply {
        self.visible(job).map_or(Reply::Unknown, |j| Reply::Status { status: j.status.as_str().to_string() })
    }

    fn apply(&mut self, action: &Action) -> Reply {
        match *action {
            Action::Start => self.start(),
            Action::Finish { job, ok } => self.release(job, ok),
            Action::Cancel { job } => self.cancel(job),
            Action::Status { job } => self.status(job),
            Action::Result { job } => self.result(job),
            Action::Advance { secs } => {
                self.now += secs;
                Reply::Advanced
            }
        }
    }
}

pub struct JobsTest;

impl Test for JobsTest {
    type State = State;
    type Action = Action;

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "mcp-jobs".to_owned(),
            description: Some(
                "detached jobs reach one terminal state, a cancelled job never succeeds, and results stay readable until their ttl"
                    .to_owned(),
            ),
            max_steps: Some(12),
            bug: Some(BUG.to_owned()),
            services: None,
            hosts: vec![HOST.to_owned()],
            concurrency: None,
            allow_pending: None,
            processes: None,
        }
    }

    fn hosts(&self) -> Hosts {
        Hosts::new().host(HOST, JobsHost)
    }

    fn state(&self) -> State {
        State::default()
    }

    fn choices(&self, w: &World<'_, State>) -> Vec<Choice<Action>> {
        let mut out = vec![Choice::exact(Action::Start).weight(4), Choice::exact(Action::Advance { secs: 25 })];
        for (job, j) in w.state.jobs.iter().enumerate() {
            if w.state.gone(job) {
                continue;
            }
            if j.status == Status::Working {
                if j.released.is_none() {
                    out.push(Choice::exact(Action::Finish { job, ok: true }).weight(2));
                    out.push(Choice::exact(Action::Finish { job, ok: false }));
                }
                out.push(Choice::exact(Action::Cancel { job }));
            } else {
                out.push(Choice::exact(Action::Cancel { job }));
            }
            out.push(Choice::exact(Action::Status { job }));
            out.push(Choice::exact(Action::Result { job }).weight(2));
        }
        out
    }

    fn act(&self, w: &mut World<'_, State>, action: Action) -> Result<(), Failure> {
        w.state.expected = Some(w.state.apply(&action));
        w.send(HOST, action);
        Ok(())
    }

    fn reply(&self, w: &mut World<'_, State>, _sent: &Sent, reply: Value) -> Result<(), Failure> {
        let reply: Reply =
            serde_json::from_value(reply).map_err(|e| Failure::assert("reply", format!("the reply isn't a job reply: {e}")))?;
        let expected = w.state.expected.take();
        expect_eq!("reply", Some(reply), expected);
        Ok(())
    }

    fn check(&self, w: &World<'_, State>) -> Result<(), Failure> {
        let app = w.app::<App>(HOST);
        let observed: Vec<Reply> = (0..app.jobs.len()).map(|job| app.status(job)).collect();
        let expected: Vec<Reply> = (0..w.state.jobs.len()).map(|job| w.state.status(job)).collect();
        expect_eq!("job-statuses", observed, expected);
        Ok(())
    }
}
