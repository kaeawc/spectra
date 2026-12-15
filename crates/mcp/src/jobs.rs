//! Detached jobs (Go's `jobStore`): `job_start` runs a slow tool in the background, outside the
//! call slot, for the session that started it.
//!
//! Statuses are the MCP Tasks extension's task statuses, and a record's fields follow its task
//! object (`taskId` becomes `jobId`), so a job maps onto a task once the SDKs support it.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use jiff::Timestamp;
use serde::Serialize;
use serde_json::value::RawValue;
use spectra_base::clock::{Clock, SystemClock};
use spectra_base::gojson::{self, GoTime};
use spectra_base::idgen::{IdGen, OsRandom, UuidGen};

use crate::ctx::{CallCtx, Cancel, PROGRESS_EVERY, Progress, ProgressUpdate, lock};
use crate::registry::ToolHandler;
use crate::result::{ToolResult, tool_error};
use crate::wire::go_duration;

/// A job's status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobStatus {
    Working,
    /// Part of the Tasks status set; no wrapped tool asks for input, so no job enters it.
    InputRequired,
    Completed,
    Failed,
    Cancelled,
}

impl JobStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            JobStatus::Working => "working",
            JobStatus::InputRequired => "input_required",
            JobStatus::Completed => "completed",
            JobStatus::Failed => "failed",
            JobStatus::Cancelled => "cancelled",
        }
    }
}

impl Serialize for JobStatus {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

/// The owner of a job: the session that started it. Another session's jobs are unknown to it.
pub type Owner = u64;

/// Bounds and seams of the store. [`JobConfig::default`] is Go's defaults on the real clock.
#[derive(Clone)]
pub struct JobConfig {
    /// Times records (fixed in tests and recordings).
    pub clock: Arc<dyn Clock>,
    /// Times the progress a job's tool reports: wall time even when `clock` is fixed.
    pub progress_clock: Arc<dyn Clock>,
    /// Mints job ids (Go: 16 random bytes as hex).
    pub ids: Arc<dyn IdGen>,
    /// Jobs working (queued or running) at once; `job_start` refuses one more.
    pub max_live: usize,
    /// Jobs running at once; the rest wait in start order.
    pub max_concurrent: usize,
    /// Finished jobs kept for `job_result`; the oldest go first.
    pub max_finished: usize,
    /// How long a finished job stays retrievable.
    pub ttl: Duration,
    pub poll_interval: Duration,
    /// One job's result text; a larger result fails the job.
    pub max_result_bytes: usize,
    /// Result text kept across finished jobs.
    pub max_retained_bytes: usize,
    /// How long closing waits for cancelled jobs to return.
    pub shutdown_wait: Duration,
    /// A job's raw arguments, held until it runs.
    pub max_args_bytes: usize,
}

impl Default for JobConfig {
    fn default() -> Self {
        JobConfig {
            clock: Arc::new(SystemClock),
            progress_clock: Arc::new(SystemClock),
            ids: Arc::new(UuidGen::<OsRandom>::default()),
            max_live: 32,
            max_concurrent: 2,
            max_finished: 32,
            ttl: Duration::from_secs(15 * 60),
            poll_interval: Duration::from_secs(1),
            max_result_bytes: 4 << 20,
            max_retained_bytes: 32 << 20,
            shutdown_wait: Duration::from_secs(5),
            max_args_bytes: 1 << 20,
        }
    }
}

/// The latest progress the wrapped tool reported.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct JobProgress {
    pub progress: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub total: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub message: String,
}

/// A job's public state; `ttl` and `pollInterval` are milliseconds.
#[derive(Clone, Debug, Serialize)]
pub struct JobRecord {
    #[serde(rename = "jobId")]
    pub job_id: String,
    pub tool: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub operation: String,
    pub status: JobStatus,
    #[serde(rename = "statusMessage", skip_serializing_if = "gojson::is_empty")]
    pub status_message: String,
    #[serde(rename = "createdAt")]
    pub created_at: GoTime,
    #[serde(rename = "lastUpdatedAt")]
    pub last_updated_at: GoTime,
    pub ttl: i64,
    #[serde(rename = "pollInterval")]
    pub poll_interval: i64,
    #[serde(rename = "expiresAt", skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<GoTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub progress: Option<JobProgress>,
    /// True once `job_result` returns the tool's result.
    #[serde(rename = "resultAvailable")]
    pub result_available: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct JobList {
    pub jobs: Vec<JobRecord>,
}

/// Go's `errUnknownJob`.
pub const UNKNOWN_JOB: &str = "unknown job_id (jobs are visible only to the session that started them, and expire after their ttl)";

struct Job {
    id: String,
    tool: String,
    op: String,
    owner: Owner,
    /// What only a job that has yet to run needs; dropped once it runs or is cancelled.
    args: Option<Box<RawValue>>,
    run: Option<ToolHandler>,
    cancel: Cancel,
    status: JobStatus,
    msg: String,
    created: Timestamp,
    updated: Timestamp,
    finished: Timestamp,
    progress: Option<JobProgress>,
    result: Option<ToolResult>,
    size: usize,
    /// Start order, which breaks ties between equal timestamps.
    seq: u64,
}

#[derive(Default)]
struct State {
    jobs: HashMap<String, Job>,
    running: usize,
    /// Workers not yet returned, which closing waits for.
    workers: usize,
    queue: VecDeque<String>,
    closed: bool,
    seq: u64,
}

/// The store. Shared by the session's job tool calls and the job workers.
pub struct JobStore {
    cfg: JobConfig,
    state: Mutex<State>,
    idle: Condvar,
}

fn ms(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

fn add(t: Timestamp, d: Duration) -> Timestamp {
    jiff::SignedDuration::try_from(d).ok().and_then(|s| t.checked_add(s).ok()).unwrap_or(Timestamp::MAX)
}

impl JobStore {
    pub fn new(cfg: JobConfig) -> Arc<JobStore> {
        Arc::new(JobStore { cfg, state: Mutex::new(State::default()), idle: Condvar::new() })
    }

    pub fn config(&self) -> &JobConfig {
        &self.cfg
    }

    fn now(&self) -> Timestamp {
        self.cfg.clock.now()
    }

    /// Registers a job and runs it in the background; returns at once. `request` is the
    /// `job_start` call's cancellation: a request already cancelled registers nothing, and once
    /// registered the job no longer depends on it.
    pub fn start(
        self: &Arc<Self>,
        request: &Cancel,
        owner: Owner,
        tool: &str,
        op: &str,
        args: Option<Box<RawValue>>,
        run: ToolHandler,
    ) -> Result<JobRecord, String> {
        let n = args.as_ref().map_or(0, |a| a.get().len());
        if n > self.cfg.max_args_bytes {
            return Err(format!("arguments are {n} bytes, over the {}-byte job limit", self.cfg.max_args_bytes));
        }
        let id = self.cfg.ids.next();
        let mut st = lock(&self.state);
        if request.is_cancelled() {
            return Err("context canceled".to_string());
        }
        if st.closed {
            return Err("the server is shutting down".to_string());
        }
        let now = self.now();
        self.sweep(&mut st, now);
        let live = st.jobs.values().filter(|j| j.status == JobStatus::Working).count();
        if live >= self.cfg.max_live {
            return Err(format!("{live} jobs are already working (the limit); wait for one to finish or cancel one"));
        }
        st.seq += 1;
        let job = Job {
            id: id.clone(),
            tool: tool.to_string(),
            op: op.to_string(),
            owner,
            args,
            run: Some(run),
            cancel: Cancel::new(),
            status: JobStatus::Working,
            msg: String::new(),
            created: now,
            updated: now,
            finished: now,
            progress: None,
            result: None,
            size: 0,
            seq: st.seq,
        };
        st.jobs.insert(id.clone(), job);
        if st.running < self.cfg.max_concurrent {
            self.launch(&mut st, &id);
        } else {
            st.queue.push_back(id.clone());
            let behind = st.running + st.queue.len() - 1;
            if let Some(j) = st.jobs.get_mut(&id) {
                j.msg = format!("queued behind {behind} job(s); at most {} run at once", self.cfg.max_concurrent);
            }
        }
        Ok(self.record(&st.jobs[&id]))
    }

    /// Hands the job's handler and arguments to a worker and drops them from the job.
    fn launch(self: &Arc<Self>, st: &mut State, id: &str) {
        let Some(j) = st.jobs.get_mut(id) else { return };
        let (Some(run), args) = (j.run.take(), j.args.take()) else { return };
        j.msg = "running".to_string();
        let cancel = j.cancel.clone();
        st.running += 1;
        st.workers += 1;
        let store = Arc::clone(self);
        let id = id.to_string();
        std::thread::spawn(move || store.execute(&id, &cancel, &run, args.as_deref()));
    }

    fn launch_next(self: &Arc<Self>, st: &mut State) {
        while st.running < self.cfg.max_concurrent && !st.closed {
            let Some(id) = st.queue.pop_front() else { return };
            self.launch(st, &id);
        }
    }

    fn execute(self: &Arc<Self>, id: &str, cancel: &Cancel, run: &ToolHandler, args: Option<&RawValue>) {
        let res = self.call(id, cancel, run, args);
        let mut st = lock(&self.state);
        st.running -= 1;
        self.finish(&mut st, id, cancel, res);
        self.launch_next(&mut st);
        st.workers -= 1;
        self.idle.notify_all();
    }

    /// Runs the handler with a reporter that records into the job.
    fn call(self: &Arc<Self>, id: &str, cancel: &Cancel, run: &ToolHandler, args: Option<&RawValue>) -> ToolResult {
        let store = Arc::downgrade(self);
        let job_id = id.to_string();
        let sink = Box::new(move |u: ProgressUpdate| {
            if let Some(store) = store.upgrade() {
                store.update(&job_id, JobProgress { progress: u.progress, total: u.total, message: u.message });
            }
        });
        let ctx = CallCtx {
            cancel: cancel.clone(),
            progress: Some(Arc::new(Progress::new(sink, Arc::clone(&self.cfg.progress_clock), PROGRESS_EVERY))),
        };
        let tool = lock(&self.state).jobs.get(id).map(|j| j.tool.clone()).unwrap_or_default();
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&ctx, args))) {
            Ok(res) => res,
            Err(p) => {
                let msg =
                    p.downcast_ref::<&str>().map(|s| (*s).to_string()).or_else(|| p.downcast_ref::<String>().cloned()).unwrap_or_default();
                tool_error(format!("{tool} panicked: {msg}"))
            }
        }
    }

    fn update(&self, id: &str, p: JobProgress) {
        let mut st = lock(&self.state);
        let now = self.now();
        if let Some(j) = st.jobs.get_mut(id)
            && j.status == JobStatus::Working
        {
            j.progress = Some(p);
            j.updated = now;
        }
    }

    /// Moves a job to its terminal status; a job already cancelled drops what its tool returned.
    fn finish(&self, st: &mut State, id: &str, cancel: &Cancel, res: ToolResult) {
        let now = self.now();
        let max = self.cfg.max_result_bytes;
        let Some(j) = st.jobs.get_mut(id) else { return };
        if j.status != JobStatus::Working {
            return;
        }
        j.updated = now;
        j.finished = now;
        let size = res.text_len();
        if cancel.is_cancelled() {
            (j.status, j.msg) = (JobStatus::Cancelled, "cancelled: the server shut down".to_string());
        } else if size > max {
            j.status = JobStatus::Failed;
            j.msg = format!("result is {size} bytes, over the {max}-byte job limit; narrow the arguments or call {} directly", j.tool);
        } else if res.is_error {
            (j.status, j.msg, j.size) = (JobStatus::Failed, "the tool returned an error; job_result has it".to_string(), size);
            j.result = Some(res);
        } else {
            (j.status, j.msg, j.size) = (JobStatus::Completed, String::new(), size);
            j.result = Some(res);
        }
        self.sweep(st, now);
    }

    /// Drops finished jobs past their ttl, then the oldest finished jobs while too many are kept
    /// or their results hold too many bytes.
    fn sweep(&self, st: &mut State, now: Timestamp) {
        let ttl = self.cfg.ttl;
        st.jobs.retain(|_, j| j.status == JobStatus::Working || add(j.finished, ttl) > now);
        let mut finished: Vec<(Timestamp, u64, String, usize)> =
            st.jobs.values().filter(|j| j.status != JobStatus::Working).map(|j| (j.finished, j.seq, j.id.clone(), j.size)).collect();
        finished.sort();
        let mut bytes: usize = finished.iter().map(|f| f.3).sum();
        let mut count = finished.len();
        for (_, _, id, size) in finished {
            if count <= self.cfg.max_finished && bytes <= self.cfg.max_retained_bytes {
                break;
            }
            st.jobs.remove(&id);
            bytes -= size;
            count -= 1;
        }
    }

    fn record(&self, j: &Job) -> JobRecord {
        JobRecord {
            job_id: j.id.clone(),
            tool: j.tool.clone(),
            operation: j.op.clone(),
            status: j.status,
            status_message: j.msg.clone(),
            created_at: GoTime::utc(j.created),
            last_updated_at: GoTime::utc(j.updated),
            ttl: ms(self.cfg.ttl),
            poll_interval: ms(self.cfg.poll_interval),
            expires_at: (j.status != JobStatus::Working).then(|| GoTime::utc(add(j.finished, self.cfg.ttl))),
            progress: j.progress.clone(),
            result_available: j.result.is_some(),
        }
    }

    fn lookup<'a>(&self, st: &'a mut State, owner: Owner, id: &str) -> Result<&'a mut Job, String> {
        self.sweep(st, self.now());
        match st.jobs.get_mut(id) {
            Some(j) if j.owner == owner => Ok(j),
            _ => Err(UNKNOWN_JOB.to_string()),
        }
    }

    pub fn status(&self, owner: Owner, id: &str) -> Result<JobRecord, String> {
        let mut st = lock(&self.state);
        let j = self.lookup(&mut st, owner, id)?;
        Ok(self.record(j))
    }

    /// The wrapped tool's result once the job has one.
    pub fn result(&self, owner: Owner, id: &str) -> Result<ToolResult, String> {
        let poll = go_duration(i64::try_from(self.cfg.poll_interval.as_nanos()).unwrap_or(i64::MAX));
        let mut st = lock(&self.state);
        let j = self.lookup(&mut st, owner, id)?;
        match (&j.result, j.status) {
            (Some(r), _) => Ok(r.clone()),
            (None, JobStatus::Working) => Err(format!("job {id} is still working; poll job_status (every {poll})")),
            (None, s) => Err(format!("job {id} is {} with no result: {}", s.as_str(), j.msg)),
        }
    }

    /// A job's record and stored result, taken together and without consuming the result:
    /// `result()` errors while the job still works, which task polling must not.
    pub fn snapshot(&self, owner: Owner, id: &str) -> Result<(JobRecord, Option<ToolResult>), String> {
        let mut st = lock(&self.state);
        let j = self.lookup(&mut st, owner, id)?;
        Ok((self.record(j), j.result.clone()))
    }

    /// Stops a working job: it is cancelled at once and its tool's context ends; a queued job
    /// never runs.
    pub fn cancel(&self, owner: Owner, id: &str) -> Result<JobRecord, String> {
        let now = self.now();
        let mut st = lock(&self.state);
        let j = self.lookup(&mut st, owner, id)?;
        if j.status != JobStatus::Working {
            return Err(format!("job {id} is already {}", j.status.as_str()));
        }
        (j.status, j.msg, j.updated, j.finished) = (JobStatus::Cancelled, "cancelled by the client".to_string(), now, now);
        j.cancel.cancel();
        j.args = None;
        j.run = None;
        let rec = self.record(j);
        st.queue.retain(|q| q != id);
        Ok(rec)
    }

    /// The owner's jobs, oldest first.
    pub fn list(&self, owner: Owner) -> JobList {
        let mut st = lock(&self.state);
        self.sweep(&mut st, self.now());
        let mut jobs: Vec<(&Job, JobRecord)> = st.jobs.values().filter(|j| j.owner == owner).map(|j| (j, self.record(j))).collect();
        jobs.sort_by(|a, b| a.0.created.cmp(&b.0.created).then_with(|| a.0.id.cmp(&b.0.id)));
        JobList { jobs: jobs.into_iter().map(|(_, r)| r).collect() }
    }

    /// Refuses new jobs, cancels every job and waits (up to `shutdown_wait`) for them.
    pub fn close(&self) {
        let now = self.now();
        let mut st = lock(&self.state);
        st.closed = true;
        let queued: Vec<String> = st.queue.drain(..).collect();
        for id in queued {
            if let Some(j) = st.jobs.get_mut(&id)
                && j.status == JobStatus::Working
            {
                (j.status, j.msg, j.updated, j.finished) = (JobStatus::Cancelled, "cancelled: the server shut down".to_string(), now, now);
                j.args = None;
                j.run = None;
            }
        }
        for j in st.jobs.values() {
            j.cancel.cancel();
        }
        let _ = self.idle.wait_timeout_while(st, self.cfg.shutdown_wait, |st| st.workers > 0);
    }

    /// Whether a job still holds its arguments and handler (tests).
    #[cfg(test)]
    fn holds(&self, id: &str) -> (bool, bool) {
        let st = lock(&self.state);
        st.jobs.get(id).map_or((false, false), |j| (j.args.is_some(), j.run.is_some()))
    }

    /// The queued job ids in order (tests).
    #[cfg(test)]
    fn queued(&self) -> Vec<String> {
        lock(&self.state).queue.iter().cloned().collect()
    }

    /// A job's status without the owner check (tests).
    #[cfg(test)]
    fn raw_status(&self, id: &str) -> Option<JobStatus> {
        lock(&self.state).jobs.get(id).map(|j| j.status)
    }
}

#[cfg(test)]
mod tests;
