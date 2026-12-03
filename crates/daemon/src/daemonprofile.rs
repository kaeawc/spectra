//! Native profiling captures (`spectra sample`, `spindump` and `flamegraph`) run from the daemon as
//! background jobs (Go's `internal/daemonprofile`). A capture takes seconds, so `profile.start`
//! returns a job at once and the client polls `profile.status`, then reads `profile.result`:
//! exactly the JSON the matching `spectra <kind> --json` prints, built by the same function. Jobs
//! are bounded: few run at once, each has a deadline, and a finished job's result is kept only for
//! a TTL.
//!
//! The captures are the CLI's own, handed in as [`Collectors`]; this module owns the params, the
//! limits and the job lifecycle, including publishing a flamegraph's SVG only once the job's
//! result is known to fit.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use serde::Serialize;
use serde_json::value::RawValue;
use spectra_base::clock::Clock;
use spectra_base::fs::Fs;
use spectra_base::gojson::{self, GoDuration, GoTime};
use spectra_base::hostos::{Kind as OsKind, Unsupported};
use spectra_base::idgen::IdGen;
use spectra_base::proc::CancelToken;
use spectra_host::goerr::quote;

use crate::rpc::{Kind, Scalar, Spec, decode_scalars};
use crate::server::{HandlerError, HandlerResult, Request, Server, reply};
use crate::stop::{Stop, join_within};
use spectra_base::goduration::format_duration;

/// Starts a capture job and returns its record.
pub const METHOD_START: &str = "profile.start";
/// A job's record.
pub const METHOD_STATUS: &str = "profile.status";
/// A completed job's result.
pub const METHOD_RESULT: &str = "profile.result";
/// Cancels a job, killing its capture.
pub const METHOD_CANCEL: &str = "profile.cancel";
/// Every job still held.
pub const METHOD_LIST: &str = "profile.list";

pub const KIND_SAMPLE: &str = "sample";
pub const KIND_SPINDUMP: &str = "spindump";
pub const KIND_FLAMEGRAPH: &str = "flamegraph";

pub const STATUS_WORKING: &str = "working";
pub const STATUS_COMPLETED: &str = "completed";
pub const STATUS_FAILED: &str = "failed";
pub const STATUS_CANCELLED: &str = "cancelled";

pub const DEFAULT_MAX_RUNNING: usize = 2;
pub const DEFAULT_MAX_FINISHED: usize = 16;
pub const DEFAULT_RESULT_TTL: Duration = Duration::from_secs(10 * 60);
pub const DEFAULT_MAX_RESULT_BYTES: usize = 8 << 20;
pub const DEFAULT_MAX_INPUT_BYTES: i64 = 64 << 20;
pub const DEFAULT_SWEEP_INTERVAL: Duration = Duration::from_secs(30);
/// Added to a capture's duration for its job deadline, covering tool start-up and symbolication.
pub const DEFAULT_SLACK: Duration = Duration::from_secs(30);
/// The `poll_interval_ms` a record suggests.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(1);
/// Caps `duration_ms`, as `spectra-mcp` caps captures.
pub const MAX_DURATION: Duration = Duration::from_secs(60);
/// Caps `sample`'s `interval_ms`.
pub const MAX_INTERVAL_MS: i64 = 1000;

// The CLI's defaults for the captures (Go's `nativeprofile.Default*`).
pub const DEFAULT_SAMPLE_DURATION: Duration = Duration::from_secs(1);
pub const DEFAULT_SAMPLE_INTERVAL_MS: i64 = 10;
pub const DEFAULT_SPINDUMP_DURATION: Duration = Duration::from_secs(2);
pub const DEFAULT_FLAMEGRAPH_DURATION: Duration = Duration::from_secs(2);

/// What a `sample(1)` job captures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SampleRequest {
    pub pid: i64,
    pub duration: Duration,
    pub interval_ms: i64,
}

/// What a `spindump` job captures or parses: a capture of `pid`, or the report at `input`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpindumpRequest {
    pub pid: i64,
    pub duration_sec: i64,
    pub input: String,
    /// The most an input report may hold.
    pub max_input_bytes: i64,
}

/// What a flamegraph job folds: a capture of `pid`, or the sample report at `input`, and where the
/// SVG goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlamegraphRequest {
    pub pid: i64,
    pub duration_sec: i64,
    pub input: String,
    pub out: String,
    pub max_input_bytes: i64,
}

/// A flamegraph's report, and the SVG it wants written: the daemon writes it once the report is
/// known to fit the result cap, so a job that fails never replaces `out`.
pub struct FlamegraphOutput {
    pub report: Box<RawValue>,
    /// A lower bound on the encoded size of the report, cheap to compute, so one that cannot fit
    /// is refused before it is encoded.
    pub min_json_len: usize,
    pub svg: Option<(String, Vec<u8>)>,
}

/// Captures one `sample(1)` run, encoded as `spectra sample --json` prints it. `Err` is the text the
/// CLI prints on stderr. It should honor the token.
pub type SampleFn = Arc<dyn Fn(&SampleRequest, &CancelToken) -> Result<Box<RawValue>, String> + Send + Sync>;
/// Captures or parses a spindump, encoded as `spectra spindump --json` prints it.
pub type SpindumpFn = Arc<dyn Fn(&SpindumpRequest, &CancelToken) -> Result<Box<RawValue>, String> + Send + Sync>;
/// Captures or folds a sample report into a flamegraph.
pub type FlamegraphFn = Arc<dyn Fn(&FlamegraphRequest, &CancelToken) -> Result<FlamegraphOutput, String> + Send + Sync>;

/// What the job kinds capture. A kind without a collector is refused.
#[derive(Clone, Default)]
pub struct Collectors {
    pub sample: Option<SampleFn>,
    pub spindump: Option<SpindumpFn>,
    pub flamegraph: Option<FlamegraphFn>,
}

/// How a [`Service`] runs. Zero values select the defaults.
#[derive(Clone)]
pub struct Options {
    pub collectors: Collectors,
    pub clock: Arc<dyn Clock>,
    pub fs: Arc<dyn Fs>,
    pub ids: Arc<dyn IdGen>,
    /// The platform the captures are gated on.
    pub os: OsKind,
    pub max_running: usize,
    pub max_finished: usize,
    pub max_result_bytes: usize,
    /// Caps an input report.
    pub max_input_bytes: i64,
    /// The mode of a newly created flamegraph `out`: 0644 less the process umask, as the CLI
    /// creates it. A replaced `out` keeps its own mode. Zero is 0644.
    pub create_perm: u32,
    pub result_ttl: Duration,
    pub slack: Duration,
    pub poll_interval: Duration,
    /// How often expired results are released.
    pub sweep_interval: Duration,
}

/// A job's public record (Go's `Job`).
#[derive(Clone, Debug, Serialize)]
pub struct Job {
    pub id: String,
    pub kind: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub pid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub input: String,
    pub status: String,
    /// A failed job's error, the text the CLI prints on stderr.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub error: String,
    pub created_at: GoTime,
    pub updated_at: GoTime,
    pub deadline_at: GoTime,
    /// When a finished job is dropped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<GoTime>,
    pub poll_interval_ms: i64,
    /// True once `profile.result` returns the result.
    pub result_available: bool,
}

/// `profile.list`'s result, newest first.
#[derive(Serialize)]
struct JobList {
    jobs: Vec<Job>,
}

/// Why a job's context ended first.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Cause {
    Canceled,
    Deadline,
}

const NO_CAUSE: u8 = 0;

/// The scope of one job: cancelled by `profile.cancel`, the daemon shutting down or its deadline
/// (Go's job context).
struct JobScope {
    stop: Stop,
    cause: AtomicU8,
}

impl JobScope {
    fn end(&self, cause: Cause) {
        let v = match cause {
            Cause::Canceled => 1,
            Cause::Deadline => 2,
        };
        let _ = self.cause.compare_exchange(NO_CAUSE, v, Ordering::SeqCst, Ordering::SeqCst);
        self.stop.stop();
    }

    /// Go's `ctx.Err()`: why the scope ended, if it has.
    fn err(&self) -> Option<Cause> {
        match self.cause.load(Ordering::SeqCst) {
            2 => Some(Cause::Deadline),
            1 => Some(Cause::Canceled),
            _ if self.stop.is_stopped() => Some(Cause::Canceled),
            _ => None,
        }
    }
}

struct Entry {
    rec: Job,
    scope: Arc<JobScope>,
    result: Option<Box<RawValue>>,
    /// Set, under the lock, once the job has claimed publication of its SVG; from then on it can
    /// no longer be cancelled or time out.
    reserved: bool,
}

#[derive(Default)]
struct State {
    jobs: BTreeMap<String, Entry>,
    /// Workers still running a capture, cancelled or not.
    active: usize,
    closed: bool,
}

/// What a job's work returns.
struct Work {
    value: Box<RawValue>,
    svg: Option<(String, Vec<u8>)>,
}

type RunFn = Box<dyn FnOnce(&CancelToken) -> Result<Work, String> + Send>;

struct Inner {
    opts: Options,
    base: Stop,
    state: Mutex<State>,
    workers: Mutex<Vec<JoinHandle<()>>>,
    sweeper: Mutex<Option<JoinHandle<()>>>,
    /// Test hook: runs just before a worker takes the lock to record its terminal status.
    before_commit: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

/// Runs and tracks the jobs.
pub struct Service(Arc<Inner>);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn go_duration(d: Duration) -> String {
    format_duration(GoDuration::from_std(d))
}

fn to_millis(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

fn after(t: Timestamp, d: Duration) -> Timestamp {
    t.checked_add(SignedDuration::try_from(d).unwrap_or(SignedDuration::MAX)).unwrap_or(Timestamp::MAX)
}

impl Service {
    pub fn new(mut opts: Options) -> Service {
        let or = |v: Duration, d: Duration| if v.is_zero() { d } else { v };
        let def = |v: usize, d: usize| if v == 0 { d } else { v };
        opts.max_running = def(opts.max_running, DEFAULT_MAX_RUNNING);
        opts.max_finished = def(opts.max_finished, DEFAULT_MAX_FINISHED);
        opts.max_result_bytes = def(opts.max_result_bytes, DEFAULT_MAX_RESULT_BYTES);
        if opts.max_input_bytes <= 0 {
            opts.max_input_bytes = DEFAULT_MAX_INPUT_BYTES;
        }
        if opts.create_perm == 0 {
            opts.create_perm = 0o644;
        }
        opts.result_ttl = or(opts.result_ttl, DEFAULT_RESULT_TTL);
        opts.slack = or(opts.slack, DEFAULT_SLACK);
        opts.poll_interval = or(opts.poll_interval, DEFAULT_POLL_INTERVAL);
        opts.sweep_interval = or(opts.sweep_interval, DEFAULT_SWEEP_INTERVAL);
        let inner = Arc::new(Inner {
            opts,
            base: Stop::new(),
            state: Mutex::new(State::default()),
            workers: Mutex::new(Vec::new()),
            sweeper: Mutex::new(None),
            before_commit: Mutex::new(None),
        });
        let sweep = Arc::clone(&inner);
        *lock(&inner.sweeper) = Some(std::thread::spawn(move || sweep.sweep()));
        Service(inner)
    }

    /// Registers the five methods.
    pub fn register(&self, server: &Server) {
        macro_rules! add {
            ($method:expr, $handler:ident) => {{
                let svc = Arc::clone(&self.0);
                server.register(
                    $method,
                    Arc::new(move |req| {
                        let svc = Arc::clone(&svc);
                        Box::pin(async move { svc.$handler(&req) })
                    }),
                );
            }};
        }
        add!(METHOD_START, start_rpc);
        add!(METHOD_STATUS, status_rpc);
        add!(METHOD_RESULT, result_rpc);
        add!(METHOD_CANCEL, cancel_rpc);
        add!(METHOD_LIST, list_rpc);
    }

    /// Refuses new jobs and cancels every running one, without waiting. The daemon calls it as soon
    /// as shutdown starts.
    pub fn cancel(&self) {
        lock(&self.0.state).closed = true;
        self.0.base.stop();
    }

    /// Cancels every job and waits up to `wait` for their captures (and the expiry sweep) to end.
    pub fn close(&self, wait: Duration) {
        self.cancel();
        let handles: Vec<JoinHandle<()>> = std::mem::take(&mut *lock(&self.0.workers));
        let sweeper = lock(&self.0.sweeper).take();
        let all = std::thread::spawn(move || {
            for h in handles.into_iter().chain(sweeper) {
                let _ = h.join();
            }
        });
        let _ = join_within(all, wait);
    }

    /// A job's record, for tests.
    pub fn job(&self, id: &str) -> Option<Job> {
        lock(&self.0.state).jobs.get(id).map(|e| e.rec.clone())
    }

    /// Sets the hook that runs just before a worker records its terminal status, for tests.
    pub fn set_before_commit(&self, hook: impl Fn() + Send + Sync + 'static) {
        *lock(&self.0.before_commit) = Some(Arc::new(hook));
    }
}

impl Inner {
    /// Releases expired results for the service's lifetime, so a result nobody asks for again does
    /// not outlive its TTL in memory.
    fn sweep(&self) {
        while !self.base.wait_timeout(self.opts.sweep_interval) {
            self.prune(&mut lock(&self.state));
        }
    }

    fn now(&self) -> Timestamp {
        self.opts.clock.now()
    }

    fn start_rpc(self: &Arc<Self>, req: &Request) -> HandlerResult {
        const SPEC: Spec = Spec {
            go_type: "daemonprofile.StartParams",
            fields: &[
                ("kind", Kind::Str),
                ("pid", Kind::Int),
                ("duration_ms", Kind::Int64),
                ("interval_ms", Kind::Int),
                ("input", Kind::Str),
                ("out", Kind::Str),
            ],
        };
        let d = decode_scalars(req, &SPEC)?;
        let p = StartParams {
            kind: Scalar::text(&d, "kind"),
            pid: Scalar::int(&d, "pid"),
            duration_ms: Scalar::int(&d, "duration_ms"),
            interval_ms: Scalar::int(&d, "interval_ms"),
            input: Scalar::text(&d, "input"),
            out: Scalar::text(&d, "out"),
        };
        let (run, duration) = self.plan(&p)?;
        reply(&self.start(&p, duration, run)?)
    }

    /// Validates `p`, gates it on macOS, and returns the work and its capture duration.
    fn plan(&self, p: &StartParams) -> Result<(RunFn, Duration), HandlerError> {
        let (run, d) = match p.kind.as_str() {
            KIND_SAMPLE => self.plan_sample(p)?,
            KIND_SPINDUMP => self.plan_spindump(p)?,
            KIND_FLAMEGRAPH => self.plan_flamegraph(p)?,
            "" => return Err(HandlerError::invalid_params("kind is required (sample, spindump or flamegraph)")),
            other => {
                return Err(HandlerError::invalid_params(format!("unknown kind {} (want sample, spindump or flamegraph)", quote(other))));
            }
        };
        let os = self.opts.os.resolve();
        if os != OsKind::Darwin {
            return Err(unsupported(&p.kind, os));
        }
        Ok((run, d))
    }

    fn plan_sample(&self, p: &StartParams) -> Result<(RunFn, Duration), HandlerError> {
        let bad = |m: &str| Err(HandlerError::invalid_params(m));
        if !p.input.is_empty() || !p.out.is_empty() {
            return bad("sample takes no input or out");
        }
        if p.pid <= 0 {
            return bad("sample needs a positive pid");
        }
        let d = duration(p.duration_ms, DEFAULT_SAMPLE_DURATION)?;
        let interval_ms = match p.interval_ms {
            i if !(0..=MAX_INTERVAL_MS).contains(&i) => {
                return Err(HandlerError::invalid_params(format!("interval_ms must be between 1 and {MAX_INTERVAL_MS}")));
            }
            0 => DEFAULT_SAMPLE_INTERVAL_MS,
            i => i,
        };
        let Some(sample) = self.opts.collectors.sample.clone() else {
            return Err(HandlerError::internal("profile: sample is not available"));
        };
        let req = SampleRequest { pid: p.pid, duration: d, interval_ms };
        Ok((Box::new(move |t| sample(&req, t).map(|value| Work { value, svg: None })), d))
    }

    fn plan_spindump(&self, p: &StartParams) -> Result<(RunFn, Duration), HandlerError> {
        if p.interval_ms != 0 || !p.out.is_empty() {
            return Err(HandlerError::invalid_params("spindump takes no interval_ms or out"));
        }
        let d = capture_or_input(p, DEFAULT_SPINDUMP_DURATION)?;
        let Some(spindump) = self.opts.collectors.spindump.clone() else {
            return Err(HandlerError::internal("profile: spindump is not available"));
        };
        let req = SpindumpRequest {
            pid: p.pid,
            duration_sec: i64::try_from(d.as_secs()).unwrap_or(0),
            input: p.input.clone(),
            max_input_bytes: self.opts.max_input_bytes,
        };
        Ok((Box::new(move |t| spindump(&req, t).map(|value| Work { value, svg: None })), d))
    }

    fn plan_flamegraph(&self, p: &StartParams) -> Result<(RunFn, Duration), HandlerError> {
        if p.interval_ms != 0 {
            return Err(HandlerError::invalid_params("flamegraph takes no interval_ms"));
        }
        if p.out.is_empty() {
            return Err(HandlerError::invalid_params("flamegraph needs out, the absolute path to write the SVG to"));
        }
        if !Path::new(&p.out).is_absolute() {
            return Err(HandlerError::invalid_params(format!("out {} must be absolute", quote(&p.out))));
        }
        let d = capture_or_input(p, DEFAULT_FLAMEGRAPH_DURATION)?;
        let Some(flamegraph) = self.opts.collectors.flamegraph.clone() else {
            return Err(HandlerError::internal("profile: flamegraph is not available"));
        };
        let req = FlamegraphRequest {
            pid: p.pid,
            duration_sec: i64::try_from(d.as_secs()).unwrap_or(0),
            input: p.input.clone(),
            out: p.out.clone(),
            max_input_bytes: self.opts.max_input_bytes,
        };
        let max = self.opts.max_result_bytes;
        Ok((
            Box::new(move |t| {
                let out = flamegraph(&req, t)?;
                if out.min_json_len > max {
                    return Err(format!(
                        "profile {KIND_FLAMEGRAPH}: result is at least {} bytes, over the {max}-byte limit",
                        out.min_json_len
                    ));
                }
                Ok(Work { value: out.report, svg: out.svg })
            }),
            d,
        ))
    }

    fn start(self: &Arc<Self>, p: &StartParams, capture: Duration, run: RunFn) -> Result<Job, HandlerError> {
        let id = self.opts.ids.next();
        let mut st = lock(&self.state);
        if st.closed {
            return Err(HandlerError::internal("profile: daemon is shutting down"));
        }
        self.prune(&mut st);
        if st.active >= self.opts.max_running {
            return Err(HandlerError::internal(format!(
                "profile: {} jobs already running (the limit); wait for one or cancel it with {METHOD_CANCEL}",
                st.active
            )));
        }
        let now = self.now();
        let limit = capture + self.opts.slack;
        let deadline = after(now, limit);
        let scope = Arc::new(JobScope { stop: self.base.child(), cause: AtomicU8::new(NO_CAUSE) });
        let rec = Job {
            id: id.clone(),
            kind: p.kind.clone(),
            pid: p.pid,
            input: p.input.clone(),
            status: STATUS_WORKING.into(),
            error: String::new(),
            created_at: GoTime::utc(now),
            updated_at: GoTime::utc(now),
            deadline_at: GoTime::utc(deadline),
            expires_at: None,
            poll_interval_ms: to_millis(self.opts.poll_interval),
            result_available: false,
        };
        let entry = Entry { rec: rec.clone(), scope: Arc::clone(&scope), result: None, reserved: false };
        st.jobs.insert(id.clone(), entry);
        st.active += 1;
        let (svc, scope_for_worker) = (Arc::clone(self), Arc::clone(&scope));
        let worker = std::thread::spawn(move || svc.run(&id, &scope_for_worker, limit, run));
        let watcher = Arc::clone(&scope);
        std::thread::spawn(move || {
            if !watcher.stop.wait_timeout(limit) {
                watcher.end(Cause::Deadline);
            }
        });
        let mut workers = lock(&self.workers);
        workers.retain(|h| !h.is_finished());
        workers.push(worker);
        Ok(rec)
    }

    /// Executes a job and records how it ended; a panic fails the job.
    fn run(&self, id: &str, scope: &Arc<JobScope>, limit: Duration, run: RunFn) {
        let token = scope.stop.token();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&token)));
        let kind = lock(&self.state).jobs.get(id).map(|e| e.rec.kind.clone()).unwrap_or_default();
        let work = match outcome {
            Ok(w) => w,
            Err(p) => Err(format!("profile {kind}: panicked: {}", panic_text(&p))),
        };
        let encoded = self.encode(id, scope, &kind, work);
        let hook = lock(&self.before_commit).clone();
        if let Some(h) = hook {
            h();
        }
        let mut st = lock(&self.state);
        st.active -= 1;
        let Some(entry) = st.jobs.get(id) else {
            scope.stop.stop();
            return;
        };
        if entry.rec.status != STATUS_WORKING {
            // Cancelled meanwhile.
            scope.stop.stop();
            return;
        }
        // The scope is read once, under the lock: a deadline that passed while this worker waited
        // for it is still a timeout. A reserved publication is final: its outcome is the result.
        let reserved = entry.reserved;
        let (status, msg, result) = match (scope.err(), encoded) {
            (Some(Cause::Deadline), _) if !reserved => {
                (STATUS_FAILED, format!("profile {kind}: timed out after {}: context deadline exceeded", go_duration(limit)), None)
            }
            (Some(_), _) if !reserved => (STATUS_CANCELLED, String::new(), None),
            (_, Err(e)) => (STATUS_FAILED, e, None),
            (_, Ok(raw)) => (STATUS_COMPLETED, String::new(), Some(raw)),
        };
        if let Some(entry) = st.jobs.get_mut(id) {
            entry.result = result;
        }
        self.finish(&mut st, id, status, msg);
        drop(st);
        scope.stop.stop();
    }

    /// Checks a successful result against the cap and only then publishes a staged SVG, so a job
    /// that fails never replaces `out`.
    fn encode(&self, id: &str, scope: &Arc<JobScope>, kind: &str, work: Result<Work, String>) -> Result<Box<RawValue>, String> {
        let work = work?;
        let n = work.value.get().len();
        if n > self.opts.max_result_bytes {
            return Err(format!("profile {kind}: result is {n} bytes, over the {}-byte limit", self.opts.max_result_bytes));
        }
        if let Some((out, svg)) = work.svg {
            self.publish(id, scope, &out, &svg)?;
        }
        Ok(work.value)
    }

    /// Reserves publication under the lock (only while the job is still working and inside its
    /// deadline, so a concurrent `profile.cancel` either prevents it or is refused) and then writes
    /// the SVG to `out` outside the lock. A replaced `out` keeps its mode; a new one gets
    /// `create_perm`. A failed write fails the job.
    fn publish(&self, id: &str, scope: &Arc<JobScope>, out: &str, svg: &[u8]) -> Result<(), String> {
        {
            let mut st = lock(&self.state);
            match st.jobs.get_mut(id) {
                Some(e) if e.rec.status == STATUS_WORKING && scope.err().is_none() => e.reserved = true,
                _ => return Err(PUBLISH_LOST.to_string()),
            }
        }
        let perm = self.opts.fs.metadata(Path::new(out)).map_or(self.opts.create_perm, |fi| fi.mode & 0o777);
        spectra_base::fsutil::write_file_atomic(Path::new(out), svg, perm).map_err(|e| {
            format!("flamegraph: write {out}: {}", spectra_host::goerr::path_error("open", out, spectra_base::fsutil::cause(&e)))
        })
    }

    /// Marks a job done and enforces `max_finished`; the caller holds the lock.
    fn finish(&self, st: &mut State, id: &str, status: &str, msg: String) {
        let now = self.now();
        let exp = after(now, self.opts.result_ttl);
        if let Some(e) = st.jobs.get_mut(id) {
            e.rec.status = status.to_string();
            e.rec.error = msg;
            e.rec.updated_at = GoTime::utc(now);
            e.rec.expires_at = Some(GoTime::utc(exp));
            e.rec.result_available = status == STATUS_COMPLETED;
        }
        self.prune(st);
    }

    /// Drops expired finished jobs and, past `max_finished`, the oldest finished ones; the caller
    /// holds the lock.
    fn prune(&self, st: &mut State) {
        let now = self.now();
        st.jobs.retain(|_, e| e.rec.expires_at.as_ref().is_none_or(|exp| now < exp.instant));
        let mut finished: Vec<(Timestamp, String)> =
            st.jobs.iter().filter(|(_, e)| e.rec.expires_at.is_some()).map(|(id, e)| (e.rec.updated_at.instant, id.clone())).collect();
        if finished.len() <= self.opts.max_finished {
            return;
        }
        finished.sort();
        let drop = finished.len() - self.opts.max_finished;
        for (_, id) in finished.into_iter().take(drop) {
            st.jobs.remove(&id);
        }
    }

    /// The job named by `req`'s params; the caller holds the lock.
    fn lookup<'a>(&self, st: &'a mut State, req: &Request) -> Result<&'a mut Entry, HandlerError> {
        const SPEC: Spec = Spec { go_type: "daemonprofile.IDParams", fields: &[("id", Kind::Str)] };
        let id = Scalar::text(&decode_scalars(req, &SPEC)?, "id");
        if id.is_empty() {
            return Err(HandlerError::invalid_params("id is required"));
        }
        self.prune(st);
        st.jobs.get_mut(&id).ok_or_else(|| {
            HandlerError::invalid_params(format!(
                "unknown profile job {} (finished jobs expire after {})",
                quote(&id),
                go_duration(self.opts.result_ttl)
            ))
        })
    }

    fn status_rpc(self: &Arc<Self>, req: &Request) -> HandlerResult {
        let mut st = lock(&self.state);
        reply(&self.lookup(&mut st, req)?.rec)
    }

    fn result_rpc(self: &Arc<Self>, req: &Request) -> HandlerResult {
        let mut st = lock(&self.state);
        let e = self.lookup(&mut st, req)?;
        let err = |msg: String| HandlerError::internal(msg).with_data(&e.rec);
        match e.rec.status.as_str() {
            STATUS_COMPLETED => e.result.clone().ok_or_else(|| err("profile result missing".into())),
            STATUS_WORKING => Err(err(format!("profile job {} is still working; poll {METHOD_STATUS}", e.rec.id))),
            STATUS_CANCELLED => Err(err(format!("profile job {} was cancelled", e.rec.id))),
            _ => Err(err(e.rec.error.clone())),
        }
    }

    fn cancel_rpc(self: &Arc<Self>, req: &Request) -> HandlerResult {
        let mut st = lock(&self.state);
        let (id, scope, working) = {
            let e = self.lookup(&mut st, req)?;
            // Once the job has reserved publication its SVG is being written to `out`; reporting it
            // cancelled would misdescribe that file.
            (e.rec.id.clone(), Arc::clone(&e.scope), e.rec.status == STATUS_WORKING && !e.reserved)
        };
        if working {
            scope.end(Cause::Canceled);
            self.finish(&mut st, &id, STATUS_CANCELLED, String::new());
        }
        match st.jobs.get(&id) {
            Some(e) => reply(&e.rec),
            None => Err(HandlerError::internal("profile job vanished")),
        }
    }

    fn list_rpc(self: &Arc<Self>, req: &Request) -> HandlerResult {
        const SPEC: Spec = Spec { go_type: "struct {}", fields: &[] };
        decode_scalars(req, &SPEC)?;
        let mut st = lock(&self.state);
        self.prune(&mut st);
        let mut jobs: Vec<Job> = st.jobs.values().map(|e| e.rec.clone()).collect();
        jobs.sort_by(|a, b| b.created_at.instant.cmp(&a.created_at.instant).then_with(|| a.id.cmp(&b.id)));
        reply(&JobList { jobs })
    }
}

/// What publishing says when cancellation or the deadline won the race (Go's `errPublishLost`);
/// the job is then recorded as cancelled or timed out.
const PUBLISH_LOST: &str = "profile: SVG not published";

/// The decoded `profile.start` params (Go's `StartParams`).
struct StartParams {
    kind: String,
    pid: i64,
    duration_ms: i64,
    interval_ms: i64,
    input: String,
    out: String,
}

/// Validates a pid capture or an input report, returning the capture duration (zero for an input).
fn capture_or_input(p: &StartParams, default: Duration) -> Result<Duration, HandlerError> {
    if p.input.is_empty() {
        if p.pid <= 0 {
            return Err(HandlerError::invalid_params(format!("{} needs a positive pid or an input report", p.kind)));
        }
        return duration(p.duration_ms, default);
    }
    if p.pid != 0 {
        return Err(HandlerError::invalid_params("pass either input or pid, not both"));
    }
    if p.duration_ms != 0 {
        return Err(HandlerError::invalid_params("duration_ms has no effect with input"));
    }
    if !Path::new(&p.input).is_absolute() {
        return Err(HandlerError::invalid_params(format!("input {} must be absolute", quote(&p.input))));
    }
    // The file itself is only touched by the bounded worker, so a hung mount cannot stall
    // `profile.start`; a missing or non-regular input fails the job.
    Ok(Duration::ZERO)
}

/// `ms` as whole seconds within [`MAX_DURATION`], or `default` when zero. `ms` is checked before it
/// is converted, so a huge value cannot wrap.
fn duration(ms: i64, default: Duration) -> Result<Duration, HandlerError> {
    if ms == 0 {
        return Ok(default);
    }
    let max = to_millis(MAX_DURATION);
    if ms < 1000 || ms > max || ms % 1000 != 0 {
        return Err(HandlerError::invalid_params(format!("duration_ms must be whole seconds between 1000 and {max}")));
    }
    Ok(Duration::from_millis(u64::try_from(ms).unwrap_or(0)))
}

fn feature(kind: &str) -> &'static str {
    match kind {
        KIND_SAMPLE => "process sampling (sample(1))",
        KIND_SPINDUMP => "spindump stack reports",
        _ => "native flamegraphs (sample(1))",
    }
}

/// The hint every unsupported capture carries (Go's `nativeprofile.OffDarwinHint`).
const OFF_DARWIN_HINT: &str = "on Linux, `spectra procdiag <pid>` diagnoses a stuck or slow process from /proc";

/// `profile.start`'s error off macOS: the CLI's message, with the `spectra <kind> --json`
/// unsupported object as data.
fn unsupported(kind: &str, os: OsKind) -> HandlerError {
    let err = Unsupported::new(feature(kind), os);
    HandlerError::internal(err.to_string()).with_data(&err.command_report(kind, OFF_DARWIN_HINT))
}

fn panic_text(p: &Box<dyn std::any::Any + Send>) -> String {
    p.downcast_ref::<&str>().map(|s| (*s).to_string()).or_else(|| p.downcast_ref::<String>().cloned()).unwrap_or_else(|| "panic".into())
}

#[cfg(test)]
mod tests;
