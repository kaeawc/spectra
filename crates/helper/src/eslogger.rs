//! `helper.eslogger.sample` (issue #751): an observe-only window onto Endpoint Security exec,
//! fork and exit events. The helper runs Apple's `eslogger` as root with a fixed argv, keeps
//! only events whose every process has the caller's uid as both its real and effective uid (the
//! uid comes from the kernel's peer credentials, never from the request), drops exec
//! environments, and stops the child at the window's end, at the event or size cap, when the
//! caller hangs up, or when the helper shuts down.
//!
//! See docs/design/privileged-helper.md and docs/design/threat-model.md.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use spectra_base::clock::{Clock, SystemClock};
use spectra_base::gojson;
use spectra_base::hostos::{Kind, Unsupported};
use spectra_host::helperclient::eslog::{
    self, DEFAULT_DURATION_MS, DEFAULT_MAX_EVENTS, EVENT_EXEC, EVENT_EXIT, EVENT_FORK, EsEvent, EsSample, MAX_DURATION_MS, MAX_EVENTS,
};

use crate::dispatcher::{AuditLog, rfc3339_nano};
use crate::session::SessionCtx;

pub use spectra_host::helperclient::eslog::METHOD_ESLOGGER_SAMPLE as METHOD;

/// Apple's binary, by absolute path so `PATH` plays no part.
pub const ESLOGGER_PATH: &str = "/usr/bin/eslogger";
/// The only arguments eslogger is ever given. Nothing from a request reaches its argv.
pub const ESLOGGER_ARGV: [&str; 3] = ["exec", "fork", "exit"];
/// The `schema_version` this parser was written against.
pub const SCHEMA_VERSION: i64 = 1;
/// A line longer than this is skipped unread (an exec with a huge argv).
pub const MAX_LINE_BYTES: usize = 256 * 1024;
/// The response stays well under the framing's 4 MiB message cap.
pub const MAX_RESULT_BYTES: usize = 3 * 1024 * 1024;
/// How much of eslogger's stderr is kept for an error message.
const MAX_STDERR_BYTES: usize = 4096;
/// Windows running at once across all callers; each one is a root `eslogger` child.
pub const MAX_SESSIONS: usize = 2;
/// Lines parsed ahead of the collector before the reader waits.
const CHANNEL_DEPTH: usize = 1024;
/// How often the collector checks for cancellation while eslogger is quiet.
const TICK: Duration = Duration::from_millis(50);

/// A started eslogger.
pub trait Child: Send {
    /// Its standard output; called once.
    fn take_stdout(&mut self) -> Option<Box<dyn Read + Send>>;
    /// Its standard error; called once.
    fn take_stderr(&mut self) -> Option<Box<dyn Read + Send>>;
    /// Stops it (SIGKILL). Safe to call after it exited.
    fn kill(&mut self);
    /// Waits for it to exit; the error is the exit status text.
    fn wait(&mut self) -> Result<(), String>;
}

/// Starts eslogger. It takes no arguments on purpose: the argv is fixed.
pub trait Spawner: Send + Sync {
    fn spawn(&self) -> Result<Box<dyn Child>, String>;
}

/// The real `/usr/bin/eslogger exec fork exit`, with an empty environment, stdin closed and
/// `/` as its working directory.
pub struct OsSpawner;

struct OsChild(std::process::Child);

impl Spawner for OsSpawner {
    #[allow(clippy::disallowed_methods)] // a long-running, killable root child, as the sessions are
    fn spawn(&self) -> Result<Box<dyn Child>, String> {
        use std::process::Stdio;
        let child = std::process::Command::new(ESLOGGER_PATH)
            .args(ESLOGGER_ARGV)
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    format!("eslogger not found at {ESLOGGER_PATH} (it needs macOS 13 or later)")
                } else {
                    crate::session::exec_error(ESLOGGER_PATH, &e)
                }
            })?;
        Ok(Box::new(OsChild(child)))
    }
}

impl Child for OsChild {
    fn take_stdout(&mut self) -> Option<Box<dyn Read + Send>> {
        self.0.stdout.take().map(|r| Box::new(r) as Box<dyn Read + Send>)
    }

    fn take_stderr(&mut self) -> Option<Box<dyn Read + Send>> {
        self.0.stderr.take().map(|r| Box::new(r) as Box<dyn Read + Send>)
    }

    fn kill(&mut self) {
        let _ = self.0.kill();
    }

    fn wait(&mut self) -> Result<(), String> {
        let status = self.0.wait().map_err(|e| spectra_host::goerr::errno_text(&e))?;
        crate::session::exit_error(status)
    }
}

/// The request: both fields optional. Unknown fields are refused, so a caller cannot believe it
/// passed a path, filter or argument that was silently ignored.
#[derive(Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct RawParams {
    duration_ms: Option<i64>,
    max_events: Option<i64>,
}

/// The validated window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub duration_ms: i64,
    pub max_events: i64,
}

/// Decodes and bounds the request.
pub fn decode_params(params: Option<&[u8]>) -> Result<Params, String> {
    let raw = match params {
        None => RawParams::default(),
        Some(b) if b.is_empty() || b == b"null" => RawParams::default(),
        Some(b) => serde_json::from_slice(b).map_err(|e| format!("{METHOD} invalid params: {e}"))?,
    };
    let duration_ms = raw.duration_ms.unwrap_or(DEFAULT_DURATION_MS);
    if duration_ms <= 0 || duration_ms > MAX_DURATION_MS {
        return Err(format!("{METHOD} requires 0 < duration_ms <= {MAX_DURATION_MS}"));
    }
    let max_events = raw.max_events.unwrap_or(DEFAULT_MAX_EVENTS);
    if max_events <= 0 || max_events > MAX_EVENTS {
        return Err(format!("{METHOD} requires 0 < max_events <= {MAX_EVENTS}"));
    }
    Ok(Params { duration_ms, max_events })
}

/// What one eslogger line turned into.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Line {
    /// An event about the caller's own processes.
    Event(Box<EsEvent>),
    /// A well-formed event involving some other uid: dropped without a trace.
    OtherUid,
    /// Not an exec, fork or exit event whose uids could all be read.
    Unparsed,
}

/// The uids, pid and ppid of one process object, `None` when any is missing.
fn process_ids(p: &Value) -> Option<(i64, i64, u32, u32)> {
    let tok = p.get("audit_token")?;
    let int = |v: &Value, k: &str| v.get(k).and_then(Value::as_i64);
    let uid = |k: &str| tok.get(k).and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok());
    Some((int(tok, "pid")?, int(p, "ppid")?, uid("ruid")?, uid("euid")?))
}

fn str_at<'a>(v: &'a Value, path: &[&str]) -> &'a str {
    let mut cur = v;
    for k in path {
        match cur.get(k) {
            Some(next) => cur = next,
            None => return "",
        }
    }
    cur.as_str().unwrap_or("")
}

/// Fills `e`'s identity from process object `p`.
fn describe(e: &mut EsEvent, p: &Value) {
    e.path = str_at(p, &["executable", "path"]).to_string();
    e.signing_id = str_at(p, &["signing_id"]).to_string();
    e.team_id = str_at(p, &["team_id"]).to_string();
    e.cdhash = str_at(p, &["cdhash"]).to_string();
    e.platform_binary = p.get("is_platform_binary").and_then(Value::as_bool).unwrap_or(false);
}

/// The event's kind, body and the process objects it describes besides the instigator.
fn event_parts(v: &Value) -> Option<(&'static str, &Value, Option<&Value>)> {
    let ev = v.get("event")?.as_object()?;
    if ev.len() != 1 {
        return None;
    }
    let (k, body) = ev.iter().next()?;
    match k.as_str() {
        "exec" => Some((EVENT_EXEC, body, Some(body.get("target")?))),
        "fork" => Some((EVENT_FORK, body, Some(body.get("child")?))),
        "exit" => Some((EVENT_EXIT, body, None)),
        _ => None,
    }
}

/// An exec's arguments; `None` when any is not a string.
fn exec_args(body: &Value) -> Option<Vec<String>> {
    match body.get("args") {
        None | Some(Value::Null) => Some(Vec::new()),
        Some(Value::Array(a)) => a.iter().map(|s| s.as_str().map(str::to_string)).collect(),
        Some(_) => None,
    }
}

/// Parses one eslogger JSON line and decides whether `uid` may see it. Every process the event
/// names (the instigator, and an exec's new image or a fork's child) must have `uid` as both
/// its real and effective uid; an event whose uids cannot all be read is never returned.
pub fn parse_line(line: &[u8], uid: u32) -> (Line, Option<i64>) {
    let Ok(v) = serde_json::from_slice::<Value>(line) else { return (Line::Unparsed, None) };
    let schema = v.get("schema_version").and_then(Value::as_i64);
    (classify(&v, uid).unwrap_or(Line::Unparsed), schema)
}

fn classify(v: &Value, uid: u32) -> Option<Line> {
    let process = v.get("process")?;
    let (kind, body, other) = event_parts(v)?;
    let (pid, ppid, ruid, euid) = process_ids(process)?;
    let other_ids = other.map(process_ids);
    if matches!(other_ids, Some(None)) {
        return None;
    }
    let mine = |r: u32, e: u32| r == uid && e == uid;
    if !mine(ruid, euid) || other_ids.flatten().is_some_and(|(_, _, r, e)| !mine(r, e)) {
        return Some(Line::OtherUid);
    }
    let mut e = EsEvent {
        kind: kind.to_string(),
        time: str_at(v, &["time"]).to_string(),
        seq: v.get("global_seq_num").and_then(Value::as_u64).unwrap_or(0),
        pid,
        ppid,
        uid,
        ..EsEvent::default()
    };
    match (kind, other, other_ids.flatten()) {
        (EVENT_EXEC, Some(target), Some((tpid, tppid, _, _))) => {
            describe(&mut e, target);
            e.pid = tpid;
            e.ppid = tppid;
            e.args = exec_args(body)?;
            e.cwd = str_at(body, &["cwd", "path"]).to_string();
        }
        (EVENT_FORK, Some(_), Some((cpid, _, _, _))) => {
            describe(&mut e, process);
            e.child_pid = cpid;
        }
        (EVENT_EXIT, None, None) => {
            describe(&mut e, process);
            e.status = Some(body.get("stat")?.as_i64()?);
        }
        _ => return None,
    }
    Some(Line::Event(Box::new(e)))
}

/// One line read with a length cap.
#[derive(Debug, PartialEq, Eq)]
pub enum LineRead {
    Line,
    Oversize,
    Eof,
}

/// Reads up to the next newline into `buf` (without it). A line over `max` bytes is skipped to
/// its end and reported as [`LineRead::Oversize`], so one huge line cannot grow memory unbounded.
pub fn read_line_bounded(r: &mut impl BufRead, buf: &mut Vec<u8>, max: usize) -> std::io::Result<LineRead> {
    buf.clear();
    let mut over = false;
    loop {
        let chunk = match r.fill_buf() {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if chunk.is_empty() {
            return Ok(match (over, buf.is_empty()) {
                (true, _) => LineRead::Oversize,
                (false, true) => LineRead::Eof,
                (false, false) => LineRead::Line,
            });
        }
        let (take, end) = match chunk.iter().position(|b| *b == b'\n') {
            Some(i) => (i, true),
            None => (chunk.len(), false),
        };
        if !over && buf.len() + take <= max {
            buf.extend_from_slice(&chunk[..take]);
        } else {
            over = true;
            buf.clear();
        }
        r.consume(if end { take + 1 } else { take });
        if end {
            return Ok(if over { LineRead::Oversize } else { LineRead::Line });
        }
    }
}

enum Msg {
    Line(Line),
    Oversize,
    Schema(i64),
}

/// Reads, parses and filters eslogger's output on its own thread, so the collector can watch
/// the clock and the caller while eslogger is quiet. Events of other uids never leave it.
fn spawn_reader(stdout: Box<dyn Read + Send>, uid: u32, tx: mpsc::SyncSender<Msg>) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut r = BufReader::with_capacity(64 * 1024, stdout);
        let mut buf = Vec::new();
        loop {
            let msg = match read_line_bounded(&mut r, &mut buf, MAX_LINE_BYTES) {
                Ok(LineRead::Eof) | Err(_) => return,
                Ok(LineRead::Oversize) => Msg::Oversize,
                Ok(LineRead::Line) if buf.iter().all(u8::is_ascii_whitespace) => continue,
                Ok(LineRead::Line) => match parse_line(&buf, uid) {
                    (Line::OtherUid, _) => continue,
                    (line, Some(v)) if v != SCHEMA_VERSION => {
                        if tx.send(Msg::Schema(v)).is_err() {
                            return;
                        }
                        Msg::Line(line)
                    }
                    (line, _) => Msg::Line(line),
                },
            };
            if tx.send(msg).is_err() {
                return;
            }
        }
    })
}

/// Keeps the start of a stream and discards the rest, so a chatty stderr cannot grow memory.
fn spawn_stderr(stderr: Option<Box<dyn Read + Send>>) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let Some(mut r) = stderr else { return String::new() };
        let (mut kept, mut chunk) = (Vec::new(), [0u8; 4096]);
        loop {
            match r.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let room = MAX_STDERR_BYTES.saturating_sub(kept.len());
                    kept.extend_from_slice(&chunk[..n.min(room)]);
                }
            }
        }
        String::from_utf8_lossy(&kept).trim().to_string()
    })
}

/// The running windows: one per uid, at most [`MAX_SESSIONS`] in all.
#[derive(Default)]
struct Slots(Mutex<HashMap<u32, ()>>);

struct Slot<'a> {
    slots: &'a Slots,
    uid: u32,
}

impl Slots {
    fn take(&self, uid: u32) -> Result<Slot<'_>, String> {
        let mut m = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if m.contains_key(&uid) {
            return Err(format!("{METHOD}: a window is already running for this uid"));
        }
        if m.len() >= MAX_SESSIONS {
            return Err(format!("{METHOD}: busy ({MAX_SESSIONS} windows running)"));
        }
        m.insert(uid, ());
        Ok(Slot { slots: self, uid })
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.slots.0.lock().unwrap_or_else(PoisonError::into_inner).remove(&self.uid);
    }
}

/// What the collector gathered and why it stopped.
#[derive(Default)]
struct Gathered {
    sample: EsSample,
    bytes: usize,
}

impl Gathered {
    /// Adds one message; `Some(reason)` when the window must end.
    fn add(&mut self, msg: Msg) -> Option<&'static str> {
        match msg {
            Msg::Oversize => self.sample.oversize += 1,
            Msg::Schema(v) => {
                if !self.sample.schema_versions.contains(&v) {
                    self.sample.schema_versions.push(v);
                }
            }
            Msg::Line(Line::Unparsed | Line::OtherUid) => self.sample.unparsed += 1,
            Msg::Line(Line::Event(e)) => {
                let size = gojson::to_vec(&e).map_or(MAX_RESULT_BYTES, |b| b.len() + 1);
                if self.bytes + size > MAX_RESULT_BYTES {
                    return Some(eslog::STOP_MAX_BYTES);
                }
                self.bytes += size;
                self.sample.events.push(*e);
                if i64::try_from(self.sample.events.len()).unwrap_or(i64::MAX) >= self.sample.max_events {
                    return Some(eslog::STOP_MAX_EVENTS);
                }
            }
        }
        None
    }
}

#[derive(Serialize)]
struct AuditLine<'a> {
    time: String,
    uid: u32,
    method: &'a str,
    stop_reason: &'a str,
    events: usize,
    unparsed: u64,
    oversize: u64,
}

/// The `helper.eslogger.sample` method.
pub struct Manager {
    spawner: Arc<dyn Spawner>,
    os: Kind,
    slots: Slots,
    audit: Option<Arc<AuditLog>>,
    clock: Arc<dyn Clock>,
}

impl Manager {
    /// A manager that starts eslogger through `spawner` and behaves as `os` (the host for
    /// [`Kind::Unknown`]).
    pub fn new(spawner: Arc<dyn Spawner>, os: Kind) -> Manager {
        Manager { spawner, os, slots: Slots::default(), audit: None, clock: Arc::new(SystemClock) }
    }

    /// The real eslogger on this host.
    pub fn host() -> Manager {
        Manager::new(Arc::new(OsSpawner), Kind::Unknown)
    }

    /// Writes one line per window (uid, stop reason, counts; never an event) to `audit`.
    pub fn with_audit(mut self, audit: Arc<AuditLog>, clock: Arc<dyn Clock>) -> Manager {
        self.audit = Some(audit);
        self.clock = clock;
        self
    }

    /// Runs one window for the caller `uid` (from the kernel) until it ends or `cancel` is done.
    pub fn sample(&self, uid: u32, params: Option<&[u8]>, cancel: &SessionCtx) -> Result<EsSample, String> {
        let p = decode_params(params)?;
        if self.os.resolve() != Kind::Darwin {
            return Err(Unsupported::new(METHOD, self.os).to_string());
        }
        let _slot = self.slots.take(uid)?;
        let mut child = self.spawner.spawn()?;
        let Some(stdout) = child.take_stdout() else {
            child.kill();
            let _ = child.wait();
            return Err(format!("{METHOD}: eslogger has no stdout"));
        };
        let stderr = spawn_stderr(child.take_stderr());
        let (tx, rx) = mpsc::sync_channel(CHANNEL_DEPTH);
        let reader = spawn_reader(stdout, uid, tx);

        let deadline = SessionCtx::with_timeout(Duration::from_millis(p.duration_ms.unsigned_abs()));
        let mut g = Gathered::default();
        g.sample.duration_ms = p.duration_ms;
        g.sample.max_events = p.max_events;
        let reason = collect(&rx, &mut g, &deadline, cancel);

        // Stop eslogger before anything else: killing it closes its stdout, which ends the reader.
        deadline.cancel();
        child.kill();
        drop(rx);
        let _ = reader.join();
        let status = child.wait();
        let stderr = stderr.join().unwrap_or_default();
        g.sample.stop_reason = reason.to_string();
        self.audit_window(uid, &g.sample);
        if reason == eslog::STOP_EXITED {
            let why = exited_text(status, &stderr);
            if g.sample.events.is_empty() {
                return Err(format!("{METHOD}: {why} (is Full Disk Access granted to the helper?)"));
            }
            g.sample.eslogger_error = why;
        }
        Ok(g.sample)
    }

    fn audit_window(&self, uid: u32, s: &EsSample) {
        let Some(a) = &self.audit else { return };
        a.write(&AuditLine {
            time: rfc3339_nano(self.clock.now()),
            uid,
            method: METHOD,
            stop_reason: &s.stop_reason,
            events: s.events.len(),
            unparsed: s.unparsed,
            oversize: s.oversize,
        });
    }
}

fn exited_text(status: Result<(), String>, stderr: &str) -> String {
    let status = status.err().unwrap_or_else(|| "exit status 0".into());
    if stderr.is_empty() { format!("eslogger exited: {status}") } else { format!("eslogger exited: {status}: {stderr}") }
}

/// Drains the reader until the window ends.
fn collect(rx: &mpsc::Receiver<Msg>, g: &mut Gathered, deadline: &SessionCtx, cancel: &SessionCtx) -> &'static str {
    loop {
        if cancel.err().is_some() {
            return eslog::STOP_CANCELLED;
        }
        if deadline.err().is_some() {
            return eslog::STOP_DURATION;
        }
        match rx.recv_timeout(TICK) {
            Ok(msg) => {
                if let Some(reason) = g.add(msg) {
                    return reason;
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return eslog::STOP_EXITED,
        }
    }
}

#[cfg(test)]
mod tests;
