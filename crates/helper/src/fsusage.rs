//! `helper.fs_usage.start` and `.stop` (Go's `fsUsageManager`): a bounded `fs_usage` trace of
//! one pid in an allowlisted mode, whose output only the uid that started it (or root) reads.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde_json::{Map, Value};

use crate::jsonin::{self, Spec};
use crate::session::{Done, LockedBuffer, SessionCtx, Starter, Stdout};

const DEFAULT_DURATION_MS: i64 = 30_000;
const MAX_DURATION_NS: i64 = 60_000_000_000;
const STOP_TIMEOUT: Duration = Duration::from_secs(3);

/// `helper.fs_usage.start`'s params (Go's `fsUsageStartParams`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StartParams {
    pub pid: i64,
    pub mode: String,
    pub duration_ms: i64,
}

const START_SPEC: Spec =
    Spec { name: "fsUsageStartParams", type_string: "helper.fsUsageStartParams", fields: &["pid", "mode", "duration_ms"] };
const STOP_SPEC: Spec = Spec { name: "fsUsageStopParams", type_string: "helper.fsUsageStopParams", fields: &["handle"] };

/// Go's `json.Unmarshal(params, &p)` into `fsUsageStartParams`.
pub fn decode_start(params: &[u8]) -> Result<StartParams, String> {
    let mut p = StartParams::default();
    jsonin::unmarshal(params, &START_SPEC, &mut |name, raw, f| match name {
        "pid" => p.pid = f.int(raw).unwrap_or(p.pid),
        "mode" => p.mode = f.string(raw).unwrap_or_else(|| p.mode.clone()),
        _ => p.duration_ms = f.int(raw).unwrap_or(p.duration_ms),
    })?;
    Ok(p)
}

/// Go's `json.Unmarshal(params, &p)` into a `{handle}` struct of `spec`.
pub fn decode_handle(params: &[u8], spec: &Spec) -> Result<String, String> {
    let mut handle = String::new();
    jsonin::unmarshal(params, spec, &mut |_, raw, f| handle = f.string(raw).unwrap_or_else(|| handle.clone()))?;
    Ok(handle)
}

/// `helper.fs_usage.stop`'s params.
pub fn decode_stop(params: &[u8]) -> Result<String, String> {
    decode_handle(params, &STOP_SPEC)
}

/// Go's `time.Duration(ms) * time.Millisecond`, which wraps on overflow as Go's int64 does.
pub fn millis_to_nanos(ms: i64) -> i64 {
    ms.wrapping_mul(1_000_000)
}

/// Go's `validFSUsageMode`.
pub fn valid_mode(mode: &str) -> bool {
    matches!(mode, "network" | "filesys" | "pathname" | "exec" | "diskio")
}

struct Session {
    uid: u32,
    ctx: SessionCtx,
    done: mpsc::Receiver<Result<(), String>>,
    buf: Arc<LockedBuffer>,
}

/// The live fs_usage traces.
pub struct Manager {
    next: AtomicU64,
    starter: Arc<dyn Starter>,
    sessions: Arc<Mutex<HashMap<String, Session>>>,
}

impl Manager {
    pub fn new(starter: Arc<dyn Starter>) -> Manager {
        Manager { next: AtomicU64::new(0), starter, sessions: Arc::new(Mutex::new(HashMap::new())) }
    }

    /// Go's `fsUsageManager.start`.
    pub fn start(&self, uid: u32, p: &StartParams) -> Result<Map<String, Value>, String> {
        if p.pid <= 0 {
            return Err("helper.fs_usage.start requires {\"pid\": <pid>}".into());
        }
        let mode = if p.mode.is_empty() { "filesys" } else { p.mode.as_str() };
        if !valid_mode(mode) {
            return Err(format!("helper.fs_usage.start rejects invalid mode {}", spectra_host::goerr::quote(mode)));
        }
        let mut duration = millis_to_nanos(DEFAULT_DURATION_MS);
        if p.duration_ms > 0 {
            duration = millis_to_nanos(p.duration_ms);
        }
        if duration <= 0 || duration > MAX_DURATION_NS {
            return Err(format!("helper.fs_usage.start requires duration_ms <= {}", MAX_DURATION_NS / 1_000_000));
        }
        let ctx = SessionCtx::with_timeout(Duration::from_nanos(duration.unsigned_abs()));
        let buf = Arc::new(LockedBuffer::default());
        let handle = format!("fsu-{}", self.next.fetch_add(1, Ordering::SeqCst) + 1);
        let args = vec!["-w".to_string(), "-f".to_string(), mode.to_string(), p.pid.to_string()];
        let proc = match self.starter.start(&ctx, Stdout::Buffer, Arc::clone(&buf), "fs_usage", &args) {
            Ok(proc) => proc,
            Err(e) => {
                ctx.cancel();
                return Err(format!("fs_usage start: {e}"));
            }
        };
        let (tx, rx) = mpsc::channel();
        self.sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(handle.clone(), Session { uid, ctx: ctx.clone(), done: rx, buf });
        let sessions = Arc::clone(&self.sessions);
        let h = handle.clone();
        std::thread::spawn(move || {
            let _ = tx.send(proc.wait());
            if ctx.err() == Some(Done::DeadlineExceeded) {
                sessions.lock().unwrap_or_else(PoisonError::into_inner).remove(&h);
            }
        });
        let mut out = Map::new();
        out.insert("handle".into(), handle.into());
        out.insert("pid".into(), p.pid.into());
        out.insert("mode".into(), mode.into());
        out.insert("duration_ms".into(), (duration / 1_000_000).into());
        Ok(out)
    }

    /// Go's `fsUsageManager.stop`: only the uid that started the trace, or root, stops it.
    pub fn stop(&self, uid: u32, handle: &str) -> Result<Map<String, Value>, String> {
        if handle.is_empty() {
            return Err("helper.fs_usage.stop requires {\"handle\": \"...\"}".into());
        }
        let quoted = spectra_host::goerr::quote(handle);
        let sess = {
            let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
            match sessions.get(handle) {
                None => return Err(format!("helper.fs_usage.stop unknown handle {quoted}")),
                Some(s) if uid != 0 && uid != s.uid => return Err(format!("helper.fs_usage.stop handle {quoted} belongs to another UID")),
                Some(_) => sessions.remove(handle),
            }
        };
        let Some(sess) = sess else { return Err(format!("helper.fs_usage.stop unknown handle {quoted}")) };
        sess.ctx.cancel();
        // The wait error is expected: the process was just cancelled.
        let timed_out = sess.done.recv_timeout(STOP_TIMEOUT).is_err();
        let mut out = Map::new();
        out.insert("handle".into(), handle.into());
        out.insert("raw_output".into(), sess.buf.text().into());
        out.insert("stopped".into(), true.into());
        if timed_out {
            out.insert("wait_error".into(), "timeout waiting for fs_usage to stop".into());
        }
        Ok(out)
    }
}
