//! The helper's JSON-RPC 2.0 dispatcher (Go's `helper.Dispatcher`): length-framed requests on a
//! Unix socket, the caller's uid from the kernel, a per-uid rate limit, and one JSON audit line
//! per request.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use jiff::Timestamp;
use serde::Serialize;
use spectra_base::clock::{Clock, SystemClock};
use spectra_base::gojson::{self, GoTime};
use spectra_host::helperclient::{read_message, write_message};

use crate::jsonin;
use crate::session::SessionCtx;

/// JSON-RPC: the request was not JSON.
pub const CODE_PARSE_ERROR: i64 = -32700;
/// JSON-RPC: not a 2.0 request, or no method.
pub const CODE_INVALID_REQUEST: i64 = -32600;
/// JSON-RPC: no such method.
pub const CODE_METHOD_NOT_FOUND: i64 = -32601;
/// JSON-RPC: the parameters were refused.
pub const CODE_INVALID_PARAMS: i64 = -32602;
/// JSON-RPC: the handler failed.
pub const CODE_INTERNAL: i64 = -32603;
/// The helper's own code: too many requests.
pub const CODE_RATE_LIMITED: i64 = -32001;

/// A handler's failure: Go's error text and, for Go's `rpcError`, its code (otherwise -32603).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandlerError {
    pub code: Option<i64>,
    pub message: String,
}

impl HandlerError {
    /// A plain Go error: JSON-RPC -32603.
    pub fn internal(message: impl Into<String>) -> HandlerError {
        HandlerError { code: None, message: message.into() }
    }

    /// Go's `rpcError`: a specific JSON-RPC code.
    pub fn rpc(code: i64, message: impl Into<String>) -> HandlerError {
        HandlerError { code: Some(code), message: message.into() }
    }
}

impl std::fmt::Display for HandlerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// A handler's result: its JSON, already encoded as Go's `json.Marshal` writes it.
pub type HandlerResult = Result<Vec<u8>, HandlerError>;

/// One method: the caller's uid and the raw params (`None` when the request had none).
pub type Handler = dyn Fn(u32, Option<&[u8]>) -> HandlerResult + Send + Sync;

/// A long-running method that stops early when `cancel` is done: the caller hung up, or the
/// helper is shutting down.
pub type CancellableHandler = dyn Fn(u32, Option<&[u8]>, &SessionCtx) -> HandlerResult + Send + Sync;

#[derive(Clone)]
enum Entry {
    Plain(Arc<Handler>),
    Cancellable(Arc<CancellableHandler>),
}

/// How often the peer watcher checks whether the caller is still connected.
const PEER_POLL: Duration = Duration::from_millis(100);

/// The cancellable calls in flight, so shutdown can stop them (and the processes they own).
#[derive(Default)]
struct Running {
    ctxs: Mutex<Vec<SessionCtx>>,
    idle: std::sync::Condvar,
}

/// `value` as Go's `json.Marshal` writes it, for a handler's result.
pub fn encode<T: Serialize + ?Sized>(value: &T) -> HandlerResult {
    gojson::to_vec(value).map_err(|e| HandlerError::internal(e.to_string()))
}

/// The JSON-lines audit log (Go's `SetAuditWriter` target), shared with the launchd methods.
#[derive(Default)]
pub struct AuditLog {
    writer: Mutex<Option<Box<dyn Write + Send>>>,
}

impl AuditLog {
    /// Appends `v` as one line (Go's `json.NewEncoder(w).Encode(v)`), when a writer is set.
    pub fn write<T: Serialize + ?Sized>(&self, v: &T) {
        let mut w = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(w) = w.as_mut() else { return };
        if let Ok(mut line) = gojson::to_vec(v) {
            line.push(b'\n');
            let _ = w.write_all(&line);
            let _ = w.flush();
        }
    }
}

struct RateLimiter {
    max: usize,
    window: Duration,
    seen: HashMap<u32, Vec<Timestamp>>,
}

/// Routes length-framed JSON-RPC 2.0 requests to registered methods.
pub struct Dispatcher {
    handlers: RwLock<HashMap<String, Entry>>,
    running: Running,
    audit: Arc<AuditLog>,
    clock: RwLock<Arc<dyn Clock>>,
    limit: Mutex<Option<RateLimiter>>,
}

impl Default for Dispatcher {
    fn default() -> Dispatcher {
        Dispatcher::new()
    }
}

#[derive(Serialize)]
struct AuditEvent<'a> {
    time: String,
    uid: u32,
    method: &'a str,
    ok: bool,
    duration_ms: i64,
    #[serde(skip_serializing_if = "str::is_empty")]
    error: &'a str,
}

/// Go's `time.Time.UTC().Format(time.RFC3339Nano)`.
pub fn rfc3339_nano(t: Timestamp) -> String {
    GoTime::utc(t).to_string()
}

fn millis_between(start: Timestamp, end: Timestamp) -> i64 {
    let nanos = end.as_nanosecond() - start.as_nanosecond();
    i64::try_from(nanos / 1_000_000).unwrap_or(i64::MAX)
}

impl Dispatcher {
    /// An empty dispatcher with no audit log, the system clock and no rate limit.
    pub fn new() -> Dispatcher {
        Dispatcher {
            handlers: RwLock::new(HashMap::new()),
            running: Running::default(),
            audit: Arc::new(AuditLog::default()),
            clock: RwLock::new(Arc::new(SystemClock)),
            limit: Mutex::new(None),
        }
    }

    /// Adds `method`. Panics when it is already registered, as Go's `Register` does.
    pub fn register(&self, method: &str, f: impl Fn(u32, Option<&[u8]>) -> HandlerResult + Send + Sync + 'static) {
        let mut h = self.handlers.write().unwrap_or_else(PoisonError::into_inner);
        assert!(!h.contains_key(method), "helper: duplicate method: {method}");
        h.insert(method.to_string(), Entry::Plain(Arc::new(f)));
    }

    /// Adds a long-running `method` that is cancelled when its caller disconnects or the helper
    /// shuts down. Panics when it is already registered.
    pub fn register_cancellable(&self, method: &str, f: impl Fn(u32, Option<&[u8]>, &SessionCtx) -> HandlerResult + Send + Sync + 'static) {
        let mut h = self.handlers.write().unwrap_or_else(PoisonError::into_inner);
        assert!(!h.contains_key(method), "helper: duplicate method: {method}");
        h.insert(method.to_string(), Entry::Cancellable(Arc::new(f)));
    }

    /// Cancels every cancellable call in flight and waits up to `wait` for them to return, so the
    /// processes they started are stopped before the helper exits.
    pub fn cancel_running(&self, wait: Duration) {
        let ctxs = self.running.ctxs.lock().unwrap_or_else(PoisonError::into_inner);
        for c in ctxs.iter() {
            c.cancel();
        }
        let _ = self.running.idle.wait_timeout_while(ctxs, wait, |c| !c.is_empty()).unwrap_or_else(PoisonError::into_inner);
    }

    /// How many cancellable calls are in flight.
    pub fn running(&self) -> usize {
        self.running.ctxs.lock().unwrap_or_else(PoisonError::into_inner).len()
    }

    fn call_cancellable(&self, h: &CancellableHandler, uid: u32, params: Option<&[u8]>, watch: Option<&UnixStream>) -> HandlerResult {
        let ctx = SessionCtx::background();
        self.running.ctxs.lock().unwrap_or_else(PoisonError::into_inner).push(ctx.clone());
        let watcher = watch.and_then(|s| PeerWatcher::start(s, ctx.clone()));
        let res = h(uid, params, &ctx);
        if let Some(w) = watcher {
            w.stop();
        }
        let mut ctxs = self.running.ctxs.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(i) = ctxs.iter().position(|c| c.same(&ctx)) {
            ctxs.remove(i);
        }
        if ctxs.is_empty() {
            self.running.idle.notify_all();
        }
        res
    }

    /// The registered method names, sorted.
    pub fn methods(&self) -> Vec<String> {
        let mut m: Vec<String> = self.handlers.read().unwrap_or_else(PoisonError::into_inner).keys().cloned().collect();
        m.sort();
        m
    }

    /// Enables JSON-lines audit logging of every request to `w`.
    pub fn set_audit_writer(&self, w: Box<dyn Write + Send>) {
        *self.audit.writer.lock().unwrap_or_else(PoisonError::into_inner) = Some(w);
    }

    /// The audit log, for methods that write their own records.
    pub fn audit_log(&self) -> Arc<AuditLog> {
        Arc::clone(&self.audit)
    }

    /// The clock audit records and the rate limit read.
    pub fn set_clock(&self, clock: Arc<dyn Clock>) {
        *self.clock.write().unwrap_or_else(PoisonError::into_inner) = clock;
    }

    /// The clock audit records read.
    pub fn clock(&self) -> Arc<dyn Clock> {
        Arc::clone(&self.clock.read().unwrap_or_else(PoisonError::into_inner))
    }

    fn now(&self) -> Timestamp {
        self.clock.read().unwrap_or_else(PoisonError::into_inner).now()
    }

    /// A per-uid sliding-window limit; `max` of 0 or a zero `window` turns it off.
    pub fn set_rate_limit(&self, max: usize, window: Duration) {
        let mut l = self.limit.lock().unwrap_or_else(PoisonError::into_inner);
        *l = (max > 0 && !window.is_zero()).then(|| RateLimiter { max, window, seen: HashMap::new() });
    }

    fn allow(&self, uid: u32, now: Timestamp) -> bool {
        let mut l = self.limit.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(l) = l.as_mut() else { return true };
        let window = i128::try_from(l.window.as_nanos()).unwrap_or(i128::MAX);
        let cutoff = now.as_nanosecond().saturating_sub(window);
        let hits = l.seen.entry(uid).or_default();
        hits.retain(|t| t.as_nanosecond() > cutoff);
        if hits.len() >= l.max {
            return false;
        }
        hits.push(now);
        true
    }

    fn audit_request(&self, start: Timestamp, uid: u32, method: &str, ok: bool, msg: &str) {
        let event = AuditEvent { time: rfc3339_nano(start), uid, method, ok, duration_ms: millis_between(start, self.now()), error: msg };
        self.audit.write(&event);
    }

    /// Handles one request from `uid` and returns the encoded response (Go's `handle`).
    pub fn handle(&self, uid: u32, raw: &[u8]) -> Vec<u8> {
        self.handle_watched(uid, raw, None)
    }

    /// [`Dispatcher::handle`], cancelling a cancellable method when the peer on `watch` hangs up.
    fn handle_watched(&self, uid: u32, raw: &[u8], watch: Option<&UnixStream>) -> Vec<u8> {
        let start = self.now();
        let req = match jsonin::parse_request(raw) {
            Ok(req) => req,
            Err(_) => {
                self.audit_request(start, uid, "", false, "parse error");
                return error_response(None, CODE_PARSE_ERROR, "parse error");
            }
        };
        if req.jsonrpc != "2.0" || req.method.is_empty() {
            self.audit_request(start, uid, &req.method, false, "invalid request");
            return error_response(req.id, CODE_INVALID_REQUEST, "invalid request");
        }
        if !self.allow(uid, start) {
            self.audit_request(start, uid, &req.method, false, "rate limit exceeded");
            return error_response(req.id, CODE_RATE_LIMITED, "rate limit exceeded");
        }
        let handler = self.handlers.read().unwrap_or_else(PoisonError::into_inner).get(&req.method).cloned();
        let Some(handler) = handler else {
            self.audit_request(start, uid, &req.method, false, "method not found");
            return error_response(req.id, CODE_METHOD_NOT_FOUND, &format!("method not found: {}", req.method));
        };
        let res = match handler {
            Entry::Plain(h) => h(uid, req.params),
            Entry::Cancellable(h) => self.call_cancellable(h.as_ref(), uid, req.params, watch),
        };
        match res {
            Ok(result) => {
                self.audit_request(start, uid, &req.method, true, "");
                success_response(req.id, &result)
            }
            Err(e) => {
                self.audit_request(start, uid, &req.method, false, &e.message);
                error_response(req.id, e.code.unwrap_or(CODE_INTERNAL), &e.message)
            }
        }
    }

    /// Serves one connection until it closes or sends something that is not a message (Go's
    /// `Serve`). A connection whose peer the kernel cannot name is closed unanswered. The uid
    /// comes from the kernel only; nothing in a request can change it.
    pub fn serve<S: Read + Write + std::os::fd::AsRawFd + AsFd>(&self, conn: S) {
        let Ok(uid) = spectra_sys::peercred::peer_uid(conn.as_raw_fd()) else { return };
        let watch = conn.as_fd().try_clone_to_owned().ok().map(UnixStream::from);
        self.serve_watched(uid, conn, watch.as_ref());
    }

    /// [`Dispatcher::serve`] for a caller already identified as `uid`.
    pub fn serve_as<S: Read + Write>(&self, uid: u32, conn: S) {
        self.serve_watched(uid, conn, None);
    }

    /// Serves `conn`; `watch` is the same socket, polled for a hang-up while a cancellable method
    /// runs.
    pub fn serve_watched<S: Read + Write>(&self, uid: u32, mut conn: S, watch: Option<&UnixStream>) {
        while let Ok(raw) = read_message(&mut conn) {
            let resp = self.handle_watched(uid, &raw, watch);
            if write_message(&mut conn, &resp).is_err() {
                return;
            }
        }
    }

    /// Accepts connections and serves each on a thread of its own until `stop` is set; the
    /// stopper sets it and then connects once so the blocked accept returns (Go's
    /// `ServeListener`, whose listener is closed instead).
    pub fn serve_listener(self: &Arc<Self>, ln: &UnixListener, stop: &AtomicBool) -> std::io::Result<()> {
        loop {
            let (conn, _) = match ln.accept() {
                Ok(c) => c,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return if stop.load(Ordering::SeqCst) { Ok(()) } else { Err(e) },
            };
            if stop.load(Ordering::SeqCst) {
                return Ok(());
            }
            let d = Arc::clone(self);
            std::thread::spawn(move || d.serve(conn));
        }
    }
}

/// Watches a connection while a cancellable method runs and cancels it when the peer hangs up.
/// It peeks (never reads) so a request the client pipelined stays queued for the serve loop.
struct PeerWatcher {
    done: SessionCtx,
    thread: std::thread::JoinHandle<()>,
}

impl PeerWatcher {
    fn start(sock: &UnixStream, cancel: SessionCtx) -> Option<PeerWatcher> {
        let watch = sock.try_clone().ok()?;
        let done = SessionCtx::background();
        let stop = done.clone();
        let thread = std::thread::spawn(move || {
            use std::os::fd::AsRawFd;
            while cancel.err().is_none() {
                if spectra_sys::peercred::peer_closed(watch.as_raw_fd()).unwrap_or(true) {
                    cancel.cancel();
                    return;
                }
                if stop.wait_timeout(PEER_POLL) {
                    return;
                }
            }
        });
        Some(PeerWatcher { done, thread })
    }

    fn stop(self) {
        self.done.cancel();
        let _ = self.thread.join();
    }
}

fn success_response(id: Option<&[u8]>, result: &[u8]) -> Vec<u8> {
    let mut out = b"{\"jsonrpc\":\"2.0\",\"id\":".to_vec();
    out.extend_from_slice(&jsonin::compact(id));
    out.extend_from_slice(b",\"result\":");
    out.extend_from_slice(result);
    out.push(b'}');
    out
}

fn error_response(id: Option<&[u8]>, code: i64, message: &str) -> Vec<u8> {
    let mut out = b"{\"jsonrpc\":\"2.0\",\"id\":".to_vec();
    out.extend_from_slice(&jsonin::compact(id));
    out.extend_from_slice(format!(",\"error\":{{\"code\":{code},\"message\":").as_bytes());
    out.extend_from_slice(&gojson::to_vec(message).unwrap_or_else(|_| b"\"\"".to_vec()));
    out.extend_from_slice(b"}}");
    out
}

#[cfg(test)]
mod tests;
