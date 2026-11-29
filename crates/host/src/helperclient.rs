//! The client of the privileged helper (Go's `internal/helperclient`): length-framed JSON-RPC 2.0
//! over the helper's Unix socket, one connection per call. Every failure to reach the helper is
//! [`HelperError::Unavailable`], so a caller can degrade gracefully when it is not installed.
//!
//! The framing ([`write_message`], [`read_message`]) and the launchd result types ([`wire`]) are
//! shared with the helper itself (`kae-spectra-helper`), which depends on this crate.

pub mod wire;

use std::fmt;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::value::RawValue;
use serde_json::{Map, Value};
use spectra_base::gojson;

pub use wire::{Command, LaunchdChangeResult, LaunchdPrepareResult, LaunchdState, LaunchdTarget};

/// The canonical Unix socket path of the helper.
pub const DEFAULT_SOCK_PATH: &str = "/var/run/spectra-helper.sock";

/// The cap on one message (Go's `maxMessageSize`).
pub const MAX_MESSAGE: u64 = 4 * 1024 * 1024;

/// How long one call may take before the connection is given up (Go's `call` deadline).
const CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// The launchd methods' deadline: codesign verification of a large bundle and a full BTM dump
/// run on every prepare and execute (Go's `launchdTimeout`).
const LAUNCHD_TIMEOUT: Duration = Duration::from_secs(180);

/// JSON-RPC -32001: the helper's rate limit.
pub const CODE_RATE_LIMITED: i64 = -32001;
/// JSON-RPC -32601: the installed helper predates the method.
pub const CODE_METHOD_NOT_FOUND: i64 = -32601;

/// Why a helper call failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HelperError {
    /// The helper is not installed or not running (Go's `ErrHelperUnavailable`).
    Unavailable,
    /// A JSON-RPC error the helper returned (Go's `RPCError`).
    Rpc { code: i64, message: String },
    /// Any other failure, with Go's text.
    Other(String),
}

impl HelperError {
    /// Go's `IsUnavailable`.
    pub fn is_unavailable(&self) -> bool {
        *self == HelperError::Unavailable
    }

    /// Go's `IsRateLimited`.
    pub fn is_rate_limited(&self) -> bool {
        matches!(self, HelperError::Rpc { code: CODE_RATE_LIMITED, .. })
    }

    /// Go's `IsMethodNotFound`.
    pub fn is_method_not_found(&self) -> bool {
        matches!(self, HelperError::Rpc { code: CODE_METHOD_NOT_FOUND, .. })
    }
}

impl fmt::Display for HelperError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HelperError::Unavailable => f.write_str("helperclient: helper not available"),
            HelperError::Rpc { code, message } => write!(f, "helper error {code}: {message}"),
            HelperError::Other(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for HelperError {}

/// Where the raw `powermetrics --samplers tasks` plist comes from.
pub trait HelperSource: Send + Sync {
    /// The plist for a sample window of `duration_ms` (the helper rejects windows over 10s).
    fn powermetrics_tasks(&self, duration_ms: i64) -> Result<Vec<u8>, HelperError>;
}

/// The live helper over its socket.
#[derive(Clone, Debug)]
pub struct HostHelper {
    pub sock_path: String,
}

impl Default for HostHelper {
    fn default() -> HostHelper {
        HostHelper { sock_path: DEFAULT_SOCK_PATH.to_string() }
    }
}

impl HelperSource for HostHelper {
    fn powermetrics_tasks(&self, duration_ms: i64) -> Result<Vec<u8>, HelperError> {
        Client::with_path(&self.sock_path).powermetrics_tasks(duration_ms)
    }
}

/// A recorded answer, replayed whatever duration is asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FixedHelper(pub Result<Vec<u8>, HelperError>);

impl HelperSource for FixedHelper {
    fn powermetrics_tasks(&self, _duration_ms: i64) -> Result<Vec<u8>, HelperError> {
        self.0.clone()
    }
}

/// Go's `helperclient.Client`: it dials the helper for each call, so it is safe to share.
#[derive(Debug)]
pub struct Client {
    sock_path: String,
    req_id: AtomicI64,
}

/// A decoded result object (Go's `map[string]any`).
pub type ResultMap = Map<String, Value>;

impl Client {
    /// A client of the helper at [`DEFAULT_SOCK_PATH`] (Go's `New`).
    pub fn new() -> Client {
        Client::with_path(DEFAULT_SOCK_PATH)
    }

    /// A client of the helper at `sock_path` (Go's `NewWithPath`).
    pub fn with_path(sock_path: &str) -> Client {
        Client { sock_path: sock_path.to_string(), req_id: AtomicI64::new(0) }
    }

    /// Whether the helper socket accepts a connection (Go's `Available`).
    pub fn available(&self) -> bool {
        connect(&self.sock_path).is_ok()
    }

    /// Sends one request and returns the raw `result` (Go's `call`).
    pub fn call(&self, method: &str, params: &impl serde::Serialize) -> Result<Option<Box<RawValue>>, HelperError> {
        self.call_timeout(method, params, CALL_TIMEOUT)
    }

    fn call_timeout(&self, method: &str, params: &impl serde::Serialize, timeout: Duration) -> Result<Option<Box<RawValue>>, HelperError> {
        let mut conn = connect(&self.sock_path).map_err(|_| HelperError::Unavailable)?;
        set_deadline(&conn, timeout)?;
        let id = self.req_id.fetch_add(1, Ordering::SeqCst) + 1;
        let payload = request_payload(id, method, params)?;
        call_over(&mut conn, &payload)
    }

    /// Go's `Health`.
    pub fn health(&self) -> Result<Option<ResultMap>, HelperError> {
        map_result(self.call("helper.health", &Value::Null)?)
    }

    /// A one-shot powermetrics sample over `duration_ms` (not positive: the helper's 500ms
    /// default; Go's `PowermetricsSample`).
    pub fn powermetrics_sample(&self, duration_ms: i64) -> Result<Option<ResultMap>, HelperError> {
        map_result(self.call("helper.powermetrics.sample", &powermetrics_params(duration_ms, None))?)
    }

    /// The raw tasks-sampler powermetrics plist (Go's `PowermetricsTasks`).
    pub fn powermetrics_tasks(&self, duration_ms: i64) -> Result<Vec<u8>, HelperError> {
        let raw = self.call("helper.powermetrics.sample", &powermetrics_params(duration_ms, Some(TASKS_SAMPLERS)))?;
        tasks_plist(raw)
    }

    /// The system TCC.db grants of `bundle_id` (Go's `TCCSystemQuery`).
    pub fn tcc_system_query(&self, bundle_id: &str) -> Result<Option<ResultMap>, HelperError> {
        map_result(self.call("helper.tcc.system.query", &serde_json::json!({"bundle_id": bundle_id}))?)
    }

    /// The full process tree, system daemons included (Go's `ProcessTree`).
    pub fn process_tree(&self) -> Result<Option<ResultMap>, HelperError> {
        map_result(self.call("helper.process.tree", &Value::Null)?)
    }

    /// The pf firewall rules (Go's `FirewallRules`).
    pub fn firewall_rules(&self) -> Result<Option<ResultMap>, HelperError> {
        map_result(self.call("helper.firewall.rules", &Value::Null)?)
    }

    /// Starts a bounded fs_usage trace of `pid` (Go's `FSUsageStart`).
    pub fn fs_usage_start(&self, pid: i64, mode: &str, duration_ms: i64) -> Result<Option<ResultMap>, HelperError> {
        let params = serde_json::json!({"pid": pid, "mode": mode, "duration_ms": duration_ms});
        map_result(self.call("helper.fs_usage.start", &params)?)
    }

    /// Stops a trace and returns what it captured (Go's `FSUsageStop`).
    pub fn fs_usage_stop(&self, handle: &str) -> Result<Option<ResultMap>, HelperError> {
        map_result(self.call("helper.fs_usage.stop", &serde_json::json!({"handle": handle}))?)
    }

    /// Starts a bounded tcpdump capture (Go's `NetCaptureStart`).
    pub fn net_capture_start(&self, opts: &NetCaptureStart) -> Result<Option<ResultMap>, HelperError> {
        let params = serde_json::json!({
            "interface": opts.interface,
            "duration_ms": opts.duration_ms,
            "snap_len": opts.snap_len,
            "proto": opts.proto,
            "host": opts.host,
            "port": opts.port,
        });
        map_result(self.call("helper.net_capture.start", &params)?)
    }

    /// Stops a capture (Go's `NetCaptureStop`).
    pub fn net_capture_stop(&self, handle: &str) -> Result<Option<ResultMap>, HelperError> {
        map_result(self.call("helper.net_capture.stop", &serde_json::json!({"handle": handle}))?)
    }

    /// Asks the helper to verify a system launch daemon and return the plan and a single-use
    /// confirmation token (Go's `LaunchdSystemPrepare`).
    pub fn launchd_system_prepare(&self, label: &str, action: &str) -> Result<LaunchdPrepareResult, HelperError> {
        let params = serde_json::json!({"label": label, "action": action});
        let raw = self.call_timeout(wire::METHOD_LAUNCHD_PREPARE, &params, LAUNCHD_TIMEOUT)?;
        typed_result(raw, "helperclient: parse prepare result")
    }

    /// Runs a prepared disable or enable with its token (Go's `LaunchdSystemChange`).
    pub fn launchd_system_change(&self, action: &str, token: &str) -> Result<LaunchdChangeResult, HelperError> {
        let method = match action {
            "disable" => wire::METHOD_LAUNCHD_DISABLE,
            "enable" => wire::METHOD_LAUNCHD_ENABLE,
            _ => return Err(HelperError::Other(format!("helperclient: unknown launchd action {}", crate::goerr::quote(action)))),
        };
        let raw = self.call_timeout(method, &serde_json::json!({"token": token}), LAUNCHD_TIMEOUT)?;
        typed_result(raw, "helperclient: parse change result")
    }
}

impl Default for Client {
    fn default() -> Client {
        Client::new()
    }
}

/// `helper.net_capture.start`'s parameters.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetCaptureStart {
    pub interface: String,
    pub duration_ms: i64,
    pub snap_len: i64,
    pub proto: String,
    pub host: String,
    pub port: i64,
}

/// The samplers `spectra power --deep` asks for.
const TASKS_SAMPLERS: &[&str] = &["tasks", "cpu_power", "gpu_power", "ane_power"];

/// Go's `powermetricsParams`: `duration_ms` is omitted when not positive so the helper applies
/// its default (it rejects an explicit non-positive value).
fn powermetrics_params(duration_ms: i64, samplers: Option<&[&str]>) -> Value {
    let mut p = Map::new();
    if duration_ms > 0 {
        p.insert("duration_ms".into(), duration_ms.into());
    }
    if let Some(s) = samplers {
        p.insert("samplers".into(), s.iter().map(|s| Value::from(*s)).collect());
    }
    Value::Object(p)
}

#[cfg(unix)]
fn connect(path: &str) -> io::Result<std::os::unix::net::UnixStream> {
    std::os::unix::net::UnixStream::connect(path)
}

#[cfg(unix)]
fn set_deadline(conn: &std::os::unix::net::UnixStream, timeout: Duration) -> Result<(), HelperError> {
    conn.set_read_timeout(Some(timeout))
        .and_then(|()| conn.set_write_timeout(Some(timeout)))
        .map_err(|e| HelperError::Other(format!("helperclient: set deadline: {}", crate::goerr::errno_text(&e))))
}

#[cfg(not(unix))]
fn connect(_path: &str) -> io::Result<io::Empty> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

#[cfg(not(unix))]
fn set_deadline(_conn: &io::Empty, _timeout: Duration) -> Result<(), HelperError> {
    Ok(())
}

/// Go's request map, marshalled: `{"id":..,"jsonrpc":"2.0","method":..,"params":..}` (a Go map
/// encodes its keys sorted), with Go's HTML escaping.
fn request_payload(id: i64, method: &str, params: &impl serde::Serialize) -> Result<Vec<u8>, HelperError> {
    #[derive(serde::Serialize)]
    struct Request<'a> {
        id: i64,
        jsonrpc: &'static str,
        method: &'a str,
        params: &'a RawValue,
    }
    let marshal = |e: String| HelperError::Other(format!("helperclient: marshal: {e}"));
    let params = gojson::to_vec(params).map_err(|e| marshal(e.to_string()))?;
    let params = String::from_utf8(params).map_err(|e| marshal(e.to_string()))?;
    let params = RawValue::from_string(params).map_err(|e| marshal(e.to_string()))?;
    gojson::to_vec(&Request { id, jsonrpc: "2.0", method, params: &params }).map_err(|e| marshal(e.to_string()))
}

/// One request and its response on an open connection: the raw `result`, `None` when the
/// response had none, or the helper's error.
pub fn call_over<S: Read + Write>(conn: &mut S, payload: &[u8]) -> Result<Option<Box<RawValue>>, HelperError> {
    #[derive(Deserialize)]
    struct Response {
        #[serde(default)]
        result: Option<Box<RawValue>>,
        #[serde(default)]
        error: Option<RpcError>,
    }
    #[derive(Deserialize)]
    struct RpcError {
        #[serde(default)]
        code: i64,
        #[serde(default)]
        message: String,
    }
    write_message(conn, payload)?;
    let resp = read_message(conn)?;
    let resp: Response = serde_json::from_slice(&resp).map_err(|e| HelperError::Other(format!("helperclient: unmarshal: {e}")))?;
    if let Some(e) = resp.error {
        return Err(HelperError::Rpc { code: e.code, message: e.message });
    }
    Ok(resp.result)
}

/// Go's `json.Unmarshal(raw, &m)` into a `map[string]any`: a missing result is Go's "unexpected
/// end of JSON input", and `null` is a nil map.
fn map_result(raw: Option<Box<RawValue>>) -> Result<Option<ResultMap>, HelperError> {
    let raw = raw.ok_or_else(|| HelperError::Other("unexpected end of JSON input".into()))?;
    serde_json::from_str::<Option<ResultMap>>(raw.get()).map_err(|e| HelperError::Other(e.to_string()))
}

fn typed_result<T: DeserializeOwned + Default>(raw: Option<Box<RawValue>>, context: &str) -> Result<T, HelperError> {
    let Some(raw) = raw else { return Err(HelperError::Other(format!("{context}: unexpected end of JSON input"))) };
    if raw.get() == "null" {
        return Ok(T::default());
    }
    serde_json::from_str(raw.get()).map_err(|e| HelperError::Other(format!("{context}: {e}")))
}

fn tasks_plist(raw: Option<Box<RawValue>>) -> Result<Vec<u8>, HelperError> {
    #[derive(Deserialize, Default)]
    struct Tasks {
        #[serde(default)]
        raw_plist: Option<String>,
    }
    let tasks: Tasks = match raw {
        Some(raw) if raw.get() != "null" => {
            serde_json::from_str(raw.get()).map_err(|e| HelperError::Other(format!("helperclient: parse powermetrics tasks: {e}")))?
        }
        Some(_) => Tasks::default(),
        None => return Err(HelperError::Other("helperclient: parse powermetrics tasks: unexpected end of JSON input".into())),
    };
    Ok(tasks.raw_plist.unwrap_or_default().into_bytes())
}

/// Go's `PowermetricsTasks` on an open connection: the request, the response, and the plist in
/// its `raw_plist`.
pub fn powermetrics_tasks_over<S: Read + Write>(conn: &mut S, duration_ms: i64) -> Result<Vec<u8>, HelperError> {
    let payload = request_payload(1, "helper.powermetrics.sample", &powermetrics_params(duration_ms, Some(TASKS_SAMPLERS)))?;
    tasks_plist(call_over(conn, &payload)?)
}

/// Go's `helper.WriteMessage`: an 8-byte big-endian length, then the payload.
pub fn write_message<W: Write + ?Sized>(w: &mut W, payload: &[u8]) -> Result<(), HelperError> {
    if payload.len() as u64 > MAX_MESSAGE {
        return Err(HelperError::Other(format!("helper: message too large ({} > {MAX_MESSAGE})", payload.len())));
    }
    w.write_all(&(payload.len() as u64).to_be_bytes()).map_err(|e| HelperError::Other(format!("helper: write header: {}", io_text(&e))))?;
    w.write_all(payload).map_err(|e| HelperError::Other(format!("helper: write payload: {}", io_text(&e))))
}

/// Go's `helper.ReadMessage`: one length-prefixed message, refusing lengths over
/// [`MAX_MESSAGE`].
pub fn read_message<R: Read + ?Sized>(r: &mut R) -> Result<Vec<u8>, HelperError> {
    let mut hdr = [0u8; 8];
    read_full(r, &mut hdr).map_err(|e| HelperError::Other(format!("helper: read header: {e}")))?;
    let size = u64::from_be_bytes(hdr);
    if size > MAX_MESSAGE {
        return Err(HelperError::Other(format!("helper: message too large ({size} > {MAX_MESSAGE})")));
    }
    let mut buf = vec![0u8; usize::try_from(size).unwrap_or(0)];
    read_full(r, &mut buf).map_err(|e| HelperError::Other(format!("helper: read payload: {e}")))?;
    Ok(buf)
}

/// Go's `io.ReadFull` and its error texts: `EOF` when nothing was read, `unexpected EOF` when
/// the stream ended part way.
fn read_full<R: Read + ?Sized>(r: &mut R, buf: &mut [u8]) -> Result<(), String> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => return Err(if n == 0 { "EOF".into() } else { "unexpected EOF".into() }),
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(io_text(&e)),
        }
    }
    Ok(())
}

fn io_text(e: &io::Error) -> String {
    if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) {
        return "i/o timeout".into();
    }
    crate::goerr::errno_text(e)
}

#[cfg(all(test, unix))]
mod tests;
