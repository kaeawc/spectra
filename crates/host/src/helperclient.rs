//! The one privileged-helper call `spectra power --deep` makes (Go's
//! `helperclient.PowermetricsTasks`): a length-framed JSON-RPC request over the helper's Unix
//! socket. Every failure to reach the helper is [`HelperError::Unavailable`], so a caller can
//! degrade gracefully when it is not installed. The rest of the helper's methods belong to the
//! daemon and helper wave.

use std::fmt;
use std::io::{Read, Write};
use std::time::Duration;

use serde::Deserialize;

/// The canonical Unix socket path of the helper.
pub const DEFAULT_SOCK_PATH: &str = "/var/run/spectra-helper.sock";

/// The cap on one message (Go's `maxMessageSize`).
const MAX_MESSAGE: u64 = 4 * 1024 * 1024;

/// How long one call may take before the connection is given up (Go's `call` deadline).
const CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// Why a helper call failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HelperError {
    /// The helper is not installed or not running (Go's `ErrHelperUnavailable`).
    Unavailable,
    /// A JSON-RPC error the helper returned.
    Rpc { code: i64, message: String },
    /// Any other failure, with Go's text.
    Other(String),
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
    #[cfg(unix)]
    fn powermetrics_tasks(&self, duration_ms: i64) -> Result<Vec<u8>, HelperError> {
        let mut conn = std::os::unix::net::UnixStream::connect(&self.sock_path).map_err(|_| HelperError::Unavailable)?;
        conn.set_read_timeout(Some(CALL_TIMEOUT))
            .and_then(|()| conn.set_write_timeout(Some(CALL_TIMEOUT)))
            .map_err(|e| HelperError::Other(format!("helperclient: set deadline: {e}")))?;
        powermetrics_tasks_over(&mut conn, duration_ms)
    }

    #[cfg(not(unix))]
    fn powermetrics_tasks(&self, _duration_ms: i64) -> Result<Vec<u8>, HelperError> {
        Err(HelperError::Unavailable)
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

/// Go's `PowermetricsTasks` on an open connection: the request, the response, and the plist in
/// its `raw_plist`.
pub fn powermetrics_tasks_over<S: Read + Write>(conn: &mut S, duration_ms: i64) -> Result<Vec<u8>, HelperError> {
    // The helper rejects an explicit non-positive duration, so it is omitted for the default.
    let mut params = serde_json::json!({"samplers": ["tasks", "cpu_power", "gpu_power", "ane_power"]});
    if duration_ms > 0 {
        params["duration_ms"] = duration_ms.into();
    }
    let request = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "helper.powermetrics.sample", "params": params});
    let payload = serde_json::to_vec(&request).map_err(|e| HelperError::Other(format!("helperclient: marshal: {e}")))?;
    write_message(conn, &payload)?;
    let resp = read_message(conn)?;
    parse_response(&resp)
}

fn write_message<W: Write>(w: &mut W, payload: &[u8]) -> Result<(), HelperError> {
    if payload.len() as u64 > MAX_MESSAGE {
        return Err(HelperError::Other(format!("helper: message too large ({} > {MAX_MESSAGE})", payload.len())));
    }
    w.write_all(&(payload.len() as u64).to_be_bytes()).map_err(|e| HelperError::Other(format!("helper: write header: {e}")))?;
    w.write_all(payload).map_err(|e| HelperError::Other(format!("helper: write payload: {e}")))
}

fn read_message<R: Read>(r: &mut R) -> Result<Vec<u8>, HelperError> {
    let mut hdr = [0u8; 8];
    r.read_exact(&mut hdr).map_err(|e| HelperError::Other(format!("helper: read header: {e}")))?;
    let size = u64::from_be_bytes(hdr);
    if size > MAX_MESSAGE {
        return Err(HelperError::Other(format!("helper: message too large ({size} > {MAX_MESSAGE})")));
    }
    let mut buf = vec![0u8; usize::try_from(size).unwrap_or(0)];
    r.read_exact(&mut buf).map_err(|e| HelperError::Other(format!("helper: read payload: {e}")))?;
    Ok(buf)
}

#[derive(Deserialize)]
struct Response {
    result: Option<serde_json::Value>,
    error: Option<RpcError>,
}

#[derive(Deserialize)]
struct RpcError {
    code: i64,
    message: String,
}

#[derive(Deserialize)]
struct Tasks {
    raw_plist: Option<String>,
}

fn parse_response(resp: &[u8]) -> Result<Vec<u8>, HelperError> {
    let resp: Response = serde_json::from_slice(resp).map_err(|e| HelperError::Other(format!("helperclient: unmarshal: {e}")))?;
    if let Some(e) = resp.error {
        return Err(HelperError::Rpc { code: e.code, message: e.message });
    }
    let tasks: Tasks = serde_json::from_value(resp.result.unwrap_or(serde_json::Value::Null))
        .map_err(|e| HelperError::Other(format!("helperclient: parse powermetrics tasks: {e}")))?;
    Ok(tasks.raw_plist.unwrap_or_default().into_bytes())
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::net::UnixStream;

    use super::*;

    /// Answers one request on `server` with `reply`, returning the request it read.
    fn serve(mut server: UnixStream, reply: &'static str) -> std::thread::JoinHandle<serde_json::Value> {
        std::thread::spawn(move || {
            let req = read_message(&mut server).expect("request");
            write_message(&mut server, reply.as_bytes()).expect("reply");
            serde_json::from_slice(&req).expect("json")
        })
    }

    #[test]
    fn requests_the_tasks_sampler_and_returns_the_plist() {
        let (mut client, server) = UnixStream::pair().expect("pair");
        let h = serve(server, r#"{"jsonrpc":"2.0","id":1,"result":{"raw_plist":"<plist/>"}}"#);
        assert_eq!(powermetrics_tasks_over(&mut client, 250), Ok(b"<plist/>".to_vec()));
        let req = h.join().expect("server");
        assert_eq!(req["method"], "helper.powermetrics.sample");
        assert_eq!(req["params"]["duration_ms"], 250);
        assert_eq!(req["params"]["samplers"], serde_json::json!(["tasks", "cpu_power", "gpu_power", "ane_power"]));
    }

    #[test]
    fn a_non_positive_duration_is_left_to_the_helper_default() {
        let (mut client, server) = UnixStream::pair().expect("pair");
        let h = serve(server, r#"{"result":{"raw_plist":""}}"#);
        assert_eq!(powermetrics_tasks_over(&mut client, 0), Ok(Vec::new()));
        assert!(h.join().expect("server")["params"].get("duration_ms").is_none());
    }

    #[test]
    fn rpc_errors_carry_the_code() {
        let (mut client, server) = UnixStream::pair().expect("pair");
        serve(server, r#"{"error":{"code":-32001,"message":"rate limited"}}"#);
        let e = powermetrics_tasks_over(&mut client, 100).expect_err("rpc error");
        assert_eq!(e, HelperError::Rpc { code: -32001, message: "rate limited".to_string() });
        assert_eq!(e.to_string(), "helper error -32001: rate limited");
    }

    #[test]
    fn a_missing_socket_is_unavailable() {
        let h = HostHelper { sock_path: "/nonexistent/spectra-helper.sock".to_string() };
        assert_eq!(h.powermetrics_tasks(100), Err(HelperError::Unavailable));
    }

    #[test]
    fn garbage_responses_are_other_errors() {
        let (mut client, server) = UnixStream::pair().expect("pair");
        serve(server, "not json");
        let e = powermetrics_tasks_over(&mut client, 100).expect_err("garbage");
        assert!(e.to_string().starts_with("helperclient: unmarshal: "), "{e}");
    }
}
