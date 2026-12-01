//! The daemon's wire contract (Go's `internal/daemon/protocol.go`): the protocol name, the
//! built-in methods, the JSON-RPC error codes and `daemon.status`'s answer.

use serde::{Deserialize, Serialize};
use spectra_base::gojson::GoTime;

/// What `daemon.status` reports as `protocol`; a client refuses any other.
pub const PROTOCOL_VERSION: &str = "spectra-daemon/1";

/// The built-in methods. `daemon.` is reserved: [`crate::server::Server::register`] refuses it.
pub const METHOD_STATUS: &str = "daemon.status";
pub const METHOD_SHUTDOWN: &str = "daemon.shutdown";
/// Go writes a runtime (pprof) profile of the daemon; the Rust build has no such profiles, so
/// it validates the parameters as Go does and then answers with [`PROFILE_UNAVAILABLE`].
pub const METHOD_PROFILE: &str = "daemon.profile";

/// The error message `daemon.profile` answers with in this build.
pub const PROFILE_UNAVAILABLE: &str = "daemon.profile: runtime profiles are not available in the Rust build";

pub const CODE_PARSE_ERROR: i64 = -32700;
pub const CODE_INVALID_REQUEST: i64 = -32600;
pub const CODE_METHOD_NOT_FOUND: i64 = -32601;
pub const CODE_INVALID_PARAMS: i64 = -32602;
pub const CODE_INTERNAL_ERROR: i64 = -32603;

/// `daemon.status`'s result (Go's `StatusResult`), in Go's field order.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct StatusResult {
    pub protocol: String,
    pub version: String,
    pub pid: i64,
    pub started_at: GoTime,
    pub uptime_seconds: f64,
    pub socket: String,
    /// `null` when a Go daemon sent none (a nil slice).
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub methods: Vec<String>,
}

/// `daemon.profile`'s parameters (Go's `ProfileParams`): `kind` is heap, allocs, goroutine or
/// cpu; `seconds` applies to cpu only (default 10, at most 120).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileParams {
    pub kind: String,
    #[serde(default, skip_serializing_if = "spectra_base::gojson::is_empty")]
    pub seconds: i64,
}

/// `daemon.profile`'s result (Go's `ProfileResult`): the profile written and a runtime summary.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProfileResult {
    pub kind: String,
    pub path: String,
    #[serde(skip_serializing_if = "spectra_base::gojson::is_empty")]
    pub seconds: i64,
    #[serde(rename = "heap_alloc_bytes")]
    pub heap_alloc: u64,
    #[serde(rename = "heap_inuse_bytes")]
    pub heap_inuse: u64,
    pub heap_objects: u64,
    #[serde(rename = "sys_bytes")]
    pub sys: u64,
    pub num_gc: u32,
    pub num_goroutine: i64,
}

const DEFAULT_CPU_PROFILE_SECONDS: i64 = 10;
const MAX_CPU_PROFILE_SECONDS: i64 = 120;

/// Go's `parseProfileParams`: the defaults filled in, or the invalid-params message.
pub fn parse_profile_params(raw: Option<&[u8]>) -> Result<ProfileParams, String> {
    let mut p = ProfileParams::default();
    if let Some(raw) = raw.filter(|r| !r.is_empty() && *r != b"null") {
        p = serde_json::from_slice(raw).map_err(|e| format!("daemon.profile: {}", go_decode_error(&e)))?;
    }
    match p.kind.as_str() {
        "heap" | "allocs" | "goroutine" => {
            if p.seconds != 0 {
                return Err("daemon.profile: seconds applies only to kind cpu".into());
            }
        }
        "cpu" => {
            if p.seconds == 0 {
                p.seconds = DEFAULT_CPU_PROFILE_SECONDS;
            }
            if !(1..=MAX_CPU_PROFILE_SECONDS).contains(&p.seconds) {
                return Err(format!("daemon.profile: seconds must be 1..{MAX_CPU_PROFILE_SECONDS}"));
            }
        }
        _ => return Err("daemon.profile: kind must be heap, allocs, goroutine or cpu".into()),
    }
    Ok(p)
}

/// A decode error's text without serde's position suffix (Go's texts differ anyway; only the
/// prefix is load-bearing).
fn go_decode_error(e: &serde_json::Error) -> String {
    let text = e.to_string();
    match text.find(" at line ") {
        Some(i) => text[..i].to_string(),
        None => text,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Go: TestProfileInvalidParams.
    #[test]
    fn profile_params_are_validated_as_go_does() {
        for raw in [
            r#"{"kind":"bogus"}"#,
            r#"{"kind":"heap","seconds":5}"#,
            r#"{"kind":"cpu","seconds":121}"#,
            r#"{"kind":"cpu","seconds":-1}"#,
            r#"{}"#,
            r#"{"kind":5}"#,
        ] {
            assert!(parse_profile_params(Some(raw.as_bytes())).is_err(), "{raw} accepted");
        }
        assert!(parse_profile_params(None).is_err(), "no params means no kind");
        let cpu = parse_profile_params(Some(br#"{"kind":"cpu"}"#)).expect("cpu");
        assert_eq!(cpu.seconds, 10);
        assert_eq!(parse_profile_params(Some(br#"{"kind":"goroutine"}"#)).expect("goroutine").seconds, 0);
    }

    #[test]
    fn status_result_round_trips_go_json() {
        let go = br#"{"protocol":"spectra-daemon/1","version":"dev","pid":42,"started_at":"2026-11-28T10:00:00.5-06:00","uptime_seconds":1.25,"socket":"/tmp/sd/daemon.sock","methods":["daemon.profile","daemon.shutdown","daemon.status"]}"#;
        let st: StatusResult = serde_json::from_slice(go).expect("decode");
        assert_eq!(spectra_base::gojson::to_vec(&st).expect("encode"), go.to_vec());
        let nil: StatusResult = serde_json::from_slice(br#"{"methods":null}"#).expect("null methods");
        assert!(nil.methods.is_empty());
    }
}
