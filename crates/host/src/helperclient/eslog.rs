//! `helper.eslogger.sample`'s wire types, shared by the helper that writes them and the client
//! that reads them: a bounded window of Endpoint Security exec, fork and exit events, from
//! Apple's `eslogger`, limited to the caller's own processes.

use serde::{Deserialize, Serialize};
use spectra_base::gojson;

/// Runs `eslogger exec fork exit` as root for a bounded window and returns the caller's events.
pub const METHOD_ESLOGGER_SAMPLE: &str = "helper.eslogger.sample";

/// The window when the request names none.
pub const DEFAULT_DURATION_MS: i64 = 5_000;
/// The longest window one request may hold the helper and an `eslogger` child for.
pub const MAX_DURATION_MS: i64 = 60_000;
/// The events kept when the request names no cap.
pub const DEFAULT_MAX_EVENTS: i64 = 1_000;
/// The most events one window may return.
pub const MAX_EVENTS: i64 = 10_000;

/// Why a window ended.
pub const STOP_DURATION: &str = "duration";
/// The window ended at its event cap.
pub const STOP_MAX_EVENTS: &str = "max_events";
/// The window ended at the response size cap.
pub const STOP_MAX_BYTES: &str = "max_bytes";
/// The caller hung up or the helper is shutting down.
pub const STOP_CANCELLED: &str = "cancelled";
/// `eslogger` exited on its own.
pub const STOP_EXITED: &str = "eslogger_exited";

/// `exec`, `fork` or `exit`.
pub const EVENT_EXEC: &str = "exec";
/// A fork: `child_pid` is the new process.
pub const EVENT_FORK: &str = "fork";
/// An exit: `status` is the wait status.
pub const EVENT_EXIT: &str = "exit";

/// One compact event. The environment of an exec is never carried; everything else describes
/// processes whose real and effective uid are both the caller's.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EsEvent {
    /// `exec`, `fork` or `exit`.
    #[serde(rename = "type")]
    pub kind: String,
    /// eslogger's event time (RFC 3339).
    pub time: String,
    /// eslogger's global sequence number, to spot drops between events.
    pub seq: u64,
    /// The process the event is about (for an exec, the pid that was replaced).
    pub pid: i64,
    pub ppid: i64,
    pub uid: u32,
    /// The executable: for an exec, the new image.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub path: String,
    /// An exec's arguments, `argv[0]` first.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub args: Vec<String>,
    /// An exec's working directory.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub cwd: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub signing_id: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub team_id: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub cdhash: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub platform_binary: bool,
    /// A fork's child.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub child_pid: i64,
    /// An exit's wait status.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<i64>,
}

/// The result of `helper.eslogger.sample`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EsSample {
    /// The window asked for, after defaults.
    pub duration_ms: i64,
    /// The event cap asked for, after defaults.
    pub max_events: i64,
    /// Why the window ended (`STOP_*`).
    pub stop_reason: String,
    pub events: Vec<EsEvent>,
    /// Lines that were not an exec, fork or exit event the helper could attribute to a uid
    /// (eslogger's schema is not stable); they are never returned.
    pub unparsed: u64,
    /// Lines over the per-line cap, skipped unread.
    pub oversize: u64,
    /// eslogger's `schema_version` values seen, when any differ from the one this build parses.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub schema_versions: Vec<i64>,
    /// eslogger's exit status and the start of its stderr, when it ended on its own.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub eslogger_error: String,
}
