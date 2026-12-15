//! The launchd methods' result types (Go's `helper.LaunchdPrepareResult` and friends), shared by
//! the helper that writes them and the client that reads them. Fields are in Go's order with its
//! `omitempty` rules, so [`spectra_base::gojson`] writes the Go helper's bytes.

use serde::{Deserialize, Serialize};
use spectra_base::gojson;

/// Verifies a system launch daemon and returns the plan and a confirmation token.
pub const METHOD_LAUNCHD_PREPARE: &str = "helper.launchd.system.prepare";
/// Runs a prepared disable.
pub const METHOD_LAUNCHD_DISABLE: &str = "helper.launchd.system.disable";
/// Runs a prepared enable.
pub const METHOD_LAUNCHD_ENABLE: &str = "helper.launchd.system.enable";
/// Verifies a system systemd unit and returns the plan and a confirmation token (Linux).
pub const METHOD_SYSTEMD_PREPARE: &str = "helper.systemd.system.prepare";
/// Runs a prepared `systemctl disable --now` (Linux).
pub const METHOD_SYSTEMD_DISABLE: &str = "helper.systemd.system.disable";
/// Runs a prepared `systemctl enable --now` (Linux).
pub const METHOD_SYSTEMD_ENABLE: &str = "helper.systemd.system.enable";

/// A change's outcome: it took effect.
pub const OUTCOME_OK: &str = "ok";
/// A change's outcome: the helper refused it.
pub const OUTCOME_REFUSED: &str = "refused";
/// A change's outcome: the re-read launchd state does not match the change.
pub const OUTCOME_MISMATCH: &str = "mismatch";
/// A change's outcome: a launchctl command failed.
pub const OUTCOME_ERROR: &str = "error";

/// What the helper derived for a label from disk and codesign.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LaunchdTarget {
    pub plist_path: String,
    pub plist_sha256: String,
    pub program: String,
    pub bundle_path: String,
    pub bundle_id: String,
    pub team_id: String,
}

/// launchd's view of the job. `running` is set only when launchd reports a process; a loaded
/// on-demand job is not running until something triggers it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LaunchdState {
    pub loaded: bool,
    pub running: bool,
    pub disabled: bool,
    pub pid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub path: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub program: String,
}

/// One launchctl invocation a change ran (Go's `startup.Command`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Command {
    pub argv: Vec<String>,
    pub exit_code: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub stderr: String,
}

/// The result of `helper.launchd.system.prepare`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LaunchdPrepareResult {
    pub label: String,
    pub action: String,
    pub refused: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub reason: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub message: String,
    #[serde(rename = "suggested_commands", skip_serializing_if = "gojson::is_empty")]
    pub suggested: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub token: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub expires_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<LaunchdTarget>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<LaunchdState>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub planned: Vec<Vec<String>>,
}

/// The result of `helper.launchd.system.disable` and `.enable`: `startup.ChangeResult`'s shape
/// plus target, via and outcome.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LaunchdChangeResult {
    pub action: String,
    pub label: String,
    pub domain: String,
    pub via: String,
    pub refused: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub reason: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub message: String,
    #[serde(rename = "suggested_commands", skip_serializing_if = "gojson::is_empty")]
    pub suggested: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<LaunchdTarget>,
    /// `None` is Go's nil slice, which encodes as `null`.
    pub commands: Option<Vec<Command>>,
    /// Planned commands left out because they were no longer needed (a bootstrap for a job
    /// something else loaded meanwhile).
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub skipped: Vec<Vec<String>>,
    pub pending: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<LaunchdState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<LaunchdState>,
    pub mismatch: String,
    pub outcome: String,
}
