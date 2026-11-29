//! `process operation=history`: Go's `toolProcessHistory`, which asks the running daemon for the
//! process's recent samples (`process.history`, Go's `watchclient.ProcessHistory`).

use std::time::Duration;

use serde::{Deserialize, Serialize};
use spectra_base::gojson::GoTime;
use spectra_cli::daemon::daemon_paths;
use spectra_daemon::Client;
use spectra_daemon::client::{CallError, is_unavailable};

use super::envelope;
use crate::result::{ToolResult, tool_error, tool_text_error};
use crate::tools::Deps;

/// Go's `defaultDaemonCallTimeout`.
const CALL_TIMEOUT: Duration = Duration::from_secs(2);

/// Go's `metrics.Sample`, as the daemon sends it and the tool writes it.
#[derive(Default, Deserialize, Serialize)]
struct Sample {
    taken_at: GoTime,
    pid: i64,
    rss_kib: i64,
    cpu_pct: f64,
    vsize_kib: i64,
}

#[derive(Serialize)]
struct Params {
    pid: i64,
    limit: i64,
}

/// Go's `watchclient.Connect`: no client when the environment disables the daemon, its paths
/// cannot be found, or nothing answers on its socket.
fn connect(deps: &Deps) -> Option<Client> {
    let no_daemon = deps.cli.env.var("SPECTRA_NO_DAEMON").unwrap_or_default();
    if no_daemon == "1" || no_daemon.eq_ignore_ascii_case("true") {
        return None;
    }
    let paths = daemon_paths(&deps.cli, deps.os()).ok()?;
    if paths.socket.is_empty() {
        return None;
    }
    deps.cli.daemon.discover(&paths)
}

/// Why a daemon call failed, as Go's `withDaemon` tells them apart.
enum Failure {
    Unavailable,
    Timeout,
    Other(CallError),
}

/// Go's `withDaemon`: a call that finds the connection gone is retried once on a new one.
fn call(deps: &Deps, pid: i64, limit: i64) -> Result<Option<Vec<Sample>>, Failure> {
    for _ in 0..2 {
        let Some(client) = connect(deps) else { return Err(Failure::Unavailable) };
        let res = client.call::<_, Option<Vec<Sample>>>("process.history", Some(&Params { pid, limit }), CALL_TIMEOUT);
        client.close();
        match res {
            Ok(rows) => return Ok(rows),
            Err(CallError::Timeout) => return Err(Failure::Timeout),
            Err(e) if !is_unavailable(&e) => return Err(Failure::Other(e)),
            Err(_) => {}
        }
    }
    Err(Failure::Unavailable)
}

/// Go's `daemonToolError` for a timeout.
fn timeout_error() -> ToolResult {
    tool_text_error(&serde_json::json!({
        "error": "daemon_timeout",
        "message": "the spectra daemon did not respond within 2s; check `spectra daemon status` / `spectra daemon logs`",
    }))
}

pub(super) fn tool(deps: &Deps, pid: i64, limit: i64) -> ToolResult {
    if pid <= 0 {
        return tool_error("process history requires pid");
    }
    match call(deps, pid, limit) {
        // A `null` or missing result is Go's nil slice, which still shows as `"raw": null`.
        Ok(rows) => envelope(deps, format!("process history for pid {pid}"), Vec::new(), Vec::new(), Some(rows)),
        Err(Failure::Timeout) => timeout_error(),
        Err(Failure::Other(e)) => tool_error(e.to_string()),
        Err(Failure::Unavailable) => tool_error(
            "process history is unavailable in the local-only MCP server; start it with `spectra daemon start` or install it with `spectra daemon install`",
        ),
    }
}
