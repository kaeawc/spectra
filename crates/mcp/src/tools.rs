//! The tool handlers: each listed tool calls its `spectra_cli::api` function and answers with the
//! JSON Go's handler wrote (`internal/mcp/tools.go`, `host_tools.go`, `report_tools.go`).
//!
//! A handler is `Fn(&CallCtx, Option<&RawValue>) -> ToolResult` registered in a [`Registry`];
//! the seams it runs against (clock, runner, filesystem, ...) are the command layer's
//! [`Ctx`], carried by [`Deps`]. A listed tool no module registers answers
//! [`crate::registry::not_ported`].
//!
//! | Module | Tools |
//! | --- | --- |
//! | [`report`] | `load`, `orphans`, `lineage`, `devices`, `owner`, `spawns`, `idle` |
//! | [`host`] | `power`, `memory`, `system`, `storage`, `cache`, `core`, `toolchain`, `playbook` |
//! | [`state`] | `services`, `logs`, `updates`, `timemachine`, `network` |
//! | [`apps`] | `process`, `inspect_app`, `snapshot`, `triage` |
//! | [`jvm`] | `jvm` |
//! | [`metrics`] | `metrics` |
//! | [`issues`] | `issues` |
//! | [`diagnose`] | `diagnose` |
//! | [`db`] | `db` (PostgreSQL, MySQL, SQLite, MongoDB and Redis) |
//!
//! | [`watch`] | `host_health`, `alerts` (the running daemon's host monitoring) |
//!
//! Every handler runs under its tool's [`deadline`] (Go's per-handler `context.WithTimeout`) and
//! against [`Deps::bind`]'s seams, so a call that times out or is cancelled kills the commands it
//! runs (JDK tools, `ps`, ...) and ends its sleeps instead of running on underneath.

use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use serde_json::value::RawValue;
use spectra_base::clock::Clock;
use spectra_base::gojson::{self, GoTime};
use spectra_base::hostos::{Kind, Unsupported};
use spectra_cli::api::Ctx;
use spectra_cli::command::Command;

use crate::artifacts::Artifacts;
use crate::ctx::{CallCtx, with_deadline};
use crate::daemon::Link;
use crate::registry::{Registry, ToolHandler};
use crate::result::{ToolResult, tool_error, tool_text, tool_text_error};

pub mod apps;
pub mod db;
pub mod diagnose;
pub mod host;
pub mod issues;
pub mod jvm;
pub mod metrics;
pub mod report;
mod rules;
pub mod state;
mod store;
pub mod watch;

/// What every handler shares: the command layer's seams.
#[derive(Clone)]
pub struct Deps {
    pub cli: Arc<Ctx>,
    /// The artifact store tool results link into (heap dumps, flamegraphs, process samples);
    /// [`Artifacts::host`] unless [`Deps::with_artifacts`] replaced it.
    pub artifacts: Arc<Artifacts>,
    /// The request connection to the running daemon, shared by the tools and live resources.
    pub link: Arc<Link>,
}

impl Deps {
    pub fn new(cli: Ctx) -> Deps {
        let artifacts = Arc::new(Artifacts::host(&cli));
        let cli = Arc::new(cli);
        let link = Arc::new(Link::new(Arc::clone(&cli)));
        Deps { cli, artifacts, link }
    }

    /// The same seams with another artifact store (tests point it at a temporary directory or
    /// an in-memory filesystem).
    #[must_use]
    pub fn with_artifacts(mut self, artifacts: Artifacts) -> Deps {
        self.artifacts = Arc::new(artifacts);
        self
    }

    /// These seams as `call` runs them: every command is killed and every sleep ends once the
    /// call is cancelled or its deadline passes, and `Ctx::cancel` is the call's.
    #[must_use]
    pub fn bind(&self, call: &CallCtx) -> Deps {
        let cli = spectra_cli::daemon::collectors::bound(&self.cli, &call.cancel.token());
        Deps { cli: Arc::new(cli), ..self.clone() }
    }

    /// Go's `s.now()`: the clock's time in UTC.
    pub fn now(&self) -> GoTime {
        GoTime::utc(self.cli.clock.now())
    }

    /// The OS the tools behave as (Go's `hostos.Current()`).
    pub fn os(&self) -> Kind {
        self.cli.os.resolve()
    }

    /// Go's `darwinOnlyTool`: the structured unsupported answer off macOS, `None` on it.
    pub fn darwin_only(&self, feature: &str, hint: &str) -> Option<ToolResult> {
        (self.os() != Kind::Darwin).then(|| unsupported(&Unsupported::new(feature, self.os()), hint))
    }

    /// The macOS-only gate of the CLI command `cmd` stands for, from its descriptor: the same
    /// unsupported answer as [`Deps::darwin_only`] off macOS when that command is macOS-only.
    pub fn command_gate(&self, cmd: &Command) -> Option<ToolResult> {
        let d = cmd.darwin_gate()?;
        self.darwin_only(d.feature, d.hint)
    }

    /// `{"summary":...,"raw":...,"timestamp":...}` as an indented tool result.
    pub fn envelope<R: Serialize>(&self, summary: impl Into<String>, raw: Option<R>) -> ToolResult {
        self.envelope_with(summary, Vec::new(), raw)
    }

    /// [`Deps::envelope`] with next actions.
    pub fn envelope_with<R: Serialize>(&self, summary: impl Into<String>, next_actions: Vec<String>, raw: Option<R>) -> ToolResult {
        tool_text(&Envelope { summary: summary.into(), evidence: Vec::new(), next_actions, raw, timestamp: self.now() })
    }
}

/// Go's `toolEnvelope`.
#[derive(Serialize)]
pub struct Envelope<R: Serialize> {
    pub summary: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub next_actions: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw: Option<R>,
    pub timestamp: GoTime,
}

/// Go's `toolErrorFrom` for a "not on this OS" error: the structured report as an error result.
pub fn unsupported(err: &Unsupported, hint: &str) -> ToolResult {
    let mut report = err.report();
    report.hint = hint.to_string();
    tool_text_error(&report)
}

/// Go's `absRoots`: at most [`MAX_ROOTS`] directories, every one absolute.
pub fn abs_roots(name: &str, roots: &[String]) -> Result<(), String> {
    if roots.len() > MAX_ROOTS {
        return Err(format!("{name}: at most {MAX_ROOTS} directories"));
    }
    match roots.iter().find(|r| !r.starts_with('/')) {
        Some(r) => Err(format!("{name} must be absolute paths: {}", crate::wire::quote(r))),
        None => Ok(()),
    }
}

/// Go's `maxRoots`: each root can cost a bounded walk and Spotlight reads.
pub const MAX_ROOTS: usize = 32;

/// A tool error from anything printable.
pub fn failed(err: impl std::fmt::Display) -> ToolResult {
    tool_error(err.to_string())
}

/// The longest a call of a tool without a deadline of its own in Go runs: above every capture
/// bound (60s) plus a JDK tool's own `proc::DEFAULT_TIMEOUT` (120s).
pub const DEFAULT_DEADLINE: Duration = Duration::from_secs(5 * 60);

/// How long a call of `tool` with these arguments may run (Go's `context.WithTimeout` values:
/// `load` a minute, `orphans`, `lineage`, `devices` and `owner` 30s, `spawns` its trace plus
/// 15s); [`DEFAULT_DEADLINE`] for the tools Go left unbounded. `jvm` is sized by its operation:
/// `explain` by its samples and interval, and a heap dump's parse has no deadline (`None`; only
/// the client's cancel ends it).
pub fn deadline(tool: &str, raw: Option<&RawValue>) -> Option<Duration> {
    match tool {
        "load" => Some(Duration::from_secs(60)),
        "orphans" | "lineage" | "devices" | "owner" => Some(Duration::from_secs(30)),
        "spawns" => Some(report::spawns_deadline(raw)),
        "jvm" => jvm::deadline(raw),
        _ => Some(DEFAULT_DEADLINE),
    }
}

/// The text of a call that ran past its deadline (Go's `<tool>: context deadline exceeded`).
pub fn deadline_exceeded(tool: &str) -> String {
    format!("{tool}: context deadline exceeded")
}

/// `handler` under `tool`'s [`deadline`], timed by `clock`.
fn bounded(tool: &str, clock: &Arc<dyn Clock>, handler: ToolHandler) -> ToolHandler {
    let (tool, clock) = (tool.to_string(), Arc::clone(clock));
    Arc::new(move |call: &CallCtx, raw: Option<&RawValue>| {
        with_deadline(call, &clock, deadline(&tool, raw), |c| handler(c, raw)).unwrap_or_else(|| tool_error(deadline_exceeded(&tool)))
    })
}

/// Registers every tool this crate can serve on `reg`, each under its [`deadline`].
pub fn register_all(reg: &mut Registry, deps: &Deps) {
    crate::protocol::register(reg, deps);
    report::register(reg, deps);
    host::register(reg, deps);
    state::register(reg, deps);
    apps::register(reg, deps);
    metrics::register(reg, deps);
    jvm::register(reg, deps);
    issues::register(reg, deps);
    diagnose::register(reg, deps);
    db::register(reg, deps);
    watch::register(reg, deps);
    let clock = Arc::clone(&deps.cli.clock);
    reg.wrap(|tool, handler| bounded(tool, &clock, handler));
}

/// The registry of every served tool over `cli`'s seams.
pub fn registry(cli: Ctx) -> Registry {
    let mut reg = Registry::new();
    register_all(&mut reg, &Deps::new(cli));
    reg
}

/// The registry of every served tool over `cli`'s seams and the given artifact store.
pub fn registry_with(cli: Ctx, artifacts: Artifacts) -> Registry {
    let mut reg = Registry::new();
    register_all(&mut reg, &Deps::new(cli).with_artifacts(artifacts));
    reg
}

#[cfg(test)]
pub(crate) mod tests;

/// A value's compact JSON (Go's `json.Marshal`), for text that embeds it.
pub fn compact_json<T: Serialize + ?Sized>(value: &T) -> String {
    gojson::to_vec(value).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default()
}
