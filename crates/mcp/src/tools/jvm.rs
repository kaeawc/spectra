//! The `jvm` tool handler (Go's `toolJVM` and its `toolJVM*` operations in
//! `internal/mcp/tools.go`, and the `jvm` check of `job_start` in `job_tools.go`).
//!
//! | Module | Operations |
//! | --- | --- |
//! | [`read`] | `list`, `inspect`, `explain`, `thread_dump`, `gc_stats`, `vm_memory`, `heap_histogram` |
//! | [`agent`] | `attach`, `mbeans`, `mbean_read`, `mbean_invoke`, `probe` |
//! | [`artifacts`] | `heap_dump`, `heap_leak_suspects`, `flamegraph` |
//!
//! Every operation answers like Go's handler: the `toolEnvelope` (`summary`, `evidence`,
//! `next_actions`, `raw` only with `include_raw` for the collections that offer it, `timestamp`)
//! or, for the agent-backed ones, the structured `agent_not_attached` error.
//!
//! The handler runs over the call's bound seams ([`crate::tools::Deps::bind`]): a cancelled or
//! timed-out call kills the JDK tools it runs, ends the sleeps between `explain` samples, and
//! stops a heap dump's parse at its next read.

use std::time::Duration;

use serde::{Serialize, Serializer};
use serde_json::value::RawValue;

use crate::args::{Arg, Args, Ty, decode_named_args};
use crate::artifacts::{FLAMEGRAPH_FORMATS, flamegraph_ext};
use crate::ctx::CallCtx;
use crate::registry::Registry;
use crate::result::{ToolResult, tool_error, tool_text};
use crate::tools::{DEFAULT_DEADLINE, Deps, Envelope};
use crate::wire::quote;

mod agent;
mod artifacts;
mod read;
pub(super) use read::summarize_jvm;
#[cfg(test)]
mod tests;

/// Go's `jvmParams`, field by field: the order is the order of the struct in the type error text
/// of a non-object argument.
const JVM_ARGS: &[Arg] = &[
    Arg::new("operation", "Operation", Ty::Str),
    Arg::new("pid", "PID", Ty::Int),
    Arg::new("samples", "Samples", Ty::Int),
    Arg::new("interval_millis", "IntervalMillis", Ty::Int),
    Arg::new("dest", "Dest", Ty::Str),
    Arg::new("event", "Event", Ty::Str),
    Arg::new("duration_seconds", "DurationSeconds", Ty::Int),
    Arg::new("confirm_sensitive", "ConfirmSensitive", Ty::Bool),
    Arg::new("asprof_path", "AsprofPath", Ty::Str),
    Arg::new("agent", "Agent", Ty::Str),
    Arg::new("mbean_name", "MBeanName", Ty::Str),
    Arg::new("attribute", "Attribute", Ty::Str),
    Arg::new("mbean_operation", "MBeanOperation", Ty::Str),
    Arg::new("include_raw", "IncludeRaw", Ty::Bool),
    Arg::new("auto_attach", "AutoAttach", Ty::PtrBool),
    Arg::new("limit", "Limit", Ty::Int),
];

/// Go's `maxCaptureSeconds`: bounds `process sample` and `jvm flamegraph` captures.
const MAX_CAPTURE_SECONDS: i64 = 60;

/// Go's `asprofPathRejection`: the profiler is always the `asprof` on the server's PATH, because
/// an MCP client is usually an AI agent and choosing the executable would be prompt injection
/// turned into arbitrary code execution.
const ASPROF_PATH_REJECTION: &str = "asprof_path is not accepted over MCP: the profiler is always the `asprof` found on the server's PATH (the CLI still offers an override); put async-profiler's bin directory on PATH instead";

/// Go's `flamegraphEvents`, sorted as `flamegraphEventNames` returns them.
const FLAMEGRAPH_EVENTS: [&str; 6] = ["alloc", "cpu", "ctimer", "itimer", "lock", "wall"];

/// Go's `jvmParams`.
#[derive(Clone, Debug, Default)]
struct Params {
    operation: String,
    pid: i64,
    samples: i64,
    interval_millis: i64,
    dest: String,
    event: String,
    duration_seconds: i64,
    confirm_sensitive: bool,
    asprof_path: String,
    agent: String,
    mbean_name: String,
    attribute: String,
    mbean_operation: String,
    include_raw: bool,
    auto_attach: Option<bool>,
    limit: i64,
}

impl Params {
    fn from_args(a: &Args) -> Params {
        Params {
            operation: a.string("operation"),
            pid: a.int("pid"),
            samples: a.int("samples"),
            interval_millis: a.int("interval_millis"),
            dest: a.string("dest"),
            event: a.string("event"),
            duration_seconds: a.int("duration_seconds"),
            confirm_sensitive: a.bool("confirm_sensitive"),
            asprof_path: a.string("asprof_path"),
            agent: a.string("agent"),
            mbean_name: a.string("mbean_name"),
            attribute: a.string("attribute"),
            mbean_operation: a.string("mbean_operation"),
            include_raw: a.bool("include_raw"),
            auto_attach: a.opt_bool("auto_attach"),
            limit: a.int("limit"),
        }
    }
}

/// Go's `decodeArgs(raw, &jvmParams{})`; `Err` is the tool error's text.
fn params(raw: Option<&RawValue>) -> Result<Params, String> {
    decode_named_args(raw, "jvmParams", JVM_ARGS).map(|a| Params::from_args(&a))
}

/// Registers this module's tools.
pub fn register(reg: &mut Registry, deps: &Deps) {
    let d = deps.clone();
    let _ = reg.register_job("jvm", move |ctx, raw| jvm(&d.bind(ctx), ctx, raw), validate);
}

/// Slack added to `explain`'s samples: the JDK tools around them run under their own bounds.
const EXPLAIN_SLACK: Duration = Duration::from_secs(5 * 60);

/// How long a `jvm` call may run: `explain` its `samples` times its interval (a second when not
/// positive) plus [`EXPLAIN_SLACK`]; `None` for `heap_leak_suspects`, whose parse of an arbitrarily
/// large dump the client cancels; [`DEFAULT_DEADLINE`] for the rest.
pub(super) fn deadline(raw: Option<&RawValue>) -> Option<Duration> {
    let Ok(p) = params(raw) else { return Some(DEFAULT_DEADLINE) };
    match p.operation.as_str() {
        "heap_leak_suspects" => None,
        "explain" => {
            let interval = u64::try_from(p.interval_millis).ok().filter(|&m| m > 0).unwrap_or(1000);
            let samples = u64::try_from(p.samples).unwrap_or(0);
            let sampling = Duration::from_millis(interval.saturating_mul(samples));
            Some(sampling.saturating_add(EXPLAIN_SLACK))
        }
        _ => Some(DEFAULT_DEADLINE),
    }
}

/// Go's `toolJVM`.
fn jvm(deps: &Deps, ctx: &CallCtx, raw: Option<&RawValue>) -> ToolResult {
    let p = match params(raw) {
        Ok(p) => p,
        Err(e) => return tool_error(e),
    };
    match if p.operation.is_empty() { "list" } else { p.operation.as_str() } {
        "list" => read::list(deps, &p),
        "inspect" => read::inspect(deps, &p),
        "explain" => read::explain(deps, &p),
        "thread_dump" => read::thread_dump(deps, &p),
        "gc_stats" => read::gc_stats(deps, &p),
        "vm_memory" => read::vm_memory(deps, &p),
        "heap_histogram" => read::heap_histogram(deps, &p),
        "attach" => agent::attach(deps, &p),
        "mbeans" => agent::mbeans(deps, &p),
        "mbean_read" => agent::mbean_read(deps, &p),
        "mbean_invoke" => agent::mbean_invoke(deps, &p),
        "probe" => agent::probe(deps, &p),
        "heap_dump" => artifacts::heap_dump(deps, &p),
        "heap_leak_suspects" => artifacts::heap_leak_suspects(deps, &p),
        "flamegraph" => artifacts::flamegraph(deps, ctx, &p),
        _ => tool_error(format!("unknown jvm operation: {}", p.operation)),
    }
}

/// Go's `validateJVMArgs`: `job_start` wraps `jvm` only for `flamegraph`, whose arguments it
/// checks as the tool will.
fn validate(raw: Option<&RawValue>) -> Result<String, ToolResult> {
    let p = params(raw).map_err(tool_error)?;
    if p.operation != "flamegraph" {
        return Err(tool_error(format!("job_start wraps jvm only for operation flamegraph, not {}", quote(&p.operation))));
    }
    check_flamegraph_args(&p).map_err(tool_error)?;
    Ok(p.operation)
}

/// Go's `checkFlamegraphArgs`, shared by the tool and `job_start`'s validator.
fn check_flamegraph_args(p: &Params) -> Result<(), String> {
    if !p.asprof_path.is_empty() {
        return Err(ASPROF_PATH_REJECTION.to_string());
    }
    if !p.confirm_sensitive {
        return Err("jvm flamegraph requires confirm_sensitive=true".to_string());
    }
    if p.pid == 0 {
        return Err("jvm flamegraph requires pid".to_string());
    }
    if p.duration_seconds < 0 || p.duration_seconds > MAX_CAPTURE_SECONDS {
        return Err(format!("duration_seconds must be 1..{MAX_CAPTURE_SECONDS}"));
    }
    if !p.event.is_empty() && !FLAMEGRAPH_EVENTS.contains(&p.event.as_str()) {
        return Err(format!("event must be one of {}", FLAMEGRAPH_EVENTS.join(", ")));
    }
    if flamegraph_ext(&p.dest).is_empty() {
        return Err(format!("dest must end in {} (asprof picks the output format from it)", FLAMEGRAPH_FORMATS.join(", ")));
    }
    Ok(())
}

/// A tool's envelope with its evidence and next actions: Go's `toolText(toolEnvelope{...})`.
fn envelope<R: Serialize>(deps: &Deps, summary: String, evidence: Vec<String>, next_actions: Vec<String>, raw: Option<R>) -> ToolResult {
    tool_text(&Envelope { summary, evidence, next_actions, raw, timestamp: deps.now() })
}

/// A Go slice that writes `null` when it is empty (`nil`), as `Raw: nilSlice` does.
struct NilIfEmpty<'a, T>(&'a [T]);

impl<T: Serialize> Serialize for NilIfEmpty<'_, T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if self.0.is_empty() { s.serialize_none() } else { self.0.serialize(s) }
    }
}
