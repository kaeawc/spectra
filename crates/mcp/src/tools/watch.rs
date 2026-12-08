//! The tools that read the running daemon's host monitoring: `host_health` (Go's
//! `toolHostHealth`) and `alerts` (Go's `toolAlerts`). Both answer a structured
//! `daemon_unavailable`, `daemon_timeout` or `daemon_error` text when the daemon cannot.

use serde::Serialize;
use serde_json::value::RawValue;
use spectra_daemon::hostwatch::{Alert, Sample};

use crate::args::{Arg, Ty, decode_args};
use crate::ctx::CallCtx;
use crate::daemon;
use crate::registry::Registry;
use crate::result::{ToolResult, tool_error};
use crate::tools::Deps;

const HEALTH_ARGS: &[Arg] = &[Arg::new("samples", "Samples", Ty::Int)];

const ALERTS_ARGS: &[Arg] = &[
    Arg::new("action", "Action", Ty::Str),
    Arg::new("state", "State", Ty::Str),
    Arg::new("limit", "Limit", Ty::Int),
    Arg::new("id", "ID", Ty::Str),
];

/// Registers this module's tools.
pub fn register(reg: &mut Registry, deps: &Deps) {
    let d = deps.clone();
    let _ = reg.register("host_health", move |c, raw| host_health(&d.bind(c), raw));
    let d = deps.clone();
    let _ = reg.register("alerts", move |ctx, raw| alerts(&d.bind(ctx), ctx, raw));
}

/// Go's `map[string]any{"sample": ..., "active_alerts": ..., "recent_samples": ...}`: the keys
/// sorted, a nil slice as `null`.
#[derive(Serialize)]
struct Health {
    active_alerts: Option<Vec<Alert>>,
    recent_samples: Option<Vec<Sample>>,
    sample: Option<Sample>,
}

fn host_health(deps: &Deps, raw: Option<&RawValue>) -> ToolResult {
    let a = match decode_args(raw, HEALTH_ARGS) {
        Ok(a) => a,
        Err(e) => return tool_error(e),
    };
    let samples = a.int("samples");
    if !(0..=240).contains(&samples) {
        return tool_error("samples must be 0..240");
    }
    let got = deps.link.with(|c| {
        let (sample, alerts) = c.current()?;
        let recent = if samples == 0 { None } else { c.samples(samples)? };
        Ok((sample, alerts, recent))
    });
    let (sample, alerts, recent) = match got {
        Ok(v) => v,
        Err(f) => return daemon::tool_error(&f),
    };
    let active = alerts.as_ref().map_or(0, Vec::len);
    if sample.at.is_zero() {
        return deps.envelope_with(
            format!("the daemon has not taken its first host sample yet; {active} active alerts"),
            vec!["Retry host_health in a few seconds, or use load for a direct reading.".to_string()],
            Some(Health { active_alerts: alerts, recent_samples: recent, sample: None }),
        );
    }
    deps.envelope_with(
        format!(
            "host load {:.2} across {} cores; memory pressure {}; {active} active alerts",
            sample.load1, sample.ncpu, sample.memory_pressure
        ),
        Vec::new(),
        Some(Health { active_alerts: alerts, recent_samples: recent, sample: Some(sample) }),
    )
}

fn alerts(deps: &Deps, _: &CallCtx, raw: Option<&RawValue>) -> ToolResult {
    let a = match decode_args(raw, ALERTS_ARGS) {
        Ok(a) => a,
        Err(e) => return tool_error(e),
    };
    let or = |v: String, default: &str| if v.is_empty() { default.to_string() } else { v };
    let (action, state, id, limit) = (or(a.string("action"), "list"), or(a.string("state"), "firing"), a.string("id"), a.int("limit"));
    if !(0..=2000).contains(&limit) {
        return tool_error("limit must be 1..2000");
    }
    if action != "list" && action != "ack" {
        return tool_error("action must be list or ack");
    }
    if !matches!(state.as_str(), "firing" | "resolved" | "all") {
        return tool_error("state must be firing, resolved, or all");
    }
    if action == "ack" && id.is_empty() {
        return tool_error("id is required for ack");
    }
    let summary = format!("daemon alerts {action}");
    if action == "ack" {
        return match deps.link.with(|c| c.ack(&id)) {
            Ok(alert) => deps.envelope(summary, Some(alert)),
            Err(f) => daemon::tool_error(&f),
        };
    }
    match deps.link.with(|c| c.alerts(&state, limit)) {
        Ok(alerts) => deps.envelope(summary, Some(alerts)),
        Err(f) => daemon::tool_error(&f),
    }
}
