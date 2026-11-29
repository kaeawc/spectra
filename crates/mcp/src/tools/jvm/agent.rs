//! `jvm` operations that need the spectra agent inside the target JVM: `attach` loads it, and
//! `mbeans`, `mbean_read`, `mbean_invoke` and `probe` talk to it over `ctx.jvm_agent`.
//!
//! The agent calls go through [`with_agent_attached`], Go's `withAgentAttached`: an agent that is
//! not attached is attached once (unless `auto_attach` is false) and the call retried, and a
//! failure ends in the structured `agent_not_attached` error.

use serde::Serialize;
use spectra_base::gojson;
use spectra_cli::jvm::agent::client;
use spectra_jvm::jvm::agent::{AttachOptions, AttachSeams, attach_agent, not_attached_error};

use super::{Params, envelope};
use crate::result::{Content, ToolResult, tool_error};
use crate::tools::Deps;

/// Go's `agentNotAttachedResult` payload; a Go map marshals with its keys sorted, which is the
/// order of the fields here.
#[derive(Serialize)]
struct NotAttached {
    error: &'static str,
    message: String,
    pid: i64,
    remediation: Remediation,
}

#[derive(Serialize)]
struct Remediation {
    operation: &'static str,
    pid: i64,
    tool: &'static str,
}

/// Go's `agentNotAttachedResult`: the remediation as an indented error result.
pub(super) fn agent_not_attached_result(pid: i64, auto_attach_attempted: bool) -> ToolResult {
    let mut message = format!("spectra agent is not attached to PID {pid}");
    message.push_str(if auto_attach_attempted { "; auto-attach failed" } else { "; auto_attach is disabled" });
    let payload = NotAttached {
        error: "agent_not_attached",
        message: message.clone(),
        pid,
        remediation: Remediation { operation: "attach", pid, tool: "jvm" },
    };
    match gojson::to_vec_indent(&payload) {
        Ok(body) => {
            ToolResult { content: vec![Content::Text(String::from_utf8_lossy(&body).into_owned())], is_error: true, structured: None }
        }
        Err(_) => tool_error(message),
    }
}

/// Go's `jvm.AttachAgent(pid, jar, runner)`: the jar named by `jar`, or found as Go's
/// `FindAgentJar` does; `Err` is Go's text.
fn attach_to(deps: &Deps, pid: i64, jar: &str) -> Result<spectra_jvm::jvm::agent::AgentStatus, String> {
    let cli = &deps.cli;
    let exe = cli.jvm_agent.executable();
    let seams = AttachSeams { runner: cli.runner.as_ref(), env: cli.env.as_ref(), fs: cli.fs.as_ref(), executable: exe.as_deref() };
    attach_agent(pid, &AttachOptions { jar_path: jar.to_string(), ..AttachOptions::default() }, &seams)
}

/// Go's `withAgentAttached`: runs `op`; when the agent is not attached and auto-attach is on
/// (the default), attaches once and retries. `Err` is the result the tool answers with.
pub(super) fn with_agent_attached<T>(deps: &Deps, p: &Params, mut op: impl FnMut() -> Result<T, String>) -> Result<T, ToolResult> {
    let not_attached = not_attached_error(p.pid);
    let err = match op() {
        Ok(v) => return Ok(v),
        Err(e) => e,
    };
    if err != not_attached {
        return Err(tool_error(err));
    }
    let auto_attach = p.auto_attach.unwrap_or(true);
    if auto_attach && attach_to(deps, p.pid, &p.agent).is_ok() {
        match op() {
            Ok(v) => return Ok(v),
            Err(retry) if retry != not_attached => return Err(tool_error(retry)),
            Err(_) => {}
        }
    }
    Err(agent_not_attached_result(p.pid, auto_attach))
}

/// Go's `toolJVMAttach`.
pub(super) fn attach(deps: &Deps, p: &Params) -> ToolResult {
    if p.pid == 0 {
        return tool_error("jvm attach requires pid");
    }
    match attach_to(deps, p.pid, &p.agent) {
        Ok(status) => envelope(deps, format!("attached spectra agent to pid {}", p.pid), Vec::new(), Vec::new(), Some(&status)),
        Err(e) => tool_error(e),
    }
}

/// Go's `toolJVMMBeans`.
pub(super) fn mbeans(deps: &Deps, p: &Params) -> ToolResult {
    if p.pid == 0 {
        return tool_error("jvm mbeans requires pid");
    }
    let mbeans = match with_agent_attached(deps, p, || client(&deps.cli).mbeans(p.pid)) {
        Ok(m) => m,
        Err(res) => return res,
    };
    let count = mbeans.mbeans.as_ref().map_or(0, Vec::len);
    envelope(deps, format!("listed {count} MBean(s) for pid {}", p.pid), Vec::new(), Vec::new(), p.include_raw.then_some(&mbeans))
}

/// Go's `toolJVMMBeanRead`.
pub(super) fn mbean_read(deps: &Deps, p: &Params) -> ToolResult {
    if p.pid == 0 || p.mbean_name.is_empty() || p.attribute.is_empty() {
        return tool_error("jvm mbean_read requires pid, mbean_name, and attribute");
    }
    let value = match with_agent_attached(deps, p, || client(&deps.cli).read_mbean_attribute(p.pid, &p.mbean_name, &p.attribute)) {
        Ok(v) => v,
        Err(res) => return res,
    };
    envelope(deps, format!("read MBean attribute {} on pid {}", p.attribute, p.pid), Vec::new(), Vec::new(), Some(&value))
}

/// Go's `toolJVMMBeanInvoke`: one zero-argument MBean operation.
pub(super) fn mbean_invoke(deps: &Deps, p: &Params) -> ToolResult {
    if p.pid == 0 || p.mbean_name.is_empty() || p.mbean_operation.is_empty() {
        return tool_error("jvm mbean_invoke requires pid, mbean_name, and mbean_operation");
    }
    let value = match with_agent_attached(deps, p, || client(&deps.cli).invoke_mbean_operation(p.pid, &p.mbean_name, &p.mbean_operation)) {
        Ok(v) => v,
        Err(res) => return res,
    };
    envelope(deps, format!("invoked MBean operation {} on pid {}", p.mbean_operation, p.pid), Vec::new(), Vec::new(), Some(&value))
}

/// Go's `toolJVMProbe`.
pub(super) fn probe(deps: &Deps, p: &Params) -> ToolResult {
    if p.pid == 0 {
        return tool_error("jvm probe requires pid");
    }
    let probes = match with_agent_attached(deps, p, || client(&deps.cli).probes(p.pid)) {
        Ok(v) => v,
        Err(res) => return res,
    };
    envelope(deps, format!("collected in-process probes for pid {}", p.pid), Vec::new(), Vec::new(), Some(&probes))
}
