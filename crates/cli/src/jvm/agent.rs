//! `spectra jvm attach`, `mbeans`, `mbean-read`, `mbean-invoke` and `probe` (`cmd/spectra/jvm.go`):
//! `spectra-agent.jar` loaded into a JVM, then its HTTP API ([`spectra_jvm::jvm::agent`]) over
//! loopback TCP or its Unix socket through `ctx.jvm_agent`.

use std::io::{self, Write};

use spectra_jvm::jvm::agent::client::{AgentClient, AgentProbes, Any, MBeanAttributeValue, MBeanInvocation, MBeansResult};
use spectra_jvm::jvm::agent::{self, AgentStatus, AttachOptions, AttachSeams};
use spectra_jvm::jvm::mbean_catalog;
use spectra_macos::detect::govalue::go_v;

use super::{StringList, dash, encode, parse_pid};
use crate::api::{Cli, Ctx};
use crate::flags::FlagSet;

/// The agent client over `ctx`: the status from `jcmd` through `ctx.runner`, the exchange through
/// `ctx.jvm_agent`.
pub fn client(ctx: &Ctx) -> AgentClient<'_> {
    AgentClient { runner: ctx.runner.as_ref(), transport: ctx.jvm_agent.transport() }
}

/// Go's `AttachAgentWithOptions` with the CLI's error text.
pub fn attach(ctx: &Ctx, opts: &AttachOptions, pid: i64) -> Result<AgentStatus, String> {
    let exe = ctx.jvm_agent.executable();
    let s = AttachSeams { runner: ctx.runner.as_ref(), env: ctx.env.as_ref(), fs: ctx.fs.as_ref(), executable: exe.as_deref() };
    agent::attach_agent(pid, opts, &s).map_err(|e| format!("attach failed for PID {pid}: {e}"))
}

/// `%v` of a decoded `any` (`<nil>` when absent).
fn value_text(v: Option<&Any>) -> String {
    v.map_or_else(|| "<nil>".to_string(), go_v)
}

/// Go's `runJVMAttach`.
pub fn run_attach(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra jvm attach");
    let jar = fs.string("agent", "", "Path to spectra-agent.jar (default: SPECTRA_AGENT_JAR, binary dir, or ./agent/spectra-agent.jar)");
    let transport = fs.string("transport", "http", "Agent transport: http or unix");
    let socket = fs.string("socket", "", "Unix socket path when --transport unix (default: target JVM temp dir)");
    let (counters, workflows) = (StringList::default(), StringList::default());
    fs.var("counter", "Named counter as name=object-name:attribute; repeatable", Box::new(counters.clone()));
    fs.var("workflow", "Workflow probe as name=counter=object-name:attribute[+...]; repeatable", Box::new(workflows.clone()));
    let as_json = fs.bool("json", false, "Emit JSON");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 1 {
        let _ = writeln!(cli.stderr, "usage: spectra jvm attach [--agent <spectra-agent.jar>] [--json] <pid>");
        return 2;
    }
    let Some(pid) = parse_pid(cli, fs.arg(0)) else { return 2 };
    let transport = transport.get();
    if transport != "http" && transport != "unix" {
        let _ = writeln!(cli.stderr, "--transport must be http or unix");
        return 2;
    }
    let opts = AttachOptions { jar_path: jar.get(), transport, socket: socket.get(), counters: counters.get(), workflows: workflows.get() };
    let status = match attach(cli.ctx, &opts, pid) {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    if as_json.get() {
        encode(cli.stdout, &status);
        return 0;
    }
    let _ = if status.transport == "unix" {
        writeln!(cli.stdout, "spectra agent attached to PID {} on {}", status.pid, status.socket)
    } else {
        writeln!(cli.stdout, "spectra agent attached to PID {} on 127.0.0.1:{}", status.pid, status.port)
    };
    0
}

/// The `[--json] <pid> [<object-name> <member>]` arguments of the agent read commands, or the
/// exit code after Go's usage or `invalid PID` text.
fn agent_args(cli: &mut Cli<'_>, name: &str, args: &[String], usage: &str, nargs: usize) -> Result<(bool, i64, Vec<String>), i32> {
    let mut fs = FlagSet::new(format!("spectra jvm {name}"));
    let as_json = fs.bool("json", false, "Emit JSON");
    if fs.parse(args, cli.stderr).is_err() {
        return Err(2);
    }
    if fs.narg() != nargs {
        let _ = writeln!(cli.stderr, "{usage}");
        return Err(2);
    }
    let pid = parse_pid(cli, fs.arg(0)).ok_or(2)?;
    Ok((as_json.get(), pid, fs.args()[1..].to_vec()))
}

/// Prints `result` (JSON or `text`) or its error, Go's way.
fn emit<T: serde::Serialize>(
    cli: &mut Cli<'_>,
    as_json: bool,
    result: Result<T, String>,
    text: fn(&mut dyn Write, &T) -> io::Result<()>,
) -> i32 {
    match result {
        Ok(v) if as_json => {
            encode(cli.stdout, &v);
            0
        }
        Ok(v) => {
            let _ = text(cli.stdout, &v);
            0
        }
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            1
        }
    }
}

/// Go's `runJVMMBeans`.
pub fn run_mbeans(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let (as_json, pid, _) = match agent_args(cli, "mbeans", args, "usage: spectra jvm mbeans [--json] <pid>", 1) {
        Ok(a) => a,
        Err(code) => return code,
    };
    let result = mbeans(cli.ctx, pid);
    emit(cli, as_json, result, write_mbeans)
}

/// Go's `printMBeans`: the catalog by domain.
pub fn write_mbeans(w: &mut dyn Write, result: &MBeansResult) -> io::Result<()> {
    let catalog = mbean_catalog::catalog_mbeans(result);
    writeln!(w, "MBeans: {}", result.mbeans.as_ref().map_or(0, Vec::len))?;
    for group in &catalog.groups {
        writeln!(w, "\n{}", group.name)?;
        for c in &group.components {
            writeln!(w, "  {}", c.id)?;
            writeln!(w, "    kind        {}", dash(&c.kind))?;
            writeln!(w, "    attributes  {}", c.attributes.len())?;
            writeln!(w, "    operations  {}", c.operations.len())?;
        }
    }
    Ok(())
}

/// Go's `runJVMMBeanRead`.
pub fn run_mbean_read(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let usage = "usage: spectra jvm mbean-read [--json] <pid> <object-name> <attribute>";
    let (as_json, pid, rest) = match agent_args(cli, "mbean-read", args, usage, 3) {
        Ok(a) => a,
        Err(code) => return code,
    };
    let result = mbean_read(cli.ctx, pid, &rest[0], &rest[1]);
    emit(cli, as_json, result, write_attribute)
}

/// Go's `printMBeanAttribute`.
pub fn write_attribute(w: &mut dyn Write, r: &MBeanAttributeValue) -> io::Result<()> {
    writeln!(w, "MBean      {}", r.mbean)?;
    writeln!(w, "Attribute  {}", r.attribute)?;
    if !r.error.is_empty() {
        return writeln!(w, "Error      {}", r.error);
    }
    writeln!(w, "Type       {}", dash(&r.value_type))?;
    writeln!(w, "Value      {}", value_text(r.value.as_ref()))
}

/// Go's `runJVMMBeanInvoke`.
pub fn run_mbean_invoke(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let usage = "usage: spectra jvm mbean-invoke [--json] <pid> <object-name> <zero-arg-operation>";
    let (as_json, pid, rest) = match agent_args(cli, "mbean-invoke", args, usage, 3) {
        Ok(a) => a,
        Err(code) => return code,
    };
    let result = mbean_invoke(cli.ctx, pid, &rest[0], &rest[1]);
    emit(cli, as_json, result, write_invocation)
}

/// Go's `printMBeanInvocation`.
pub fn write_invocation(w: &mut dyn Write, r: &MBeanInvocation) -> io::Result<()> {
    writeln!(w, "MBean      {}", r.mbean)?;
    writeln!(w, "Operation  {}", r.operation)?;
    if !r.error.is_empty() {
        return writeln!(w, "Error      {}", r.error);
    }
    writeln!(w, "Type       {}", dash(&r.value_type))?;
    writeln!(w, "Value      {}", value_text(r.value.as_ref()))
}

/// Go's `runJVMProbe`.
pub fn run_probe(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let (as_json, pid, _) = match agent_args(cli, "probe", args, "usage: spectra jvm probe [--json] <pid>", 1) {
        Ok(a) => a,
        Err(code) => return code,
    };
    let result = probe(cli.ctx, pid);
    emit(cli, as_json, result, write_probes)
}

/// Go's `runJVMProbe` text.
pub fn write_probes(w: &mut dyn Write, p: &AgentProbes) -> io::Result<()> {
    writeln!(w, "Runtime processors  {}", p.runtime.available_processors)?;
    writeln!(w, "Heap free/total/max  {} / {} / {} bytes", p.runtime.free_memory, p.runtime.total_memory, p.runtime.max_memory)?;
    writeln!(w, "Live threads         {}", p.threads.live)?;
    for c in p.counters.iter().flatten() {
        if c.error.is_empty() {
            writeln!(w, "Counter {:<14} {}", c.name, value_text(c.value.as_ref()))?;
        } else {
            writeln!(w, "Counter {:<14} error: {}", c.name, c.error)?;
        }
    }
    for wf in p.workflows.iter().flatten() {
        writeln!(w, "Workflow {}", wf.name)?;
        for c in wf.counters.iter().flatten() {
            if c.error.is_empty() {
                writeln!(w, "  {:<16} {}", c.name, value_text(c.value.as_ref()))?;
            } else {
                writeln!(w, "  {:<16} error: {}", c.name, c.error)?;
            }
        }
    }
    Ok(())
}

/// What `spectra jvm mbeans` reports: the attached agent's MBeans, over `ctx.jvm_agent`.
pub fn mbeans(ctx: &Ctx, pid: i64) -> Result<spectra_jvm::jvm::agent::client::MBeansResult, String> {
    client(ctx).mbeans(pid).map_err(|e| format!("mbeans failed for PID {pid}: {e}"))
}

/// What `spectra jvm mbean-read` reports: one MBean attribute read by the attached agent.
pub fn mbean_read(
    ctx: &Ctx,
    pid: i64,
    mbean: &str,
    attribute: &str,
) -> Result<spectra_jvm::jvm::agent::client::MBeanAttributeValue, String> {
    client(ctx).read_mbean_attribute(pid, mbean, attribute).map_err(|e| format!("mbean-read failed for PID {pid}: {e}"))
}

/// `spectra jvm mbean-invoke`: one zero-argument MBean operation invoked by the attached agent (it
/// can change the JVM's state).
pub fn mbean_invoke(ctx: &Ctx, pid: i64, mbean: &str, operation: &str) -> Result<spectra_jvm::jvm::agent::client::MBeanInvocation, String> {
    client(ctx).invoke_mbean_operation(pid, mbean, operation).map_err(|e| format!("mbean-invoke failed for PID {pid}: {e}"))
}

/// What `spectra jvm probe` reports: the attached agent's runtime, thread, counter and workflow
/// probes.
pub fn probe(ctx: &Ctx, pid: i64) -> Result<spectra_jvm::jvm::agent::client::AgentProbes, String> {
    client(ctx).probes(pid).map_err(|e| format!("probe failed for PID {pid}: {e}"))
}
