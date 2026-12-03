//! `jvm` operations that read a JVM with the JDK's own tools: `list`, `inspect`, `explain`,
//! `thread_dump`, `gc_stats`, `vm_memory` and `heap_histogram`.

use std::time::Duration;

use serde::Serialize;
use spectra_cli::jvm::Options;
use spectra_jvm::goio::go_string;
use spectra_jvm::jvm::explain::{self, ExplainOptions};
use spectra_jvm::jvm::{Info, Seams, jcmd, jstat, vm_memory};

use super::{NilIfEmpty, Params, envelope};
use crate::result::{ToolResult, tool_error};
use crate::tools::Deps;

/// Go's `summarizeJVM`.
pub(in crate::tools) fn summarize_jvm(info: &Info) -> String {
    format!(
        "jvm pid={} main={} java={} vendor={} threads={} jdk={}",
        info.pid, info.main_class, info.jdk_version, info.jdk_vendor, info.thread_count, info.jdk_path
    )
}

/// Go's `summarizeJVMs`.
pub(super) fn summarize_jvms(infos: &[Info]) -> Vec<String> {
    infos.iter().map(summarize_jvm).collect()
}

/// Go's `toolJVMList`.
pub(super) fn list(deps: &Deps, p: &Params) -> ToolResult {
    let infos = spectra_cli::jvm::collect(&deps.cli, &Options { pid: None }).unwrap_or_default();
    envelope(
        deps,
        format!("found {} JVM process(es)", infos.len()),
        summarize_jvms(&infos),
        Vec::new(),
        p.include_raw.then(|| NilIfEmpty(&infos)),
    )
}

/// Go's `toolJVMInspect`.
pub(super) fn inspect(deps: &Deps, p: &Params) -> ToolResult {
    if p.pid == 0 {
        return tool_error("jvm inspect requires pid");
    }
    let Some(info) = spectra_cli::jvm::collect(&deps.cli, &Options { pid: Some(p.pid) }).ok().and_then(|infos| infos.into_iter().next())
    else {
        return tool_error(format!("JVM pid {} not found", p.pid));
    };
    envelope(deps, format!("inspected JVM pid {}", p.pid), vec![summarize_jvm(&info)], Vec::new(), p.include_raw.then_some(&info))
}

/// Go's `toolJVMExplain`: `jvm.CollectExplanation` (without the CLI's error prefix), with soft
/// references counted and no JDK inventory.
pub(super) fn explain(deps: &Deps, p: &Params) -> ToolResult {
    if p.pid == 0 {
        return tool_error("jvm explain requires pid");
    }
    let cli = &deps.cli;
    let seams = Seams { os: cli.os, runner: cli.runner.as_ref(), fs: cli.fs.as_ref(), env: cli.env.as_ref() };
    let opts = ExplainOptions {
        samples: p.samples,
        interval: Duration::from_millis(u64::try_from(p.interval_millis).unwrap_or(0)),
        soft_refs: true,
        jdks: Vec::new(),
    };
    match explain::collect_explanation(&seams, cli.sleeper.as_ref(), p.pid, &opts) {
        Ok(e) => envelope(deps, format!("explained JVM pid {}", p.pid), Vec::new(), Vec::new(), Some(&e)),
        Err(e) => tool_error(e),
    }
}

/// Go's `toolJVMGCStats`: `jvm.CollectGCStats`.
pub(super) fn gc_stats(deps: &Deps, p: &Params) -> ToolResult {
    if p.pid == 0 {
        return tool_error("jvm gc_stats requires pid");
    }
    match jstat::collect_gc_stats(p.pid, deps.cli.runner.as_ref()) {
        Ok(stats) => envelope(deps, format!("collected GC stats for pid {}", p.pid), Vec::new(), Vec::new(), Some(&stats)),
        Err(e) => tool_error(e),
    }
}

/// Go's `toolJVMVMMemory`: every section, each with its own output or error.
pub(super) fn vm_memory(deps: &Deps, p: &Params) -> ToolResult {
    if p.pid == 0 {
        return tool_error("jvm vm_memory requires pid");
    }
    let diag = vm_memory::collect_vm_memory_diagnostics(p.pid, deps.cli.runner.as_ref());
    envelope(deps, format!("collected VM memory diagnostics for pid {}", p.pid), Vec::new(), Vec::new(), Some(&diag))
}

/// Go's `jcmdText` raw value: a map, so its keys come out sorted.
#[derive(Serialize)]
struct JcmdOutput {
    output: String,
    pid: i64,
}

/// `thread_dump`: the raw `jcmd <pid> Thread.print` text.
pub(super) fn thread_dump(deps: &Deps, p: &Params) -> ToolResult {
    jcmd_text(deps, p.pid, "thread dump", jcmd::thread_dump)
}

/// `heap_histogram`: the raw `jcmd <pid> GC.class_histogram` text.
pub(super) fn heap_histogram(deps: &Deps, p: &Params) -> ToolResult {
    jcmd_text(deps, p.pid, "heap histogram", jcmd::heap_histogram)
}

/// Go's `jcmdText`.
fn jcmd_text(deps: &Deps, pid: i64, label: &str, run: fn(i64, &dyn spectra_base::proc::Runner) -> Result<Vec<u8>, String>) -> ToolResult {
    if pid == 0 {
        return tool_error(format!("jvm {label} requires pid"));
    }
    match run(pid, deps.cli.runner.as_ref()) {
        Ok(out) => envelope(
            deps,
            format!("collected {label} for pid {pid}"),
            Vec::new(),
            Vec::new(),
            Some(JcmdOutput { output: go_string(&out), pid }),
        ),
        Err(e) => tool_error(e),
    }
}
