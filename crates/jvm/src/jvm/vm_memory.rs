//! VM-internal memory views deeper than process RSS, and the management agent's state, read
//! with HotSpot diagnostic commands (Go's `vm_memory.go`).

use serde::{Deserialize, Serialize};
use spectra_base::gojson;
use spectra_base::proc::Runner;

use super::{output, pid_arg, run};

/// One diagnostic command's result (Go's `DiagnosticSection`). Failures are kept per section, so
/// an older JVM or NMT being off does not hide the sections that worked.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DiagnosticSection {
    pub command: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub output: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub error: String,
}

/// `spectra jvm vm-memory --json` (Go's `VMMemoryDiagnostics`): heap layout, metaspace, native
/// memory tracking, class-loader metadata and the code cache. Go's `omitempty` on `code_heap`
/// never omits a struct, so it always prints.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VmMemoryDiagnostics {
    pub pid: i64,
    pub heap_info: DiagnosticSection,
    pub metaspace: DiagnosticSection,
    pub native_memory: DiagnosticSection,
    #[serde(rename = "classloader_stats")]
    pub class_loader_stats: DiagnosticSection,
    pub code_cache: DiagnosticSection,
    pub code_heap: DiagnosticSection,
}

impl VmMemoryDiagnostics {
    /// Go's `AllFailed`: every section errored, so jcmd never reached the JVM.
    pub fn all_failed(&self) -> bool {
        [&self.heap_info, &self.metaspace, &self.native_memory, &self.class_loader_stats, &self.code_cache, &self.code_heap]
            .iter()
            .all(|s| !s.error.is_empty())
    }
}

/// Go's `CollectVMMemoryDiagnostics`: one result even when some sections fail.
pub fn collect_vm_memory_diagnostics(pid: i64, runner: &dyn Runner) -> VmMemoryDiagnostics {
    VmMemoryDiagnostics {
        pid,
        heap_info: run_diagnostic(pid, runner, "GC.heap_info", &[]),
        metaspace: run_diagnostic(pid, runner, "VM.metaspace", &[]),
        native_memory: run_diagnostic(pid, runner, "VM.native_memory", &["summary"]),
        class_loader_stats: run_diagnostic(pid, runner, "VM.classloader_stats", &[]),
        code_cache: run_diagnostic(pid, runner, "Compiler.codecache", &[]),
        code_heap: run_diagnostic(pid, runner, "Compiler.CodeHeap_Analytics", &[]),
    }
}

/// Go's `runDiagnostic`: `jcmd <pid> <command> <args...>`, its output without trailing newlines.
pub fn run_diagnostic(pid: i64, runner: &dyn Runner, command: &str, args: &[&str]) -> DiagnosticSection {
    let pid = pid_arg(pid);
    let mut jcmd_args = vec![pid.as_str(), command];
    jcmd_args.extend_from_slice(args);
    let mut section = DiagnosticSection {
        command: std::iter::once("jcmd").chain(jcmd_args.iter().copied()).map(str::to_string).collect(),
        ..DiagnosticSection::default()
    };
    match run(runner, "jcmd", &jcmd_args) {
        (_, Some(e)) => section.error = e,
        (out, None) => section.output = crate::goio::go_string(&out).trim_end_matches('\n').to_string(),
    }
    section
}

/// Go's `JMXStatus`: `jcmd <pid> ManagementAgent.status`, which prints the local connector URL
/// when local JMX is on.
pub fn jmx_status(pid: i64, runner: &dyn Runner) -> Result<Vec<u8>, String> {
    output(runner, "jcmd", &[&pid_arg(pid), "ManagementAgent.status"])
}

/// Go's `JMXStartLocal`: starts the local management agent (it changes the JVM's state).
pub fn jmx_start_local(pid: i64, runner: &dyn Runner) -> Result<Vec<u8>, String> {
    output(runner, "jcmd", &[&pid_arg(pid), "ManagementAgent.start_local"])
}

#[cfg(test)]
mod tests;
