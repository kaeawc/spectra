//! Running JVMs, discovered and read with the JDK's shell tools (Go's `internal/jvm`).
//!
//! `jps -l` lists the JVMs; per JVM, `jcmd` reads the system properties, command line and thread
//! dump, and `jstat` the GC and class-loading counters. Every tool goes through the
//! [`Runner`] unbounded, as Go's `DefaultRunner` does (a heap dump or profiler capture
//! legitimately outlasts a fixed deadline), so recorded `calls.json` cases replay offline.

pub mod agent;
pub mod capability;
pub mod classpath;
pub mod codesource;
pub mod collect;
pub mod finder;
pub mod jcmd;
pub mod jdk_gone;
pub mod jps;
pub mod jstat;
pub mod nmt;
pub mod procscan;
pub mod reads;
pub mod static_cache;
pub mod threads;
mod zip;
// w6.1b: VM-internal memory and JMX, JFR recordings, the flamegraph capture, explain, the agent's
// MBean catalog.
pub mod explain;
pub mod jfr;
pub mod mbean_catalog;
pub mod profiler;
pub mod telemetry;
pub mod vm_memory;

use std::collections::BTreeMap;
use std::io;

use serde::{Deserialize, Serialize};
use spectra_base::gojson;
use spectra_base::proc::{Cmd, RunError, Runner};

pub use capability::{diagnostics_matrix, parse_java_major, virtual_thread_era};
pub use collect::{CollectOptions, Seams, Unreachable, attribute_jdks, collect_all, collect_all_status, inspect_pid, inspect_pid_why};
pub use jstat::{ClassStats, GcStats};
pub use static_cache::StaticCache;

use crate::diag::Matrix;

/// One running JVM (Go's `Info`); field order and `omitempty` match its JSON.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Info {
    pub pid: i64,
    /// From `jps -l`.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub main_class: String,
    /// The `java.home` system property.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub java_home: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub jdk_vendor: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub jdk_version: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub jdk_install_id: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub jdk_source: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub jdk_path: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub posture: String,
    /// `java.home` no longer has `bin/java` on disk.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub java_home_missing: bool,
    /// Linux: `/proc/<pid>/exe` ends with ` (deleted)`.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub executable_deleted: bool,
    /// From `jcmd VM.command_line`.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub vm_args: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub vm_flags: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub thread_count: i64,
    /// One-shot `jstat -gc` counters.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gc: Option<GcStats>,
    /// One-shot `jstat -class` counters.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub classes: Option<ClassStats>,
    /// Committed KiB per NMT category; only the opt-in history samplers fill it.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub nmt_committed_kib: BTreeMap<String, i64>,
    /// The allowlisted system properties ([`SELECTED_PROPS`]).
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub sys_props: BTreeMap<String, String>,
    pub diagnostics: Matrix,
}

/// The system properties kept in [`Info::sys_props`]: the diagnostically useful subset, not the
/// (huge) class path.
pub const SELECTED_PROPS: &[&str] = &[
    "java.home",
    "java.version",
    "java.vendor",
    "java.runtime.version",
    "os.arch",
    "os.name",
    "os.version",
    "user.home",
    "user.dir",
    "java.io.tmpdir",
];

/// Runs a JDK tool as Go's `DefaultRunner` (`exec.Command(name, args...).Output()`): its stdout,
/// and Go's error text when it could not start (`exec: "jcmd": executable file not found in
/// $PATH`) or exited non-zero (`exit status 1`, with what it printed kept).
pub fn run(runner: &dyn Runner, name: &str, args: &[&str]) -> (Vec<u8>, Option<String>) {
    match runner.run(&Cmd::new(name, args.iter().copied())) {
        Ok(out) if out.exit_code == 0 => (out.stdout, None),
        Ok(out) if out.exit_code < 0 => (out.stdout, Some("signal: killed".to_string())),
        Ok(out) => {
            let code = out.exit_code;
            (out.stdout, Some(format!("exit status {code}")))
        }
        Err(e) => (Vec::new(), Some(run_error_text(name, &e))),
    }
}

/// [`run`]'s stdout, or its error text.
pub fn output(runner: &dyn Runner, name: &str, args: &[&str]) -> Result<Vec<u8>, String> {
    match run(runner, name, args) {
        (out, None) => Ok(out),
        (_, Some(e)) => Err(e),
    }
}

/// Go's `exec` error for a command that did not run. A recorded failure replays its own text.
fn run_error_text(name: &str, e: &RunError) -> String {
    match e {
        RunError::Spawn { source, .. } if source.kind() == io::ErrorKind::NotFound && !name.contains('/') => {
            format!("exec: {}: executable file not found in $PATH", spectra_host::goerr::quote(name))
        }
        RunError::Spawn { source, .. } if source.kind() == io::ErrorKind::NotFound => {
            format!("fork/exec {name}: no such file or directory")
        }
        RunError::Spawn { source, .. } => source.to_string(),
        other => other.to_string(),
    }
}

/// Go's `fmt.Sprint(pid)`.
fn pid_arg(pid: i64) -> String {
    pid.to_string()
}

#[cfg(test)]
mod tests;
