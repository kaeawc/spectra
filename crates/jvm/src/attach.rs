//! Identifies the language runtime of a live process and routes to the diagnostics available for
//! it (Go's `internal/runtimeattach`). It only classifies and advises: it never signals a
//! process, attaches, or starts a profiler.

use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use spectra_base::env::Env;
use spectra_base::fs::Fs;
use spectra_base::gojson;

/// A coarse runtime classification (Go's `Runtime`).
pub const RUNTIME_JVM: &str = "jvm";
pub const RUNTIME_NODE: &str = "node";
pub const RUNTIME_ELECTRON: &str = "electron";
pub const RUNTIME_GO: &str = "go";
pub const RUNTIME_DOTNET: &str = "dotnet";
pub const RUNTIME_PYTHON: &str = "python";
pub const RUNTIME_NATIVE: &str = "native";
pub const RUNTIME_UNKNOWN: &str = "unknown";

/// The minimal identity classified (Go's `Process`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Process {
    pub pid: i64,
    /// Short comm or executable base name.
    pub command: String,
    pub executable_path: String,
    /// The full argv, joined.
    pub command_line: String,
}

/// One diagnostic action available for a runtime (Go's `Capability`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Capability {
    pub name: String,
    pub how: String,
}

/// The classification and routing for one process (Go's `Result`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Classification {
    pub pid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub command: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub executable_path: String,
    pub runtime: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub evidence: String,
    pub capabilities: Vec<Capability>,
}

/// The checks that touch the filesystem (Go's `Probes`), so classification stays pure in tests.
pub trait Probes: Send + Sync {
    /// Whether the executable at `path` is a Go binary.
    fn go_binary(&self, path: &str) -> bool;
    /// Whether a .NET diagnostic IPC socket exists for `pid`.
    fn dotnet_socket(&self, pid: i64) -> bool;
}

/// Go's `DefaultProbes`: Go build info read from the executable, and a
/// `dotnet-diagnostic-<pid>-*-socket` in the temp directory (`$TMPDIR`, else `/tmp`).
#[derive(Clone)]
pub struct HostProbes {
    pub fs: Arc<dyn Fs>,
    pub env: Arc<dyn Env>,
}

impl Probes for HostProbes {
    fn go_binary(&self, path: &str) -> bool {
        spectra_host::classify::has_go_build_info(self.fs.as_ref(), path)
    }

    fn dotnet_socket(&self, pid: i64) -> bool {
        // Go's os.TempDir and filepath.Glob(TempDir/dotnet-diagnostic-<pid>-*-socket).
        let dir = self.env.var("TMPDIR").filter(|d| !d.is_empty()).unwrap_or_else(|| "/tmp".to_string());
        let prefix = format!("dotnet-diagnostic-{pid}-");
        let suffix = "-socket";
        let Ok(entries) = self.fs.read_dir(Path::new(&dir)) else { return false };
        entries.iter().any(|e| e.name.len() >= prefix.len() + suffix.len() && e.name.starts_with(&prefix) && e.name.ends_with(suffix))
    }
}

/// Recorded probe answers, for replaying a case.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct FixedProbes {
    /// Executables that are Go binaries.
    pub go_binaries: Vec<String>,
    /// Pids with a .NET diagnostic socket.
    pub dotnet_pids: Vec<i64>,
}

impl Probes for FixedProbes {
    fn go_binary(&self, path: &str) -> bool {
        !path.is_empty() && self.go_binaries.iter().any(|p| p == path)
    }

    fn dotnet_socket(&self, pid: i64) -> bool {
        self.dotnet_pids.contains(&pid)
    }
}

/// Go's `Classify`.
pub fn classify(p: &Process, probes: &dyn Probes) -> Classification {
    let (runtime, evidence) = detect(p, probes);
    Classification {
        pid: p.pid,
        command: p.command.clone(),
        executable_path: p.executable_path.clone(),
        runtime: runtime.to_string(),
        evidence: evidence.to_string(),
        capabilities: capabilities(runtime, p.pid),
    }
}

fn detect(p: &Process, probes: &dyn Probes) -> (&'static str, &'static str) {
    let hay = format!("{} {} {}", p.executable_path, p.command_line, p.command).to_lowercase();
    let base = go_base(&p.executable_path).to_lowercase();
    if probes.dotnet_socket(p.pid) {
        return (RUNTIME_DOTNET, "a .NET diagnostic socket exists for this pid");
    }
    if base == "dotnet" || hay.contains("/dotnet ") || hay.contains("mono-sgen") {
        return (RUNTIME_DOTNET, "executable is the .NET/Mono runtime");
    }
    if base == "java" || hay.contains("javavirtualmachines") || hay.contains("-xx") || hay.contains("-jar ") {
        return (RUNTIME_JVM, "java executable or JVM launch flags");
    }
    if hay.contains("electron") || hay.contains("--type=renderer") || hay.contains("--type=gpu-process") || hay.contains("--type=utility") {
        return (RUNTIME_ELECTRON, "Electron/Chromium framework or child-process type flag");
    }
    if base == "node" || hay.contains("/node ") || hay.contains("--inspect") {
        return (RUNTIME_NODE, "node executable or --inspect flag");
    }
    if base.contains("python") || hay.contains("python3") {
        return (RUNTIME_PYTHON, "python executable");
    }
    if probes.go_binary(&p.executable_path) {
        return (RUNTIME_GO, "executable carries Go build info");
    }
    (RUNTIME_NATIVE, "no managed-runtime signal; treated as a native binary")
}

/// Go's `filepath.Base`: the last element, `.` for an empty path.
fn go_base(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    if path.is_empty() {
        return ".";
    }
    if trimmed.is_empty() {
        return "/";
    }
    trimmed.rsplit('/').next().unwrap_or(trimmed)
}

fn cap(name: &str, how: String) -> Capability {
    Capability { name: name.to_string(), how }
}

/// Go's `capabilities`: most specific first, always ending with the universal CPU sample.
pub fn capabilities(runtime: &str, pid: i64) -> Vec<Capability> {
    let sample = cap("user-space CPU sample", format!("spectra sample {pid}"));
    let inspector = || cap("open the V8 inspector", format!("kill -USR1 {pid}, then connect a CDP client to 127.0.0.1:9229"));
    let mut caps = match runtime {
        RUNTIME_JVM => {
            vec![cap("thread dump, JFR, native memory", format!("spectra jvm {pid}  (jcmd Thread.print, JFR.start, VM.native_memory)"))]
        }
        RUNTIME_ELECTRON => vec![cap("renderer/GPU process topology", "spectra web processes".into()), inspector()],
        RUNTIME_NODE => vec![inspector()],
        RUNTIME_GO => vec![
            cap("full goroutine dump", format!("kill -QUIT {pid}  (if SIGQUIT is not trapped)")),
            cap("pprof, if net/http/pprof is imported", "curl http://127.0.0.1:<port>/debug/pprof/goroutine?debug=2".into()),
        ],
        RUNTIME_DOTNET => vec![cap(
            "traces, dumps, GC heap",
            format!("dotnet-trace / dotnet-dump / dotnet-gcdump against pid {pid} via its diagnostic socket"),
        )],
        RUNTIME_PYTHON => vec![cap("native stack sample", format!("py-spy dump --pid {pid}"))],
        _ => vec![cap("attach a native debugger", format!("lldb -p {pid}  (or spindump for a whole-system stack)"))],
    };
    caps.push(sample);
    caps
}

#[cfg(test)]
mod tests;
