//! Identifies the language runtime of a live process and routes to the diagnostics available for
//! it (Go's `internal/runtimeattach`). It only classifies and advises: it never signals a
//! process, attaches, or starts a profiler.

use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use spectra_base::env::Env;
use spectra_base::fs::Fs;
use spectra_base::gojson;
use spectra_base::hostos::Kind;

/// A coarse runtime classification (Go's `Runtime`).
pub const RUNTIME_JVM: &str = "jvm";
pub const RUNTIME_NODE: &str = "node";
pub const RUNTIME_ELECTRON: &str = "electron";
pub const RUNTIME_GO: &str = "go";
pub const RUNTIME_DOTNET: &str = "dotnet";
pub const RUNTIME_BUN: &str = "bun";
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
    /// Whether the executable at `path` is a bun compiled executable (an ELF `.bun` section or a
    /// Mach-O `__BUN` segment), as `process --classify` decides it. Asked on Linux only.
    fn bun_binary(&self, _path: &str) -> bool {
        false
    }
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
    /// Executables that are bun compiled executables.
    pub bun_binaries: Vec<String>,
}

impl Probes for FixedProbes {
    fn go_binary(&self, path: &str) -> bool {
        !path.is_empty() && self.go_binaries.iter().any(|p| p == path)
    }

    fn dotnet_socket(&self, pid: i64) -> bool {
        self.dotnet_pids.contains(&pid)
    }

    fn bun_binary(&self, path: &str) -> bool {
        !path.is_empty() && self.bun_binaries.iter().any(|p| p == path)
    }
}

/// Go's `Classify`.
/// `os` picks the advice (`lldb`, `spindump` and `spectra sample` exist only on macOS) and the
/// rules: the exe/argv[0] name rules apply on Linux; macOS keeps Go's command-line rules.
/// [`Kind::Unknown`] means the host.
pub fn classify(p: &Process, probes: &dyn Probes, os: Kind) -> Classification {
    let (runtime, evidence) = detect(p, probes, os);
    Classification {
        pid: p.pid,
        command: p.command.clone(),
        executable_path: p.executable_path.clone(),
        runtime: runtime.to_string(),
        evidence: evidence.to_string(),
        capabilities: capabilities(runtime, p.pid, os),
    }
}

/// The names a process presents: the executable's base name, argv[0]'s base name and the short
/// command, lowercased and without a login shell's leading `-`. Arguments never count: a shell
/// whose script text mentions `java` is still a shell.
fn names(p: &Process) -> Vec<String> {
    let argv0 = p.command_line.split_whitespace().next().unwrap_or("");
    let mut out = Vec::new();
    for raw in [go_base(&p.executable_path), go_base(argv0), p.command.as_str()] {
        let n = raw.strip_prefix('-').unwrap_or(raw).to_lowercase();
        if !n.is_empty() && n != "." && !out.contains(&n) {
            out.push(n);
        }
    }
    out
}

/// The Mono runtime's executable names: macOS ships `mono-sgen64` (and `mono64`, `mono-sgen32`)
/// beside the plain names. An explicit list, so unrelated `mono*` binaries stay out.
const MONO_NAMES: [&str; 5] = ["mono", "mono64", "mono-sgen", "mono-sgen32", "mono-sgen64"];

fn detect(p: &Process, probes: &dyn Probes, os: Kind) -> (&'static str, &'static str) {
    if probes.dotnet_socket(p.pid) {
        return (RUNTIME_DOTNET, "a .NET diagnostic socket exists for this pid");
    }
    if os.resolve() == Kind::Linux { detect_by_names(p, probes) } else { detect_by_command_line(p, probes) }
}

/// Go's `detect` (#1018 keeps it off Linux): substring rules over the executable path, the
/// command line and the short command.
fn detect_by_command_line(p: &Process, probes: &dyn Probes) -> (&'static str, &'static str) {
    let hay = format!("{} {} {}", p.executable_path, p.command_line, p.command).to_lowercase();
    let base = go_base(&p.executable_path).to_lowercase();
    let mono = MONO_NAMES.contains(&base.as_str()) || MONO_NAMES.contains(&p.command.to_lowercase().as_str());
    if base == "dotnet" || hay.contains("/dotnet ") || hay.contains("mono-sgen") || mono {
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

/// #1018's Linux rules: the exe and argv[0] names decide, and arguments count only as whole
/// Chromium/inspector flag tokens.
fn detect_by_names(p: &Process, probes: &dyn Probes) -> (&'static str, &'static str) {
    let names = names(p);
    let is = |want: &[&str]| names.iter().any(|n| want.contains(&n.as_str()));
    let python = names.iter().any(|n| n.starts_with("python"));
    let path = p.executable_path.to_lowercase();
    if is(&["dotnet"]) || is(&MONO_NAMES) {
        return (RUNTIME_DOTNET, "executable is the .NET/Mono runtime");
    }
    if is(&["java"]) || path.contains("javavirtualmachines") {
        return (RUNTIME_JVM, "java executable or JVM launch flags");
    }
    if is(&["sh", "bash", "zsh", "fish", "dash", "ksh", "mksh", "tcsh", "csh", "nu", "pwsh", "elvish"]) {
        return (RUNTIME_NATIVE, "no managed-runtime signal; treated as a native binary");
    }
    // Chromium child-process flags are separate argv entries of the process itself, so only
    // whole leading tokens count, and never for a process that is a language interpreter.
    let flags: Vec<&str> = if python { Vec::new() } else { p.command_line.split_whitespace().skip(1).collect() };
    if path.contains("electron")
        || flags.iter().any(|f| matches!(*f, "--type=renderer" | "--type=gpu-process") || f.starts_with("--type=utility"))
    {
        return (RUNTIME_ELECTRON, "Electron/Chromium framework or child-process type flag");
    }
    if is(&["node", "nodejs"]) || flags.iter().any(|f| f.starts_with("--inspect")) {
        return (RUNTIME_NODE, "node executable or --inspect flag");
    }
    if python {
        return (RUNTIME_PYTHON, "python executable");
    }
    if is(&["bun"]) || probes.bun_binary(&p.executable_path) {
        return (RUNTIME_BUN, "bun runtime or a bun compiled executable");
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
pub fn capabilities(runtime: &str, pid: i64, os: Kind) -> Vec<Capability> {
    let darwin = os == Kind::Darwin;
    let sample = if darwin {
        cap("user-space CPU sample", format!("spectra sample {pid}"))
    } else {
        cap("user-space CPU sample", format!("perf record -g -p {pid}  (then perf report)"))
    };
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
        _ if darwin => vec![cap("attach a native debugger", format!("lldb -p {pid}  (or spindump for a whole-system stack)"))],
        _ => vec![cap("attach a native debugger", format!("gdb -p {pid}  (or eu-stack -p {pid} for a stack snapshot)"))],
    };
    caps.push(sample);
    caps
}

#[cfg(test)]
mod tests;
