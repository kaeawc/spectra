//! Crashed-process core files described and inspected (Go's `internal/corefile`). Analyzers say
//! whether they support a core and contribute commands or observations for it; the JVM
//! Serviceability Agent is one analyzer, not the package boundary. Everything it reads goes
//! through [`spectra_base::fs::Fs`], so cores are never read outside the path asked for.

use std::path::Path;

use serde::Serialize;
use spectra_base::fs::{FileType, Fs};
use spectra_base::gojson;
use spectra_host::classify::macho::{self, FatError};

use crate::crashreport::open_binary;
use crate::detect::gopath;

/// How much of a core the analyzers see (Go's `defaultProbeBytes`).
const PROBE_BYTES: usize = 1 << 20;

/// Mach-O `MH_CORE`.
const MACHO_TYPE_CORE: u32 = 4;

// The artifact store's sensitivity labels (Go's `artifact.Sensitivity*`); the store itself is
// ported with the JVM heap commands.
pub const SENSITIVITY_MEDIUM_HIGH: &str = "medium-high";
pub const SENSITIVITY_VERY_HIGH: &str = "very-high";

/// A crashed-process image and its executable (Go's `Artifact`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Artifact {
    pub path: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub executable_path: String,
    /// The executable was resolved from the core image rather than given with `--exe`.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub executable_resolved: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub format: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub architecture: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub size_bytes: i64,
}

/// A suggested offline inspection command (Go's `Command`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Command {
    pub tool: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub args: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub purpose: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub sensitivity: String,
}

/// A small finding (Go's `Observation`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Observation {
    pub key: String,
    pub value: String,
}

/// What every supporting analyzer found (Go's `Report`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    pub artifact: Artifact,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub runtime: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub analyzers: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub observations: Vec<Observation>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub commands: Vec<Command>,
}

/// Runtime-specific offline analysis of a core (Go's `Analyzer`).
pub trait Analyzer {
    fn name(&self) -> &'static str;
    fn supports(&self, artifact: &Artifact, probe: &[u8]) -> bool;
    fn analyze(&self, artifact: &Artifact, probe: &[u8]) -> Result<Report, String>;
}

/// Probes a core and runs every analyzer that supports it (Go's `Inspector`).
pub struct Inspector<'a> {
    pub analyzers: Vec<Box<dyn Analyzer>>,
    pub fs: &'a dyn Fs,
}

impl Inspector<'_> {
    /// Go's `Inspect`.
    pub fn inspect(&self, path: &str, executable_path: &str) -> Result<Report, String> {
        let (artifact, probe) = self.describe(path, executable_path)?;
        let mut report = Report { artifact: artifact.clone(), ..Report::default() };
        for a in &self.analyzers {
            if !a.supports(&artifact, &probe) {
                continue;
            }
            let next = a.analyze(&artifact, &probe).map_err(|e| format!("{} analyzer: {e}", a.name()))?;
            report.analyzers.push(a.name().to_string());
            if report.runtime.is_empty() {
                report.runtime = next.runtime;
            }
            report.observations.extend(next.observations);
            report.commands.extend(next.commands);
        }
        Ok(report)
    }

    fn describe(&self, path: &str, executable_path: &str) -> Result<(Artifact, Vec<u8>), String> {
        let info = self
            .fs
            .metadata(Path::new(path))
            .map_err(|e| format!("stat core file: {}", spectra_host::goerr::path_error("stat", path, &e)))?;
        if info.file_type == FileType::Dir {
            return Err(format!("core file {} is a directory", spectra_host::goerr::quote(path)));
        }
        let probe = read_prefix(self.fs, path).map_err(|e| format!("read core probe: {e}"))?;
        let mut artifact = Artifact {
            path: path.to_string(),
            executable_path: executable_path.to_string(),
            size_bytes: i64::try_from(info.len).unwrap_or(i64::MAX),
            ..Artifact::default()
        };
        (artifact.format, artifact.architecture) = identify_macho(self.fs, path);
        if artifact.format.is_empty() {
            artifact.format = identify_probe(&probe).to_string();
        }
        if artifact.executable_path.is_empty() {
            let resolved = resolve_executable_from_probe(&probe, &|p| stat_executable(self.fs, p));
            if !resolved.is_empty() {
                artifact.executable_path = resolved;
                artifact.executable_resolved = true;
            }
        }
        Ok((artifact, probe))
    }
}

/// Go's `statExecutable`: a regular file with an executable bit.
pub fn stat_executable(fs: &dyn Fs, path: &str) -> bool {
    fs.metadata(Path::new(path)).is_ok_and(|fi| fi.file_type == FileType::File && fi.mode & 0o111 != 0)
}

/// Go's `resolveExecutableFromProbe`: the first absolute path embedded in the probe (argv[0] or
/// a dyld image path) that is not a shared library and exists on disk as an executable. A
/// suggestion the user can override with `--exe`.
pub fn resolve_executable_from_probe(probe: &[u8], exists: &dyn Fn(&str) -> bool) -> String {
    absolute_path_tokens(probe).into_iter().find(|c| !is_shared_library_path(c) && exists(c)).unwrap_or_default()
}

/// Go's `absolutePathTokens`: NUL/whitespace-delimited runs of printable, non-space bytes that
/// start with `/`.
pub fn absolute_path_tokens(buf: &[u8]) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut start: Option<usize> = None;
    let mut flush = |start: &mut Option<usize>, end: usize| {
        if let Some(s) = start.take()
            && buf[s] == b'/'
            && end - s > 1
            && end - s < 4096
        {
            tokens.push(String::from_utf8_lossy(&buf[s..end]).into_owned());
        }
    };
    for (i, &b) in buf.iter().enumerate() {
        if b > 0x20 && b < 0x7f {
            start.get_or_insert(i);
            continue;
        }
        flush(&mut start, i);
    }
    flush(&mut start, buf.len());
    tokens
}

fn is_shared_library_path(path: &str) -> bool {
    path.ends_with(".dylib") || path.ends_with(".so") || path.starts_with("/usr/lib/") || path.starts_with("/System/")
}

/// Go's `readPrefix`: one read of up to [`PROBE_BYTES`]; an empty file is `EOF`.
fn read_prefix(fs: &dyn Fs, path: &str) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; PROBE_BYTES];
    let n = fs.read_at(Path::new(path), 0, &mut buf).map_err(|e| spectra_host::goerr::path_error("open", path, &e))?;
    if n == 0 {
        return Err("EOF".into());
    }
    buf.truncate(n);
    Ok(buf)
}

/// Go's `macho.Type.String()`.
fn type_name(t: u32) -> String {
    match t {
        1 => "Obj".into(),
        2 => "Exec".into(),
        6 => "Dylib".into(),
        8 => "Bundle".into(),
        other => other.to_string(),
    }
}

/// Go's `identifyMachO`: a thin Mach-O's type and CPU, or a universal binary's core slice.
fn identify_macho(fs: &dyn Fs, path: &str) -> (String, String) {
    let Ok(f) = open_binary(fs, path) else { return (String::new(), String::new()) };
    if let Ok(m) = macho::parse(&f) {
        if m.typ == MACHO_TYPE_CORE {
            return ("mach-o-core".into(), macho::cpu_name(m.cpu));
        }
        return (format!("mach-o-{}", crate::gostrings::go_to_lower(&type_name(m.typ))), macho::cpu_name(m.cpu));
    }
    match macho::new_fat_file(&f) {
        Ok(arches) => match arches.iter().find(|a| a.file.typ == MACHO_TYPE_CORE) {
            Some(a) => ("fat-mach-o-core".into(), macho::cpu_name(a.cpu)),
            None => ("fat-mach-o".into(), String::new()),
        },
        Err(FatError::NotFat | FatError::Format(_)) => (String::new(), String::new()),
    }
}

fn identify_probe(probe: &[u8]) -> &'static str {
    if probe.starts_with(b"\x7fELF") { "elf" } else { "unknown" }
}

/// HotSpot Serviceability Agent commands for JVM cores (Go's `JVMAnalyzer`).
#[derive(Clone, Copy, Debug, Default)]
pub struct JvmAnalyzer;

impl Analyzer for JvmAnalyzer {
    fn name(&self) -> &'static str {
        "jvm-serviceability-agent"
    }

    fn supports(&self, a: &Artifact, probe: &[u8]) -> bool {
        let exe = gopath::base(&a.executable_path);
        if exe == "java" || exe == "java.exe" {
            return true;
        }
        let lower = crate::gostrings::go_to_lower(&a.executable_path);
        if lower.contains("/jre/") || lower.contains("/jdk") {
            return true;
        }
        [&b"HotSpot"[..], b"OpenJDK", b"Java HotSpot(TM)", b"java.lang.Thread"].iter().any(|m| probe.windows(m.len()).any(|w| w == *m))
    }

    fn analyze(&self, a: &Artifact, _probe: &[u8]) -> Result<Report, String> {
        let mut report = Report {
            artifact: a.clone(),
            runtime: "jvm".into(),
            observations: vec![Observation {
                key: "serviceability_agent".into(),
                value: "offline JVM inspection requires a matching JDK for the crashed JVM".into(),
            }],
            ..Report::default()
        };
        if a.executable_path.is_empty() {
            report
                .observations
                .push(Observation { key: "executable_path".into(), value: "missing; pass --exe so jhsdb can resolve VM symbols".into() });
            return Ok(report);
        }
        let (exe, core) = (a.executable_path.as_str(), a.path.as_str());
        let cmd = |args: &[&str], purpose: &str, sensitivity: &str| Command {
            tool: "jhsdb".into(),
            args: args.iter().map(|s| (*s).to_string()).collect(),
            purpose: purpose.into(),
            sensitivity: sensitivity.into(),
        };
        report.commands = vec![
            cmd(
                &["jstack", "--exe", exe, "--core", core],
                "Extract Java and native thread state from a crashed JVM core",
                SENSITIVITY_MEDIUM_HIGH,
            ),
            cmd(
                &["jmap", "--histo", "--exe", exe, "--core", core],
                "Extract a heap class histogram from a crashed JVM core",
                SENSITIVITY_VERY_HIGH,
            ),
            cmd(
                &["jmap", "--binaryheap", "--dumpfile", "<heap.hprof>", "--exe", exe, "--core", core],
                "Write an HPROF heap dump from a crashed JVM core",
                SENSITIVITY_VERY_HIGH,
            ),
        ];
        Ok(report)
    }
}

/// Go's `SelectCommand`: the suggested command for a short action name (`jstack` or
/// `jmap-histo`).
pub fn select_command<'r>(report: &'r Report, action: &str) -> Option<&'r Command> {
    report.commands.iter().find(|c| match action {
        "jstack" => c.args.first().is_some_and(|a| a == "jstack"),
        "jmap-histo" => c.args.len() >= 2 && c.args[0] == "jmap" && c.args[1] == "--histo",
        _ => false,
    })
}

#[cfg(test)]
mod tests;
