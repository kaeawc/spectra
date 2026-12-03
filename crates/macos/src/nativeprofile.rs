//! The values `spectra sample`, `spindump` and `flamegraph` print, from a live macOS capture or
//! an existing report (Go's `internal/nativeprofile`). Error texts are the CLI's.
//!
//! `sample(1)` runs through a [`Runner`] (with Go's `exec` error texts); the temp file it writes
//! its report to, and the files the commands write (the flamegraph SVG, spindump's `--out`), go
//! through [`Files`]: [`HostFiles`] on the real filesystem, [`FixtureFiles`] in recorded cases.
//! Reports are bytes, decoded as Go converts bytes to text ([`go_lossy`]) only to parse them,
//! so a raw report is printed or saved exactly as captured.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use spectra_base::clock::Clock;
use spectra_base::env::Env;
use spectra_base::fs::{Fs, OsFs};
use spectra_base::gojson::{self, GoDuration, GoTime};
use spectra_base::hostos::Kind;
use spectra_base::proc::{Cmd, RunError, Runner};
use spectra_host::goerr;
use spectra_host::process::{CommandRunner, ReportFiles, SampleOptions, Sampler};

use crate::binaryimages::Location;
use crate::flamegraph::{self, Folded};
use crate::hangcapture::{self, MainThread};
use crate::spindump;

/// The CLI's flag defaults.
pub const DEFAULT_SAMPLE_DURATION_SECS: i64 = 1;
pub const DEFAULT_SAMPLE_INTERVAL_MS: i64 = 10;
pub const DEFAULT_SPINDUMP_DURATION_SECS: i64 = 2;
pub const DEFAULT_FLAMEGRAPH_DURATION_SECS: i64 = 2;

/// The captures' names in unsupported-platform errors, as the CLI's macOS-only gate prints them.
pub const SAMPLE_FEATURE: &str = "process sampling (sample(1))";
pub const SPINDUMP_FEATURE: &str = "spindump stack reports";
pub const FLAMEGRAPH_FEATURE: &str = "native flamegraphs (sample(1))";
/// Points Linux users at the `/proc` equivalent.
pub const OFF_DARWIN_HINT: &str = "on Linux, `spectra procdiag <pid>` diagnoses a stuck or slow process from /proc";

/// How many stacks `spectra sample --json` lists; `stack_count` is the full number.
pub const SAMPLE_TOP_STACKS: usize = 50;

/// Absolute paths to the macOS tools, so `PATH` cannot substitute them.
pub const SPINDUMP_BIN: &str = "/usr/sbin/spindump";
pub const SUDO_BIN: &str = "/usr/bin/sudo";

const NANOS_PER_SEC: i64 = 1_000_000_000;

/// Go's `string(b)` read back rune by rune: valid UTF-8 as it is, each byte of an invalid
/// sequence as one U+FFFD (where `from_utf8_lossy` writes one per maximal invalid run).
pub fn go_lossy(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len());
    for chunk in b.utf8_chunks() {
        out.push_str(chunk.valid());
        for _ in chunk.invalid() {
            out.push('\u{fffd}');
        }
    }
    out
}

/// Go's `os.ReadFile` error text: the open fails, or reading a directory does.
pub fn read_error(path: &str, e: &io::Error) -> String {
    const EISDIR: i32 = 21;
    let op = if e.raw_os_error() == Some(EISDIR) { "read" } else { "open" };
    goerr::path_error(op, path, e)
}

// ---- files ---------------------------------------------------------------------------------

/// The files a native capture touches. Errors are Go's texts.
pub trait Files: Send + Sync {
    /// Go's `os.CreateTemp("", pattern)`: a new empty file (one `*` in `pattern`), its path.
    fn create_temp(&self, pattern: &str) -> Result<String, String>;
    /// Go's `os.ReadFile` of the report `sample(1)` wrote.
    fn read_report(&self, path: &str) -> Result<Vec<u8>, String>;
    /// Go's `os.Remove` of that report.
    fn remove(&self, path: &str) -> Result<(), String>;
    /// Go's `os.WriteFile(path, data, mode)`: the flamegraph SVG, spindump's raw report.
    fn write_file(&self, path: &str, data: &[u8], mode: u32) -> Result<(), String>;
}

/// [`Files`] on the real filesystem; temp files go in `$TMPDIR` (else `/tmp`), as Go's
/// `os.TempDir`.
pub struct HostFiles {
    pub env: Arc<dyn Env>,
}

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

impl HostFiles {
    fn temp_dir(&self) -> String {
        self.env.var("TMPDIR").filter(|d| !d.is_empty()).unwrap_or_else(|| "/tmp".into())
    }
}

impl Files for HostFiles {
    #[allow(clippy::disallowed_methods)] // reason: HostFiles is the real temp-file seam
    fn create_temp(&self, pattern: &str) -> Result<String, String> {
        use std::os::unix::fs::OpenOptionsExt;
        let dir = self.temp_dir();
        let (prefix, suffix) = pattern.rsplit_once('*').unwrap_or((pattern, ""));
        // Go's joinPath: no second slash after a directory that ends in one.
        let prefix = if dir.ends_with('/') { format!("{dir}{prefix}") } else { format!("{dir}/{prefix}") };
        for _ in 0..10_000 {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = format!("{prefix}{}{seq}{suffix}", std::process::id());
            match std::fs::OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(&path) {
                Ok(_) => return Ok(path),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(goerr::path_error("createtemp", &format!("{prefix}*{suffix}"), &e)),
            }
        }
        Err(format!("createtemp {prefix}*{suffix}: file already exists"))
    }

    fn read_report(&self, path: &str) -> Result<Vec<u8>, String> {
        OsFs.read(Path::new(path)).map_err(|e| read_error(path, &e))
    }

    fn remove(&self, path: &str) -> Result<(), String> {
        std::fs::remove_file(path).map_err(|e| goerr::path_error("remove", path, &e))
    }

    #[allow(clippy::disallowed_methods)] // reason: HostFiles is the real file-writer seam
    fn write_file(&self, path: &str, data: &[u8], mode: u32) -> Result<(), String> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(path)
            .map_err(|e| goerr::path_error("open", path, &e))?;
        f.write_all(data).map_err(|e| goerr::path_error("write", path, &e))
    }
}

/// One file operation a recorded case made, in order (`mutations.json`). `data` is the written
/// text, or `data_hex` when it is not UTF-8 (a label clipped inside a character).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FileOp {
    pub op: String,
    pub path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub mode: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub data: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub data_hex: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

impl FileOp {
    /// A write of `data` with Go's `%#o` of `mode`.
    pub fn write(path: &str, data: &[u8], mode: u32, error: &str) -> FileOp {
        let (text, hex) = match std::str::from_utf8(data) {
            Ok(s) => (s.to_string(), String::new()),
            Err(_) => (String::new(), data.iter().map(|b| format!("{b:02x}")).collect()),
        };
        FileOp { op: "write".into(), path: path.into(), mode: format!("0{mode:o}"), data: text, data_hex: hex, error: error.into() }
    }
}

/// [`Files`] for a recorded case: the report is read from the case's tree (`reads`), the temp
/// file always has the path `temp`, nothing touches a disk, and every operation is logged.
pub struct FixtureFiles {
    pub reads: Box<dyn Fs>,
    pub temp: String,
    /// The Go text a temp-file creation fails with, if it does.
    pub create_error: Option<String>,
    /// Paths whose write fails, and the Go text.
    pub write_errors: BTreeMap<String, String>,
    pub log: Arc<Mutex<Vec<FileOp>>>,
}

impl FixtureFiles {
    fn push(&self, op: FileOp) {
        self.log.lock().unwrap_or_else(PoisonError::into_inner).push(op);
    }

    /// The operations so far, in order.
    pub fn ops(&self) -> Vec<FileOp> {
        self.log.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }
}

impl Files for FixtureFiles {
    fn create_temp(&self, _pattern: &str) -> Result<String, String> {
        if let Some(e) = &self.create_error {
            return Err(e.clone());
        }
        self.push(FileOp { op: "create_temp".into(), path: self.temp.clone(), ..FileOp::default() });
        Ok(self.temp.clone())
    }

    fn read_report(&self, path: &str) -> Result<Vec<u8>, String> {
        self.reads.read(Path::new(path)).map_err(|e| read_error(path, &e))
    }

    fn remove(&self, path: &str) -> Result<(), String> {
        self.push(FileOp { op: "remove".into(), path: path.into(), ..FileOp::default() });
        Ok(())
    }

    fn write_file(&self, path: &str, data: &[u8], mode: u32) -> Result<(), String> {
        let err = self.write_errors.get(path).cloned();
        self.push(FileOp::write(path, data, mode, err.as_deref().unwrap_or("")));
        err.map_or(Ok(()), Err)
    }
}

// ---- sample ---------------------------------------------------------------------------------

/// The seams a `sample(1)` capture runs against.
pub struct Seams<'a> {
    pub os: Kind,
    pub runner: &'a dyn Runner,
    pub clock: &'a dyn Clock,
    pub files: &'a dyn Files,
}

/// One capture's raw report and metadata (Go's `process.SampleResult`, its output as bytes).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SampleResult {
    pub pid: i64,
    pub taken_at: GoTime,
    pub duration_ms: i64,
    pub interval_ms: i64,
    pub output: Vec<u8>,
}

/// Go's `process.ExecRunner` (`exec.Cmd.Output`): stdout, `exit status N` on a non-zero exit,
/// Go's exec error text otherwise.
struct GoExec<'a>(&'a dyn Runner);

impl CommandRunner for GoExec<'_> {
    fn run(&self, name: &str, args: &[String], timeout: Duration) -> (Vec<u8>, Option<String>) {
        match self.0.run(&Cmd::new(name, args.iter().cloned()).timeout(timeout)) {
            Ok(o) if o.exit_code == 0 => (o.stdout, None),
            // The runner reports a signalled exit as -1 and not which signal; Go prints
            // `signal: killed` for the usual one, as vmmap and core do.
            Ok(o) if o.exit_code < 0 => (o.stdout, Some("signal: killed".into())),
            Ok(o) => (o.stdout, Some(format!("exit status {}", o.exit_code))),
            // exec.CommandContext kills the tool when the capture's deadline passes.
            Err(RunError::TimedOut { .. } | RunError::Cancelled { .. }) => (Vec::new(), Some("signal: killed".into())),
            Err(e) => (Vec::new(), Some(crate::xpcattr::go_run_error(name, &e))),
        }
    }
}

/// The sampler's report file over [`Files`], keeping the report's bytes as read.
struct ReportOver<'a> {
    files: &'a dyn Files,
    raw: RefCell<Vec<u8>>,
}

impl ReportFiles for ReportOver<'_> {
    fn create_temp(&self, pattern: &str) -> io::Result<String> {
        self.files.create_temp(pattern).map_err(io::Error::other)
    }

    fn read_file(&self, path: &str) -> io::Result<Vec<u8>> {
        let data = self.files.read_report(path).map_err(io::Error::other)?;
        self.raw.replace(data.clone());
        Ok(data)
    }

    fn remove(&self, path: &str) -> io::Result<()> {
        self.files.remove(path).map_err(io::Error::other)
    }
}

/// Go's `process.NewSampler(nil, nil).Capture`: `sample <pid> <seconds> <interval-ms> -file
/// <temp>`, not cached. The error is Go's text (`sample pid N: ...`).
pub fn capture_sample(s: &Seams<'_>, opts: SampleOptions) -> Result<SampleResult, String> {
    let report = ReportOver { files: s.files, raw: RefCell::new(Vec::new()) };
    let exec = GoExec(s.runner);
    let sampler = Sampler { os: s.os, runner: &exec, store: None, clock: s.clock, files: &report };
    let res = sampler.capture(opts).map_err(|e| e.to_string())?;
    Ok(SampleResult {
        pid: res.pid,
        taken_at: res.taken_at,
        duration_ms: res.duration_ms,
        interval_ms: res.interval_ms,
        output: report.raw.take(),
    })
}

/// `seconds` as a Go `time.Duration` (`time.Duration(s) * time.Second`, which wraps).
pub fn seconds(s: i64) -> GoDuration {
    GoDuration(s.wrapping_mul(NANOS_PER_SEC))
}

/// Go's `HostSampleCapture`: `pid`'s report over `duration_sec`, not cached.
pub fn host_sample_capture(s: &Seams<'_>, pid: i64, duration_sec: i64) -> Result<Vec<u8>, String> {
    let opts = SampleOptions { pid, duration: seconds(duration_sec), ..SampleOptions::default() };
    capture_sample(s, opts).map(|r| r.output)
}

/// One self-time stack of a sample report (Go's `SampleStack`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SampleStack {
    pub frames: Vec<String>,
    pub count: i64,
    pub percent: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub frame_details: Vec<Location>,
}

/// The `spectra sample --json` value (Go's `SampleReport`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SampleReport {
    pub pid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub process: String,
    pub taken_at: GoTime,
    pub duration_ms: i64,
    pub interval_ms: i64,
    pub total_samples: i64,
    pub stack_count: i64,
    pub stacks: Vec<SampleStack>,
    pub main_thread: MainThread,
}

/// Go's `(?m)^Process:\s+(.+?)\s+\[\d+\]\s*$`.
static SAMPLE_PROCESS_LINE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(r"(?m)^Process:[\t\n\f\r ]+(.+?)[\t\n\f\r ]+\[[0-9]+\][\t\n\f\r ]*$").expect("process line pattern")
});

/// Go's `BuildSampleReport`: the self-time stacks (heaviest first) and the main-thread verdict.
pub fn build_sample_report(res: &SampleResult) -> SampleReport {
    let text = go_lossy(&res.output);
    let mut folded = flamegraph::fold(&text);
    folded.sort_by_key(|f| std::cmp::Reverse(f.count));
    let total = folded.iter().fold(0i64, |t, f| t.wrapping_add(f.count));
    let process = SAMPLE_PROCESS_LINE.captures(&text).map(|m| m[1].trim().to_string()).unwrap_or_default();
    let stacks = folded
        .iter()
        .take(SAMPLE_TOP_STACKS)
        .map(|f| {
            let percent = if total > 0 { ((f.count as f64 / total as f64) * 10000.0 + 0.5) as i64 as f64 / 100.0 } else { 0.0 };
            SampleStack { frames: f.frames.clone(), count: f.count, percent, frame_details: f.frame_details.clone() }
        })
        .collect();
    SampleReport {
        pid: res.pid,
        process,
        taken_at: res.taken_at,
        duration_ms: res.duration_ms,
        interval_ms: res.interval_ms,
        total_samples: total,
        stack_count: i64::try_from(folded.len()).unwrap_or(i64::MAX),
        stacks,
        main_thread: hangcapture::analyze(&text).main_thread,
    }
}

/// Go's `Sample`: one capture and its `--json` report.
pub fn sample(s: &Seams<'_>, opts: SampleOptions) -> Result<(SampleResult, SampleReport), String> {
    let pid = opts.pid;
    let res = capture_sample(s, opts).map_err(|e| format!("sample failed for PID {pid}: {e}"))?;
    let report = build_sample_report(&res);
    Ok((res, report))
}

// ---- spindump -------------------------------------------------------------------------------

/// Go's `CaptureSpindump`: `spindump <pid> <seconds> -stdout` (under `sudo` when asked), its
/// combined output. A "must be run as root" answer is the `--sudo` hint.
pub fn capture_spindump(runner: &dyn Runner, pid: i64, duration_sec: i64, sudo: bool) -> Result<Vec<u8>, String> {
    const ROOT: &str = "must be run as root";
    const ROOT_ERR: &str = "spindump requires root — re-run with --sudo (or as root)";
    let mut name = SPINDUMP_BIN;
    let mut args = vec![pid.to_string(), duration_sec.to_string(), "-stdout".into()];
    if sudo {
        args.insert(0, name.into());
        name = SUDO_BIN;
    }
    let (out, err) = match runner.run(&Cmd::new(name, args)) {
        Err(e) => (Vec::new(), Some(crate::xpcattr::go_run_error(name, &e))),
        Ok(o) => {
            let mut combined = o.stdout;
            combined.extend_from_slice(&o.stderr);
            (combined, (o.exit_code != 0).then(|| format!("exit status {}", o.exit_code)))
        }
    };
    let says_root = go_lossy(&out).contains(ROOT);
    if let Some(e) = err {
        if says_root || e.contains(ROOT) {
            return Err(ROOT_ERR.into());
        }
        return Err(format!("spindump capture failed: {e}"));
    }
    if says_root {
        return Err(ROOT_ERR.into());
    }
    Ok(out)
}

/// What [`spindump`] reads: an existing report (`input`), or a capture of `pid`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SpindumpOptions {
    pub input: String,
    pub pid: i64,
    pub duration_sec: i64,
    pub sudo: bool,
}

/// Go's `Spindump`: the raw report and the `spectra spindump --json` value.
pub fn spindump(fs: &dyn Fs, runner: &dyn Runner, opts: &SpindumpOptions) -> Result<(Vec<u8>, spindump::Report), String> {
    let raw = if opts.input.is_empty() {
        capture_spindump(runner, opts.pid, opts.duration_sec, opts.sudo)?
    } else {
        fs.read(Path::new(&opts.input)).map_err(|e| format!("spindump: read {}: {}", opts.input, read_error(&opts.input, &e)))?
    };
    let parsed = spindump::parse(&go_lossy(&raw));
    Ok((raw, parsed))
}

// ---- flamegraph -----------------------------------------------------------------------------

/// The `spectra flamegraph --json` value (Go's `FlamegraphReport`): the SVG written and every
/// folded stack behind it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct FlamegraphReport {
    pub svg: String,
    pub stack_count: i64,
    pub stacks: Vec<Folded>,
}

/// What [`flamegraph`] folds: an existing sample report (`input`) or a capture of `pid`, and
/// where the SVG goes (empty: the CLI's default, relative to the working directory).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FlamegraphOptions {
    pub input: String,
    pub pid: i64,
    pub duration_sec: i64,
    pub out: String,
}

/// Captures `pid`'s sample report over `duration_sec` seconds.
pub type SampleCapturer<'a> = &'a dyn Fn(i64, i64) -> Result<Vec<u8>, String>;

/// Go's `Flamegraph`: the sample folded, the SVG written through `files`, and the `--json` value.
pub fn flamegraph(
    fs: &dyn Fs,
    files: &dyn Files,
    capture: SampleCapturer<'_>,
    opts: &FlamegraphOptions,
) -> Result<FlamegraphReport, String> {
    let mut out_path = opts.out.clone();
    let (report, title) = if opts.input.is_empty() {
        let report = capture(opts.pid, opts.duration_sec).map_err(|e| format!("flamegraph: capture failed for PID {}: {e}", opts.pid))?;
        if out_path.is_empty() {
            out_path = format!("{}.flamegraph.svg", opts.pid);
        }
        (report, format!("flamegraph: pid {} ({}s)", opts.pid, opts.duration_sec))
    } else {
        let data =
            fs.read(Path::new(&opts.input)).map_err(|e| format!("flamegraph: read {}: {}", opts.input, read_error(&opts.input, &e)))?;
        if out_path.is_empty() {
            out_path = format!("{}.flamegraph.svg", opts.input);
        }
        (data, format!("flamegraph: {}", opts.input))
    };
    let folded = flamegraph::fold(&go_lossy(&report));
    if folded.is_empty() {
        return Err("flamegraph: no stacks found in the sample (was it a Call graph report?)".into());
    }
    let svg = flamegraph::render_svg(&folded, &title);
    files.write_file(&out_path, &svg, 0o644).map_err(|e| format!("flamegraph: write {out_path}: {e}"))?;
    Ok(FlamegraphReport { svg: out_path, stack_count: i64::try_from(folded.len()).unwrap_or(i64::MAX), stacks: folded })
}

#[cfg(test)]
mod tests;
