//! What `spectra crash list|signatures|oom|inspect --json` print, from a directory of `.ips`
//! reports or one report (Go's `internal/crashquery`). It reads only, through
//! [`spectra_base::fs::Fs`].

pub mod ipstime;

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};
use spectra_base::fs::{FileType, Fs};
use spectra_base::gojson;
use spectra_base::hostos::Kind;
use spectra_host::gosort;

use crate::crashreport::{self, Report, SourceLineOptions};
use crate::detect::gopath;
use ipstime::IpsTime;

/// The CLI's `--limit` default for list, signatures and oom.
pub const DEFAULT_LIMIT: i64 = 25;

/// Names macOS's DiagnosticReports directory in the unsupported-platform error given when no
/// directory is passed off macOS.
pub const REPORTS_FEATURE: &str = "macOS DiagnosticReports";

/// `EISDIR`, the same on macOS and Linux.
const EISDIR: i32 = 21;

/// Enumerates and reads `.ips` reports (Go's `Source`).
pub trait Source {
    fn list(&self) -> Result<Vec<String>, String>;
    fn read(&self, path: &str) -> io::Result<Vec<u8>>;
    /// Whether the sweep should stop (Go's `ctx.Err()`): checked between files.
    fn canceled(&self) -> bool {
        false
    }
}

/// The `.ips` files under a directory (Go's `DirSource`).
pub struct DirSource<'a> {
    pub fs: &'a dyn Fs,
    pub dir: String,
}

impl Source for DirSource<'_> {
    fn list(&self) -> Result<Vec<String>, String> {
        Ok(find_ips_files(self.fs, &self.dir))
    }

    fn read(&self, path: &str) -> io::Result<Vec<u8>> {
        self.fs.read(Path::new(path))
    }
}

/// Where macOS collects `.ips` reports for the user whose home is `home`, or empty off macOS or
/// with no home (Go's `DefaultDir`).
pub fn default_dir(k: Kind, home: &str) -> String {
    if k.resolve() != Kind::Darwin || home.is_empty() {
        return String::new();
    }
    gopath::join(&[home, "Library", "Logs", "DiagnosticReports"])
}

/// Go's `FindIPSFiles`: `filepath.WalkDir` over `dir` (including `Retired/` and dotfile
/// reports) collecting `.ips` files, past unreadable entries and a missing directory.
pub fn find_ips_files(fs: &dyn Fs, dir: &str) -> Vec<String> {
    find_ips_files_until(fs, dir, &|| false)
}

/// [`find_ips_files`] that stops walking once `canceled` says so, keeping what it has found.
pub fn find_ips_files_until(fs: &dyn Fs, dir: &str, canceled: &dyn Fn() -> bool) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(fi) = fs.symlink_metadata(Path::new(dir)) {
        walk(fs, dir, fi.file_type, canceled, &mut out);
    }
    out
}

fn walk(fs: &dyn Fs, path: &str, kind: FileType, canceled: &dyn Fn() -> bool, out: &mut Vec<String>) {
    if canceled() {
        return;
    }
    if kind != FileType::Dir {
        if crate::crashreport::go_ext(path) == ".ips" {
            out.push(path.to_string());
        }
        return;
    }
    let Ok(entries) = fs.read_dir(Path::new(path)) else { return };
    for e in entries {
        walk(fs, &gopath::join(&[path, &e.name]), e.file_type, canceled, out);
    }
}

/// A parsed report and its source file (Go's `Swept`).
#[derive(Clone, Debug)]
pub struct Swept {
    pub file: String,
    pub report: Report,
}

/// Go's `Sweep`: each file parsed, skipping legacy, unreadable and unparseable ones (the count
/// returned), so one bad report never breaks a sweep.
pub fn sweep(files: &[String], read: &dyn Fn(&str) -> io::Result<Vec<u8>>) -> (Vec<Swept>, usize) {
    sweep_until(files, read, &|| false).unwrap_or_default()
}

fn sweep_source(src: &dyn Source) -> Result<(Vec<Swept>, usize), String> {
    let files = src.list().map_err(|e| format!("list reports: {e}"))?;
    sweep_until(&files, &|p| src.read(p), &|| src.canceled())
}

/// Go's `Sweep` with its context: stops with `context canceled` between files once `canceled`
/// says so.
pub fn sweep_until(
    files: &[String],
    read: &dyn Fn(&str) -> io::Result<Vec<u8>>,
    canceled: &dyn Fn() -> bool,
) -> Result<(Vec<Swept>, usize), String> {
    let mut out = Vec::new();
    let mut skipped = 0;
    for f in files {
        if canceled() {
            return Err("context canceled".to_string());
        }
        match read(f).ok().and_then(|data| crashreport::parse(&data).ok()) {
            Some(report) => out.push(Swept { file: f.clone(), report }),
            None => skipped += 1,
        }
    }
    Ok((out, skipped))
}

/// One row of `spectra crash list --json` (Go's `Summary`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Summary {
    pub time: String,
    pub process: String,
    pub kind: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub exception: String,
    #[serde(rename = "incident_id", skip_serializing_if = "gojson::is_empty")]
    pub incident: String,
    pub file: String,
    /// `time` parsed, zero when it does not parse.
    #[serde(skip)]
    pub at: IpsTime,
}

/// Go's `Summarize`.
pub fn summarize(s: &Swept) -> Summary {
    let r = &s.report;
    Summary {
        time: r.time.clone(),
        process: r.process.clone(),
        kind: r.kind.clone(),
        exception: r.exception.clone(),
        incident: r.incident_id.clone(),
        file: s.file.clone(),
        at: ipstime::parse_or_zero(&r.time),
    }
}

/// A crash list (Go's `ListResult`); `summaries` is the `--json` value.
#[derive(Clone, Debug, Default)]
pub struct ListResult {
    pub summaries: Vec<Summary>,
    /// The parsed reports.
    pub total: usize,
    /// The reports that did not parse.
    pub skipped: usize,
}

fn keep(limit: i64, len: usize) -> usize {
    match usize::try_from(limit) {
        Ok(n) if n > 0 && len > n => n,
        _ => len,
    }
}

/// Go's `List`: the reports in `src`, newest first, at most `limit` (all when `limit <= 0`).
pub fn list(src: &dyn Source, limit: i64) -> Result<ListResult, String> {
    let (swept, skipped) = sweep_source(src)?;
    let mut summaries: Vec<Summary> = swept.iter().map(summarize).collect();
    gosort::slice(&mut summaries, |a, b| a.at.after(&b.at));
    summaries.truncate(keep(limit, summaries.len()));
    Ok(ListResult { summaries, total: swept.len(), skipped })
}

/// Go's `os.ReadFile` error text for `path`.
pub fn read_error(path: &str, e: &io::Error) -> String {
    let op = if e.raw_os_error() == Some(EISDIR) { "read" } else { "open" };
    spectra_host::goerr::path_error(op, path, e)
}

/// Go's `Load`: one report read and parsed; the error is what the CLI prints.
pub fn load(path: &str, read: &dyn Fn(&str) -> io::Result<Vec<u8>>) -> Result<Report, String> {
    let data = read(path).map_err(|e| format!("read {path}: {}", read_error(path, &e)))?;
    crashreport::parse(&data).map_err(|e| match e {
        crashreport::Error::Legacy => format!("{path} is a legacy plain-text crash report; spectra decodes modern .ips JSON reports."),
        other => format!("parse {path}: {other}"),
    })
}

/// What [`inspect`] reads besides the report (Go's `InspectOptions`).
pub struct InspectOptions<'a> {
    pub fs: &'a dyn Fs,
    /// Resolve frames to source lines with `source`.
    pub source_lines: bool,
    pub source: SourceLineOptions<'a>,
    /// Whether the call should stop (Go's `ctx.Err()`): checked before the images are read.
    pub canceled: &'a dyn Fn() -> bool,
}

/// Go's `Inspect`: the `spectra crash inspect --json` value for the report at `path`.
pub fn inspect(path: &str, opts: &InspectOptions<'_>) -> Result<Report, String> {
    let mut report = load(path, &|p| opts.fs.read(Path::new(p)))?;
    if opts.source_lines {
        report.resolve_source_lines(&opts.source);
    }
    if (opts.canceled)() {
        return Err("context canceled".to_string());
    }
    report.check_images_on_disk(opts.fs);
    Ok(report)
}

/// A group of reports sharing process, exception and top faulting frame: one row of
/// `spectra crash signatures --json` (Go's `Signature`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Signature {
    pub process: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub exception: String,
    pub top_frame: String,
    pub count: i64,
    #[serde(rename = "first_seen", skip_serializing_if = "gojson::is_empty")]
    pub first: String,
    #[serde(rename = "last_seen", skip_serializing_if = "gojson::is_empty")]
    pub last: String,
    #[serde(rename = "sample_file", skip_serializing_if = "gojson::is_empty")]
    pub sample: String,
    #[serde(rename = "sample_incident", skip_serializing_if = "gojson::is_empty")]
    pub incident: String,
    #[serde(skip)]
    pub first_at: IpsTime,
    #[serde(skip)]
    pub last_at: IpsTime,
}

/// Go's `TopFaultingFrame`: the first frame of the faulting thread, or `(no frame)`.
pub fn top_faulting_frame(r: &Report) -> String {
    if let Some(f) = r.threads.iter().find(|t| t.triggered && !t.frames.is_empty()) {
        return f.frames[0].clone();
    }
    if let Some(t) = usize::try_from(r.faulting_thread).ok().and_then(|i| r.threads.get(i))
        && let Some(f) = t.frames.first()
    {
        return f.clone();
    }
    "(no frame)".into()
}

/// Go's `AggregateSignatures`: reports grouped by process, exception and top frame, ranked by
/// count (the most recent breaks ties, then the process name).
pub fn aggregate_signatures(swept: &[Swept]) -> Vec<Signature> {
    let mut out: Vec<Signature> = Vec::new();
    let mut by_key: BTreeMap<(String, String, String), usize> = BTreeMap::new();
    for s in swept {
        let frame = top_faulting_frame(&s.report);
        let key = (s.report.process.clone(), s.report.exception.clone(), frame.clone());
        let i = *by_key.entry(key).or_insert_with(|| {
            out.push(Signature {
                process: s.report.process.clone(),
                exception: s.report.exception.clone(),
                top_frame: frame,
                count: 0,
                first: String::new(),
                last: String::new(),
                sample: String::new(),
                incident: String::new(),
                first_at: IpsTime::ZERO,
                last_at: IpsTime::ZERO,
            });
            out.len() - 1
        });
        observe_signature(&mut out[i], s);
    }
    gosort::slice(&mut out, |a, b| {
        if a.count != b.count {
            return a.count > b.count;
        }
        if (a.last_at.secs, a.last_at.nsec) != (b.last_at.secs, b.last_at.nsec) {
            return a.last_at.after(&b.last_at);
        }
        a.process < b.process
    });
    out
}

fn observe_signature(sig: &mut Signature, s: &Swept) {
    sig.count += 1;
    let Some(at) = ipstime::parse(&s.report.time) else {
        if sig.sample.is_empty() {
            sig.sample.clone_from(&s.file);
            sig.incident.clone_from(&s.report.incident_id);
        }
        return;
    };
    if sig.first_at.is_zero() || at.before(&sig.first_at) {
        sig.first_at = at;
        sig.first.clone_from(&s.report.time);
    }
    if sig.last_at.is_zero() || at.after(&sig.last_at) {
        sig.last_at = at;
        sig.last.clone_from(&s.report.time);
        sig.sample.clone_from(&s.file);
        sig.incident.clone_from(&s.report.incident_id);
    }
}

/// A signature ranking (Go's `SignaturesResult`); `signatures` is the `--json` value.
#[derive(Clone, Debug, Default)]
pub struct SignaturesResult {
    pub signatures: Vec<Signature>,
    /// The parsed reports.
    pub total: usize,
}

/// Go's `Signatures`: the recurring signatures in `src`, at most `limit` (all when `<= 0`).
pub fn signatures(src: &dyn Source, limit: i64) -> Result<SignaturesResult, String> {
    let (swept, _) = sweep_source(src)?;
    let mut sigs = aggregate_signatures(&swept);
    sigs.truncate(keep(limit, sigs.len()));
    Ok(SignaturesResult { signatures: sigs, total: swept.len() })
}

/// One row of `spectra crash oom --json` (Go's `OOMKill`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OomKill {
    pub time: String,
    pub process: String,
    pub reason: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub limit: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub observed: String,
    pub file: String,
    #[serde(skip)]
    pub at: IpsTime,
}

/// Go's `ClassifyMemoryKill`: an `EXC_RESOURCE` MEMORY termination, or a jetsam `bug_type`.
pub fn classify_memory_kill(r: &Report) -> Option<OomKill> {
    let kill = |reason: &str, limit: &str, observed: &str| OomKill {
        time: String::new(),
        process: r.process.clone(),
        reason: reason.into(),
        limit: limit.into(),
        observed: observed.into(),
        file: String::new(),
        at: IpsTime::ZERO,
    };
    if let Some(res) = r.resource.as_ref().filter(|res| res.flavor == "MEMORY") {
        return Some(kill(&res.explanation, &res.limit, &res.observed));
    }
    (r.bug_type == "298").then(|| kill("jetsam / low-memory kill", "", ""))
}

/// Go's `CollectMemoryKills`: the memory kills among `swept`, newest first.
pub fn collect_memory_kills(swept: &[Swept]) -> Vec<OomKill> {
    let mut out: Vec<OomKill> = swept
        .iter()
        .filter_map(|s| {
            let mut k = classify_memory_kill(&s.report)?;
            k.time.clone_from(&s.report.time);
            k.file.clone_from(&s.file);
            k.at = ipstime::parse_or_zero(&s.report.time);
            Some(k)
        })
        .collect();
    gosort::slice(&mut out, |a, b| a.at.after(&b.at));
    out
}

/// A memory-kill listing (Go's `OOMResult`); `kills` is the `--json` value.
#[derive(Clone, Debug, Default)]
pub struct OomResult {
    pub kills: Vec<OomKill>,
    /// The parsed reports.
    pub total: usize,
}

/// Go's `OOM`: the memory kills in `src`, newest first, at most `limit` (all when `<= 0`).
pub fn oom(src: &dyn Source, limit: i64) -> Result<OomResult, String> {
    let (swept, _) = sweep_source(src)?;
    let mut kills = collect_memory_kills(&swept);
    kills.truncate(keep(limit, kills.len()));
    Ok(OomResult { kills, total: swept.len() })
}

#[cfg(test)]
mod tests;
