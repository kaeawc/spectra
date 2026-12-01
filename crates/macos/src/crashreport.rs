//! Modern macOS `.ips` crash reports decoded into a structured form (Go's `internal/crashreport`).
//!
//! An `.ips` file is a one-line JSON header followed by a JSON body. [`parse`] reads both the way
//! Go's `json.Unmarshal` does (so a broken report fails with Go's text), decodes the exception or
//! termination reason and the numeric `bug_type`, and resolves stack frames against the report's
//! image list. Pre-2020 plain-text `.crash`/`.spin` reports are recognised and refused with
//! [`Error::Legacy`], as Go's `ErrLegacyFormat`. [`Report::check_images_on_disk`] compares each
//! image's UUID with the binary on disk today, and [`Report::resolve_source_lines`] runs atos
//! against the binary or its dSYM.

mod decode;
mod images;
mod sourcelines;

use std::fmt;
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize, Serializer};
use spectra_base::gojson;
use spectra_base::hostos::UnsupportedReport;

pub use images::{ON_DISK_CHANGED, ON_DISK_MATCH, ON_DISK_MISSING, ON_DISK_SHARED_CACHE, macho_uuid, open as open_binary};
pub(crate) use sourcelines::go_ext;
pub use sourcelines::{
    DEFAULT_SOURCE_LINE_TIMEOUT, RESOLVED_BY_BINARY, RESOLVED_BY_DSYM, RESOLVED_BY_NONE, SourceLineOptions, parse_location,
};

/// Why [`parse`] could not decode a report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// A pre-2020 plain-text report, not `.ips` JSON (Go's `ErrLegacyFormat`).
    Legacy,
    /// Go's error text.
    Other(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Legacy => f.write_str("legacy plain-text crash report (not .ips JSON)"),
            Error::Other(s) => f.write_str(s),
        }
    }
}

impl std::error::Error for Error {}

/// Writes an empty list as Go's nil slice, `null`: every list here is built by `append`.
pub fn null_if_empty<S: Serializer, T: Serialize>(v: &[T], s: S) -> Result<S::Ok, S::Error> {
    if v.is_empty() { s.serialize_none() } else { v.serialize(s) }
}

/// A decoded crash report (Go's `Report`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    pub process: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub version: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub bundle_id: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub path: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub os_version: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub time: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub incident_id: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub pid: i64,
    pub kind: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub bug_type: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub exception: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub exception_detail: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub signal: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub codes: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub termination: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<ResourceKill>,
    pub faulting_thread: i64,
    #[serde(serialize_with = "null_if_empty")]
    pub threads: Vec<Thread>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub images: Vec<Image>,
    /// Set by [`Report::resolve_source_lines`] off macOS.
    #[serde(skip_serializing_if = "Option::is_none", skip_deserializing)]
    pub source_lines_unsupported: Option<UnsupportedReport>,
}

/// One binary of the report's `usedImages` (Go's `Image`). `base` is hex; `on_disk` is set by
/// [`Report::check_images_on_disk`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Image {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub name: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub path: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub uuid: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub arch: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub base: String,
    #[serde(rename = "image_on_disk", skip_serializing_if = "gojson::is_empty")]
    pub on_disk: String,
    /// The report's own evidence (a `sharedCache` range or source `S`) that the image was mapped
    /// from the dyld shared cache.
    #[serde(skip)]
    pub in_shared_cache: bool,
}

/// The structured form of one entry of [`Thread::frames`] (Go's `FrameDetail`). Addresses and
/// offsets are hex.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FrameDetail {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub image: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub image_path: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub image_uuid: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub arch: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub image_base: String,
    pub image_offset: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub address: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub symbol: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol_offset: Option<i64>,
    // Set only by `resolve_source_lines`.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub file: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub line: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub column: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub resolved_by: String,
}

/// An `EXC_RESOURCE` / watchdog termination: the OS killed the process for going over a CPU-time,
/// wakeups, memory or I/O ledger limit, not for a fault (Go's `ResourceKill`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ResourceKill {
    pub flavor: String,
    pub explanation: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub limit: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub observed: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub window: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub detail: String,
}

/// One thread's decoded frames (Go's `Thread`). `frame_details[i]` describes `frames[i]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Thread {
    pub index: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub name: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub queue: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub triggered: bool,
    #[serde(serialize_with = "null_if_empty")]
    pub frames: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub frame_details: Vec<FrameDetail>,
}

/// Go's `bytes.TrimSpace`: leading and trailing Unicode white space; invalid UTF-8 is not space.
pub(crate) fn trim_space(b: &[u8]) -> &[u8] {
    let mut start = 0;
    while start < b.len() {
        match leading_space(&b[start..]) {
            Some(n) => start += n,
            None => break,
        }
    }
    let mut end = b.len();
    while end > start {
        match trailing_space(&b[start..end]) {
            Some(n) => end -= n,
            None => break,
        }
    }
    &b[start..end]
}

fn leading_space(b: &[u8]) -> Option<usize> {
    let len = match b[0] {
        0x00..=0x7f => 1,
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        _ => 4,
    };
    let c = std::str::from_utf8(b.get(..len)?).ok()?.chars().next()?;
    is_go_space(c).then_some(len)
}

fn trailing_space(b: &[u8]) -> Option<usize> {
    for len in 1..=4.min(b.len()) {
        if let Ok(s) = std::str::from_utf8(&b[b.len() - len..]) {
            let c = s.chars().next()?;
            return is_go_space(c).then_some(len);
        }
    }
    None
}

/// Go's `unicode.IsSpace`.
fn is_go_space(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ' | '\u{85}' | '\u{a0}') || (c as u32 > 0xff && c.is_whitespace())
}

/// Go's `Parse`: decodes a modern `.ips` report, or [`Error::Legacy`] for a pre-2020 plain-text
/// one.
pub fn parse(data: &[u8]) -> Result<Report, Error> {
    let trimmed = trim_space(data);
    if trimmed.is_empty() {
        return Err(Error::Other("empty crash report".into()));
    }
    if trimmed[0] != b'{' {
        return Err(Error::Legacy);
    }
    let Some(nl) = data.iter().position(|&b| b == b'\n') else {
        return Err(Error::Other("malformed .ips: header line has no body".into()));
    };
    let h = decode::header(trim_space(&data[..nl])).map_err(|e| Error::Other(format!("parse header: {e}")))?;
    let b = decode::body(&data[nl + 1..]).map_err(|e| Error::Other(format!("parse body: {e}")))?;
    Ok(build(h, b))
}

fn first_non_empty(vs: &[&str]) -> String {
    vs.iter().find(|v| !v.is_empty()).map(|v| (*v).to_string()).unwrap_or_default()
}

fn build(h: decode::Header, b: decode::Body) -> Report {
    let mut r = Report {
        process: first_non_empty(&[&b.proc_name, &h.app_name, &h.name]),
        version: h.app_version,
        bundle_id: h.bundle_id,
        path: b.proc_path,
        os_version: h.os_version,
        time: h.timestamp,
        incident_id: h.incident_id,
        pid: b.pid,
        kind: crash_kind(&h.bug_type),
        bug_type: h.bug_type,
        signal: b.exception.signal.clone(),
        codes: b.exception.codes.clone(),
        termination: b.termination.indicator.clone(),
        faulting_thread: b.faulting_thread,
        ..Report::default()
    };
    if !b.exception.typ.is_empty() {
        r.exception = b.exception.typ.clone();
        if !b.exception.signal.is_empty() {
            r.exception = format!("{} ({})", b.exception.typ, b.exception.signal);
        }
        r.exception_detail = explain_exception(&b.exception.typ).to_string();
    }
    if b.exception.typ == "EXC_RESOURCE" {
        r.resource = Some(decode_resource(&b.exception, &b.termination));
    }
    for (i, t) in b.threads.iter().enumerate() {
        let index = i as i64;
        let mut th = Thread {
            index,
            name: t.name.clone(),
            queue: t.queue.clone(),
            triggered: t.triggered || index == b.faulting_thread,
            ..Thread::default()
        };
        for f in &t.frames {
            th.frames.push(format_frame(f, &b.used_images));
            th.frame_details.push(frame_detail(f, &b.used_images));
        }
        r.threads.push(th);
    }
    r.images = build_images(&b.used_images, &b.shared_cache);
    r
}

fn build_images(images: &[decode::Image], cache: &decode::Cache) -> Vec<Image> {
    images
        .iter()
        .filter(|im| !im.name.is_empty() || !im.path.is_empty())
        .map(|im| Image {
            name: im.name.clone(),
            path: im.path.clone(),
            uuid: report_uuid(&im.uuid),
            arch: im.arch.clone(),
            base: hex_addr(im.base),
            on_disk: String::new(),
            in_shared_cache: im.source == "S" || cache.contains(im.base),
        })
        .collect()
}

/// `fmt.Sprintf("0x%x", v)` for a signed value: Go puts the sign after the prefix.
fn go_hex_i64(v: i64) -> String {
    if v < 0 { format!("0x-{:x}", v.unsigned_abs()) } else { format!("{v:#x}") }
}

/// Go's `frameDetail`: [`format_frame`] without flattening.
fn frame_detail(f: &decode::Frame, images: &[decode::Image]) -> FrameDetail {
    let mut d = FrameDetail { image_offset: go_hex_i64(f.image_offset), symbol: f.symbol.clone(), ..FrameDetail::default() };
    if !f.symbol.is_empty() {
        d.symbol_offset = Some(f.symbol_location);
    }
    let Some(im) = usize::try_from(f.image_index).ok().and_then(|i| images.get(i)) else { return d };
    d.image = im.name.clone();
    d.image_path = im.path.clone();
    d.image_uuid = report_uuid(&im.uuid);
    d.arch = im.arch.clone();
    d.image_base = hex_addr(im.base);
    if im.base != 0 && f.image_offset >= 0 {
        d.address = hex_addr(im.base.wrapping_add(f.image_offset as u64));
    }
    d
}

/// Go's `hexAddr`: empty for zero.
pub(crate) fn hex_addr(v: u64) -> String {
    if v == 0 { String::new() } else { format!("{v:#x}") }
}

/// Go's `reportUUID`: the all-zero placeholder reports use for unidentified images is dropped.
fn report_uuid(u: &str) -> String {
    if u.trim_matches(['0', '-']).is_empty() { String::new() } else { u.to_string() }
}

fn format_frame(f: &decode::Frame, images: &[decode::Image]) -> String {
    let img = usize::try_from(f.image_index)
        .ok()
        .and_then(|i| images.get(i))
        .filter(|im| !im.name.is_empty())
        .map_or("???", |im| im.name.as_str());
    if !f.symbol.is_empty() {
        return format!("{img}`{} + {}", f.symbol, f.symbol_location);
    }
    format!("{img} + {}", go_hex_i64(f.image_offset))
}

/// Go's `crashKind`: the numeric `bug_type` as a kind.
pub fn crash_kind(bug_type: &str) -> String {
    match bug_type {
        "309" | "385" | "108" | "109" => "crash".into(),
        "288" => "hang".into(),
        "" => "crash report".into(),
        other => format!("crash report (bug_type {other})"),
    }
}

// Go's `\d`, `\s` and `\b` are ASCII; the regex crate's are Unicode, so they are spelled out.
static RE_WINDOW: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"([0-9]+)[\t\n\f\r ]*s(?-u:\b)").expect("window pattern"));
static RE_LIMIT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)limit[:\t\n\f\r ]*([0-9]+%?)").expect("limit pattern"));
static RE_OBSERVED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:was|observed|used)[:\t\n\f\r ]*([0-9]+%?)").expect("observed pattern"));

/// Go's `decodeResource`: the flavor from the exception subtype (or the termination indicator)
/// and any limit, observed value and window from the human strings.
fn decode_resource(exc: &decode::Exception, term: &decode::Term) -> ResourceKill {
    let flavor_src = if exc.subtype.trim().is_empty() { &term.indicator } else { &exc.subtype };
    let flavor = resource_flavor(flavor_src);
    let mut detail = exc.subtype.trim().to_string();
    if detail.is_empty() {
        detail = term.indicator.trim().to_string();
    }
    let mut rk = ResourceKill { explanation: explain_resource(&flavor).into(), flavor, detail, ..ResourceKill::default() };
    let blob = format!("{} {} {}", exc.subtype, term.indicator, exc.codes);
    if let Some(m) = RE_WINDOW.captures(&blob) {
        rk.window = format!("{}s", &m[1]);
    }
    if let Some(m) = RE_LIMIT.captures(&blob) {
        rk.limit = m[1].to_string();
    }
    if let Some(m) = RE_OBSERVED.captures(&blob) {
        rk.observed = m[1].to_string();
    }
    rk
}

/// Go's `resourceFlavor`: the leading word of an `EXC_RESOURCE` subtype.
fn resource_flavor(subtype: &str) -> String {
    let f = crate::gostrings::go_to_upper(subtype.trim());
    if f.is_empty() {
        return "UNKNOWN".into();
    }
    match f.find([' ', '(']) {
        Some(i) if i > 0 => f[..i].to_string(),
        _ => f,
    }
}

fn explain_resource(flavor: &str) -> &'static str {
    match flavor {
        "CPU" | "CPU_FATAL" => {
            "sustained CPU use tripped the OS CPU-time watchdog over a rolling window (a busy loop or runaway thread), not a fault"
        }
        "WAKEUPS" => "excessive timer/interrupt wakeups tripped the power watchdog (typically a tight polling loop)",
        "IO" => "sustained disk I/O exceeded the process I/O ledger limit",
        "MEMORY" => "resident memory crossed a high-watermark limit",
        "PORTS" => "the process exhausted its Mach port allocation",
        "THREADS" => "the process exceeded its thread-count limit",
        _ => "a resource ledger limit was exceeded",
    }
}

/// Go's `explainException`.
pub fn explain_exception(exc_type: &str) -> &'static str {
    match exc_type {
        "EXC_BAD_ACCESS" => "invalid memory access (segmentation fault / bad pointer)",
        "EXC_BAD_INSTRUCTION" => "illegal instruction (often a Swift trap, assertion, or precondition failure)",
        "EXC_CRASH" => "abnormal exit (abort() or an uncaught Objective-C/C++ exception)",
        "EXC_BREAKPOINT" => "trap/breakpoint (Swift fatalError/precondition, or a debugger trap)",
        "EXC_ARITHMETIC" => "arithmetic error (e.g. integer divide by zero)",
        "EXC_GUARD" => "guarded-resource violation (e.g. illegal use of a guarded file descriptor)",
        "EXC_RESOURCE" => "resource limit exceeded (CPU time, memory, or wakeups)",
        _ => "",
    }
}

#[cfg(test)]
mod tests;
