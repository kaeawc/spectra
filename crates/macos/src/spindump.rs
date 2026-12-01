//! A macOS spindump report (per-thread call trees with per-frame sample counts) summarized as
//! the heaviest symbols of each process (Go's `internal/spindump`). Pure text work, so it runs on
//! any host; capturing one is [`crate::nativeprofile::capture_spindump`].

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;
use spectra_base::gojson;

use crate::binaryimages::{self, Image, Location};
use crate::flamegraph::{atoi_digits, sanitize};

/// One symbol and how many samples landed on it (Go's `Frame`). When the process's Binary
/// Images section places the frame's address in a known image, `location` (inlined in JSON, as
/// Go's embedded struct is) names the image and the offset into it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Frame {
    pub symbol: String,
    pub samples: i64,
    #[serde(flatten)]
    pub location: Location,
}

/// One process of a spindump report (Go's `ProcessReport`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ProcessReport {
    pub name: String,
    pub pid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub heaviest: Vec<Frame>,
}

/// The parsed summary of a whole report (Go's `Report`). `processes` is `None` (JSON `null`)
/// when the report named no process, as Go's nil slice.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub duration: String,
    pub processes: Option<Vec<ProcessReport>>,
}

/// How many hot symbols to keep per process.
const DEFAULT_TOP_FRAMES: usize = 5;

// Go's `\s`, `\S` and `\d` are ASCII; spelled out for the regex crate.
static PROCESS_HEADER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^Process:[\t\n\f\r ]+(.+?)[\t\n\f\r ]+\[([0-9]+)\]").expect("process header pattern"));
static DURATION_LINE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^Duration:[\t\n\f\r ]+(.+)$").expect("duration pattern"));
/// An indented `  <samples>  <rest>` call-tree line.
static FRAME_LINE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([\t\n\f\r ]+)([0-9]+)[\t\n\f\r ]+(.*[^\t\n\f\r ])[\t\n\f\r ]*$").expect("frame line pattern"));
/// A trailing ` + 1234` byte offset on a symbol.
static OFFSET_SUFFIX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\t\n\f\r ]+\+[\t\n\f\r ]+[0-9]+$").expect("offset pattern"));

/// Go's `Parse`: a raw spindump report as a summary.
pub fn parse(report: &str) -> Report {
    let mut p = Parser::default();
    for line in report.split('\n') {
        p.line(line);
    }
    p.flush();
    p.rep
}

/// The state of one pass over a report. Images and the architecture are per process; an
/// Architecture line before the first process is the fallback for processes without their own.
#[derive(Default)]
struct Parser {
    rep: Report,
    cur: Option<ProcessReport>,
    global_arch: String,
    arch: String,
    in_images: bool,
    images: Vec<Image>,
    /// The largest sample count seen per symbol of the current process, and the frame address
    /// on that line.
    samples_by_symbol: HashMap<String, i64>,
    addr_by_symbol: HashMap<String, u64>,
}

impl Parser {
    fn line(&mut self, line: &str) {
        if self.rep.duration.is_empty()
            && let Some(m) = DURATION_LINE.captures(line)
        {
            self.rep.duration = m[1].trim().to_string();
            return;
        }
        if let Some(m) = PROCESS_HEADER.captures(line) {
            self.flush();
            self.cur = Some(ProcessReport { name: sanitize(m[1].trim()), pid: atoi_digits(&m[2]), heaviest: Vec::new() });
            self.samples_by_symbol.clear();
            self.addr_by_symbol.clear();
            self.arch.clear();
            self.images.clear();
            self.in_images = false;
            return;
        }
        if let Some(arch) = binaryimages::header_arch(line) {
            if self.cur.is_none() {
                self.global_arch = arch;
            } else if self.arch.is_empty() {
                self.arch = arch;
            }
            return;
        }
        if self.cur.is_none() || self.image_line(line) {
            return;
        }
        if let Some(m) = FRAME_LINE.captures(line) {
            self.frame(&m[2], &m[3]);
        }
    }

    /// Go's `imageLine`: Binary Images header and entry lines.
    fn image_line(&mut self, line: &str) -> bool {
        if binaryimages::is_section_header(line) {
            self.in_images = true;
            return true;
        }
        if !self.in_images {
            return false;
        }
        if let Some(im) = binaryimages::parse_line(line) {
            self.images.push(im);
            return true;
        }
        if !line.trim().is_empty() {
            self.in_images = false;
        }
        false
    }

    fn frame(&mut self, count: &str, rest: &str) {
        let samples = atoi_digits(count);
        let sym = frame_symbol(rest);
        if sym.is_empty() || is_thread_header(rest) {
            return;
        }
        if samples <= self.samples_by_symbol.get(&sym).copied().unwrap_or(0) {
            return;
        }
        match binaryimages::frame_address(rest) {
            Some(addr) => self.addr_by_symbol.insert(sym.clone(), addr),
            None => self.addr_by_symbol.remove(&sym),
        };
        self.samples_by_symbol.insert(sym, samples);
    }

    fn flush(&mut self) {
        let Some(mut cur) = self.cur.take() else {
            return;
        };
        cur.heaviest = top_frames(&self.samples_by_symbol, DEFAULT_TOP_FRAMES);
        if !self.images.is_empty() {
            let arch = if self.arch.is_empty() { &self.global_arch } else { &self.arch };
            let table = binaryimages::Table::new(&self.images, arch);
            for f in &mut cur.heaviest {
                if let Some(&addr) = self.addr_by_symbol.get(&f.symbol) {
                    f.location = table.lookup(addr).unwrap_or_default();
                }
            }
        }
        self.rep.processes.get_or_insert_with(Vec::new).push(cur);
    }
}

/// Go's `frameSymbol`: a call-tree frame's symbol, without the `(Image + off)` qualifier, the
/// `[0x...]` address and a trailing byte offset.
pub fn frame_symbol(rest: &str) -> String {
    let mut rest = rest;
    if let Some(i) = rest.find(" (") {
        rest = &rest[..i];
    }
    if let Some(i) = rest.find(" [") {
        rest = &rest[..i];
    }
    let rest = OFFSET_SUFFIX.replace(rest, "");
    sanitize(rest.trim())
}

/// Go's `isThreadHeader`: a thread or dispatch-queue header rather than a stack frame.
pub fn is_thread_header(rest: &str) -> bool {
    rest.contains("Thread_") || rest.contains("DispatchQueue") || rest.starts_with("Thread ")
}

/// Go's `topFrames`: the `n` heaviest symbols, ties by name.
fn top_frames(by_symbol: &HashMap<String, i64>, n: usize) -> Vec<Frame> {
    let mut frames: Vec<Frame> =
        by_symbol.iter().map(|(sym, &samples)| Frame { symbol: sym.clone(), samples, location: Location::default() }).collect();
    frames.sort_by(|a, b| b.samples.cmp(&a.samples).then_with(|| a.symbol.cmp(&b.symbol)));
    frames.truncate(n);
    frames
}

#[cfg(test)]
mod tests;
