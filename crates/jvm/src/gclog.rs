//! JDK unified-logging GC output (`-Xlog:gc` and the `[gc]` summary lines of `-Xlog:gc*`) parsed
//! into per-pause records and an aggregate summary (Go's `internal/gclog`): the per-pause view
//! the jstat counters cannot give.
//!
//! Scope: G1, Parallel and Serial `Pause ...` lines. ZGC and Shenandoah concurrent cycles and the
//! pre-JDK 9 `-XX:+PrintGCDetails` format are out of scope.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read};
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use spectra_base::fs::{FileType, Fs};
use spectra_host::goerr;

use crate::goio::{self, Scanner, go_string};

/// One stop-the-world pause parsed from a log line (Go's `Pause`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Pause {
    pub id: i64,
    /// `Young`, `Full`, `Mixed`, `Remark`, `Cleanup` or `Other`.
    pub kind: String,
    /// The text between the kind and the heap transition, e.g. `(G1 Evacuation Pause)`.
    pub cause: String,
    pub pause_ms: f64,
    pub before_mb: i64,
    pub after_mb: i64,
    pub heap_mb: i64,
}

/// Every pause in a log, aggregated (Go's `Summary`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Summary {
    pub pauses: i64,
    pub total_pause_ms: f64,
    pub max_pause_ms: f64,
    pub avg_pause_ms: f64,
    pub full_gc_count: i64,
    pub young_gc_count: i64,
    pub system_gc_count: i64,
    pub system_full_gc_count: i64,
    pub evacuation_failures: i64,
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub causes: BTreeMap<String, i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub longest_pause: Option<Pause>,
}

/// Go's regexps; `\d` and `\s` are ASCII there.
static ID_KIND: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"GC\(([0-9]+)\)[\t\n\f\r ]+Pause[\t\n\f\r ]+([A-Za-z]+)").expect("regex"));
/// The last match on a line is the total pause; sub-phase times precede it.
static DURATION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"([0-9]+(?:\.[0-9]+)?)ms").expect("regex"));
/// `25M->5M(256M)` with B, K, M or G units.
static HEAP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"([0-9]+)([BKMG])->([0-9]+)([BKMG])\(([0-9]+)([BKMG])\)").expect("regex"));

/// Go's `bufio.Scanner` token cap for GC logs.
const MAX_LINE: usize = 1 << 20;

/// Go's `ParseFile`: the log at `path`, or `open <path>: <errno>`. A read error ends the parse
/// with what was read, as Go's scanner does.
pub fn parse_file(fs: &dyn Fs, path: &str) -> Result<Summary, String> {
    Ok(parse(goio::open(fs, path)?))
}

/// Go's `ParseFileTail`: the log at `path`, only its trailing `max_bytes` when `max_bytes > 0`,
/// the first (partial) line of a mid-file read dropped. A non-regular file yields an empty
/// summary.
pub fn parse_file_tail(fs: &dyn Fs, path: &str, max_bytes: i64) -> Result<Summary, String> {
    let mut f = goio::open(fs, path).map_err(|e| format!("open gc log: {e}"))?;
    let empty = Summary::default();
    if f.file_type() != FileType::File {
        return Ok(empty);
    }
    let size = i64::try_from(f.len()).unwrap_or(i64::MAX);
    if max_bytes <= 0 || size <= max_bytes {
        return Ok(parse(f));
    }
    f.seek_to((size - max_bytes).unsigned_abs());
    let mut br = BufReader::new(f);
    let mut first = Vec::new();
    match br.read_until(b'\n', &mut first) {
        Ok(_) if first.ends_with(b"\n") => Ok(parse(br)),
        // The tail is a single partial line.
        _ => Ok(empty),
    }
}

/// Go's `Merge`: two summaries (a log and its rotated predecessor) as one.
pub fn merge(a: &Summary, b: &Summary) -> Summary {
    let mut out = Summary {
        pauses: a.pauses + b.pauses,
        total_pause_ms: a.total_pause_ms + b.total_pause_ms,
        full_gc_count: a.full_gc_count + b.full_gc_count,
        young_gc_count: a.young_gc_count + b.young_gc_count,
        system_gc_count: a.system_gc_count + b.system_gc_count,
        system_full_gc_count: a.system_full_gc_count + b.system_full_gc_count,
        evacuation_failures: a.evacuation_failures + b.evacuation_failures,
        ..Summary::default()
    };
    for (k, v) in a.causes.iter().chain(&b.causes) {
        *out.causes.entry(k.clone()).or_default() += v;
    }
    let longest = if b.max_pause_ms > a.max_pause_ms { b } else { a };
    out.max_pause_ms = longest.max_pause_ms;
    out.longest_pause = longest.longest_pause.clone();
    if out.pauses > 0 {
        out.avg_pause_ms = out.total_pause_ms / out.pauses as f64;
    }
    out
}

/// Go's `Parse`: unified GC-log text, aggregated. It never fails; other lines are ignored.
pub fn parse(r: impl Read) -> Summary {
    let mut s = Summary::default();
    let mut sc = Scanner::new(r, MAX_LINE);
    while let Some(raw) = sc.next_line() {
        let line = go_string(&raw);
        if let Some(p) = parse_pause(&line) {
            accumulate(&mut s, p, &line);
        }
    }
    if s.pauses > 0 {
        s.avg_pause_ms = s.total_pause_ms / s.pauses as f64;
    }
    s
}

fn accumulate(s: &mut Summary, p: Pause, raw: &str) {
    s.pauses += 1;
    s.total_pause_ms += p.pause_ms;
    match p.kind.as_str() {
        "Full" => s.full_gc_count += 1,
        "Young" | "Mixed" => s.young_gc_count += 1,
        _ => {}
    }
    if !p.cause.is_empty() {
        *s.causes.entry(p.cause.clone()).or_default() += 1;
    }
    if p.cause.contains("System.gc") {
        s.system_gc_count += 1;
        if p.kind == "Full" {
            s.system_full_gc_count += 1;
        }
    }
    if raw.contains("Evacuation Failure") || raw.contains("to-space exhausted") {
        s.evacuation_failures += 1;
    }
    if p.pause_ms > s.max_pause_ms {
        s.max_pause_ms = p.pause_ms;
        s.longest_pause = Some(p);
    }
}

/// Go's `parsePause`: a completed `GC(n) Pause <Kind>` line.
pub fn parse_pause(line: &str) -> Option<Pause> {
    let m = ID_KIND.captures(line)?;
    let (id_m, kind_m) = (m.get(1)?, m.get(2)?);
    // A "Pause" line with no duration is not a completed pause.
    let last = DURATION.captures_iter(line).last()?;
    let pause_ms = goerr::parse_float(last.get(1)?.as_str()).ok()?;
    let id = goerr::parse_int(id_m.as_str()).unwrap_or_else(|e| e.value);
    let mut p = Pause { id, kind: normalize_kind(kind_m.as_str()).to_string(), pause_ms, ..Pause::default() };
    let mut heap_start = line.len();
    if let Some(h) = HEAP.captures(line) {
        heap_start = h.get(0).map_or(line.len(), |g| g.start());
        let part = |i: usize| h.get(i).map_or("", |g| g.as_str());
        p.before_mb = to_mb(part(1), part(2));
        p.after_mb = to_mb(part(3), part(4));
        p.heap_mb = to_mb(part(5), part(6));
    }
    if kind_m.end() < heap_start {
        p.cause = line[kind_m.end()..heap_start].trim().to_string();
    }
    Some(p)
}

fn normalize_kind(word: &str) -> &str {
    match word {
        "Young" | "Full" | "Mixed" | "Remark" | "Cleanup" => word,
        _ => "Other",
    }
}

/// Go's `toMB`: whole MiB, 0 when the number does not parse.
fn to_mb(num: &str, unit: &str) -> i64 {
    let Ok(n) = goerr::parse_int(num) else { return 0 };
    match unit {
        "B" => n / (1024 * 1024),
        "K" => n / 1024,
        "G" => n.wrapping_mul(1024),
        _ => n,
    }
}

#[cfg(test)]
mod tests;
