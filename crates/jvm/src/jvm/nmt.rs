//! Native Memory Tracking (Go's `nmt.go`, `nmt_detail.go` and `nmt_diff.go`): `jcmd <pid>
//! VM.native_memory summary|detail|summary.diff|baseline` output parsed into categories, call
//! sites and virtual-memory regions, and the diff of two captures.

use std::collections::{BTreeMap, HashMap};
use std::sync::LazyLock;
use std::time::Duration;

use regex::Regex;
use serde::{Deserialize, Serialize};
use spectra_base::gojson;
use spectra_base::proc::{Cmd, Runner};
use spectra_host::goerr;

use super::{output, pid_arg};
use crate::goio::null_if_empty;

/// One NMT category (Java Heap, Class, Thread, Code, GC, Internal, …) (Go's `NMTCategory`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Category {
    pub name: String,
    pub reserved_kib: i64,
    pub committed_kib: i64,
}

/// `VM.native_memory summary`, parsed (Go's `NMTBreakdown`); categories by committed size,
/// largest first.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Breakdown {
    pub enabled: bool,
    pub total_reserved_kib: i64,
    pub total_committed_kib: i64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub categories: Vec<Category>,
}

pub const SITE_MALLOC: &str = "malloc";
pub const SITE_MMAP: &str = "mmap";

/// Stands in for frames NMT could not symbolize; their raw addresses vary per process (ASLR).
pub const UNKNOWN_FRAME: &str = "<unknown>";

/// One allocation site of `VM.native_memory detail` (Go's `NMTCallSite`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct CallSite {
    pub kind: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub category: String,
    #[serde(serialize_with = "null_if_empty")]
    pub frames: Vec<String>,
    pub reserved_kib: i64,
    pub committed_kib: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub count: i64,
}

/// A committed sub-range of a reserved region (Go's `NMTCommittedRegion`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct CommittedRegion {
    pub start: String,
    pub end: String,
    pub size_kib: i64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub frames: Vec<String>,
}

/// One reserved range of the detail "Virtual memory map:" (Go's `NMTRegion`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Region {
    pub start: String,
    pub end: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub category: String,
    pub reserved_kib: i64,
    pub committed_kib: i64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub frames: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub committed: Vec<CommittedRegion>,
}

/// `VM.native_memory detail`, parsed (Go's `NMTDetail`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Detail {
    pub summary: Breakdown,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sites: Vec<CallSite>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub regions: Vec<Region>,
}

/// One category's change (Go's `NMTCategoryDelta`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct CategoryDelta {
    pub name: String,
    pub before_reserved_kib: i64,
    pub after_reserved_kib: i64,
    pub before_committed_kib: i64,
    pub after_committed_kib: i64,
    pub delta_reserved_kib: i64,
    pub delta_committed_kib: i64,
}

/// The change between two summaries (Go's `NMTDiff`), categories by committed growth.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Diff {
    pub before_reserved_kib: i64,
    pub after_reserved_kib: i64,
    pub before_committed_kib: i64,
    pub after_committed_kib: i64,
    pub delta_reserved_kib: i64,
    pub delta_committed_kib: i64,
    #[serde(serialize_with = "null_if_empty")]
    pub categories: Vec<CategoryDelta>,
}

/// One call site's change between two detail captures, matched by kind, category and
/// symbolized stack (Go's `NMTCallSiteDelta`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct CallSiteDelta {
    pub kind: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub category: String,
    #[serde(serialize_with = "null_if_empty")]
    pub frames: Vec<String>,
    pub before_committed_kib: i64,
    pub after_committed_kib: i64,
    pub delta_reserved_kib: i64,
    pub delta_committed_kib: i64,
}

/// Go's regexps; `\d` and `\s` are ASCII there.
fn re(s: &str) -> Regex {
    spectra_base::goregexp::compile(s).unwrap_or_else(|e| panic!("{s}: {e}"))
}

static TOTAL: LazyLock<Regex> = LazyLock::new(|| re(r"Total: reserved=(\d+)KB, committed=(\d+)KB"));
static CATEGORY: LazyLock<Regex> = LazyLock::new(|| re(r"(?m)^-\s+(.+?)\s+\(reserved=(\d+)KB, committed=(\d+)KB\)"));
static FRAME: LazyLock<Regex> = LazyLock::new(|| re(r"^\[(0x[0-9a-fA-F]+)\]\s*(.*)$"));
static RESERVED: LazyLock<Regex> =
    LazyLock::new(|| re(r"^\[(0x[0-9a-fA-F]+) - (0x[0-9a-fA-F]+)\] reserved( and committed)? (\d+)KB(?: for (.+?))?(?: from)?$"));
static COMMITTED: LazyLock<Regex> = LazyLock::new(|| re(r"^\[(0x[0-9a-fA-F]+) - (0x[0-9a-fA-F]+)\] committed (\d+)KB(?: from)?$"));
static MALLOC: LazyLock<Regex> = LazyLock::new(|| re(r"^\(malloc=(\d+)KB(?: type=([^#)]+?))?(?: #(\d+))?\)"));
static MMAP: LazyLock<Regex> = LazyLock::new(|| re(r"^\(mmap: reserved=(\d+)KB, committed=(\d+)KB(?: ([^)]+))?\)"));
static DIFF_TOTAL: LazyLock<Regex> = LazyLock::new(|| re(r"Total: reserved=(\d+)KB(?: ([+-]\d+)KB)?, committed=(\d+)KB(?: ([+-]\d+)KB)?"));
static DIFF_CATEGORY: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?m)^-\s+(.+?)\s+\(reserved=(\d+)KB(?: ([+-]\d+)KB)?, committed=(\d+)KB(?: ([+-]\d+)KB)?\)"));

/// Go's `atoi64`: 0 when it does not parse.
fn atoi64(s: &str) -> i64 {
    goerr::parse_int(s).unwrap_or(0)
}

/// Go's `signedKiB`: `+12`, `-3` or empty.
fn signed_kib(s: &str) -> i64 {
    atoi64(s.strip_prefix('+').unwrap_or(s))
}

fn group<'h>(c: &regex::Captures<'h>, i: usize) -> &'h str {
    c.get(i).map_or("", |m| m.as_str())
}

/// Go's `ParseNMTSummary`: disabled (no categories) for empty output or "not enabled".
pub fn parse_summary(out: &str) -> Breakdown {
    if out.is_empty() || out.to_lowercase().contains("not enabled") {
        return Breakdown::default();
    }
    let mut b = Breakdown { enabled: true, ..Breakdown::default() };
    if let Some(m) = TOTAL.captures(out) {
        b.total_reserved_kib = atoi64(group(&m, 1));
        b.total_committed_kib = atoi64(group(&m, 2));
    }
    b.categories = CATEGORY
        .captures_iter(out)
        .map(|m| Category {
            name: group(&m, 1).trim().to_string(),
            reserved_kib: atoi64(group(&m, 2)),
            committed_kib: atoi64(group(&m, 3)),
        })
        .collect();
    b.categories.sort_by_key(|c| std::cmp::Reverse(c.committed_kib));
    b
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    Summary,
    VmMap,
    Details,
}

/// A line state machine over detail output's three sections (Go's `nmtDetailParser`).
struct DetailParser {
    section: Section,
    frames: Vec<String>,
    detail: Detail,
    region: Option<Region>,
    committed: Option<CommittedRegion>,
}

/// Go's `ParseNMTDetail`: the summary, malloc and mmap call sites by committed size (largest
/// first) and the virtual-memory regions in output order.
pub fn parse_detail(out: &str) -> Detail {
    let mut p = DetailParser {
        section: Section::Summary,
        frames: Vec::new(),
        detail: Detail { summary: parse_summary(out), ..Detail::default() },
        region: None,
        committed: None,
    };
    if !p.detail.summary.enabled {
        return p.detail;
    }
    for line in out.split('\n') {
        p.line(line.trim());
    }
    p.flush_region();
    p.detail.sites.sort_by_key(|c| std::cmp::Reverse(c.committed_kib));
    p.detail
}

impl DetailParser {
    fn line(&mut self, line: &str) {
        match line {
            "Virtual memory map:" => self.section = Section::VmMap,
            "Details:" => {
                self.flush_region();
                self.section = Section::Details;
            }
            _ => match self.section {
                Section::VmMap => self.vm_map_line(line),
                Section::Details => self.details_line(line),
                Section::Summary => {}
            },
        }
    }

    fn vm_map_line(&mut self, line: &str) {
        if let Some(m) = RESERVED.captures(line) {
            self.flush_region();
            let reserved = atoi64(group(&m, 4));
            let committed = if m.get(3).is_some() { reserved } else { 0 };
            self.region = Some(Region {
                start: group(&m, 1).into(),
                end: group(&m, 2).into(),
                category: group(&m, 5).into(),
                reserved_kib: reserved,
                committed_kib: committed,
                ..Region::default()
            });
            return;
        }
        if self.region.is_none() {
            return;
        }
        if let Some(m) = COMMITTED.captures(line) {
            self.flush_committed();
            self.committed = Some(CommittedRegion {
                start: group(&m, 1).into(),
                end: group(&m, 2).into(),
                size_kib: atoi64(group(&m, 3)),
                frames: Vec::new(),
            });
            return;
        }
        let Some(frame) = frame(line) else { return };
        match (&mut self.committed, &mut self.region) {
            (Some(c), _) => c.frames.push(frame),
            (None, Some(r)) => r.frames.push(frame),
            (None, None) => {}
        }
    }

    fn flush_committed(&mut self) {
        if let (Some(c), Some(r)) = (self.committed.take(), self.region.as_mut()) {
            r.committed_kib += c.size_kib;
            r.committed.push(c);
        }
    }

    fn flush_region(&mut self) {
        self.flush_committed();
        if let Some(r) = self.region.take() {
            self.detail.regions.push(r);
        }
    }

    fn details_line(&mut self, line: &str) {
        if line.is_empty() {
            self.frames.clear();
            return;
        }
        if let Some(f) = frame(line) {
            self.frames.push(f);
            return;
        }
        if let Some(m) = MALLOC.captures(line) {
            let kib = atoi64(group(&m, 1));
            self.add_site(CallSite {
                kind: SITE_MALLOC.into(),
                category: group(&m, 2).trim().into(),
                reserved_kib: kib,
                committed_kib: kib,
                count: atoi64(group(&m, 3)),
                ..CallSite::default()
            });
            return;
        }
        if let Some(m) = MMAP.captures(line) {
            self.add_site(CallSite {
                kind: SITE_MMAP.into(),
                category: group(&m, 3).trim().into(),
                reserved_kib: atoi64(group(&m, 1)),
                committed_kib: atoi64(group(&m, 2)),
                ..CallSite::default()
            });
        }
    }

    fn add_site(&mut self, mut site: CallSite) {
        site.frames = std::mem::take(&mut self.frames);
        self.detail.sites.push(site);
    }
}

/// Go's `nmtFrame`: a frame's symbol without its address, or [`UNKNOWN_FRAME`].
fn frame(line: &str) -> Option<String> {
    let m = FRAME.captures(line)?;
    let sym = group(&m, 2);
    Some(if sym.is_empty() { UNKNOWN_FRAME.to_string() } else { sym.to_string() })
}

/// Go's `DiffNMTSummaries`: a category missing on one side counts as zero.
pub fn diff_summaries(before: &Breakdown, after: &Breakdown) -> Diff {
    let mut d = Diff {
        before_reserved_kib: before.total_reserved_kib,
        after_reserved_kib: after.total_reserved_kib,
        before_committed_kib: before.total_committed_kib,
        after_committed_kib: after.total_committed_kib,
        delta_reserved_kib: after.total_reserved_kib - before.total_reserved_kib,
        delta_committed_kib: after.total_committed_kib - before.total_committed_kib,
        categories: Vec::new(),
    };
    let mut by_name: HashMap<String, usize> = HashMap::new();
    let mut get = |cats: &mut Vec<CategoryDelta>, name: &str| -> usize {
        *by_name.entry(name.to_string()).or_insert_with(|| {
            cats.push(CategoryDelta { name: name.to_string(), ..CategoryDelta::default() });
            cats.len() - 1
        })
    };
    for c in &before.categories {
        let i = get(&mut d.categories, &c.name);
        (d.categories[i].before_reserved_kib, d.categories[i].before_committed_kib) = (c.reserved_kib, c.committed_kib);
    }
    for c in &after.categories {
        let i = get(&mut d.categories, &c.name);
        (d.categories[i].after_reserved_kib, d.categories[i].after_committed_kib) = (c.reserved_kib, c.committed_kib);
    }
    for e in &mut d.categories {
        e.delta_reserved_kib = e.after_reserved_kib - e.before_reserved_kib;
        e.delta_committed_kib = e.after_committed_kib - e.before_committed_kib;
    }
    sort_category_deltas(&mut d.categories);
    d
}

fn sort_category_deltas(cs: &mut [CategoryDelta]) {
    cs.sort_by(|x, y| {
        y.delta_committed_kib
            .cmp(&x.delta_committed_kib)
            .then(y.delta_reserved_kib.cmp(&x.delta_reserved_kib))
            .then_with(|| x.name.cmp(&y.name))
    });
}

/// Go's `DiffNMTCallSites`: only the sites whose size changed, by committed growth.
pub fn diff_call_sites(before: &[CallSite], after: &[CallSite]) -> Vec<CallSiteDelta> {
    struct Entry {
        delta: CallSiteDelta,
        res_b: i64,
        res_a: i64,
    }
    let mut by_key: HashMap<String, usize> = HashMap::new();
    let mut entries: Vec<Entry> = Vec::new();
    let mut get = |entries: &mut Vec<Entry>, s: &CallSite| -> usize {
        let key = format!("{}\0{}\0{}", s.kind, s.category, s.frames.join("\n"));
        *by_key.entry(key).or_insert_with(|| {
            entries.push(Entry {
                delta: CallSiteDelta {
                    kind: s.kind.clone(),
                    category: s.category.clone(),
                    frames: s.frames.clone(),
                    ..CallSiteDelta::default()
                },
                res_b: 0,
                res_a: 0,
            });
            entries.len() - 1
        })
    };
    for s in before {
        let i = get(&mut entries, s);
        entries[i].delta.before_committed_kib += s.committed_kib;
        entries[i].res_b += s.reserved_kib;
    }
    for s in after {
        let i = get(&mut entries, s);
        entries[i].delta.after_committed_kib += s.committed_kib;
        entries[i].res_a += s.reserved_kib;
    }
    let mut out: Vec<CallSiteDelta> = entries
        .into_iter()
        .filter_map(|mut e| {
            e.delta.delta_committed_kib = e.delta.after_committed_kib - e.delta.before_committed_kib;
            e.delta.delta_reserved_kib = e.res_a - e.res_b;
            (e.delta.delta_committed_kib != 0 || e.delta.delta_reserved_kib != 0).then_some(e.delta)
        })
        .collect();
    out.sort_by(|x, y| y.delta_committed_kib.cmp(&x.delta_committed_kib).then(y.delta_reserved_kib.cmp(&x.delta_reserved_kib)));
    out
}

/// Go's `ErrNMTDisabled` and `ErrNMTNoBaseline`.
pub const ERR_DISABLED: &str = "native memory tracking is not enabled";
pub const ERR_NO_BASELINE: &str = "no native memory tracking baseline";

/// Go's `ParseNMTSummaryDiff`: `summary.diff` output (the live state against a prior baseline);
/// before values are the current ones minus the delta.
pub fn parse_summary_diff(out: &str) -> Result<Diff, &'static str> {
    let lower = out.to_lowercase();
    if out.is_empty() || lower.contains("not enabled") {
        return Err(ERR_DISABLED);
    }
    if lower.contains("no baseline") || lower.contains("baseline for comparison") {
        return Err(ERR_NO_BASELINE);
    }
    let mut d = Diff::default();
    if let Some(m) = DIFF_TOTAL.captures(out) {
        (d.after_reserved_kib, d.delta_reserved_kib) = (atoi64(group(&m, 1)), signed_kib(group(&m, 2)));
        (d.after_committed_kib, d.delta_committed_kib) = (atoi64(group(&m, 3)), signed_kib(group(&m, 4)));
        d.before_reserved_kib = d.after_reserved_kib.saturating_sub(d.delta_reserved_kib);
        d.before_committed_kib = d.after_committed_kib.saturating_sub(d.delta_committed_kib);
    }
    for m in DIFF_CATEGORY.captures_iter(out) {
        let mut c = CategoryDelta {
            name: group(&m, 1).trim().to_string(),
            after_reserved_kib: atoi64(group(&m, 2)),
            delta_reserved_kib: signed_kib(group(&m, 3)),
            after_committed_kib: atoi64(group(&m, 4)),
            delta_committed_kib: signed_kib(group(&m, 5)),
            ..CategoryDelta::default()
        };
        c.before_reserved_kib = c.after_reserved_kib.saturating_sub(c.delta_reserved_kib);
        c.before_committed_kib = c.after_committed_kib.saturating_sub(c.delta_committed_kib);
        d.categories.push(c);
    }
    sort_category_deltas(&mut d.categories);
    Ok(d)
}

/// Go's `NativeMemory`: `jcmd <pid> VM.native_memory <mode>` (summary, detail, baseline or
/// summary.diff), with Go's error text.
pub fn native_memory(pid: i64, mode: &str, runner: &dyn Runner) -> Result<Vec<u8>, String> {
    output(runner, "jcmd", &[&pid_arg(pid), "VM.native_memory", mode]).map_err(|e| format!("jcmd VM.native_memory {mode}: {e}"))
}

static CAPTURE_TOTAL: LazyLock<Regex> = LazyLock::new(|| re(r"Total: reserved=\d+KB, committed=\d+KB"));
static DELTA_SUFFIX: LazyLock<Regex> = LazyLock::new(|| re(r"=\d+KB [+-]\d+KB"));

/// Go's `checkNMTCaptureTotals`: rejects `summary.diff` output and captures without a Total
/// line; text that is not NMT output at all falls through to the generic error.
pub fn check_capture_totals(text: &str) -> Result<(), &'static str> {
    if CAPTURE_TOTAL.is_match(text) {
        return Ok(());
    }
    if DELTA_SUFFIX.is_match(text) {
        return Err(
            "looks like `summary.diff` output; save a plain `VM.native_memory summary` or `detail` capture instead (compare computes the diff itself)",
        );
    }
    if text.contains("Native Memory Tracking") {
        return Err("no `Total: reserved=..., committed=...` line found; save a complete `VM.native_memory summary` or `detail` capture");
    }
    Ok(())
}

/// Go's `DefaultNMTSampleTimeout`: a hung attach must not stall the whole collection.
pub const DEFAULT_SAMPLE_TIMEOUT: Duration = Duration::from_secs(5);

/// Go's `NMTEnabledInArgs`: whether the JVM was started with
/// `-XX:NativeMemoryTracking=summary|detail`. The last occurrence wins, as HotSpot reads its
/// flags, so sampling never probes (or enables) NMT on a JVM that did not opt in.
pub fn enabled_in_args(vm_args: &str) -> bool {
    const PREFIX: &str = "-XX:NativeMemoryTracking=";
    let mut enabled = false;
    for tok in vm_args.split_whitespace() {
        if let Some(v) = tok.strip_prefix(PREFIX) {
            enabled = v == "summary" || v == "detail";
        }
    }
    enabled
}

/// Go's `CollectNMTCommitted`: one bounded `jcmd <pid> VM.native_memory summary`, as committed KiB
/// per category. `Ok(None)` is NMT answering with no categories; an error is a failed or timed out
/// call, or NMT reported off.
pub fn collect_committed(pid: i64, runner: &dyn Runner, timeout: Option<Duration>) -> Result<Option<BTreeMap<String, i64>>, String> {
    let timeout = timeout.filter(|d| !d.is_zero()).unwrap_or(DEFAULT_SAMPLE_TIMEOUT);
    let cmd = Cmd::new("jcmd", [pid_arg(pid), "VM.native_memory".to_string(), "summary".to_string()]).timeout(timeout);
    let out = match runner.run(&cmd) {
        Ok(out) if out.exit_code == 0 => out.stdout,
        Ok(out) => return Err(format!("jcmd VM.native_memory summary: exit status {}", out.exit_code)),
        Err(e) => return Err(format!("jcmd VM.native_memory summary: {e}")),
    };
    let b = parse_summary(&String::from_utf8_lossy(&out));
    if !b.enabled {
        return Err(ERR_DISABLED.to_string());
    }
    if b.categories.is_empty() {
        return Ok(None);
    }
    Ok(Some(b.categories.into_iter().map(|c| (c.name, c.committed_kib)).collect()))
}

/// Whether `VM.native_memory` output says NMT is off (the baseline check `nmt baseline` makes).
pub fn says_disabled(out: &[u8]) -> bool {
    String::from_utf8_lossy(out).to_lowercase().contains("not enabled")
}

#[cfg(test)]
mod tests;
