//! `malloc_history` output summarized (Go's `internal/mallochistory`): the allocation backtraces
//! a process records under MallocStackLogging, grouped into the heaviest allocation sites, and
//! the ALLOC/FREE backtraces of one address. Parsing is pure; `spectra malloc-history` runs the
//! tool through the Runner.

use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;

/// One unique allocation stack and its total footprint, from `malloc_history -allBySize` (Go's
/// `AllocSite`). No frames is Go's nil slice, `null`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct AllocSite {
    pub bytes: i64,
    pub calls: i64,
    #[serde(serialize_with = "crate::crashreport::null_if_empty")]
    pub stack: Vec<String>,
}

/// One recorded ALLOC or FREE event for an address, from `malloc_history <pid> <address>` (Go's
/// `Backtrace`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Backtrace {
    pub kind: String,
    #[serde(serialize_with = "crate::crashreport::null_if_empty")]
    pub frames: Vec<String>,
}

/// Go's `\s`, `\S`, `\d` and `\b` are ASCII; Rust's are Unicode.
fn go_ascii(pattern: &str) -> String {
    pattern.replace(r"\s", r"[\t\n\f\r ]").replace(r"\S", r"[^\t\n\f\r ]").replace(r"\d", "[0-9]").replace(r"\b", r"(?-u:\b)")
}

/// Go's `allBySizeLine`: "16 calls for 262144 bytes: <stack>".
static ALL_BY_SIZE_LINE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&go_ascii(r"^\s*(\d+)\s+calls?\s+for\s+(\d+)\s+bytes:\s*(.*\S)\s*$")).expect("allBySize"));
/// Go's `eventLine`: a per-address backtrace line beginning ALLOC or FREE.
static EVENT_LINE: LazyLock<Regex> = LazyLock::new(|| Regex::new(&go_ascii(r"^\s*(ALLOC|FREE)\b.*?:\s*(.*\S)\s*$")).expect("event"));

/// Whether the output says MallocStackLogging was not enabled in the target (Go's
/// `StackLoggingDisabled`).
pub fn stack_logging_disabled(out: &str) -> bool {
    let l = crate::gostrings::go_to_lower(out);
    // macOS 26 words it differently and never says "stack logging".
    if l.contains("no stack logs") {
        return true;
    }
    if !l.contains("stack logging") {
        return false;
    }
    ["not enabled", "was not enabled", "not being recorded", "no malloc", "not recording"].iter().any(|p| l.contains(p))
}

/// `strconv.ParseInt(s, 10, 64)` on ASCII digits, keeping Go's clamped value on overflow (the
/// callers ignore the error).
fn parse_digits(s: &str) -> i64 {
    spectra_host::goerr::parse_int(s).unwrap_or_else(|e| e.value)
}

/// Parses `malloc_history -allBySize` into allocation sites ranked by total bytes (ties by
/// calls), keeping the top `n` (0 or less keeps all) (Go's `ParseAllBySize`).
pub fn parse_all_by_size(out: &str, n: i64) -> Vec<AllocSite> {
    let mut sites: Vec<AllocSite> = out
        .split('\n')
        .filter_map(|line| ALL_BY_SIZE_LINE.captures(line))
        .map(|m| AllocSite { bytes: parse_digits(&m[2]), calls: parse_digits(&m[1]), stack: split_stack(&m[3]) })
        .collect();
    sites.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| b.calls.cmp(&a.calls)));
    if let Ok(n) = usize::try_from(n)
        && n > 0
        && sites.len() > n
    {
        sites.truncate(n);
    }
    sites
}

/// Parses `malloc_history <pid> <address>` into its ALLOC/FREE backtraces (Go's
/// `ParseAddress`).
pub fn parse_address(out: &str) -> Vec<Backtrace> {
    out.split('\n')
        .filter_map(|line| EVENT_LINE.captures(line))
        .map(|m| Backtrace { kind: m[1].to_string(), frames: split_stack(&m[2]) })
        .collect()
}

/// Go's `splitStack`: "a | b | c" into frames, each sanitized, empties dropped.
pub fn split_stack(s: &str) -> Vec<String> {
    s.split('|').map(|f| crate::vmregions::sanitize(f.trim())).filter(|t| !t.is_empty()).collect()
}

#[cfg(test)]
mod tests;
