//! A process's full `vmmap` region list aggregated by sharing, protection and backing (Go's
//! `internal/vmregions`): how much of the footprint is private dirty versus shared, file-backed
//! versus anonymous, and whether any region is RWX (writable and executable at once). Parsing
//! is pure; `spectra vmregions` runs vmmap through the Runner.

use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use spectra_base::gojson;

pub use crate::vmmap::parse_size;

/// One parsed vmmap region (Go's `Region`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Region {
    #[serde(rename = "type")]
    pub kind: String,
    pub addr_start: String,
    pub addr_end: String,
    pub prot: String,
    pub max_prot: String,
    pub share: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub detail: String,
    pub resident_bytes: i64,
    pub dirty_bytes: i64,
}

/// The aggregated memory picture of a process (Go's `Composition`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Composition {
    pub total_resident_bytes: i64,
    pub total_dirty_bytes: i64,
    pub shared_resident_bytes: i64,
    pub file_backed_dirty_bytes: i64,
    pub anonymous_dirty_bytes: i64,
    pub writable_resident_bytes: i64,
    pub executable_resident_bytes: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub rwx_regions: Vec<Region>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub top_dirty: Vec<Region>,
}

/// Go's `regionLine`, "TYPE start-end [ VSIZE RSDNT DIRTY SWAP] PRT/MAX SM=xx DETAIL", with Go's
/// ASCII `\s`/`\S` spelled out.
static REGION_LINE: LazyLock<Regex> = LazyLock::new(|| {
    let pattern = r"^(.*?\S)\s+([0-9a-f]+)-([0-9a-f]+)\s+\[\s*(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s*\]\s+(\S+)/(\S+)\s+SM=(\S+)\s*(.*)$"
        .replace(r"\s", r"[\t\n\f\r ]")
        .replace(r"\S", r"[^\t\n\f\r ]");
    Regex::new(&pattern).expect("region line")
});

/// Aggregates full `vmmap` output (Go's `Parse`). `top_n` keeps that many top-dirty regions (0
/// or less keeps all).
pub fn parse(out: &str, top_n: i64) -> Composition {
    let mut c = Composition::default();
    let mut all = Vec::new();
    for line in out.split('\n') {
        let Some(m) = REGION_LINE.captures(line) else { continue };
        let r = Region {
            kind: m[1].trim().to_string(),
            addr_start: m[2].to_string(),
            addr_end: m[3].to_string(),
            resident_bytes: parse_size(&m[5]),
            dirty_bytes: parse_size(&m[6]),
            prot: m[8].to_string(),
            max_prot: m[9].to_string(),
            share: m[10].to_string(),
            detail: sanitize(m[11].trim()),
        };
        accumulate(&mut c, &r);
        all.push(r);
    }
    c.rwx_regions = all.iter().filter(|r| is_rwx(&r.prot)).cloned().collect();
    all.sort_by(|a, b| b.dirty_bytes.cmp(&a.dirty_bytes).then_with(|| a.addr_start.cmp(&b.addr_start)));
    if let Ok(n) = usize::try_from(top_n)
        && n > 0
        && all.len() > n
    {
        all.truncate(n);
    }
    c.top_dirty = all;
    c
}

fn accumulate(c: &mut Composition, r: &Region) {
    c.total_resident_bytes = c.total_resident_bytes.wrapping_add(r.resident_bytes);
    c.total_dirty_bytes = c.total_dirty_bytes.wrapping_add(r.dirty_bytes);
    if r.share == "SHM" || r.share == "ALI" {
        c.shared_resident_bytes = c.shared_resident_bytes.wrapping_add(r.resident_bytes);
    }
    if r.detail.starts_with('/') {
        c.file_backed_dirty_bytes = c.file_backed_dirty_bytes.wrapping_add(r.dirty_bytes);
    } else {
        c.anonymous_dirty_bytes = c.anonymous_dirty_bytes.wrapping_add(r.dirty_bytes);
    }
    if r.prot.contains('w') {
        c.writable_resident_bytes = c.writable_resident_bytes.wrapping_add(r.resident_bytes);
    }
    if r.prot.contains('x') {
        c.executable_resident_bytes = c.executable_resident_bytes.wrapping_add(r.resident_bytes);
    }
}

/// Go's `isRWX`: a current protection that is writable and executable at once (W^X).
pub fn is_rwx(prot: &str) -> bool {
    prot.contains('w') && prot.contains('x')
}

/// Go's `sanitize`: tabs become spaces, other control characters are dropped.
pub fn sanitize(s: &str) -> String {
    s.chars()
        .filter_map(|r| match r {
            '\t' => Some(' '),
            r if r < '\u{20}' || r == '\u{7f}' => None,
            r => Some(r),
        })
        .collect()
}

#[cfg(test)]
mod tests;
