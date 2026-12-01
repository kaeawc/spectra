//! A process's memory composition from `vmmap --summary` output (Go's `internal/vmmap`): the
//! REGION TYPE table parsed into per-region virtual, resident, dirty and swapped sizes, ranked
//! heaviest-by-dirty first. Parsing is pure; `spectra vmmap` runs the tool through the Runner.
//!
//! Go's `\s`, `\S` and `\d` are ASCII classes, so the patterns spell them out: Rust's are Unicode.

use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use spectra_base::gojson;

/// One row of the region-type summary (Go's `Region`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Region {
    #[serde(rename = "type")]
    pub kind: String,
    pub virtual_bytes: i64,
    pub resident_bytes: i64,
    pub dirty_bytes: i64,
    pub swapped_bytes: i64,
}

/// The parsed memory composition of a process (Go's `Summary`). No regions is Go's nil slice,
/// `null`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Summary {
    pub footprint_bytes: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub footprint_peak_bytes: i64,
    #[serde(serialize_with = "crate::crashreport::null_if_empty")]
    pub regions: Vec<Region>,
    pub total_virtual_bytes: i64,
    pub total_resident_bytes: i64,
    pub total_dirty_bytes: i64,
    pub total_swapped_bytes: i64,
}

static FOOTPRINT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^Physical footprint:[\t\n\f\r ]+([^\t\n\f\r ]+)").expect("footprint"));
static FOOTPRINT_PEAK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^Physical footprint \(peak\):[\t\n\f\r ]+([^\t\n\f\r ]+)").expect("peak"));
static SIZE_TOKEN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9]+(\.[0-9]+)?[KMGTB]?$").expect("size"));

/// Turns `vmmap --summary` output into a [`Summary`] (Go's `Parse`). `top_n` keeps only the
/// heaviest-by-dirty region rows (0 or less keeps all).
pub fn parse(out: &str, top_n: i64) -> Summary {
    let mut s = Summary::default();
    let mut in_table = false;
    let mut value_cols = 0usize;
    for line in out.split('\n') {
        if let Some(m) = FOOTPRINT_PEAK.captures(line) {
            s.footprint_peak_bytes = parse_size(&m[1]);
            continue;
        }
        if let Some(m) = FOOTPRINT.captures(line) {
            s.footprint_bytes = parse_size(&m[1]);
            continue;
        }
        if line.starts_with("REGION TYPE") {
            in_table = true;
            continue;
        }
        if !in_table {
            continue;
        }
        if line.starts_with("===") {
            // One run of '=' per column: the type name, then one per value column.
            value_cols = line.split_whitespace().count().saturating_sub(1);
            continue;
        }
        let Some((name, sizes)) = parse_region_row(line, value_cols) else { continue };
        if name == "TOTAL" {
            (s.total_virtual_bytes, s.total_resident_bytes) = (sizes[0], sizes[1]);
            (s.total_dirty_bytes, s.total_swapped_bytes) = (sizes[2], sizes[3]);
            break; // the region table ends at TOTAL; a second table follows
        }
        s.regions.push(Region {
            kind: name,
            virtual_bytes: sizes[0],
            resident_bytes: sizes[1],
            dirty_bytes: sizes[2],
            swapped_bytes: sizes[3],
        });
    }
    rank_regions(&mut s.regions, top_n);
    s
}

/// Go's `rankRegions`: heaviest-by-dirty first (ties by type), then the top `top_n`.
fn rank_regions(rs: &mut Vec<Region>, top_n: i64) {
    rs.sort_by(|a, b| b.dirty_bytes.cmp(&a.dirty_bytes).then_with(|| a.kind.cmp(&b.kind)));
    if let Ok(n) = usize::try_from(top_n)
        && n > 0
        && rs.len() > n
    {
        rs.truncate(n);
    }
}

/// Go's `parseRegionRow`: a row's type name and the first four of its `value_cols` size columns.
/// Values are anchored from the right because type names can end in a number ("Memory Tag 22");
/// trailing non-size text is an annotation and is dropped first.
fn parse_region_row(line: &str, value_cols: usize) -> Option<(String, [i64; 4])> {
    if value_cols < 4 {
        return None;
    }
    let fields: Vec<&str> = line.split_whitespace().collect();
    let mut end = fields.len();
    while end > 0 && !is_size(fields[end - 1]) {
        end -= 1;
    }
    let start = end.checked_sub(value_cols).filter(|&s| s >= 1)?;
    if !fields[start..end].iter().all(|f| is_size(f)) {
        return None;
    }
    let mut sizes = [0i64; 4];
    for (j, size) in sizes.iter_mut().enumerate() {
        *size = parse_size(fields[start + j]);
    }
    Some((fields[..start].join(" "), sizes))
}

fn is_size(s: &str) -> bool {
    SIZE_TOKEN.is_match(s)
}

/// Go's `parseSize`: a vmmap size token like `128.0M` or `16K` in bytes; 0 when unparseable.
/// Shared with [`crate::vmregions`], whose Go copy is identical.
pub fn parse_size(s: &str) -> i64 {
    let s = s.trim();
    let Some(&last) = s.as_bytes().last() else { return 0 };
    let mult: i64 = match last {
        b'K' => 1 << 10,
        b'M' => 1 << 20,
        b'G' => 1 << 30,
        b'T' => 1 << 40,
        _ => 1,
    };
    let num = if mult != 1 || last == b'B' { &s[..s.len() - 1] } else { s };
    match spectra_host::goerr::parse_float(num) {
        // Go's int64(float64) conversion; Rust's `as` saturates as arm64 does.
        #[allow(clippy::cast_possible_truncation)]
        Ok(v) => (v * mult as f64) as i64,
        Err(_) => 0,
    }
}

#[cfg(test)]
mod tests;
