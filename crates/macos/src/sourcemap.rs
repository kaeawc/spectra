//! Source Map v3 decoding and lookup (Go's `internal/sourcemap`): a generated (minified)
//! position resolved back to its original source location, so minified JS stack frames can be
//! symbolicated. The base64-VLQ `mappings` decoder is hand-written, as in Go, with Go's 64-bit
//! wrapping arithmetic.

use crate::gojsondecode::{self, Decoder, Field, Value, match_field};

const BASE64_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// A resolved original source location.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Position {
    pub source: String,
    /// 1-based original line.
    pub line: i64,
    /// 0-based original column.
    pub column: i64,
    pub name: String,
}

/// A parsed, queryable source map.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourceMap {
    sources: Vec<String>,
    names: Vec<String>,
    root: String,
    /// Per 0-based generated line, sorted by generated column.
    lines: Vec<Vec<Segment>>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Segment {
    gen_col: i64,
    source_idx: i64,
    src_line: i64,
    src_col: i64,
    name_idx: i64,
    has_source: bool,
    has_name: bool,
}

/// Go's `rawMap`.
#[derive(Default)]
struct RawMap {
    version: i64,
    sources: Option<Vec<String>>,
    names: Option<Vec<String>>,
    mappings: String,
    source_root: String,
}

const FIELDS: &[&str] = &["version", "sources", "names", "mappings", "sourceRoot"];

fn raw_map(v: Value<'_>) -> Result<RawMap, String> {
    let mut d = Decoder::default();
    let mut r = RawMap::default();
    match &v {
        Value::Object(kv) => {
            for (k, val) in kv {
                let Some(name) = match_field(k, FIELDS) else { continue };
                let f = Field { strukt: "rawMap", path: name };
                match name {
                    "version" => d.int(val, &f, "int", &mut r.version),
                    "sources" => d.strings(val, &f, &mut r.sources),
                    "names" => d.strings(val, &f, &mut r.names),
                    "mappings" => d.string(val, &f, &mut r.mappings),
                    _ => d.string(val, &f, &mut r.source_root),
                }
            }
        }
        Value::Null => {}
        other => d.type_error(other.kind(), &Field::default(), "sourcemap.rawMap"),
    }
    match d.first_error {
        Some(e) => Err(e),
        None => Ok(r),
    }
}

/// Go's `Parse`: decodes a Source Map v3 document. The error is Go's text.
pub fn parse(data: &[u8]) -> Result<SourceMap, String> {
    let r = gojsondecode::decode(data, raw_map).map_err(|e| format!("sourcemap: {e}"))?;
    if r.version != 0 && r.version != 3 {
        return Err(format!("sourcemap: unsupported version {}", r.version));
    }
    let mut sm =
        SourceMap { sources: r.sources.unwrap_or_default(), names: r.names.unwrap_or_default(), root: r.source_root, lines: Vec::new() };
    sm.decode_mappings(&r.mappings)?;
    Ok(sm)
}

/// The running values the VLQ deltas accumulate against, across lines.
#[derive(Default)]
struct Accum {
    source_idx: i64,
    src_line: i64,
    src_col: i64,
    name_idx: i64,
}

impl SourceMap {
    fn decode_mappings(&mut self, mappings: &str) -> Result<(), String> {
        let lines: Vec<&str> = mappings.split(';').collect();
        self.lines = vec![Vec::new(); lines.len()];
        let mut a = Accum::default();
        for (li, line) in lines.iter().enumerate() {
            if line.is_empty() {
                continue;
            }
            let mut gen_col = 0i64;
            for raw in line.split(',').filter(|r| !r.is_empty()) {
                let vals = decode_vlq(raw.as_bytes())?;
                let seg = build_segment(&vals, &mut gen_col, &mut a)?;
                self.lines[li].push(seg);
            }
            spectra_host::gosort::slice(&mut self.lines[li], |x, y| x.gen_col < y.gen_col);
        }
        Ok(())
    }

    /// Go's `Lookup`: the original location of a generated position (1-based line, 0-based
    /// column), or `None` when no mapping covers it.
    pub fn lookup(&self, gen_line: i64, gen_col: i64) -> Option<Position> {
        let li = usize::try_from(gen_line.wrapping_sub(1)).ok()?;
        let segs = self.lines.get(li)?;
        // The greatest segment whose generated column is <= gen_col.
        let idx = segs.partition_point(|s| s.gen_col <= gen_col).checked_sub(1)?;
        let s = segs[idx];
        if !s.has_source {
            return None;
        }
        let mut pos = Position { line: s.src_line.wrapping_add(1), column: s.src_col, ..Position::default() };
        if let Some(src) = usize::try_from(s.source_idx).ok().and_then(|i| self.sources.get(i)) {
            pos.source = format!("{}{src}", self.root);
        }
        if s.has_name
            && let Some(name) = usize::try_from(s.name_idx).ok().and_then(|i| self.names.get(i))
        {
            pos.name.clone_from(name);
        }
        Some(pos)
    }
}

fn build_segment(vals: &[i64], gen_col: &mut i64, a: &mut Accum) -> Result<Segment, String> {
    if !matches!(vals.len(), 1 | 4 | 5) {
        return Err(format!("sourcemap: segment has {} fields, want 1, 4, or 5", vals.len()));
    }
    *gen_col = gen_col.wrapping_add(vals[0]);
    let mut s = Segment { gen_col: *gen_col, name_idx: -1, ..Segment::default() };
    if vals.len() >= 4 {
        a.source_idx = a.source_idx.wrapping_add(vals[1]);
        a.src_line = a.src_line.wrapping_add(vals[2]);
        a.src_col = a.src_col.wrapping_add(vals[3]);
        (s.source_idx, s.src_line, s.src_col, s.has_source) = (a.source_idx, a.src_line, a.src_col, true);
    }
    if vals.len() == 5 {
        a.name_idx = a.name_idx.wrapping_add(vals[4]);
        (s.name_idx, s.has_name) = (a.name_idx, true);
    }
    Ok(s)
}

/// Go's `decodeVLQ`: one comma-free mapping segment as its integer fields.
fn decode_vlq(seg: &[u8]) -> Result<Vec<i64>, String> {
    let mut out = Vec::new();
    let mut shift: u32 = 0;
    let mut value: i64 = 0;
    for &c in seg {
        let d = BASE64_ALPHABET
            .iter()
            .position(|&b| b == c)
            .ok_or_else(|| format!("sourcemap: invalid base64 char {}", gojsondecode::quote_byte(c)))?;
        let digit = (d & 0x1f) as i64;
        // Go's int shift: a count of 64 or more gives 0, and bits shifted out are lost.
        value = value.wrapping_add(digit.checked_shl(shift).unwrap_or(0));
        if d & 0x20 != 0 {
            shift = shift.saturating_add(5);
            continue;
        }
        let v = value >> 1;
        out.push(if value & 1 != 0 { v.wrapping_neg() } else { v });
        value = 0;
        shift = 0;
    }
    if shift != 0 {
        return Err("sourcemap: truncated VLQ sequence".to_string());
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
