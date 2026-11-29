//! The "Binary Images:" section `sample(1)` and `spindump` print after their call trees, and the
//! image a frame address falls in (Go's `internal/binaryimages`). Pure text parsing, so it runs on
//! any host.

use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use spectra_base::gojson;

use crate::detect::gopath;
use crate::gostrings::go_to_lower;

/// One loaded binary: its load address range, name, UUID and path. `end` is inclusive; zero means
/// the report gave no end address.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Image {
    pub name: String,
    pub path: String,
    pub uuid: String,
    pub start: u64,
    pub end: u64,
}

/// The code a frame address points at. Addresses and offsets are hex; the names match
/// `crash inspect`'s `frame_details`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Location {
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
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub image_offset: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub address: String,
}

impl Location {
    /// Go's `IsZero`: no information at all.
    pub fn is_zero(&self) -> bool {
        *self == Location::default()
    }
}

/// Resolves addresses against the images of one process (Go's `Table`).
#[derive(Clone, Debug, Default)]
pub struct Table {
    images: Vec<Image>,
    arch: String,
}

// Go's `\s` is ASCII `[\t\n\f\r ]`; the regex crate's is Unicode, so it is spelled out.
static IMAGE_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[\t\n\f\r ]*\*?(0x[0-9a-fA-F]+)[\t\n\f\r ]+-[\t\n\f\r ]+(0x[0-9a-fA-F]+|\?\?\?)[\t\n\f\r ]+(.*?)[\t\n\f\r ]*$")
        .expect("image line pattern")
});
static UUID_FIELD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})>").expect("uuid pattern"));
static FRAME_ADDR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[(0x[0-9a-fA-F]+)\]").expect("frame address pattern"));
static ARCH_HEADER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[\t\n\f\r ]*(?:Code Type|Architecture):[\t\n\f\r ]+([^\t\n\f\r ]+)").expect("arch header pattern"));

/// Go's `strconv.ParseUint(s, 16, 64)`: hex digits only, no sign.
pub fn parse_hex(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(s, 16).ok()
}

/// Whether `line` starts a Binary Images section.
pub fn is_section_header(line: &str) -> bool {
    line.trim() == "Binary Images:"
}

/// Parses one Binary Images entry (Go's `ParseLine`).
pub fn parse_line(line: &str) -> Option<Image> {
    let m = IMAGE_LINE.captures(line)?;
    let start = parse_hex(&m[1][2..])?;
    let mut end = 0;
    if &m[2] != "???" {
        end = parse_hex(&m[2][2..])?;
        if end < start {
            return None;
        }
    }
    let mut rest = m.get(3).map_or("", |g| g.as_str());
    let mut im = Image { start, end, ..Image::default() };
    if let Some(u) = UUID_FIELD.captures(rest) {
        let (whole, uuid) = (u.get(0).expect("match"), u.get(1).expect("group"));
        im.uuid = uuid.as_str().to_ascii_uppercase();
        im.path = sanitize(rest[whole.end()..].trim());
        rest = &rest[..whole.start()];
    }
    im.name = image_name(rest, &im.path);
    Some(im)
}

/// Go's `imageName`: the path's base name, which is what frames print; the listed name is often
/// a bundle id.
fn image_name(listed: &str, p: &str) -> String {
    if p.starts_with('/') {
        return gopath::base(p);
    }
    let listed = listed.trim();
    let listed = listed.strip_prefix('+').unwrap_or(listed);
    match listed.split_whitespace().next() {
        None | Some("???") => String::new(),
        Some(f) => sanitize(f),
    }
}

impl Table {
    /// Go's `NewTable`: the images by start address (stable), and the architecture as the
    /// report printed it, normalized.
    pub fn new(images: &[Image], arch: &str) -> Table {
        let mut sorted = images.to_vec();
        sorted.sort_by_key(|im| im.start);
        Table { images: sorted, arch: normalize_arch(arch) }
    }

    pub fn len(&self) -> usize {
        self.images.len()
    }

    pub fn is_empty(&self) -> bool {
        self.images.is_empty()
    }

    /// Go's `Lookup`: the location of `addr`, or `None` when no image holds it. An image without
    /// an end address extends to the next image's start.
    pub fn lookup(&self, addr: u64) -> Option<Location> {
        let i = self.images.partition_point(|im| im.start <= addr).checked_sub(1)?;
        let im = &self.images[i];
        if im.end != 0 && addr > im.end {
            return None;
        }
        if im.end == 0 && i + 1 < self.images.len() && addr >= self.images[i + 1].start {
            return None;
        }
        Some(Location {
            image: im.name.clone(),
            image_path: im.path.clone(),
            image_uuid: im.uuid.clone(),
            arch: self.arch.clone(),
            image_base: hex(im.start),
            image_offset: hex(addr - im.start),
            address: hex(addr),
        })
    }

    /// Go's `LookupFrame`: resolves the `[0x...]` address in a call-tree frame's text.
    pub fn lookup_frame(&self, text: &str) -> Option<Location> {
        self.lookup(frame_address(text)?)
    }
}

/// Go's `FrameAddress`: the last `[0x...]` address in a frame's text.
pub fn frame_address(text: &str) -> Option<u64> {
    let last = FRAME_ADDR.captures_iter(text).last()?;
    parse_hex(&last[1][2..])
}

/// Go's `FromReport`: every Binary Images entry of a single-process report (sample output) and
/// the `Code Type:` architecture from its header.
pub fn from_report(report: &str) -> Table {
    let mut images = Vec::new();
    let mut arch = String::new();
    let mut in_section = false;
    for line in report.split('\n') {
        if arch.is_empty()
            && let Some(v) = header_arch(line)
        {
            arch = v;
        }
        if is_section_header(line) {
            in_section = true;
            continue;
        }
        if !in_section {
            continue;
        }
        match parse_line(line) {
            Some(im) => images.push(im),
            None if !line.trim().is_empty() => in_section = false,
            None => {}
        }
    }
    Table::new(&images, &arch)
}

/// Go's `HeaderArch`: the architecture from a `Code Type:` (sample) or `Architecture:`
/// (spindump) header line.
pub fn header_arch(line: &str) -> Option<String> {
    ARCH_HEADER.captures(line).map(|m| m[1].to_string())
}

/// Go's `NormalizeArch`: `ARM64` -> `arm64`, `X86-64` -> `x86_64`.
pub fn normalize_arch(s: &str) -> String {
    let s = go_to_lower(s.trim());
    match s.as_str() {
        "x86-64" | "x86_64" => "x86_64".into(),
        "x86-64h" | "x86_64h" => "x86_64h".into(),
        "" | "???" => String::new(),
        _ => sanitize(&s),
    }
}

fn hex(v: u64) -> String {
    format!("{v:#x}")
}

/// Go's `sanitize`: tabs become spaces, other control characters are dropped.
fn sanitize(s: &str) -> String {
    s.chars()
        .filter_map(|r| match r {
            '\t' => Some(' '),
            r if (r as u32) < 0x20 || r == '\u{7f}' => None,
            r => Some(r),
        })
        .collect()
}

#[cfg(test)]
mod tests;
