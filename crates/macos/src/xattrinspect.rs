//! The extended attributes that record a file's origin and security state (Go's
//! `internal/xattrinspect`): Gatekeeper quarantine, provenance, where-froms source URLs, plus
//! AppleDouble `._` sidecar files. It reads only; it never changes an attribute.
//!
//! The `xattr` tool, the expansion of directory arguments and the sidecar check come through
//! [`Deps`], so the parsing runs against recorded answers on any host.

use serde::Serialize;
use spectra_base::gojson;

use crate::detect::gopath;

pub const ATTR_QUARANTINE: &str = "com.apple.quarantine";
pub const ATTR_PROVENANCE: &str = "com.apple.provenance";
pub const ATTR_WHERE_FROMS: &str = "com.apple.metadata:kMDItemWhereFroms";

/// What inspection reaches outside itself (Go's `Deps`); errors are Go's text.
pub trait Deps {
    /// Runs `xattr <args>` and returns its stdout.
    fn run(&self, args: &[&str]) -> Result<Vec<u8>, String>;
    /// The regular files to inspect for a root argument: the root itself when it is a file, or
    /// its files (bounded) when it is a directory.
    fn files(&self, root: &str) -> Result<Vec<String>, String>;
    /// Whether a path exists (for AppleDouble sidecars).
    fn exists(&self, path: &str) -> bool;
}

/// One attribute present on a file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Attr {
    pub name: String,
    pub class: String,
}

/// The parsed `com.apple.quarantine` record.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Quarantine {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub agent: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub timestamp: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub flags: String,
}

/// The extended-attribute picture of one file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct FileReport {
    pub path: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub attrs: Vec<Attr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quarantine: Option<Quarantine>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub where_froms: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub apple_double: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub error: String,
}

/// The combined result with summary counts. No files is Go's nil slice, `null`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    pub files: Option<Vec<FileReport>>,
    pub scanned: i64,
    pub quarantined: i64,
    pub provenanced: i64,
    pub with_where_froms: i64,
    pub with_apple_double: i64,
}

impl Report {
    /// The file reports, in order.
    pub fn files(&self) -> &[FileReport] {
        self.files.as_deref().unwrap_or_default()
    }
}

/// Go's `Inspect`: each path expanded to its files, and their attributes.
pub fn inspect(paths: &[String], deps: &dyn Deps) -> Report {
    let mut rep = Report::default();
    for p in paths {
        match deps.files(p) {
            Err(e) => rep.files.get_or_insert_with(Vec::new).push(FileReport {
                path: p.clone(),
                error: format!("scan {p}: {e}"),
                ..FileReport::default()
            }),
            Ok(files) => {
                for f in files {
                    let fr = inspect_file(&f, deps);
                    tally(&mut rep, &fr);
                    rep.files.get_or_insert_with(Vec::new).push(fr);
                }
            }
        }
    }
    rep.scanned = rep.files().len() as i64;
    rep
}

/// Counts a file by the attributes it carries, whether or not their values parsed.
fn tally(rep: &mut Report, fr: &FileReport) {
    for a in &fr.attrs {
        match a.class.as_str() {
            "quarantine" => rep.quarantined += 1,
            "provenance" => rep.provenanced += 1,
            "where-froms" => rep.with_where_froms += 1,
            _ => {}
        }
    }
    if fr.apple_double {
        rep.with_apple_double += 1;
    }
}

fn inspect_file(path: &str, deps: &dyn Deps) -> FileReport {
    let mut fr = FileReport { path: path.to_string(), ..FileReport::default() };
    let out = match deps.run(&[path]) {
        Ok(out) => out,
        Err(e) => {
            fr.error = format!("xattr {path}: {e}");
            return fr;
        }
    };
    let names = split_names(&out);
    fr.attrs = names.iter().map(|n| Attr { name: n.clone(), class: classify_attr(n).to_string() }).collect();
    if names.iter().any(|n| n == ATTR_QUARANTINE)
        && let Ok(raw) = deps.run(&["-p", ATTR_QUARANTINE, path])
    {
        fr.quarantine = parse_quarantine(&go_string(&raw));
    }
    if names.iter().any(|n| n == ATTR_WHERE_FROMS)
        && let Ok(raw) = deps.run(&["-p", ATTR_WHERE_FROMS, path])
    {
        fr.where_froms = extract_urls(&raw);
    }
    fr.apple_double = deps.exists(&apple_double_sibling(path));
    fr
}

fn split_names(out: &[u8]) -> Vec<String> {
    go_string(out).split('\n').map(crate::leveldbcheck::go_trim_space).filter(|n| !n.is_empty()).map(str::to_string).collect()
}

/// Go's `classifyAttr`: the concern an attribute name reveals.
pub fn classify_attr(name: &str) -> &'static str {
    match name {
        ATTR_QUARANTINE => "quarantine",
        ATTR_PROVENANCE => "provenance",
        ATTR_WHERE_FROMS => "where-froms",
        "com.apple.macl" | "com.apple.rootless" => "security",
        n if n.starts_with("com.apple.cs.") || n.starts_with("com.apple.security") => "security",
        _ => "other",
    }
}

/// Go's `parseQuarantine`: `flags;hex-timestamp;agent;uuid`.
pub fn parse_quarantine(raw: &str) -> Option<Quarantine> {
    let fields: Vec<&str> = crate::leveldbcheck::go_trim_space(raw).split(';').collect();
    if fields.len() < 3 {
        return None;
    }
    let mut q = Quarantine { flags: fields[0].to_string(), agent: fields[2].to_string(), ..Quarantine::default() };
    if let Some(ts) = parse_hex_i64(fields[1])
        && ts > 0
    {
        q.timestamp = rfc3339_utc(ts);
    }
    Some(q)
}

/// `strconv.ParseInt(s, 16, 64)`: an optional sign, then hex digits, within `i64`.
fn parse_hex_i64(s: &str) -> Option<i64> {
    let (neg, digits) = match s.as_bytes().first() {
        Some(b'+') => (false, &s[1..]),
        Some(b'-') => (true, &s[1..]),
        _ => (false, s),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut n: i128 = 0;
    for b in digits.bytes() {
        n = n * 16 + i128::from(char::from(b).to_digit(16)?);
        if n > i128::from(i64::MAX) + 1 {
            return None;
        }
    }
    let n = if neg { -n } else { n };
    i64::try_from(n).ok()
}

/// `time.Unix(ts, 0).UTC().Format(time.RFC3339)` for a positive `ts`.
pub fn rfc3339_utc(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = i128::from(days) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i128::from(m <= 2);
    let year = if y <= 9999 { format!("{y:04}") } else { y.to_string() };
    format!("{year}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", secs / 3600, secs / 60 % 60, secs % 60)
}

/// Go's `extractURLs`: the distinct `https?://` runs up to the first control byte, trailing
/// spaces dropped, in order.
pub fn extract_urls(raw: &[u8]) -> Vec<String> {
    let mut urls: Vec<String> = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        let rest = &raw[i..];
        let scheme = if rest.starts_with(b"https://") {
            8
        } else if rest.starts_with(b"http://") {
            7
        } else {
            i += 1;
            continue;
        };
        let body = rest[scheme..].iter().take_while(|&&b| b >= 0x20 && b != 0x7f).count();
        if body == 0 {
            i += 1;
            continue;
        }
        let m = &rest[..scheme + body];
        i += m.len();
        let u = go_string(m).trim_end_matches(' ').to_string();
        if !urls.contains(&u) {
            urls.push(u);
        }
    }
    urls
}

/// Go's `appleDoubleSibling`: the `._` sidecar path for a file.
pub fn apple_double_sibling(path: &str) -> String {
    gopath::join(&[&gopath::dir(path), &format!("._{}", gopath::base(path))])
}

/// Go's `SortedAttrs`: a file's attributes by name (stable).
pub fn sorted_attrs(fr: &FileReport) -> Vec<Attr> {
    let mut out = fr.attrs.clone();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Bytes as Go's `string(b)` reads once it reaches JSON: each byte of invalid UTF-8 becomes
/// U+FFFD.
pub fn go_string(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len());
    for chunk in b.utf8_chunks() {
        out.push_str(chunk.valid());
        for _ in chunk.invalid() {
            out.push('\u{fffd}');
        }
    }
    out
}

#[cfg(test)]
mod tests;
