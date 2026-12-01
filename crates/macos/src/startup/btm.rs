//! Background Task Management items (Go's `startup/btm.go`): `sfltool dumpbtm` parsing and the
//! rules for what an item is, where it lives and whether it launches.

use std::collections::HashMap;

use super::{Btm, Scope, gourl};
use crate::detect::gopath;

/// One BTM item before merging (Go's `btmItem`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BtmItem {
    pub btm: Btm,
    pub name: String,
    /// The words of dumpbtm's Flags line; `None` when the record had none (the store file does
    /// not record them), so they stay out of the reported BTM.
    pub flags: Option<Vec<String>>,
}

/// Go's `btmRecordsRE` (`Records for UID (-?\d+)`): the uid of a record header line.
fn records_uid(line: &str) -> Option<i64> {
    const HEAD: &str = "Records for UID ";
    let mut from = 0;
    while let Some(i) = line[from..].find(HEAD) {
        let rest = &line[from + i + HEAD.len()..];
        let (neg, digits) = match rest.strip_prefix('-') {
            Some(r) => (true, r),
            None => (false, rest),
        };
        let n = digits.bytes().take_while(u8::is_ascii_digit).count();
        if n > 0 {
            let text = &digits[..n];
            // Go: `uid, _ = strconv.Atoi(m[1])`, so an out-of-range uid is clamped.
            let v = text.parse::<i64>().unwrap_or(i64::MAX);
            return Some(if neg { v.checked_neg().unwrap_or(i64::MIN) } else { v });
        }
        from += i + HEAD.len();
    }
    None
}

/// Go's `btmItemRE` (`^#\d+:$`).
fn is_item_marker(line: &str) -> bool {
    line.strip_prefix('#').and_then(|r| r.strip_suffix(':')).is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
}

/// Go's `btmHexRE.ReplaceAllString(v, "")` (`\s*\(0x[0-9a-fA-F]+\)$`): the trailing bitmask and
/// the space before it removed.
pub(super) fn strip_hex(v: &str) -> String {
    if let Some(body) = v.strip_suffix(')')
        && let Some(i) = body.rfind("(0x")
        && body.len() > i + 3
        && body[i + 3..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        return body[..i].trim_end_matches([' ', '\t', '\n', '\r', '\x0c']).to_string();
    }
    v.to_string()
}

/// Reads `sfltool dumpbtm` (Go's `parseDumpBTM`). The format is undocumented, so the parser
/// keys only on the record header, `#N:` item markers and `Key: value` lines, ignores everything
/// it does not recognise, and drops "developer" items, which are only group headers.
pub fn parse_dump_btm(out: &[u8]) -> Vec<BtmItem> {
    let mut items = Vec::new();
    let mut uid = 0;
    let mut cur: Option<BtmItem> = None;
    let flush = |cur: &mut Option<BtmItem>, items: &mut Vec<BtmItem>| {
        if let Some(it) = cur.take()
            && !it.btm.identifier.is_empty()
            && it.btm.kind != "developer"
        {
            items.push(it);
        }
    };
    for line in String::from_utf8_lossy(out).split('\n') {
        let trimmed = line.trim();
        if let Some(n) = records_uid(trimmed) {
            flush(&mut cur, &mut items);
            uid = n;
            continue;
        }
        if is_item_marker(trimmed) {
            flush(&mut cur, &mut items);
            cur = Some(BtmItem { btm: Btm { uid, ..Btm::default() }, ..BtmItem::default() });
            continue;
        }
        let Some(it) = cur.as_mut() else { continue };
        let Some((key, value)) = trimmed.split_once(':') else { continue };
        apply_field(it, key, &btm_value(value));
    }
    flush(&mut cur, &mut items);
    items
}

fn btm_value(v: &str) -> String {
    let v = v.trim();
    if v == "(null)" { String::new() } else { v.to_string() }
}

fn apply_field(it: &mut BtmItem, key: &str, value: &str) {
    let b = &mut it.btm;
    match key {
        "Name" => it.name = value.to_string(),
        "Type" => b.kind = strip_hex(value),
        "Disposition" => b.disposition = btm_list(value),
        "Flags" => it.flags = Some(btm_flags(value)),
        "Identifier" => b.identifier = value.to_string(),
        "URL" => b.url = value.to_string(),
        "Executable Path" => b.executable_path = value.to_string(),
        "Bundle Identifier" => b.bundle_id = value.to_string(),
        "Team Identifier" => b.team_id = value.to_string(),
        "Developer Name" => b.developer_name = value.to_string(),
        "Parent Identifier" => b.parent_identifier = value.to_string(),
        "Assoc. Bundle IDs" => b.assoc_bundle_ids = btm_list(value),
        _ => {}
    }
}

/// `"[enabled, allowed, visible] (0xb)"` as its words (Go's `btmList`).
fn btm_list(v: &str) -> Vec<String> {
    let v = strip_hex(v);
    let v = v.trim_matches(['[', ']', ' ']);
    v.split(',').map(str::trim).filter(|p| !p.is_empty()).map(String::from).collect()
}

/// The words between the brackets of a Flags value, ignoring the trailing bitmask (Go's
/// `btmFlags`). A value without brackets yields one word per part.
fn btm_flags(v: &str) -> Vec<String> {
    let mut v = v;
    if let (Some(open), Some(close)) = (v.find('['), v.rfind(']'))
        && close > open
    {
        v = &v[open + 1..close];
    }
    v.split(',').map(str::trim).filter(|p| !p.is_empty()).map(String::from).collect()
}

/// `path` of a `file` URL ending in `suffix` (a trailing `/` ignored), or "" (Go's
/// `fileURLPath`).
pub fn file_url_path(raw: &str, suffix: &str) -> String {
    let Some(u) = gourl::parse(raw) else { return String::new() };
    let path = u.path.strip_suffix('/').unwrap_or(&u.path);
    if u.scheme != "file" || !path.ends_with(suffix) {
        return String::new();
    }
    path.to_string()
}

impl BtmItem {
    /// The launchd label or bundle id BTM tracks, without its numeric type prefix
    /// (`16.com.example.daemon` is `com.example.daemon`).
    pub fn label(&self) -> String {
        let id = &self.btm.identifier;
        let n = id.bytes().take_while(u8::is_ascii_digit).count();
        if n > 0 && id.as_bytes().get(n) == Some(&b'.') { id[n + 1..].to_string() } else { id.clone() }
    }

    /// The launchd plist BTM points at for legacy agents and daemons, or "".
    pub fn plist_path(&self) -> String {
        file_url_path(&self.btm.url, ".plist")
    }

    /// Whether the item launches: a launchd job, a login item, or an enabled app (open at
    /// login). Quick Look, Spotlight and dock tile plug-ins never launch.
    pub fn starts_at_login(&self) -> bool {
        let t = &self.btm.kind;
        if t.contains("agent") || t.contains("daemon") || t.contains("login item") {
            return true;
        }
        t == "app" && !self.disabled()
    }

    /// Makes the URL and executable path absolute against the parent bundle, as items embedded
    /// in an app record them relative to it.
    pub fn resolve(&mut self, by_id: &HashMap<String, BtmItem>) {
        let parent = by_id.get(&self.btm.parent_identifier).map(|p| file_url_path(&p.btm.url, ".app")).unwrap_or_default();
        if !self.btm.url.is_empty() && !self.btm.url.contains("://") {
            self.btm.url = join_bundle(&parent, &self.btm.url, true);
        }
        if !self.btm.executable_path.is_empty() && !self.btm.executable_path.starts_with('/') {
            self.btm.executable_path = join_bundle(&parent, &self.btm.executable_path, false);
        }
    }

    pub fn disabled(&self) -> bool {
        self.btm.disposition.iter().any(|d| d == "disabled")
    }

    /// System for daemons and machine-wide records; everything else runs in a user's session.
    pub fn scope(&self) -> Scope {
        if self.btm.kind.contains("daemon") || self.btm.uid <= 0 { Scope::System } else { Scope::User }
    }
}

/// `rel` against the parent bundle, as a file URL when `as_url`; "" without a parent.
fn join_bundle(parent: &str, rel: &str, as_url: bool) -> String {
    if parent.is_empty() {
        return String::new();
    }
    if !as_url {
        return gopath::join(&[parent, rel]);
    }
    match gourl::parse(rel) {
        Some(u) => gourl::file_url(&gopath::join(&[parent, &u.path])),
        None => String::new(),
    }
}
