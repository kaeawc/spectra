//! macOS installs and updates (Go's `internal/updates`): `/var/log/install.log` and its rotated
//! `install.log.N.gz` copies, read through [`spectra_base::fs::Fs`], and `system_profiler`'s
//! install history, run through [`spectra_base::proc::Runner`]. On Linux, the install log is
//! the package manager's log instead ([`linux`]); the install history stays macOS-only.

use crate::gostrings::go_to_lower;
use std::io::Read;
use std::path::Path;
use std::sync::LazyLock;

use jiff::Timestamp;
use regex::Regex;
use serde::{Deserialize, Serialize};
use spectra_base::fs::Fs;
use spectra_base::gojson::{self, GoTime};
use spectra_base::hostos::{Kind, Unsupported};
use spectra_base::plist::Value;
use spectra_base::proc::{Cmd, Runner};
use spectra_host::gosort;

use spectra_base::goregexp;

/// Go's `updates.FullDiskAccessRemediation`.
pub const FULL_DISK_ACCESS_REMEDIATION: &str = "Grant Full Disk Access to the terminal running Spectra, then retry.";
const DEFAULT_MAX_LINES: i64 = 5000;
const INSTALL_LOG: &str = "/var/log/install.log";
/// bufio.Scanner's largest line, as `parseInstallLog` sizes it.
const MAX_LINE: usize = 1024 * 1024;

/// One installed package (Go's `updates.InstallEntry`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InstallEntry {
    pub name: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub version: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub source: String,
    pub install_date: GoTime,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub package_ids: Vec<String>,
}

/// `system_profiler`'s install history (Go's `updates.InstallHistory`); `None` entries is Go's
/// nil slice, `null`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InstallHistory {
    pub entries: Option<Vec<InstallEntry>>,
    pub collected_at: GoTime,
}

/// Narrows the history (Go's `updates.HistoryQuery`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HistoryQuery {
    pub since: Option<Timestamp>,
    /// `apple` or `third-party`.
    pub source: String,
    /// A Go regexp over name, version, source and package ids.
    pub grep: String,
}

/// One `install.log` line (Go's `updates.InstallLogEntry`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InstallLogEntry {
    pub timestamp: GoTime,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub hostname: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub process: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub pid: i32,
    pub message: String,
}

/// What [`query_install_log`] reads (Go's `updates.Query`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Query {
    pub os: Kind,
    pub since: Option<Timestamp>,
    pub until: Option<Timestamp>,
    pub process: String,
    /// A substring of the message.
    pub grep: String,
    /// 0 or less is 5000.
    pub max_lines: i64,
    /// The files to read; empty is `/var/log/install.log` and `install.log.*.gz` on macOS, the
    /// package managers' logs on Linux.
    pub paths: Vec<String>,
    /// Places Linux log times that carry no offset (dpkg's); `None` is UTC.
    pub tz: Option<jiff::tz::TimeZone>,
}

/// The install-log entries (Go's `updates.Result`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LogResult {
    pub entries: Option<Vec<InstallLogEntry>>,
    /// Go's struct is never omitted: a zero history.
    pub history: InstallHistory,
    pub files_read: Option<Vec<String>>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub truncated: bool,
}

/// A prepared major macOS update in the install log (Go's `updates.MajorUpdatePrepared`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MajorUpdatePrepared {
    pub asset_id: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub title: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub version: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub size_bytes: u64,
    pub prepared_at: GoTime,
}

/// A macOS controller change in the install log (Go's `updates.OSControllerTransition`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OsControllerTransition {
    pub previous_label: String,
    pub current_label: String,
    pub at: GoTime,
}

/// Why the install log could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogError {
    Unsupported(Unsupported),
    /// A log file was denied (Go's `ErrNeedsFullDiskAccess`).
    NeedsFullDiskAccess,
    /// A Linux package-manager log was denied: the path.
    Denied(String),
}

/// What to tell someone whose Linux package log was denied.
pub const LINUX_DENIED_REMEDIATION: &str = "run as root, or as a member of the adm group";

/// Reads install history from `system_profiler -xml SPInstallHistoryDataType` (Go's
/// `updates.Collect`). `Err` is Go's error text; a non-zero exit is `exit status N`, as Go's
/// `exec.Cmd.Output` reports it.
pub fn collect(os: Kind, runner: &dyn Runner, collected_at: GoTime) -> Result<InstallHistory, String> {
    let os = os.resolve();
    if os != Kind::Darwin {
        return Err(Unsupported::new("macOS install history", os).to_string());
    }
    let out = runner.run(&Cmd::new("system_profiler", ["-xml", "SPInstallHistoryDataType"])).map_err(|e| e.to_string())?;
    if out.exit_code != 0 {
        return Err(format!("exit status {}", out.exit_code));
    }
    parse_install_history(&out.stdout, collected_at)
}

/// The history in a `system_profiler -xml` document, oldest first (Go's `ParseInstallHistory`).
pub fn parse_install_history(data: &[u8], collected_at: GoTime) -> Result<InstallHistory, String> {
    let items = install_history_items(data)?;
    let mut entries: Vec<InstallEntry> =
        items.iter().map(install_entry_from_item).filter(|e| !e.name.is_empty() && !e.install_date.is_zero()).collect();
    gosort::slice(&mut entries, |a, b| a.install_date.instant < b.install_date.instant);
    Ok(InstallHistory { entries: Some(entries), collected_at })
}

fn install_history_items(data: &[u8]) -> Result<Vec<std::collections::BTreeMap<String, Value>>, String> {
    // howett.net/plist reads blank input as an empty dictionary.
    let root = if data.iter().all(u8::is_ascii_whitespace) {
        Value::Dict(std::collections::BTreeMap::new())
    } else {
        spectra_base::plist::decode(data).map_err(|e| format!("decode install history plist: {e}"))?
    };
    let Value::Array(root) = root else {
        return Err(format!(
            "decode install history plist: plist: type mismatch: tried to decode plist type `{}' into value of type `[]map[string]interface {{}}'",
            crate::plistany::kind_name(&root)
        ));
    };
    let Some(Value::Dict(first)) = root.first() else { return Ok(Vec::new()) };
    let Some(Value::Array(raw)) = first.get("_items") else { return Ok(Vec::new()) };
    Ok(raw
        .iter()
        .filter_map(|v| match v {
            Value::Dict(d) => Some(d.clone()),
            _ => None,
        })
        .collect())
}

fn install_entry_from_item(item: &std::collections::BTreeMap<String, Value>) -> InstallEntry {
    let s = |k: &str| match item.get(k) {
        Some(Value::String(v)) => v.trim().to_string(),
        _ => String::new(),
    };
    let date = match item.get("install_date") {
        Some(Value::Date(t)) => GoTime::utc(*t),
        _ => GoTime::zero(),
    };
    let ids = ["package_ids", "packageIdentifiers", "package_identifiers", "_packageIdentifiers"].iter().find_map(|k| item.get(*k));
    InstallEntry {
        name: s("_name"),
        version: s("install_version"),
        source: normalize_history_source(&s("package_source")),
        install_date: date,
        package_ids: history_string_slice(ids),
    }
}

fn history_string_slice(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|v| match v {
                Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
                _ => None,
            })
            .collect(),
        Some(Value::String(s)) if !s.trim().is_empty() => vec![s.trim().to_string()],
        _ => Vec::new(),
    }
}

fn normalize_history_source(raw: &str) -> String {
    let lower = go_to_lower(raw.trim());
    if lower.is_empty() {
        String::new()
    } else if lower.contains("apple") {
        "Apple".into()
    } else if lower.contains("third") || lower.contains("3rd") || lower.contains("other") {
        "3rd Party".into()
    } else {
        raw.trim().to_string()
    }
}

fn normalize_source_filter(raw: &str) -> &'static str {
    match go_to_lower(raw.trim()).as_str() {
        "apple" => "Apple",
        "third-party" | "third party" | "3rd-party" | "3rd party" => "3rd Party",
        _ => "",
    }
}

/// The history entries `q` keeps (Go's `FilterHistory`); `Err` is Go's error text.
pub fn filter_history(history: &InstallHistory, q: &HistoryQuery) -> Result<InstallHistory, String> {
    let source = normalize_source_filter(&q.source);
    if !q.source.is_empty() && source.is_empty() {
        return Err("source must be apple or third-party".into());
    }
    let re = if q.grep.is_empty() { None } else { Some(goregexp::compile(&q.grep).map_err(|e| format!("grep: {e}"))?) };
    let mut out = InstallHistory { entries: None, collected_at: history.collected_at };
    for e in history.entries.iter().flatten() {
        if q.since.is_some_and(|s| e.install_date.instant < s) {
            continue;
        }
        if !source.is_empty() && e.source != source {
            continue;
        }
        if let Some(re) = &re {
            let text = [e.name.as_str(), e.version.as_str(), e.source.as_str(), &e.package_ids.join(" ")].join(" ");
            if !re.is_match(&text) {
                continue;
            }
        }
        out.entries.get_or_insert_with(Vec::new).push(e.clone());
    }
    Ok(out)
}

/// The install-log entries `q` matches, oldest first unless truncated (Go's
/// `QueryInstallLog`). Files that cannot be read are skipped; a denied one stops the read. On
/// Linux it reads the package managers' logs ([`linux`]).
pub fn query_install_log(fs: &dyn Fs, q: &Query) -> Result<LogResult, LogError> {
    let os = q.os.resolve();
    let utc = jiff::tz::TimeZone::UTC;
    let tz = q.tz.as_ref().unwrap_or(&utc);
    let format = match os {
        Kind::Darwin => LogFormat::Darwin,
        Kind::Linux => LogFormat::Linux(tz),
        Kind::Unknown => return Err(LogError::Unsupported(Unsupported::new("macOS install log", os))),
    };
    let max = if q.max_lines <= 0 { DEFAULT_MAX_LINES } else { q.max_lines };
    let max = usize::try_from(max).unwrap_or(usize::MAX);
    let paths = if q.paths.is_empty() { format.default_paths(fs) } else { q.paths.clone() };
    let mut result = LogResult::default();
    for path in &paths {
        let lines = match read_install_log_file(fs, path) {
            Ok(l) => l,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && os == Kind::Linux => return Err(LogError::Denied(path.clone())),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return Err(LogError::NeedsFullDiskAccess),
            Err(_) => continue,
        };
        result.files_read.get_or_insert_with(Vec::new).push(path.clone());
        for line in lines {
            let Some(entry) = format.parse(&line) else { continue };
            if !matches_query(&entry, q) {
                continue;
            }
            let entries = result.entries.get_or_insert_with(Vec::new);
            if entries.len() >= max {
                result.truncated = true;
                return Ok(result);
            }
            entries.push(entry);
        }
    }
    if let Some(entries) = result.entries.as_mut() {
        gosort::slice(entries, |a, b| a.timestamp.instant < b.timestamp.instant);
    }
    Ok(result)
}

/// Which install log an OS keeps.
enum LogFormat<'a> {
    Darwin,
    /// The package managers' logs; the zone places dpkg's offset-less times.
    Linux(&'a jiff::tz::TimeZone),
}

impl LogFormat<'_> {
    fn default_paths(&self, fs: &dyn Fs) -> Vec<String> {
        match self {
            LogFormat::Darwin => default_install_log_paths(fs),
            LogFormat::Linux(_) => linux::default_paths(fs),
        }
    }

    fn parse(&self, line: &str) -> Option<InstallLogEntry> {
        match self {
            LogFormat::Darwin => parse_install_log_line(line),
            LogFormat::Linux(tz) => linux::parse_line(line, tz),
        }
    }
}

/// `/var/log/install.log`, then `filepath.Glob("/var/log/install.log.*.gz")` sorted.
fn default_install_log_paths(fs: &dyn Fs) -> Vec<String> {
    let mut paths = vec![INSTALL_LOG.to_string()];
    let mut matches: Vec<String> = fs
        .read_dir(Path::new("/var/log"))
        .map(|entries| {
            entries
                .into_iter()
                .filter(|e| e.name.starts_with("install.log.") && e.name.ends_with(".gz") && e.name.len() >= "install.log..gz".len())
                .map(|e| format!("/var/log/{}", e.name))
                .collect()
        })
        .unwrap_or_default();
    matches.sort();
    paths.extend(matches);
    paths
}

/// The file's lines as `bufio.Scanner` splits them: `\r\n` trimmed, the text before a read
/// error kept (a truncated gzip yields what decoded), and nothing past a line over 1 MiB.
fn read_install_log_file(fs: &dyn Fs, path: &str) -> std::io::Result<Vec<String>> {
    let data = fs.read(Path::new(path))?;
    let text = if path.ends_with(".gz") {
        if data.len() < 10 || data[0] != 0x1f || data[1] != 0x8b || data[2] != 8 {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "gzip: invalid header"));
        }
        let mut out = Vec::new();
        let _ = flate2::read::MultiGzDecoder::new(data.as_slice()).read_to_end(&mut out);
        out
    } else {
        data
    };
    let mut lines = Vec::new();
    let mut rest: &[u8] = &text;
    while !rest.is_empty() {
        let (line, next) = match rest.iter().position(|&b| b == b'\n') {
            Some(i) => (&rest[..i], &rest[i + 1..]),
            None => (rest, &rest[rest.len()..]),
        };
        if line.len() >= MAX_LINE {
            break;
        }
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        lines.push(String::from_utf8_lossy(line).into_owned());
        rest = next;
    }
    Ok(lines)
}

// Go's regexps, so `\d` and `\s` are ASCII.
static INSTALL_LINE: LazyLock<Option<Regex>> =
    LazyLock::new(|| goregexp::compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})([-+]\d{2}) ([^ ]+) ([^\[]+)\[(\d+)\]: (.*)$").ok());

/// One `install.log` line (Go's `ParseInstallLogLine`), its time shown in its own offset.
pub fn parse_install_log_line(line: &str) -> Option<InstallLogEntry> {
    let m = INSTALL_LINE.as_ref()?.captures(line)?;
    let civil: jiff::civil::DateTime = jiff::civil::DateTime::strptime("%Y-%m-%d %H:%M:%S", &m[1]).ok()?;
    let hours: i8 = m[2][1..].parse().ok()?;
    if hours > 24 {
        return None;
    }
    let secs = i32::from(hours) * 3600 * if m[2].starts_with('-') { -1 } else { 1 };
    let offset = jiff::tz::Offset::from_seconds(secs).ok()?;
    let instant = offset.to_timestamp(civil).ok()?;
    let mut pid: i32 = 0;
    for c in m[5].bytes() {
        pid = pid.wrapping_mul(10).wrapping_add(i32::from(c - b'0'));
    }
    Some(InstallLogEntry {
        timestamp: GoTime { instant, offset },
        hostname: m[3].to_string(),
        process: m[4].to_string(),
        pid,
        message: m[6].to_string(),
    })
}

fn matches_query(e: &InstallLogEntry, q: &Query) -> bool {
    if q.since.is_some_and(|s| e.timestamp.instant < s) || q.until.is_some_and(|u| e.timestamp.instant > u) {
        return false;
    }
    if !q.process.is_empty() && e.process != q.process {
        return false;
    }
    q.grep.is_empty() || e.message.contains(&q.grep)
}

static MAJOR_PREPARED: LazyLock<Option<Regex>> = LazyLock::new(|| {
    goregexp::compile(r"<SUOSUMajorProduct:\s*([^>]+)>\(Title:([^ ]+(?: [^ ]+)*) Version:([^,\)]+).*?\)\s+is already prepared").ok()
});
static MAJOR_SIZE: LazyLock<Option<Regex>> = LazyLock::new(|| goregexp::compile(r"(?:^|[ ,])Size:(\d+)").ok());
static CONTROLLER_LABEL: LazyLock<Option<Regex>> = LazyLock::new(|| goregexp::compile(r"SFR:([^)]*) \((?:Customer|Development)\)").ok());

/// A `<SUOSUMajorProduct: ...> is already prepared` line (Go's `ParseMajorUpdatePrepared`).
pub fn parse_major_update_prepared(line: &str) -> Option<MajorUpdatePrepared> {
    let entry = parse_install_log_line(line);
    let text = entry.as_ref().filter(|e| !e.message.is_empty()).map_or(line, |e| e.message.as_str());
    let m = MAJOR_PREPARED.as_ref()?.captures(text)?;
    let mut out = MajorUpdatePrepared {
        asset_id: m[1].trim().to_string(),
        title: m[2].trim().to_string(),
        version: m[3].trim().to_string(),
        prepared_at: entry.as_ref().map(|e| e.timestamp).unwrap_or_default(),
        ..MajorUpdatePrepared::default()
    };
    if let Some(s) = MAJOR_SIZE.as_ref().and_then(|r| r.captures(text)) {
        out.size_bytes =
            s[1].bytes().take_while(u8::is_ascii_digit).fold(0u64, |n, c| n.wrapping_mul(10).wrapping_add(u64::from(c - b'0')));
    }
    Some(out)
}

/// A softwareupdated `Previous:` or `Current:` controller line (Go's
/// `ParseOSControllerTransition`).
pub fn parse_os_controller_transition(line: &str) -> Option<OsControllerTransition> {
    let (has_prev, has_cur) = (line.contains("Previous:"), line.contains("Current:"));
    if !has_prev && !has_cur {
        return None;
    }
    let label = || CONTROLLER_LABEL.as_ref().and_then(|r| r.captures(line)).map(|m| m[1].trim().to_string()).unwrap_or_default();
    let previous = if has_prev { label() } else { String::new() };
    let current = if has_cur { label() } else { String::new() };
    if previous.is_empty() && current.is_empty() {
        return None;
    }
    let at = parse_install_log_line(line).map(|e| e.timestamp).unwrap_or_default();
    Some(OsControllerTransition { previous_label: previous, current_label: current, at })
}

pub mod linux;

#[cfg(test)]
mod tests;
