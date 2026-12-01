//! The text parsers behind the host collector (Go's `host.go` helpers). Go's regular expressions
//! are matched by hand: `\s` and `\d` are ASCII there.

use jiff::civil::DateTime;
use jiff::tz::TimeZone;
use spectra_base::gojson::GoTime;

use crate::snapshot::RebootEvent;

fn is_go_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\x0c' | b'\r')
}

/// Go's `strings.Cut`.
fn cut<'a>(s: &'a str, sep: &str) -> Option<(&'a str, &'a str)> {
    s.find(sep).map(|i| (&s[..i], &s[i + sep.len()..]))
}

/// Go's `parseOSRelease`: NAME (else PRETTY_NAME), VERSION_ID and BUILD_ID, unquoted.
pub fn parse_os_release(data: &[u8]) -> (String, String, String) {
    let text = String::from_utf8_lossy(data);
    let mut fields = std::collections::HashMap::new();
    for line in text.split('\n') {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = cut(line, "=") else { continue };
        fields.insert(k.trim().to_string(), unquote_os_release(v.trim()).to_string());
    }
    let get = |k: &str| fields.get(k).cloned().unwrap_or_default();
    let mut name = get("NAME");
    if name.is_empty() {
        name = get("PRETTY_NAME");
    }
    (name, get("VERSION_ID"), get("BUILD_ID"))
}

fn unquote_os_release(v: &str) -> &str {
    let b = v.as_bytes();
    if b.len() >= 2 && ((b[0] == b'"' && b[b.len() - 1] == b'"') || (b[0] == b'\'' && b[b.len() - 1] == b'\'')) {
        return &v[1..v.len() - 1];
    }
    v
}

/// Go's `parseProcCPUInfo`: the first model name and the number of `processor` entries.
pub fn parse_proc_cpu_info(data: &[u8]) -> (String, i64) {
    let text = String::from_utf8_lossy(data);
    let (mut brand, mut cores) = (String::new(), 0);
    for line in text.split('\n') {
        let Some((key, val)) = cut(line, ":") else { continue };
        match key.trim() {
            "processor" => cores += 1,
            "model name" | "Model" | "cpu model" if brand.is_empty() => brand = val.trim().to_string(),
            _ => {}
        }
    }
    (brand, cores)
}

/// Go's `parseProcMeminfo`: MemTotal in bytes.
pub fn parse_proc_meminfo(data: &[u8]) -> u64 {
    let text = String::from_utf8_lossy(data);
    for line in text.split('\n') {
        let Some((key, val)) = cut(line, ":") else { continue };
        if key.trim() != "MemTotal" {
            continue;
        }
        return val.split_ascii_whitespace().next().and_then(|f| f.parse::<u64>().ok()).map_or(0, |kb| kb.wrapping_mul(1024));
    }
    0
}

/// Go's `parseProcUptime`: whole seconds since boot.
pub fn parse_proc_uptime(data: &[u8]) -> i64 {
    let text = String::from_utf8_lossy(data);
    let Some(first) = text.split_ascii_whitespace().next() else { return 0 };
    match first.parse::<f64>() {
        // Go's int64(float64) truncates toward zero.
        #[allow(clippy::cast_possible_truncation)]
        Ok(secs) if secs >= 0.0 => secs as i64,
        _ => 0,
    }
}

/// Leading ASCII digits of `s` and the rest.
fn digits(s: &str) -> (&str, &str) {
    let end = s.bytes().position(|b| !b.is_ascii_digit()).unwrap_or(s.len());
    s.split_at(end)
}

/// Go's `parseProcessorCounts` (`proc\s+(\d+):(\d+):(\d+)`): total, performance and efficiency
/// cores.
pub fn parse_processor_counts(raw: &str) -> (i64, i64, i64) {
    for (i, _) in raw.match_indices("proc") {
        let rest = &raw[i + 4..];
        let trimmed = rest.trim_start_matches(|c: char| c.is_ascii() && is_go_space(c as u8));
        if trimmed.len() == rest.len() {
            continue;
        }
        let (a, r) = digits(trimmed);
        let Some(r) = r.strip_prefix(':').filter(|_| !a.is_empty()) else { continue };
        let (b, r) = digits(r);
        let Some(r) = r.strip_prefix(':').filter(|_| !b.is_empty()) else { continue };
        let (c, _) = digits(r);
        if c.is_empty() {
            continue;
        }
        let n = |s: &str| s.parse().unwrap_or(0);
        return (n(a), n(b), n(c));
    }
    (0, 0, 0)
}

/// Go's `parseMemoryBytes`: `64 GB` and the like.
pub fn parse_memory_bytes(raw: &str) -> u64 {
    let mut fields = raw.split_ascii_whitespace();
    let Some(Ok(value)) = fields.next().map(str::parse::<f64>) else { return 0 };
    let unit = fields.next().map_or_else(|| "B".to_string(), str::to_uppercase);
    let multiplier: f64 = match unit.as_str() {
        "KB" => 1024.0,
        "MB" => 1024.0 * 1024.0,
        "GB" => 1024.0 * 1024.0 * 1024.0,
        "TB" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => 1.0,
    };
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let bytes = (value * multiplier) as u64;
    bytes
}

/// `sec\s*=\s*(\d+)` out of `sysctl -n kern.boottime`.
pub(crate) fn sysctl_boot_seconds(out: &str) -> Option<i64> {
    for (i, _) in out.match_indices("sec") {
        let rest = out[i + 3..].trim_start_matches([' ', '\t', '\n', '\x0c', '\r']);
        let Some(rest) = rest.strip_prefix('=') else { continue };
        let (d, _) = digits(rest.trim_start_matches([' ', '\t', '\n', '\x0c', '\r']));
        if !d.is_empty() {
            return d.parse().ok();
        }
    }
    None
}

/// Go's `parseBootUUID` (`=== system boot:\s*([A-Fa-f0-9-]{36})`), upper-cased.
pub fn parse_boot_uuid(out: &str) -> String {
    for (i, m) in out.match_indices("=== system boot:") {
        let rest = out[i + m.len()..].trim_start_matches([' ', '\t', '\n', '\x0c', '\r']);
        let id: String = rest.chars().take_while(|c| c.is_ascii_hexdigit() || *c == '-').take(36).collect();
        if id.len() == 36 {
            return id.to_uppercase();
        }
    }
    String::new()
}

/// `"IOPlatformUUID"\s*=\s*"([A-F0-9-]+)"` out of `ioreg`.
pub(crate) fn ioreg_platform_uuid(out: &str) -> Option<String> {
    let ws = [' ', '\t', '\n', '\x0c', '\r'];
    for (i, m) in out.match_indices("\"IOPlatformUUID\"") {
        let rest = out[i + m.len()..].trim_start_matches(ws);
        let Some(rest) = rest.strip_prefix('=') else { continue };
        let Some(rest) = rest.trim_start_matches(ws).strip_prefix('"') else { continue };
        let id: String = rest.chars().take_while(|c| c.is_ascii_digit() || ('A'..='F').contains(c) || *c == '-').collect();
        if !id.is_empty() && rest[id.len()..].starts_with('"') {
            return Some(id);
        }
    }
    None
}

/// Go's `parseRecentReboots`: up to ten `reboot time ...` lines of `last reboot`, in `now`'s
/// zone.
pub fn parse_recent_reboots(out: &str, now: GoTime, tz: &TimeZone) -> Vec<RebootEvent> {
    let mut events = Vec::new();
    for line in out.split('\n') {
        if events.len() >= 10 {
            break;
        }
        if let Some(at) = parse_last_reboot_line(line, now, tz) {
            events.push(RebootEvent { at, previous_shutdown_cause: 0 });
        }
    }
    events
}

const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// Go's `parseLastRebootLine`: `time.ParseInLocation("Mon Jan _2 15:04 2006", ...)` on the
/// four date fields plus `now`'s year, a year back when that lands over a day ahead.
fn parse_last_reboot_line(line: &str, now: GoTime, tz: &TimeZone) -> Option<GoTime> {
    if !line.starts_with("reboot") {
        return None;
    }
    let parts: Vec<&str> = line.split_ascii_whitespace().collect();
    if parts.len() < 6 || parts[1] != "time" {
        return None;
    }
    if !WEEKDAYS.contains(&parts[2]) {
        return None;
    }
    let month = MONTHS.iter().position(|m| *m == parts[3])? + 1;
    let day: i8 = (parts[4].len() <= 2).then(|| parts[4].parse().ok()).flatten()?;
    let (hh, mm) = cut(parts[5], ":")?;
    if hh.is_empty() || hh.len() > 2 || mm.len() != 2 {
        return None;
    }
    let (hour, minute): (i8, i8) = (hh.parse().ok()?, mm.parse().ok()?);
    let year = now.offset.to_datetime(now.instant).year();
    let mut at = tz.to_timestamp(DateTime::new(year, i8::try_from(month).ok()?, day, hour, minute, 0, 0).ok()?).ok()?;
    let limit = now.instant.checked_add(jiff::SignedDuration::from_hours(24)).ok()?;
    if at > limit {
        // Go's AddDate(-1, 0, 0), which turns a February 29 into March 1.
        let month = i8::try_from(month).ok()?;
        let back =
            DateTime::new(year - 1, month, day, hour, minute, 0, 0).or_else(|_| DateTime::new(year - 1, 3, 1, hour, minute, 0, 0)).ok()?;
        at = tz.to_timestamp(back).ok()?;
    }
    Some(GoTime { instant: at, offset: tz.to_offset(at) })
}

/// Go's `humanBytes`.
pub fn human_bytes(n: u64) -> String {
    const K: u64 = 1024;
    #[allow(clippy::cast_precision_loss)]
    let f = |d: u64| n as f64 / d as f64;
    match n {
        _ if n >= K * K * K * K => format!("{:.1} TB", f(K * K * K * K)),
        _ if n >= K * K * K => format!("{:.1} GB", f(K * K * K)),
        _ if n >= K * K => format!("{:.0} MB", f(K * K)),
        _ if n >= K => format!("{:.0} KB", f(K)),
        _ => format!("{n} B"),
    }
}

/// Go's `humanDuration`: `1d 2h 3m`, `2h 3m` or `3m`.
pub fn human_duration(seconds: i64) -> String {
    let days = seconds / 86_400;
    let hours = (seconds % 86_400) / 3600;
    let mins = (seconds % 3600) / 60;
    if days > 0 {
        format!("{days}d {hours}h {mins}m")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else {
        format!("{mins}m")
    }
}
