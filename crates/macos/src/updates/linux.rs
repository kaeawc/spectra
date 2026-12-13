//! Package installs and updates on Linux (#1028): the package manager's own log, read through
//! [`spectra_base::fs::Fs`], in the shape of the macOS install log's entries.
//!
//! - dpkg (Debian, Ubuntu): `/var/log/dpkg.log`, its rotated `dpkg.log.N` and `dpkg.log.N.gz`.
//!   Its times carry no offset, so they are read in the host's time zone. Only the
//!   `install`, `upgrade`, `remove` and `purge` actions are kept; the `status` and
//!   `configure` steps between them repeat the same package.
//! - dnf (Fedora, RHEL): `/var/log/dnf.rpm.log` and its rotated copies, the `SUBDEBUG`
//!   transaction lines (`Upgrade: ...`, `Installed: ...`, `Erase: ...`).
//! - pacman (Arch): `/var/log/pacman.log`, its `[ALPM]` `installed`, `upgraded`, `downgraded`,
//!   `reinstalled` and `removed` lines.
//!
//! An entry's `process` names the package manager (`dpkg`, `dnf`, `pacman`) and its `message` is
//! the rest of the line. Lines in any other shape are skipped.

use std::path::Path;
use std::sync::LazyLock;

use jiff::tz::{Offset, TimeZone};
use regex::Regex;
use spectra_base::fs::Fs;
use spectra_base::gojson::GoTime;
use spectra_base::goregexp;

use super::InstallLogEntry;

/// The log directory every package manager here writes to.
const LOG_DIR: &str = "/var/log";

/// Each package manager's current log file name; its rotated copies start with the same name
/// and a dot.
const LOGS: &[&str] = &["dpkg.log", "dnf.rpm.log", "pacman.log"];

/// The log files to read, each manager's current file first and then its rotated copies sorted
/// by name. A missing file is skipped by the reader, as on macOS.
pub(super) fn default_paths(fs: &dyn Fs) -> Vec<String> {
    let names: Vec<String> = fs.read_dir(Path::new(LOG_DIR)).map(|es| es.into_iter().map(|e| e.name).collect()).unwrap_or_default();
    let mut paths = Vec::new();
    for log in LOGS {
        paths.push(format!("{LOG_DIR}/{log}"));
        let prefix = format!("{log}.");
        let mut rotated: Vec<&String> = names.iter().filter(|n| n.len() > prefix.len() && n.starts_with(&prefix)).collect();
        rotated.sort();
        paths.extend(rotated.into_iter().map(|n| format!("{LOG_DIR}/{n}")));
    }
    paths
}

static DPKG: LazyLock<Option<Regex>> =
    LazyLock::new(|| goregexp::compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) ((?:install|upgrade|remove|purge) .*)$").ok());
static DNF: LazyLock<Option<Regex>> =
    LazyLock::new(|| goregexp::compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(Z|[-+]\d{2}:?\d{2}) SUBDEBUG (.+)$").ok());
static PACMAN: LazyLock<Option<Regex>> = LazyLock::new(|| {
    goregexp::compile(
        r"^\[(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(Z|[-+]\d{2}:?\d{2})\] \[ALPM\] ((?:installed|upgraded|downgraded|reinstalled|removed) .*)$",
    )
    .ok()
});

/// One package-manager log line, or `None` for a line in no known shape. `tz` places dpkg's
/// offset-less times.
pub fn parse_line(line: &str, tz: &TimeZone) -> Option<InstallLogEntry> {
    if let Some(m) = DPKG.as_ref()?.captures(line) {
        let civil = jiff::civil::DateTime::strptime("%Y-%m-%d %H:%M:%S", &m[1]).ok()?;
        let instant = tz.to_ambiguous_timestamp(civil).compatible().ok()?;
        let timestamp = GoTime { instant, offset: tz.to_offset(instant) };
        return Some(entry(timestamp, "dpkg", &m[2]));
    }
    if let Some(m) = DNF.as_ref()?.captures(line) {
        return Some(entry(offset_time(&m[1], &m[2])?, "dnf", &m[3]));
    }
    let m = PACMAN.as_ref()?.captures(line)?;
    Some(entry(offset_time(&m[1], &m[2])?, "pacman", &m[3]))
}

fn entry(timestamp: GoTime, process: &str, message: &str) -> InstallLogEntry {
    InstallLogEntry { timestamp, process: process.to_string(), message: message.to_string(), ..InstallLogEntry::default() }
}

/// A `YYYY-MM-DDTHH:MM:SS` time with its `Z`, `+hhmm` or `+hh:mm` offset, shown in that offset.
fn offset_time(civil: &str, offset: &str) -> Option<GoTime> {
    let civil = jiff::civil::DateTime::strptime("%Y-%m-%dT%H:%M:%S", civil).ok()?;
    let offset = parse_offset(offset)?;
    Some(GoTime { instant: offset.to_timestamp(civil).ok()?, offset })
}

fn parse_offset(s: &str) -> Option<Offset> {
    if s == "Z" {
        return Some(Offset::UTC);
    }
    let sign: i32 = if s.starts_with('-') { -1 } else { 1 };
    let digits: String = s[1..].chars().filter(|c| *c != ':').collect();
    let hours: i32 = digits.get(..2)?.parse().ok()?;
    let minutes: i32 = digits.get(2..)?.parse().ok()?;
    if hours > 23 || minutes > 59 {
        return None;
    }
    Offset::from_seconds(sign * (hours * 3600 + minutes * 60)).ok()
}

#[cfg(test)]
mod tests;
