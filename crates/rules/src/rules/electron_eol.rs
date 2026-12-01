//! `electron-chromium-eol` (Go's `electron_eol.go`): an Electron app whose bundled Chromium is
//! past Electron's three-major support window, judged against a compiled-in release table.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde::Deserialize;
use spectra_store::snapshot::Snapshot;

use super::catalog::app_display_name;
use super::jvm_facts::atoi;
use super::jvm_rules::finding;
use super::types::{Finding, Rule, Severity};

/// The release table, a copy of Go's `internal/rules/electron_releases.json` (a test keeps the
/// two identical).
pub(crate) const ELECTRON_RELEASES_JSON: &str = include_str!("electron_releases.json");

const ELECTRON_EOL_FIX: &str = "Update the app to a build on a currently-supported Electron (its latest three majors). If you don't ship this app, flag the outdated build to its vendor or limit its exposure to untrusted content.";

#[derive(Clone, Debug, Deserialize)]
struct Release {
    major: i64,
    chromium: i64,
    released: String,
}

#[derive(Deserialize)]
struct ReleaseFile {
    releases: Vec<Release>,
}

struct Table {
    by_major: BTreeMap<i64, Release>,
    /// Stable GA instants, by major.
    released: BTreeMap<i64, jiff::Timestamp>,
    floor: i64,
}

fn table() -> &'static Table {
    static TABLE: OnceLock<Table> = OnceLock::new();
    TABLE.get_or_init(|| load_table(ELECTRON_RELEASES_JSON))
}

/// Go's `loadElectronTable`. The table is compiled in, so a malformed one is a build defect; it
/// loads as empty rather than panicking.
fn load_table(raw: &str) -> Table {
    let file: ReleaseFile = serde_json::from_str(raw).unwrap_or(ReleaseFile { releases: Vec::new() });
    let mut t = Table { by_major: BTreeMap::new(), released: BTreeMap::new(), floor: 0 };
    for r in file.releases {
        let Ok(date) = r.released.parse::<jiff::civil::Date>() else { continue };
        let Ok(ts) = jiff::tz::Offset::UTC.to_timestamp(date.to_datetime(jiff::civil::Time::midnight())) else { continue };
        if t.floor == 0 || r.major < t.floor {
            t.floor = r.major;
        }
        t.released.insert(r.major, ts);
        t.by_major.insert(r.major, r);
    }
    t
}

impl Table {
    /// Tracked majors newer than `major` released on or before `as_of`.
    fn channels_behind(&self, major: i64, as_of: jiff::Timestamp) -> usize {
        self.released.iter().filter(|(m, ts)| **m > major && **ts <= as_of).count()
    }
}

/// Go's `electronMajor`: the leading integer, with no `1.` special case.
fn electron_major(v: &str) -> i64 {
    atoi(v.split('.').next().unwrap_or(""))
}

pub(crate) fn electron_chromium_eol() -> Rule {
    Rule::new("electron-chromium-eol", Severity::Medium, |s: &Snapshot| {
        let mut out = Vec::new();
        for app in s.apps.as_deref().unwrap_or(&[]) {
            if app.ui != "Electron" || app.electron_version.is_empty() {
                continue;
            }
            let major = electron_major(&app.electron_version);
            if major <= 0 {
                continue;
            }
            if let Some(f) = finding_for(&app.path, major, s.taken_at.instant) {
                out.push(f);
            }
        }
        out
    })
}

fn finding_for(app_path: &str, major: i64, as_of: jiff::Timestamp) -> Option<Finding> {
    let t = table();
    let name = app_display_name(app_path);
    let Some(rel) = t.by_major.get(&major) else {
        if major < t.floor {
            return Some(finding(
                "electron-chromium-eol",
                Severity::High,
                name.clone(),
                format!(
                    "{name} bundles Electron {major}, which predates tracked Electron releases and is long past end-of-life \u{2014} its Chromium receives no security patches."
                ),
                ELECTRON_EOL_FIX.into(),
            ));
        }
        return None;
    };
    let behind = t.channels_behind(major, as_of);
    if behind <= 2 {
        return None;
    }
    let severity = if behind >= 6 { Severity::High } else { Severity::Medium };
    Some(finding(
        "electron-chromium-eol",
        severity,
        name.clone(),
        format!(
            "{name} bundles Electron {major} (Chromium {}, released {}) \u{2014} {behind} stable channels behind. Electron patches only its latest three majors, so this Chromium is end-of-life and no longer receives security fixes.",
            rel.chromium, rel.released
        ),
        ELECTRON_EOL_FIX.into(),
    ))
}
