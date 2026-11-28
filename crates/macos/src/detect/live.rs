//! The parts of a [`Result`] that follow the running system rather than the bundle (Go's
//! `liveState`): login items, running processes and uptime, and TCC grants.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use jiff::Timestamp;
use jiff::civil::Date;
use jiff::tz::TimeZone;
use spectra_base::env::stable_time_env;
use spectra_base::gojson::GoTime;
use spectra_base::proc::Cmd;

use super::{Detector, LoginItem, ProcessInfo, Result, bundle_id_prefix, gopath};
use crate::bundleid;
use crate::codesignout::go_space;

/// One TCC database read: every granted (client, service) pair, so one `sqlite3` run serves
/// every bundle. `hex()` keeps a client or service holding `|` or a newline from forging a row;
/// `typeof` keeps the per-bundle filter `client = '<id>'`, which never matches a BLOB.
pub const TCC_GRANTS_QUERY: &str = "SELECT hex(client), hex(service) FROM access WHERE auth_value >= 2 AND typeof(client) = 'text';";

/// The live fields, collected together.
#[derive(Clone, Debug, Default)]
pub(crate) struct LiveState {
    login_items: Vec<LoginItem>,
    running: Vec<ProcessInfo>,
    granted: Vec<String>,
}

impl LiveState {
    pub(crate) fn apply(self, r: &mut Result, now: Timestamp) {
        r.login_items = self.login_items;
        let (started, uptime) = app_uptime(&self.running, now);
        r.running_processes = self.running;
        r.app_started_at = started;
        r.app_uptime_seconds = uptime;
        r.granted_permissions = self.granted;
    }
}

impl Detector<'_> {
    pub(crate) fn collect_live(&self, app_path: &str, bundle_id: &str) -> LiveState {
        std::thread::scope(|s| {
            let login = s.spawn(|| self.scan_login_items(app_path, bundle_id));
            let running = s.spawn(|| self.scan_running_processes(app_path));
            let granted = s.spawn(|| self.scan_granted_permissions(bundle_id));
            LiveState {
                login_items: login.join().unwrap_or_default(),
                running: running.join().unwrap_or_default(),
                granted: granted.join().unwrap_or_default(),
            }
        })
    }

    /// The launchd plists of this bundle in the user's LaunchAgents and the system's
    /// LaunchAgents and LaunchDaemons: by file name sharing the bundle ID's first two segments,
    /// or by a converted plist that mentions the bundle path.
    pub(crate) fn scan_login_items(&self, app_path: &str, bundle_id: &str) -> Vec<LoginItem> {
        let prefix = bundle_id_prefix(bundle_id);
        let home = self.home();
        let dirs = [
            (gopath::join(&[&home, "Library", "LaunchAgents"]), "user", false),
            ("/Library/LaunchAgents".to_string(), "system", false),
            ("/Library/LaunchDaemons".to_string(), "system", true),
        ];
        let mut items = Vec::new();
        for (dir, scope, daemon) in dirs {
            let Ok(entries) = self.fs().read_dir(Path::new(&dir)) else { continue };
            for e in entries {
                let Some(label) = e.name.strip_suffix(".plist") else { continue };
                let full = gopath::join(&[&dir, &e.name]);
                let matched = (!prefix.is_empty() && label.starts_with(&prefix)) || self.plist_mentions(&full, app_path);
                if !matched {
                    continue;
                }
                let (run_at_load, keep_alive) = self.launch_flags(&full);
                items.push(LoginItem { path: full, label: label.to_string(), scope: scope.into(), daemon, run_at_load, keep_alive });
            }
        }
        items
    }

    fn plist_mentions(&self, plist: &str, app_path: &str) -> bool {
        self.launch_plist_xml(plist).is_some_and(|xml| super::markers::contains(&xml, app_path.as_bytes()))
    }

    fn launch_flags(&self, plist: &str) -> (bool, bool) {
        match self.launch_plist_xml(plist) {
            Some(xml) => (plist_xml_bool(&xml, "RunAtLoad"), plist_xml_bool(&xml, "KeepAlive")),
            None => (false, false),
        }
    }

    /// Processes whose executable lies inside this bundle, from `ps -axwwo
    /// pid=,rss=,lstart=,comm=` run with `TZ=UTC0 LC_ALL=C`, so `lstart` is English UTC.
    pub(crate) fn scan_running_processes(&self, app_path: &str) -> Vec<ProcessInfo> {
        let cmd = Cmd::new("ps", ["-axwwo", "pid=,rss=,lstart=,comm="]).bounded().env(stable_time_env(self.d.env));
        let Ok(out) = self.d.runner.run(&cmd) else { return Vec::new() };
        if out.exit_code != 0 {
            return Vec::new();
        }
        parse_ps(&String::from_utf8_lossy(&out.stdout), app_path, self.d.tz)
    }

    /// The privacy services the TCC databases grant this bundle, `kTCCService` stripped, sorted.
    /// The system database needs Full Disk Access; without it that read fails and is skipped.
    pub(crate) fn scan_granted_permissions(&self, bundle_id: &str) -> Vec<String> {
        let dbs = [
            gopath::join(&[&self.home(), "Library", "Application Support", "com.apple.TCC", "TCC.db"]),
            "/Library/Application Support/com.apple.TCC/TCC.db".to_string(),
        ];
        self.granted_permissions_in(&dbs, bundle_id)
    }

    pub(crate) fn granted_permissions_in(&self, dbs: &[String], bundle_id: &str) -> Vec<String> {
        // Only the reverse-DNS charset, as when the bundle ID was interpolated into SQL.
        if !bundleid::valid(bundle_id) {
            return Vec::new();
        }
        let mut seen = BTreeSet::new();
        for db in dbs {
            if !self.exists(db) {
                continue;
            }
            let Some(out) = self.output("sqlite3", &[db, TCC_GRANTS_QUERY]) else { continue };
            if let Some(services) = parse_tcc_grants(&out).remove(bundle_id) {
                seen.extend(services.into_iter().map(|s| s.strip_prefix("kTCCService").map(str::to_string).unwrap_or(s)));
            }
        }
        seen.into_iter().collect()
    }
}

/// Go's `plistXMLBool`: `<key>name</key>` followed (after whitespace) by `<true/>`.
pub fn plist_xml_bool(xml: &[u8], name: &str) -> bool {
    let key = format!("<key>{name}</key>");
    let Some(idx) = super::markers::find(xml, key.as_bytes()) else { return false };
    let rest = &xml[idx + key.len()..];
    let start = rest.iter().position(|c| !matches!(c, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r')).unwrap_or(rest.len());
    rest[start..].starts_with(b"<true/>")
}

/// Decodes the `HEX|HEX` rows: client to the service names granted to it, each service split
/// into trimmed non-empty lines as the per-bundle query printed them.
pub fn parse_tcc_grants(out: &[u8]) -> BTreeMap<String, Vec<String>> {
    let mut g: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for row in String::from_utf8_lossy(out).split('\n') {
        let Some((hc, hs)) = row.trim_matches(go_space).split_once('|') else { continue };
        let (Some(client), Some(service)) = (hex_decode(hc), hex_decode(hs)) else { continue };
        let client = String::from_utf8_lossy(&client).into_owned();
        for line in String::from_utf8_lossy(&service).split('\n') {
            let line = line.trim_matches(go_space);
            if !line.is_empty() {
                g.entry(client.clone()).or_default().push(line.to_string());
            }
        }
    }
    g
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

/// The `ps` rows inside the bundle: pid, rss, five `lstart` tokens and the command.
pub fn parse_ps(out: &str, app_path: &str, tz: &TimeZone) -> Vec<ProcessInfo> {
    let prefix = format!("{app_path}/");
    let mut procs = Vec::new();
    for line in out.split('\n') {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 {
            continue;
        }
        let cmd = fields[7..].join(" ");
        let Some(rel) = cmd.strip_prefix(&prefix) else { continue };
        let (Ok(pid), Ok(rss)) = (fields[0].parse::<i64>(), fields[1].parse::<i64>()) else { continue };
        let start_time = parse_lstart(&fields[2..7].join(" ")).map(|t| GoTime { instant: t, offset: tz.to_offset(t) }).unwrap_or_default();
        procs.push(ProcessInfo { pid, rss_kib: rss, command: rel.to_string(), start_time });
    }
    procs
}

const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// Go's `time.ParseInLocation("Mon Jan  2 15:04:05 2006", s, time.UTC)` for `ps` lstart text.
pub fn parse_lstart(s: &str) -> Option<Timestamp> {
    let f: Vec<&str> = s.split(' ').filter(|t| !t.is_empty()).collect();
    if f.len() != 5 || s.starts_with(' ') {
        return None;
    }
    WEEKDAYS.iter().find(|d| d.eq_ignore_ascii_case(f[0]))?;
    let month = MONTHS.iter().position(|m| m.eq_ignore_ascii_case(f[1]))? + 1;
    let day = digits(f[2], 1, 2)?;
    let mut hms = f[3].split(':');
    let (h, m, sec) = (digits(hms.next()?, 1, 2)?, digits(hms.next()?, 2, 2)?, digits(hms.next()?, 2, 2)?);
    if hms.next().is_some() || h > 23 || m > 59 || sec > 59 {
        return None;
    }
    let year = digits(f[4], 4, 4)?;
    let date = Date::new(i16::try_from(year).ok()?, i8::try_from(month).ok()?, i8::try_from(day).ok()?).ok()?;
    let dt = date.at(i8::try_from(h).ok()?, i8::try_from(m).ok()?, i8::try_from(sec).ok()?, 0);
    jiff::tz::Offset::UTC.to_timestamp(dt).ok()
}

fn digits(s: &str, min: usize, max: usize) -> Option<u32> {
    if s.len() < min || s.len() > max || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// The oldest process start and the whole seconds since it (never negative), or none.
pub fn app_uptime(procs: &[ProcessInfo], now: Timestamp) -> (Option<GoTime>, i64) {
    let Some(oldest) = procs.iter().filter(|p| !p.start_time.is_zero()).map(|p| p.start_time).min_by_key(|t| t.instant) else {
        return (None, 0);
    };
    let secs = (now.as_nanosecond() - oldest.instant.as_nanosecond()) / 1_000_000_000;
    let secs = i64::try_from(secs).unwrap_or(0).max(0);
    (Some(oldest), secs)
}
