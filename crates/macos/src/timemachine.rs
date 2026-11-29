//! Read-only Time Machine state (Go's `internal/timemachine`): `tmutil destinationinfo`,
//! `status` and `listlocalsnapshots` and `launchctl print` through
//! [`spectra_base::proc::Runner`], and the AutoBackup preference through
//! [`spectra_base::plist::prefs`]. Commands are read as Go's `CombinedOutput` reads them: stdout
//! then stderr, a non-zero exit an `exit status N` error.

use crate::gostrings::go_to_lower;
use std::collections::BTreeMap;

use jiff::Timestamp;
use jiff::tz::TimeZone;
use serde::{Deserialize, Serialize};
use spectra_base::fs::Fs;
use spectra_base::gojson::{self, GoTime};
use spectra_base::plist::{self, Value, prefs};
use spectra_base::proc::{Cmd, Runner};

use crate::detect::gopath;
use crate::plistany;

/// What the CLI prints when macOS privacy protections deny a read.
pub const FULL_DISK_ACCESS_REMEDIATION: &str = plist::FULL_DISK_ACCESS_REMEDIATION;
const TMUTIL: &str = "/usr/bin/tmutil";

/// The read-only Time Machine state (Go's `TimeMachineState`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TimeMachineState {
    pub status: TmStatus,
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub destinations: Vec<TmDestination>,
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub local_snapshots: Vec<TmLocalSnapshot>,
    pub auto_backup_enabled: bool,
    pub scheduler_loaded: bool,
    pub collected_at: GoTime,
}

/// `tmutil status -X` (Go's `TMStatus`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TmStatus {
    pub running: bool,
    pub percent: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub client_id: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub backup_phase: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub destination_id: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub destination_mount_point: String,
    pub first_backup: bool,
}

/// One configured backup destination (Go's `TMDestination`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TmDestination {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub id: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub name: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub kind: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub mount_point: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub url: String,
    pub bytes_available: u64,
    pub bytes_used: u64,
    /// Go's `time.Time` is a struct: `omitempty` keeps the zero time.
    pub last_backup: GoTime,
    pub next_backup: GoTime,
    pub quota_gb: u64,
    pub encrypted: bool,
}

/// One local APFS Time Machine snapshot (Go's `TMLocalSnapshot`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TmLocalSnapshot {
    pub name: String,
    pub date: GoTime,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub volume: String,
}

/// Why collection stopped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// macOS privacy protections denied a read (Go's `ErrNeedsFullDiskAccess`).
    NeedsFullDiskAccess,
    /// Anything else, as Go's error text.
    Other(String),
}

/// The seams [`collect`] reads through.
pub struct Deps<'a> {
    pub runner: &'a dyn Runner,
    pub fs: &'a dyn Fs,
    pub now: Timestamp,
    /// Go's `time.Local`, which snapshot names are dated in.
    pub tz: &'a TimeZone,
}

/// One command as Go's `CombinedOutput` returns it.
fn run(runner: &dyn Runner, name: &str, args: &[&str]) -> (Vec<u8>, Option<String>) {
    match runner.run(&Cmd::new(name, args.iter().copied())) {
        Ok(o) => {
            let mut out = o.stdout;
            out.extend_from_slice(&o.stderr);
            let err = (o.exit_code != 0).then(|| format!("exit status {}", o.exit_code));
            (out, err)
        }
        Err(e) => (Vec::new(), Some(e.to_string())),
    }
}

/// Gathers the read-only Time Machine state (Go's `CollectWithOptions`).
pub fn collect(deps: &Deps<'_>) -> Result<TimeMachineState, Error> {
    let mut state = TimeMachineState { collected_at: GoTime::utc(deps.now), ..TimeMachineState::default() };
    read_destinations(deps, &mut state)?;
    read_status(deps, &mut state)?;
    read_local_snapshots(deps, &mut state)?;
    state.scheduler_loaded = launchctl_loaded(deps.runner, "system/com.apple.backupd-auto")?;
    match prefs::read_time_machine_prefs(deps.fs) {
        Ok(p) => state.auto_backup_enabled = p.auto_backup,
        Err(plist::Error::NeedsFullDiskAccess { .. }) => return Err(Error::NeedsFullDiskAccess),
        Err(_) => {}
    }
    Ok(state)
}

fn read_destinations(deps: &Deps<'_>, state: &mut TimeMachineState) -> Result<(), Error> {
    let (out, err) = run(deps.runner, TMUTIL, &["destinationinfo", "-X"]);
    if let Some(e) = err {
        if is_empty_output(&out) {
            return Ok(());
        }
        if is_permission_output(&out) {
            return Err(Error::NeedsFullDiskAccess);
        }
        return Err(Error::Other(format!("tmutil destinationinfo: {e}")));
    }
    state.destinations = parse_destinations(&out).map_err(|e| Error::Other(format!("parse tmutil destinationinfo: {e}")))?;
    Ok(())
}

fn read_status(deps: &Deps<'_>, state: &mut TimeMachineState) -> Result<(), Error> {
    let (out, err) = run(deps.runner, TMUTIL, &["status", "-X"]);
    if err.is_some() {
        return if is_permission_output(&out) { Err(Error::NeedsFullDiskAccess) } else { Ok(()) };
    }
    state.status = parse_status(&out).map_err(|e| Error::Other(format!("parse tmutil status: {e}")))?;
    Ok(())
}

fn read_local_snapshots(deps: &Deps<'_>, state: &mut TimeMachineState) -> Result<(), Error> {
    let (out, err) = run(deps.runner, TMUTIL, &["listlocalsnapshots", "/", "-X"]);
    if err.is_some() {
        if is_empty_output(&out) {
            return Ok(());
        }
        return if is_permission_output(&out) { Err(Error::NeedsFullDiskAccess) } else { Ok(()) };
    }
    state.local_snapshots =
        parse_local_snapshots(&out, deps.tz).map_err(|e| Error::Other(format!("parse tmutil listlocalsnapshots: {e}")))?;
    Ok(())
}

/// Whether `launchctl print <service>` succeeds; a permission denial is an error.
fn launchctl_loaded(runner: &dyn Runner, service: &str) -> Result<bool, Error> {
    let (out, err) = run(runner, "/bin/launchctl", &["print", service]);
    if err.is_none() {
        return Ok(true);
    }
    if is_permission_output(&out) {
        return Err(Error::NeedsFullDiskAccess);
    }
    Ok(false)
}

fn is_empty_output(out: &[u8]) -> bool {
    let text = go_to_lower(&String::from_utf8_lossy(out));
    text.trim().is_empty() || text.contains("no destinations configured") || text.contains("no local snapshots")
}

fn is_permission_output(out: &[u8]) -> bool {
    let text = go_to_lower(&String::from_utf8_lossy(out));
    text.contains("operation not permitted") || text.contains("full disk access") || text.contains("permission denied")
}

/// howett.net/plist decoding into `any`: blank input is an empty dictionary.
fn decode(data: &[u8]) -> Result<Value, String> {
    if data.iter().all(u8::is_ascii_whitespace) {
        return Ok(Value::Dict(BTreeMap::new()));
    }
    plist::decode(data).map_err(|e| match e {
        plist::Error::Decode { message, .. } => format!("plist: {message}"),
        other => other.to_string(),
    })
}

/// Go's `%T` of a decoded root, for the root-type errors.
fn go_type(v: &Value) -> &'static str {
    match v {
        Value::String(_) => "string",
        Value::Int(i) if *i < 0 => "int64",
        Value::Int(_) => "uint64",
        Value::Float(_) => "float64",
        Value::Bool(_) => "bool",
        Value::Date(_) => "time.Time",
        Value::Data(_) => "[]uint8",
        Value::Array(_) => "[]interface {}",
        Value::Dict(_) => "map[string]interface {}",
    }
}

/// `tmutil destinationinfo -X` (Go's `ParseDestinations`).
pub fn parse_destinations(data: &[u8]) -> Result<Vec<TmDestination>, String> {
    let root = decode(data)?;
    let items: Vec<Value> = match root {
        Value::Array(v) => v,
        Value::Dict(m) if m.is_empty() => return Ok(Vec::new()),
        Value::Dict(m) => match first(&m, &["Destinations", "destinations", "Destination"]) {
            Some(raw) => any_slice(raw),
            None => vec![Value::Dict(m)],
        },
        other => return Err(format!("destination root {}", go_type(&other))),
    };
    Ok(items
        .iter()
        .filter_map(|it| match it {
            Value::Dict(m) => Some(destination_from_map(m)),
            _ => None,
        })
        .filter(|d| !destination_empty(d))
        .collect())
}

/// `tmutil status -X` (Go's `ParseStatus`).
pub fn parse_status(data: &[u8]) -> Result<TmStatus, String> {
    let Value::Dict(m) = decode(data)? else {
        let root = decode(data)?;
        return Err(format!("status root {}", go_type(&root)));
    };
    Ok(TmStatus {
        running: bool_value(&m, &["Running", "running"]),
        percent: float_value(&m, &["Percent", "percent"]),
        client_id: string_value(&m, &["ClientID", "Client ID", "client_id"]),
        backup_phase: string_value(&m, &["BackupPhase", "Backup Phase", "backup_phase"]),
        destination_id: string_value(&m, &["DestinationID", "Destination ID", "destination_id"]),
        destination_mount_point: string_value(&m, &["DestinationMountPoint", "Destination Mount Point", "destination_mount_point"]),
        first_backup: bool_value(&m, &["FirstBackup", "First Backup", "first_backup"]),
    })
}

/// `tmutil listlocalsnapshots / -X` (Go's `ParseLocalSnapshots`), names dated in `tz`.
pub fn parse_local_snapshots(data: &[u8], tz: &TimeZone) -> Result<Vec<TmLocalSnapshot>, String> {
    let items: Vec<Value> = match decode(data)? {
        Value::Array(v) => v,
        Value::Dict(m) => match ["Snapshots", "LocalSnapshots", "local_snapshots", "snapshots"].iter().find_map(|k| m.get(*k)) {
            Some(raw) => any_slice(raw),
            None => vec![Value::Dict(m)],
        },
        _ => Vec::new(),
    };
    let mut out = Vec::new();
    for it in &items {
        match it {
            Value::String(name) => out.push(snapshot_from_name(name, "", tz)),
            Value::Dict(m) => {
                let name = string_value(m, &["Name", "Snapshot", "snapshot", "name"]);
                if name.is_empty() {
                    continue;
                }
                let mut snap = snapshot_from_name(&name, &string_value(m, &["Volume", "volume"]), tz);
                if let Some(d) = date_value(m, &["Date", "date"]) {
                    snap.date = d;
                }
                out.push(snap);
            }
            _ => {}
        }
    }
    Ok(out)
}

fn destination_from_map(m: &BTreeMap<String, Value>) -> TmDestination {
    TmDestination {
        id: string_value(m, &["ID", "DestinationID", "Destination ID", "UUID"]),
        name: string_value(m, &["Name", "DestinationName", "Destination Name"]),
        kind: string_value(m, &["Kind", "DestinationKind", "Destination Kind"]),
        mount_point: string_value(m, &["MountPoint", "Mount Point", "DestinationMountPoint"]),
        url: string_value(m, &["URL", "NetworkURL", "Network URL"]),
        bytes_available: uint_value(m, &["BytesAvailable", "Bytes Available", "AvailableBytes"]),
        bytes_used: uint_value(m, &["BytesUsed", "Bytes Used", "UsedBytes"]),
        last_backup: date_value(m, &["LastBackup", "Last Backup", "LastBackupDate"]).unwrap_or_default(),
        next_backup: date_value(m, &["NextBackup", "Next Backup", "NextBackupDate"]).unwrap_or_default(),
        quota_gb: uint_value(m, &["QuotaGB", "Quota GB"]),
        encrypted: bool_value(m, &["Encrypted", "IsEncrypted"]),
    }
}

fn destination_empty(d: &TmDestination) -> bool {
    d.id.is_empty()
        && d.name.is_empty()
        && d.kind.is_empty()
        && d.mount_point.is_empty()
        && d.url.is_empty()
        && d.bytes_available == 0
        && d.bytes_used == 0
}

/// `(\d{4}-\d{2}-\d{2}-\d{6})` in a snapshot name, read in `tz` (Go's `time.ParseInLocation`
/// with `time.Local`).
fn snapshot_from_name(name: &str, volume: &str, tz: &TimeZone) -> TmLocalSnapshot {
    let mut s = TmLocalSnapshot { name: name.into(), volume: volume.into(), ..TmLocalSnapshot::default() };
    if volume.is_empty() {
        let d = gopath::dir(name);
        s.volume = if d == "." { String::new() } else { d };
    }
    if let Some(stamp) = snapshot_stamp(name)
        && let Ok(civil) = jiff::civil::DateTime::strptime("%Y-%m-%d-%H%M%S", stamp)
        && let Ok(instant) = tz.to_ambiguous_timestamp(civil).compatible()
    {
        s.date = GoTime { instant, offset: tz.to_offset(instant) };
    }
    s
}

/// The first `dddd-dd-dd-dddddd` in `name`.
fn snapshot_stamp(name: &str) -> Option<&str> {
    let b = name.as_bytes();
    let pattern = b"dddd-dd-dd-dddddd";
    (0..b.len().checked_sub(pattern.len())? + 1).find_map(|i| {
        let ok = pattern.iter().zip(&b[i..]).all(|(p, c)| if *p == b'd' { c.is_ascii_digit() } else { c == p });
        ok.then(|| &name[i..i + pattern.len()])
    })
}

fn any_slice(raw: &Value) -> Vec<Value> {
    match raw {
        Value::Array(v) => v.clone(),
        other => vec![other.clone()],
    }
}

fn first<'a>(m: &'a BTreeMap<String, Value>, keys: &[&str]) -> Option<&'a Value> {
    keys.iter().find_map(|k| m.get(*k))
}

/// Go's `stringValue`: a string as is, anything else as `fmt.Sprint` (a time as its `String`),
/// trimmed.
fn string_value(m: &BTreeMap<String, Value>, keys: &[&str]) -> String {
    match first(m, keys) {
        None => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(v @ Value::Date(_)) => plistany::sprint(v),
        Some(v) => plistany::sprint(v).trim().to_string(),
    }
}

fn bool_value(m: &BTreeMap<String, Value>, keys: &[&str]) -> bool {
    match first(m, keys) {
        Some(Value::Bool(b)) => *b,
        Some(Value::Int(i)) => *i != 0,
        _ => false,
    }
}

fn float_value(m: &BTreeMap<String, Value>, keys: &[&str]) -> f64 {
    match first(m, keys) {
        Some(Value::Float(f)) => *f,
        Some(Value::Int(i)) => *i as f64,
        _ => 0.0,
    }
}

fn uint_value(m: &BTreeMap<String, Value>, keys: &[&str]) -> u64 {
    match first(m, keys) {
        Some(Value::Int(i)) if *i > 0 => *i as u64,
        _ => 0,
    }
}

/// Go's `dateValue`: a plist date, or a string in RFC 3339, `2006-01-02 15:04:05 -0700 MST` or
/// `2006-01-02 15:04:05` (UTC).
fn date_value(m: &BTreeMap<String, Value>, keys: &[&str]) -> Option<GoTime> {
    match first(m, keys)? {
        Value::Date(t) => Some(GoTime::utc(*t)),
        Value::String(s) => parse_date_string(s),
        _ => None,
    }
}

fn parse_date_string(s: &str) -> Option<GoTime> {
    if let Ok(t) = GoTime::parse_rfc3339(s)
        && s.as_bytes().get(10) == Some(&b'T')
    {
        return Some(t);
    }
    if let Some((stamp, zone)) = s.rsplit_once(' ')
        && zone.bytes().all(|b| b.is_ascii_alphabetic())
        && !zone.is_empty()
        && let Ok(p) = jiff::fmt::strtime::parse("%Y-%m-%d %H:%M:%S %z", stamp)
        && let (Ok(instant), Some(offset)) = (p.to_timestamp(), p.offset())
    {
        return Some(GoTime { instant, offset });
    }
    let civil = jiff::civil::DateTime::strptime("%Y-%m-%d %H:%M:%S", s).ok()?;
    let instant = jiff::tz::Offset::UTC.to_timestamp(civil).ok()?;
    Some(GoTime::utc(instant))
}

#[cfg(test)]
mod tests;
