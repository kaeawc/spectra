//! APFS snapshots from `diskutil apfs listSnapshots -plist` (Go's `storagestate/snapshots.go`).

use std::collections::BTreeMap;

use jiff::civil::DateTime;
use jiff::tz::{Offset, TimeZone};
use serde::{Deserialize, Serialize, Serializer};
use spectra_base::gojson::{self, GoTime};
use spectra_base::plist::{self, Value};

use super::{RunFn, Volume};

/// What a snapshot is for, from its name (Go's `SnapshotKind`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SnapshotKind {
    #[default]
    Unknown,
    OsUpdate,
    MsuPrepare,
    TmLocal,
    TmRemote,
}

impl SnapshotKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SnapshotKind::OsUpdate => "os_update",
            SnapshotKind::MsuPrepare => "msu_prepare",
            SnapshotKind::TmLocal => "tm_local",
            SnapshotKind::TmRemote => "tm_remote",
            SnapshotKind::Unknown => "unknown",
        }
    }
}

impl Serialize for SnapshotKind {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

/// The kind [`SnapshotKind::as_str`] names, or the integer older blobs hold; one this build
/// doesn't know is [`SnapshotKind::Unknown`].
impl<'de> Deserialize<'de> for SnapshotKind {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl serde::de::Visitor<'_> for V {
            type Value = SnapshotKind;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a name or the older integer form")
            }

            fn visit_str<E>(self, name: &str) -> Result<SnapshotKind, E> {
                let all = [SnapshotKind::OsUpdate, SnapshotKind::MsuPrepare, SnapshotKind::TmLocal, SnapshotKind::TmRemote];
                Ok(all.into_iter().find(|k| k.as_str() == name).unwrap_or_default())
            }

            /// Go's integer form (the order of the constants); one it does not know is unknown.
            fn visit_u64<E>(self, n: u64) -> Result<SnapshotKind, E> {
                let all = [
                    SnapshotKind::Unknown,
                    SnapshotKind::OsUpdate,
                    SnapshotKind::MsuPrepare,
                    SnapshotKind::TmLocal,
                    SnapshotKind::TmRemote,
                ];
                Ok(usize::try_from(n).ok().and_then(|n| all.get(n).copied()).unwrap_or_default())
            }

            fn visit_i64<E: serde::de::Error>(self, n: i64) -> Result<SnapshotKind, E> {
                Ok(u64::try_from(n).map_or_else(|_| SnapshotKind::default(), |n| self.visit_u64::<E>(n).unwrap_or_default()))
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// One APFS snapshot (Go's `APFSSnapshot`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ApfsSnapshot {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub uuid: String,
    pub name: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub xid: u64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub purgeable: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub pins_capacity: bool,
    pub kind: SnapshotKind,
    #[serde(skip_serializing_if = "GoTime::is_zero")]
    pub created_at: GoTime,
}

/// Go's `ClassifySnapshotName`: the kind, and for a Time Machine name the time it encodes in
/// `tz`; the zero time otherwise.
pub fn classify_snapshot_name(name: &str, tz: &TimeZone) -> (SnapshotKind, GoTime) {
    if is_os_update(name) {
        return (SnapshotKind::OsUpdate, GoTime::zero());
    }
    if name == "com.apple.os.update-MSUPrepareUpdate" {
        return (SnapshotKind::MsuPrepare, GoTime::zero());
    }
    let Some(rest) = name.strip_prefix("com.apple.TimeMachine.") else { return (SnapshotKind::Unknown, GoTime::zero()) };
    if let Some(stamp) = rest.strip_suffix(".local").filter(|s| is_tm_stamp(s)) {
        return (SnapshotKind::TmLocal, snapshot_time_from_stamp(stamp, tz));
    }
    if is_tm_stamp(rest) {
        return (SnapshotKind::TmRemote, snapshot_time_from_stamp(rest, tz));
    }
    (SnapshotKind::Unknown, GoTime::zero())
}

/// `^com\.apple\.os\.update-[A-F0-9]{64,}$`.
fn is_os_update(name: &str) -> bool {
    let Some(hex) = name.strip_prefix("com.apple.os.update-") else { return false };
    hex.len() >= 64 && hex.bytes().all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}

/// `\d{4}-\d{2}-\d{2}-\d{6}`.
fn is_tm_stamp(s: &str) -> bool {
    let shape = [4usize, 2, 2, 6];
    let parts: Vec<&str> = s.split('-').collect();
    parts.len() == shape.len() && parts.iter().zip(shape).all(|(p, n)| p.len() == n && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Go's `snapshotTimeFromName`: `2006-01-02-150405` read in the local zone, or the zero time when
/// it is not a valid date.
fn snapshot_time_from_stamp(stamp: &str, tz: &TimeZone) -> GoTime {
    let n = |range: std::ops::Range<usize>| stamp.get(range).and_then(|p| p.parse::<i16>().ok());
    let (Some(y), Some(mo), Some(d), Some(h), Some(mi), Some(s)) = (n(0..4), n(5..7), n(8..10), n(11..13), n(13..15), n(15..17)) else {
        return GoTime::zero();
    };
    let Ok(dt) = DateTime::new(y, to_i8(mo), to_i8(d), to_i8(h), to_i8(mi), to_i8(s), 0) else { return GoTime::zero() };
    match tz.to_ambiguous_zoned_datetime(dt).compatible() {
        Ok(z) => GoTime { instant: z.timestamp(), offset: z.offset() },
        Err(_) => GoTime::zero(),
    }
}

fn to_i8(v: i16) -> i8 {
    i8::try_from(v).unwrap_or(i8::MAX)
}

/// Go's `ParseAPFSSnapshots`: the snapshots in `diskutil apfs listSnapshots -plist` output; `None`
/// for empty output. The error is the plist decoder's text.
pub fn parse_apfs_snapshots(data: &[u8], tz: &TimeZone) -> Result<Option<Vec<ApfsSnapshot>>, String> {
    if data.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    let root = plist::decode(data).map_err(|e| e.to_string())?;
    let out = snapshot_items(&root)
        .iter()
        .filter_map(|item| match item {
            Value::Dict(m) => Some(snapshot_from_map(m, tz)),
            _ => None,
        })
        .filter(|s| !s.name.is_empty())
        .collect();
    Ok(Some(out))
}

/// Go's `applyAPFSSnapshots`: the snapshots of each APFS volume that is `/` or writable.
pub fn apply_apfs_snapshots(volumes: &mut [Volume], run: &RunFn<'_>, tz: &TimeZone) {
    for v in volumes {
        if !should_collect_snapshots(v) {
            continue;
        }
        let Ok(out) = run("diskutil", &["apfs", "listSnapshots", &v.mount_point, "-plist"]) else { continue };
        if let Ok(snapshots) = parse_apfs_snapshots(&out, tz) {
            v.snapshots = snapshots.unwrap_or_default();
        }
    }
}

fn should_collect_snapshots(v: &Volume) -> bool {
    v.fs_type.eq_ignore_ascii_case("apfs") && (v.mount_point == "/" || !v.read_only)
}

fn snapshot_items(root: &Value) -> Vec<Value> {
    match root {
        Value::Array(v) => v.clone(),
        Value::Dict(m) => match m.get("Snapshots").or_else(|| m.get("snapshots")) {
            Some(raw) => any_slice(raw),
            None => vec![root.clone()],
        },
        _ => Vec::new(),
    }
}

fn snapshot_from_map(m: &BTreeMap<String, Value>, tz: &TimeZone) -> ApfsSnapshot {
    let name = string_value(m, &["SnapshotName", "Name", "name"]);
    let (kind, mut created) = classify_snapshot_name(&name, tz);
    if let Some(t) = date_value(m, &["SnapshotCreationDate", "CreationDate", "CreatedAt", "Date"]) {
        created = t;
    }
    ApfsSnapshot {
        uuid: string_value(m, &["SnapshotUUID", "UUID", "uuid"]),
        name,
        xid: uint_value(m, &["SnapshotXID", "XID", "xid"]),
        purgeable: bool_value(m, &["Purgeable", "purgeable"]),
        pins_capacity: bool_value(m, &["LimitingContainerShrink", "PinsCapacity", "pins_capacity"]),
        kind,
        created_at: created,
    }
}

fn any_slice(raw: &Value) -> Vec<Value> {
    match raw {
        Value::Array(v) => v.clone(),
        other => vec![other.clone()],
    }
}

fn first_any<'a>(m: &'a BTreeMap<String, Value>, keys: &[&str]) -> Option<&'a Value> {
    keys.iter().find_map(|k| m.get(*k))
}

/// Go's `stringValue`: a string as is, anything else as `fmt.Sprint` text, trimmed.
pub fn string_value(m: &BTreeMap<String, Value>, keys: &[&str]) -> String {
    match first_any(m, keys) {
        None => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Int(i)) => i.to_string(),
        Some(Value::Float(f)) => format_float(*f),
        Some(_) => String::new(),
    }
}

/// `fmt.Sprint` of a float64: `%v`, the shortest representation that round-trips.
fn format_float(f: f64) -> String {
    if f == f.trunc() && f.abs() < 1e21 { format!("{f:.0}") } else { f.to_string() }
}

fn bool_value(m: &BTreeMap<String, Value>, keys: &[&str]) -> bool {
    match first_any(m, keys) {
        Some(Value::Bool(b)) => *b,
        Some(Value::Int(i)) => *i != 0,
        _ => false,
    }
}

/// Go's `uintValue`: a non-negative integer; anything else is 0.
pub fn uint_value(m: &BTreeMap<String, Value>, keys: &[&str]) -> u64 {
    match first_any(m, keys) {
        Some(Value::Int(i)) => u64::try_from(*i).unwrap_or(0),
        _ => 0,
    }
}

fn date_value(m: &BTreeMap<String, Value>, keys: &[&str]) -> Option<GoTime> {
    match first_any(m, keys)? {
        Value::Date(ts) => Some(GoTime::utc(*ts)),
        Value::String(s) => parse_date_string(s),
        _ => None,
    }
}

/// The layouts Go tries in order: RFC 3339, `2006-01-02 15:04:05 -0700 MST` and
/// `2006-01-02 15:04:05` (UTC).
fn parse_date_string(s: &str) -> Option<GoTime> {
    if let Ok(t) = GoTime::parse_rfc3339(s) {
        return Some(t);
    }
    if let Some(t) = parse_with_offset(s) {
        return Some(t);
    }
    // The layout's separator is a space; jiff would also take a `T` or a `t`.
    if s.len() != 19 || s.as_bytes()[10] != b' ' {
        return None;
    }
    let dt: DateTime = s.replace(' ', "T").parse().ok()?;
    Some(GoTime::utc(Offset::UTC.to_timestamp(dt).ok()?))
}

fn parse_with_offset(s: &str) -> Option<GoTime> {
    let mut parts = s.split(' ');
    let (date, time, off, zone) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || zone.is_empty() || off.len() != 5 {
        return None;
    }
    let dt: DateTime = format!("{date}T{time}").parse().ok().filter(|_| date.len() == 10 && time.len() == 8)?;
    let sign = match off.as_bytes()[0] {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let hours: i32 = off.get(1..3)?.parse().ok()?;
    let minutes: i32 = off.get(3..5)?.parse().ok()?;
    let offset = Offset::from_seconds(sign * (hours * 3600 + minutes * 60)).ok()?;
    Some(GoTime { instant: offset.to_timestamp(dt).ok()?, offset })
}
