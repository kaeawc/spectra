//! Read-only questions about stored snapshots (Go's `internal/snapshotquery`): the list
//! `spectra snapshot list` prints and the operands `spectra snapshot diff` compares. The
//! comparison itself is [`crate::diff::compare`]; [`resolve_diff`] stops at the two operands.
//!
//! A loaded snapshot is its stored JSON, checked the way Go's `json.Unmarshal` into a
//! `snapshot.Snapshot` accepts it; [`decode_snapshot`] reads it into the typed model.

use spectra_base::gojson::{GoDuration, GoTime};

use crate::snapshot::{KIND_BASELINE, KIND_LIVE, Snapshot};
use crate::store::{Db, Error, SnapshotRow};

/// Names a snapshot captured on the fly instead of loaded from the store (Go's `LiveID`).
pub const LIVE_ID: &str = "live";

/// The read side of the snapshot store (Go's `Reader`); [`Db`] implements it.
pub trait Reader {
    fn list_snapshots(&self, machine_uuid: &str) -> Result<Vec<SnapshotRow>, Error>;
    fn get_snapshot(&self, id: &str) -> Result<SnapshotRow, Error>;
    fn get_snapshot_json(&self, id: &str) -> Result<Option<Vec<u8>>, Error>;
    fn most_recent_snapshot_older_than(&self, cutoff: GoTime) -> Result<Vec<u8>, Error>;
}

impl Reader for Db {
    fn list_snapshots(&self, machine_uuid: &str) -> Result<Vec<SnapshotRow>, Error> {
        Db::list_snapshots(self, machine_uuid)
    }

    fn get_snapshot(&self, id: &str) -> Result<SnapshotRow, Error> {
        Db::get_snapshot(self, id)
    }

    fn get_snapshot_json(&self, id: &str) -> Result<Option<Vec<u8>>, Error> {
        Db::get_snapshot_json(self, id)
    }

    fn most_recent_snapshot_older_than(&self, cutoff: GoTime) -> Result<Vec<u8>, Error> {
        Db::most_recent_snapshot_older_than(self, cutoff)
    }
}

/// Go's `List`: the stored rows, newest first, keeping only `kind` when it is set. Never `None`,
/// so it encodes as an array.
pub fn list(r: &dyn Reader, kind: &str) -> Result<Vec<SnapshotRow>, String> {
    let rows = r.list_snapshots("").map_err(|e| e.to_string())?;
    Ok(rows.into_iter().filter(|row| kind.is_empty() || row.kind == kind).collect())
}

/// Go's `ValidKind`: whether `kind` is a list filter [`list`] understands.
pub fn valid_kind(kind: &str) -> bool {
    matches!(kind, "" | KIND_LIVE | KIND_BASELINE)
}

/// The two snapshots to compare (Go's `DiffOptions`): `a` and `b` (ids or [`LIVE_ID`]);
/// `baseline`, where `a` names a baseline by name or id (empty for the newest) and `b` defaults
/// to [`LIVE_ID`]; or `since`, the newest snapshot older than it against a live one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiffOptions {
    pub a: String,
    pub b: String,
    pub baseline: bool,
    pub since: GoDuration,
}

impl DiffOptions {
    /// Go's `Validate`: a malformed combination.
    pub fn validate(&self) -> Result<(), String> {
        if self.since.0 < 0 {
            return Err("since must be positive".into());
        }
        if self.since.0 > 0 {
            if !self.a.is_empty() || !self.b.is_empty() || self.baseline {
                return Err("since cannot be combined with explicit snapshot IDs".into());
            }
            return Ok(());
        }
        if !self.baseline && (self.a.is_empty() || self.b.is_empty()) {
            return Err("two snapshot IDs (or live) are required".into());
        }
        Ok(())
    }
}

/// Go's `DiffOptionsFromArgs`: `<a> <b>`, `baseline [name|id] [live|id]`, or none with `since`.
pub fn diff_options_from_args(args: &[String], since: GoDuration) -> Result<DiffOptions, String> {
    if since.0 != 0 {
        if !args.is_empty() {
            return Err("since cannot be combined with explicit snapshot IDs".into());
        }
        return Ok(DiffOptions { since, ..DiffOptions::default() });
    }
    if args.first().is_some_and(|a| a == "baseline") {
        if args.len() > 3 {
            return Err("invalid baseline diff operands".into());
        }
        let arg = |i: usize| args.get(i).cloned().unwrap_or_default();
        return Ok(DiffOptions { a: arg(1), b: arg(2), baseline: true, ..DiffOptions::default() });
    }
    match args {
        [a, b] => Ok(DiffOptions { a: a.clone(), b: b.clone(), ..DiffOptions::default() }),
        _ => Err("invalid diff operands".into()),
    }
}

/// One side of a diff: a stored snapshot's JSON, or a live capture still to take.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Operand {
    Stored(Vec<u8>),
    Live,
}

/// Go's `Diff` up to `diff.Compare`: both operands `o` names, resolved against `r`, or Go's error
/// text. `now` anchors `since`. A live operand is not captured here; the caller takes it.
pub fn resolve_diff(r: &dyn Reader, o: &DiffOptions, now: GoTime) -> Result<(Operand, Operand), String> {
    o.validate()?;
    if o.since.0 > 0 {
        return since_operands(r, o.since, now);
    }
    if o.baseline {
        return baseline_operands(r, &o.a, &o.b);
    }
    let a = resolve(r, &o.a).map_err(|e| format!("snapshot {}: {e}", quote(&o.a)))?;
    let b = resolve(r, &o.b).map_err(|e| format!("snapshot {}: {e}", quote(&o.b)))?;
    Ok((a, b))
}

fn since_operands(r: &dyn Reader, since: GoDuration, now: GoTime) -> Result<(Operand, Operand), String> {
    let cutoff = jiff::Timestamp::from_nanosecond(now.instant.as_nanosecond() - i128::from(since.0)).map_err(|e| e.to_string())?;
    match r.most_recent_snapshot_older_than(GoTime::utc(cutoff)) {
        Ok(raw) => Ok((Operand::Stored(raw), Operand::Live)),
        Err(Error::NotFound) => {
            Err(format!("no stored snapshot older than {} exists; run `spectra snapshot create`", duration_string(since)))
        }
        Err(e) => Err(e.to_string()),
    }
}

fn baseline_operands(r: &dyn Reader, reference: &str, other: &str) -> Result<(Operand, Operand), String> {
    let other = if other.is_empty() { LIVE_ID } else { other };
    let display = if reference.is_empty() { "latest" } else { reference };
    let a = resolve_baseline(r, reference).map_err(|e| format!("baseline {}: {e}", quote(display)))?;
    let b = resolve(r, other).map_err(|e| format!("snapshot {}: {e}", quote(other)))?;
    Ok((Operand::Stored(a), b))
}

/// Go's `Resolve`: the stored snapshot `id`, or [`Operand::Live`] for [`LIVE_ID`].
pub fn resolve(r: &dyn Reader, id: &str) -> Result<Operand, String> {
    if id == LIVE_ID {
        return Ok(Operand::Live);
    }
    load(r, id).map(Operand::Stored)
}

/// Go's `ResolveBaseline`: a baseline by id or name, or the newest one when `reference` is
/// empty.
pub fn resolve_baseline(r: &dyn Reader, reference: &str) -> Result<Vec<u8>, String> {
    if !reference.is_empty() {
        match r.get_snapshot(reference) {
            Ok(row) if row.kind != KIND_BASELINE => return Err(format!("snapshot is {}, not baseline", quote(&row.kind))),
            Ok(row) => return load(r, &row.id),
            Err(Error::NotFound) => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    let rows = r.list_snapshots("").map_err(|e| e.to_string())?;
    if let Some(row) = rows.iter().find(|row| row.kind == KIND_BASELINE && (reference.is_empty() || row.name == reference)) {
        return load(r, &row.id);
    }
    Err(if reference.is_empty() { "no baselines stored".into() } else { "not found".into() })
}

/// Go's `Load`: the full snapshot JSON for `id`. Fails when the snapshot is missing, was saved
/// without a JSON blob, or the blob does not decode into a snapshot.
pub fn load(r: &dyn Reader, id: &str) -> Result<Vec<u8>, String> {
    let raw = match r.get_snapshot_json(id) {
        Ok(Some(raw)) => raw,
        Ok(None) => return Err("snapshot exists but has no JSON blob (was it taken before this version?)".into()),
        Err(Error::NotFound) => return Err("not found".into()),
        Err(e) => return Err(e.to_string()),
    };
    decodes_as_snapshot(&raw).map_err(|e| format!("unmarshal: {e}"))?;
    // Go unmarshals into the typed snapshot, so a field of the wrong type fails here too.
    serde_json::from_slice::<Option<Snapshot>>(&raw).map_err(|e| format!("unmarshal: {e}"))?;
    Ok(raw)
}

/// [`decode`] of a stored snapshot's JSON into the typed [`Snapshot`]: `null` reads as the zero
/// snapshot, as Go's `json.Unmarshal` leaves it.
pub fn decode_snapshot(raw: &[u8]) -> Result<Snapshot, String> {
    decode(raw)
}

/// Whether Go's `json.Unmarshal` into a `snapshot.Snapshot` accepts `raw`: an object (or
/// `null`). The error approximates Go's text.
pub fn decodes_as_snapshot(raw: &[u8]) -> Result<(), String> {
    match serde_json::from_slice::<serde_json::Value>(raw) {
        Ok(serde_json::Value::Object(_) | serde_json::Value::Null) => Ok(()),
        Ok(v) => Err(format!("json: cannot unmarshal {} into Go value of type snapshot.Snapshot", json_kind(&v))),
        Err(e) if e.is_eof() => Err("unexpected end of JSON input".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Decodes a stored snapshot's JSON into a caller's view of it (a struct of just the fields it
/// reads, which Go's decoder fills the same way: unknown fields ignored, `null` as zero).
pub fn decode<T: serde::de::DeserializeOwned + Default>(raw: &[u8]) -> Result<T, String> {
    let v: Option<T> = serde_json::from_slice(raw).map_err(|e| e.to_string())?;
    Ok(v.unwrap_or_default())
}

fn json_kind(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Array(_) => "array",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::Bool(_) => "bool",
        _ => "object",
    }
}

fn quote(s: &str) -> String {
    spectra_host::goerr::quote(s)
}

/// Go's `time.Duration.String`, such as `1h2m0.5s`, `1.5ms` or `0s`.
pub fn duration_string(d: GoDuration) -> String {
    const MICRO: u64 = 1_000;
    const MILLI: u64 = 1_000_000;
    const SECOND: u64 = 1_000_000_000;
    let mut u = d.0.unsigned_abs();
    let mut out = String::new();
    if u < SECOND {
        let (prec, unit) = match u {
            0 => return "0s".into(),
            u if u < MICRO => (0, "ns"),
            u if u < MILLI => (3, "\u{b5}s"),
            _ => (6, "ms"),
        };
        let frac;
        (frac, u) = fraction(u, prec);
        out.push_str(&format!("{u}{frac}{unit}"));
    } else {
        let frac;
        (frac, u) = fraction(u, 9);
        let secs = format!("{}{frac}s", u % 60);
        u /= 60;
        if u > 0 {
            let mins = u % 60;
            u /= 60;
            if u > 0 {
                out.push_str(&format!("{u}h"));
            }
            out.push_str(&format!("{mins}m"));
        }
        out.push_str(&secs);
    }
    if d.0 < 0 {
        out.insert(0, '-');
    }
    out
}

/// Go's `fmtFrac`.
fn fraction(mut v: u64, prec: u32) -> (String, u64) {
    let mut digits = Vec::new();
    let mut print = false;
    for _ in 0..prec {
        let digit = v % 10;
        print = print || digit != 0;
        if print {
            digits.push(char::from(b'0' + u8::try_from(digit).unwrap_or(0)));
        }
        v /= 10;
    }
    if !print {
        return (String::new(), v);
    }
    digits.push('.');
    (digits.into_iter().rev().collect(), v)
}

#[cfg(test)]
mod tests;
