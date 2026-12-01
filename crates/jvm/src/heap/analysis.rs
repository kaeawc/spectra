//! Runtime-neutral shallow-size analysis (Go's `analysis.go`): any runtime's heap evidence (JVM
//! classes, native allocation sites, JavaScript constructors) maps onto [`Record`] and
//! [`Snapshot`], and the analyzer diffs and ranks them.

use std::collections::HashMap;

use serde::Serialize;
use spectra_base::gojson;
use spectra_host::gosort;

/// Go's `Runtime` values.
pub const RUNTIME_UNKNOWN: &str = "unknown";
pub const RUNTIME_JVM: &str = "jvm";
pub const RUNTIME_NATIVE: &str = "native";
pub const RUNTIME_NODE: &str = "node";
pub const RUNTIME_PYTHON: &str = "python";
pub const RUNTIME_WEBKIT: &str = "webkit";

/// The smallest shape shared by heap-like object summaries (Go's `Record`).
pub trait Record {
    fn identity(&self) -> String;
    fn display_name(&self) -> String;
    fn live_count(&self) -> i64;
    fn shallow_bytes(&self) -> i64;
}

/// A runtime-neutral heap observation (Go's `Snapshot`).
pub trait Snapshot {
    fn runtime(&self) -> &str;
    fn source(&self) -> &str;
    fn records(&self) -> Vec<&dyn Record>;
    fn total_shallow_bytes(&self) -> i64;
}

/// One record's change between two snapshots (Go's `Delta`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Delta {
    pub identity: String,
    pub display_name: String,
    pub runtime: String,
    pub before_count: i64,
    pub after_count: i64,
    pub delta_count: i64,
    pub before_bytes: i64,
    pub after_bytes: i64,
    pub delta_bytes: i64,
}

/// A record worth inspecting (Go's `AnalysisSuspect`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct AnalysisSuspect {
    pub identity: String,
    pub name: String,
    pub runtime: String,
    pub reason: String,
    pub count: i64,
    pub bytes: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub delta_count: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub delta_bytes: i64,
}

/// Go's `DefaultAnalyzer.Compare`: every record's change, largest byte growth first, then the
/// larger after-size, then identity. A missing snapshot (Go's nil) is an error.
pub fn compare(before: Option<&dyn Snapshot>, after: Option<&dyn Snapshot>) -> Result<Vec<Delta>, String> {
    let (Some(before), Some(after)) = (before, after) else {
        return Err("compare heap snapshots: nil snapshot".into());
    };
    type Pair<'a> = (Option<&'a dyn Record>, Option<&'a dyn Record>);
    let mut by_id: HashMap<String, Pair<'_>> = HashMap::new();
    for r in before.records() {
        by_id.entry(r.identity()).or_default().0 = Some(r);
    }
    for r in after.records() {
        by_id.entry(r.identity()).or_default().1 = Some(r);
    }
    let mut deltas: Vec<Delta> = by_id
        .into_iter()
        .map(|(identity, (b, a))| {
            let mut d = Delta { identity, runtime: after.runtime().to_string(), ..Delta::default() };
            if let Some(b) = b {
                d.display_name = b.display_name();
                d.before_count = b.live_count();
                d.before_bytes = b.shallow_bytes();
            }
            if let Some(a) = a {
                d.display_name = a.display_name();
                d.after_count = a.live_count();
                d.after_bytes = a.shallow_bytes();
            }
            d.delta_count = d.after_count.wrapping_sub(d.before_count);
            d.delta_bytes = d.after_bytes.wrapping_sub(d.before_bytes);
            d
        })
        .collect();
    // Identities are unique, so this is a total order.
    deltas.sort_by(|x, y| {
        y.delta_bytes.cmp(&x.delta_bytes).then(y.after_bytes.cmp(&x.after_bytes)).then_with(|| x.identity.cmp(&y.identity))
    });
    Ok(deltas)
}

/// Go's `DefaultAnalyzer.RankLargest`: the `limit` largest records by shallow size.
pub fn rank_largest(snapshot: &dyn Snapshot, limit: i64) -> Vec<AnalysisSuspect> {
    if limit <= 0 {
        return Vec::new();
    }
    let mut records = snapshot.records();
    gosort::slice(&mut records, |a, b| {
        if a.shallow_bytes() != b.shallow_bytes() {
            return a.shallow_bytes() > b.shallow_bytes();
        }
        a.identity() < b.identity()
    });
    records.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    records
        .into_iter()
        .map(|r| AnalysisSuspect {
            identity: r.identity(),
            name: r.display_name(),
            runtime: snapshot.runtime().to_string(),
            reason: "largest live shallow size in heap snapshot".into(),
            count: r.live_count(),
            bytes: r.shallow_bytes(),
            ..AnalysisSuspect::default()
        })
        .collect()
}

/// Go's `DefaultAnalyzer.RankGrowth`: the `limit` largest positive byte growths.
pub fn rank_growth(before: Option<&dyn Snapshot>, after: Option<&dyn Snapshot>, limit: i64) -> Result<Vec<AnalysisSuspect>, String> {
    if limit <= 0 {
        return Ok(Vec::new());
    }
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    let mut out = Vec::new();
    for d in compare(before, after)? {
        if d.delta_bytes <= 0 {
            continue;
        }
        out.push(AnalysisSuspect {
            identity: d.identity,
            name: d.display_name,
            runtime: d.runtime,
            reason: "largest positive shallow-size growth between heap snapshots".into(),
            count: d.after_count,
            bytes: d.after_bytes,
            delta_count: d.delta_count,
            delta_bytes: d.delta_bytes,
        });
        if out.len() == limit {
            break;
        }
    }
    Ok(out)
}
