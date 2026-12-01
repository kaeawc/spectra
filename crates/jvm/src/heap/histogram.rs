//! The JVM class histogram (Go's `histogram.go`): `jcmd GC.class_histogram` text parsed into
//! rows, and the diffs and suspects the heap commands print.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use spectra_base::gojson;
use spectra_host::goerr;

use super::analysis::{self, RUNTIME_JVM, Record, Snapshot};
use crate::goio::null_if_empty;

/// One histogram row (Go's `ClassEntry`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClassEntry {
    pub rank: i64,
    pub instances: i64,
    pub bytes: i64,
    pub class_name: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub module: String,
}

impl Record for ClassEntry {
    fn identity(&self) -> String {
        if self.module.is_empty() { self.class_name.clone() } else { format!("{}:{}", self.module, self.class_name) }
    }

    fn display_name(&self) -> String {
        self.class_name.clone()
    }

    fn live_count(&self) -> i64 {
        self.instances
    }

    fn shallow_bytes(&self) -> i64 {
        self.bytes
    }
}

/// A parsed class histogram (Go's `Histogram`). `entries` is Go's nil (`null`) when empty.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Histogram {
    #[serde(serialize_with = "null_if_empty")]
    pub entries: Vec<ClassEntry>,
    pub total: ClassEntry,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub skipped: Vec<String>,
}

impl Snapshot for Histogram {
    fn runtime(&self) -> &str {
        RUNTIME_JVM
    }

    fn source(&self) -> &str {
        "jcmd GC.class_histogram"
    }

    fn records(&self) -> Vec<&dyn Record> {
        self.entries.iter().map(|e| e as &dyn Record).collect()
    }

    fn total_shallow_bytes(&self) -> i64 {
        self.total.bytes
    }
}

/// Go's `ParseHistogram`: rows of `jcmd GC.class_histogram`, the `Total` line, and the lines
/// that are neither (kept in `skipped`). A row whose counts do not parse is an error (Go also
/// returns the rows read so far, which no caller uses).
pub fn parse_histogram(out: &str) -> Result<Histogram, String> {
    let mut h = Histogram::default();
    for raw in out.split('\n') {
        let line = raw.trim();
        if line.is_empty() || line.starts_with("num ") || line.starts_with('-') {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() == 3 && fields[0] == "Total" {
            h.total = total(&fields)?;
            continue;
        }
        if fields.len() < 4 {
            h.skipped.push(raw.to_string());
            continue;
        }
        let Ok(rank) = goerr::parse_int(fields[0].strip_suffix(':').unwrap_or(fields[0])) else {
            h.skipped.push(raw.to_string());
            continue;
        };
        h.entries.push(row(rank, &fields)?);
    }
    Ok(h)
}

fn total(fields: &[&str]) -> Result<ClassEntry, String> {
    let instances = goerr::parse_int(fields[1]).map_err(|e| format!("parse histogram total instances: {e}"))?;
    let bytes = goerr::parse_int(fields[2]).map_err(|e| format!("parse histogram total bytes: {e}"))?;
    Ok(ClassEntry { instances, bytes, class_name: "Total".into(), ..ClassEntry::default() })
}

fn row(rank: i64, fields: &[&str]) -> Result<ClassEntry, String> {
    let instances = goerr::parse_int(fields[1]).map_err(|e| format!("parse histogram instances on rank {rank}: {e}"))?;
    let bytes = goerr::parse_int(fields[2]).map_err(|e| format!("parse histogram bytes on rank {rank}: {e}"))?;
    let (class_name, module) = split_class_and_module(&fields[3..].join(" "));
    Ok(ClassEntry { rank, instances, bytes, class_name, module })
}

/// Go's `splitClassAndModule`: `java.lang.String (java.base@21)`.
fn split_class_and_module(s: &str) -> (String, String) {
    let s = s.trim();
    if let Some(i) = s.rfind(" (")
        && i > 0
        && s.ends_with(')')
    {
        return (s[..i].trim().to_string(), s[i + 2..s.len() - 1].to_string());
    }
    (s.to_string(), String::new())
}

/// One class's change between two histograms (Go's `HistogramDelta`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct HistogramDelta {
    pub class_name: String,
    pub before_count: i64,
    pub after_count: i64,
    pub delta_count: i64,
    pub before_bytes: i64,
    pub after_bytes: i64,
    pub delta_bytes: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub before_rank: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub after_rank: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub before_module: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub after_module: String,
}

/// Go's `CompareHistograms`: every class's change, largest growth first.
pub fn compare_histograms(before: &Histogram, after: &Histogram) -> Vec<HistogramDelta> {
    let Ok(generic) = analysis::compare(Some(before), Some(after)) else { return Vec::new() };
    let (by_before, by_after) = (entries_by_id(before), entries_by_id(after));
    generic
        .into_iter()
        .map(|gd| {
            let mut d = HistogramDelta {
                class_name: gd.display_name,
                before_count: gd.before_count,
                after_count: gd.after_count,
                delta_count: gd.delta_count,
                before_bytes: gd.before_bytes,
                after_bytes: gd.after_bytes,
                delta_bytes: gd.delta_bytes,
                ..HistogramDelta::default()
            };
            if let Some(e) = by_before.get(&gd.identity) {
                (d.before_rank, d.before_module) = (e.rank, e.module.clone());
            }
            if let Some(e) = by_after.get(&gd.identity) {
                (d.after_rank, d.after_module) = (e.rank, e.module.clone());
            }
            d
        })
        .collect()
}

/// The last entry per identity, as Go's map assignment keeps.
fn entries_by_id(h: &Histogram) -> HashMap<String, &ClassEntry> {
    h.entries.iter().map(|e| (e.identity(), e)).collect()
}

/// A class worth inspecting (Go's `Suspect`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Suspect {
    pub class_name: String,
    pub reason: String,
    pub instances: i64,
    pub bytes: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub delta_count: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub delta_bytes: i64,
}

/// Go's `RankHistogramSuspects`: the `limit` largest classes.
pub fn rank_histogram_suspects(h: &Histogram, limit: i64) -> Vec<Suspect> {
    analysis::rank_largest(h, limit)
        .into_iter()
        .map(|s| Suspect {
            class_name: s.name,
            reason: "largest live shallow size in class histogram".into(),
            instances: s.count,
            bytes: s.bytes,
            ..Suspect::default()
        })
        .collect()
}

/// Go's `RankGrowthSuspects`: the `limit` largest positive class growths.
pub fn rank_growth_suspects(before: &Histogram, after: &Histogram, limit: i64) -> Vec<Suspect> {
    let Ok(generic) = analysis::rank_growth(Some(before), Some(after), limit) else { return Vec::new() };
    generic
        .into_iter()
        .map(|s| Suspect {
            class_name: s.name,
            reason: "largest positive shallow-size growth between histograms".into(),
            instances: s.count,
            bytes: s.bytes,
            delta_count: s.delta_count,
            delta_bytes: s.delta_bytes,
        })
        .collect()
}
