//! Cross-host answers over per-host snapshots (Go's `internal/fleet`): which hosts trip a rule
//! (symptom rollup), the findings the fleet shares (findings rollup), how a dimension (the JDKs or
//! one app) varies across hosts (drift matrix), and an advisory plan to make one toolchain match
//! another (reconcile). The reducers are pure over loaded snapshots and tolerant: a host with no
//! usable snapshot is "unknown" for a dimension rather than mislabeled as "missing X".
//!
//! [`bisect_symptom`] finds the snapshot where a rule first fired on one host and the changes
//! beside it, through `spectra_store::diff`.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::Serialize;
use spectra_base::gojson::{self, GoTime};
use spectra_host::toolchain::{BrewFormula, JdkInstall, RuntimeInstall, Toolchains};
use spectra_store::diff;
use spectra_store::snapshot::Snapshot;

use crate::rules::{Rule, evaluate};

/// A host identity and its latest snapshot (Go's `HostSnapshot`). `empty` is true when no
/// snapshot could be loaded for the host.
#[derive(Clone, Debug, Default)]
pub struct HostSnapshot {
    pub hostname: String,
    pub machine_uuid: String,
    pub snap: Snapshot,
    pub empty: bool,
}

/// One display label per host: the hostname, disambiguated with a short machine-UUID prefix when
/// two hosts share it, so a rollup never prints an ambiguous identity.
fn display_labels(hosts: &[HostSnapshot]) -> Vec<String> {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for h in hosts.iter().filter(|h| !h.hostname.is_empty()) {
        *counts.entry(h.hostname.as_str()).or_default() += 1;
    }
    hosts.iter().map(|h| host_label(h, counts.get(h.hostname.as_str()).copied().unwrap_or(0) > 1)).collect()
}

fn host_label(h: &HostSnapshot, ambiguous: bool) -> String {
    if h.hostname.is_empty() {
        if !h.machine_uuid.is_empty() {
            return h.machine_uuid.clone();
        }
        return "unknown-host".to_string();
    }
    if ambiguous && !h.machine_uuid.is_empty() {
        return format!("{} ({})", h.hostname, short_uuid(&h.machine_uuid));
    }
    h.hostname.clone()
}

/// Go's `u[:8]`: the first eight bytes.
fn short_uuid(u: &str) -> String {
    let b = u.as_bytes();
    if b.len() > 8 { String::from_utf8_lossy(&b[..8]).into_owned() } else { u.to_string() }
}

/// Hosts grouped by whether a rule fires against their snapshot (Go's `SymptomRollup`). `None`
/// is Go's nil slice (`null`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SymptomRollup {
    pub rule_id: String,
    pub firing: Option<Vec<String>>,
    pub clear: Option<Vec<String>>,
    #[serde(skip_serializing_if = "gojson::nil_or_empty")]
    pub unknown: Option<Vec<String>>,
}

fn push(list: &mut Option<Vec<String>>, s: String) {
    list.get_or_insert_with(Vec::new).push(s);
}

fn sort_opt(list: &mut Option<Vec<String>>) {
    if let Some(v) = list {
        v.sort();
    }
}

/// Evaluates `catalog` against each host's snapshot and groups the hosts by whether `rule_id`
/// fired (Go's `RollupSymptom`). Hosts without a usable snapshot are unknown.
pub fn rollup_symptom(hosts: &[HostSnapshot], rule_id: &str, catalog: &[Rule]) -> SymptomRollup {
    let mut r = SymptomRollup { rule_id: rule_id.to_string(), ..SymptomRollup::default() };
    for (h, name) in hosts.iter().zip(display_labels(hosts)) {
        if h.empty {
            push(&mut r.unknown, name);
        } else if rule_fires(&h.snap, rule_id, catalog) {
            push(&mut r.firing, name);
        } else {
            push(&mut r.clear, name);
        }
    }
    sort_opt(&mut r.firing);
    sort_opt(&mut r.clear);
    sort_opt(&mut r.unknown);
    r
}

/// Whether `rule_id` fires against `snap` (Go's `ruleFires`).
pub fn rule_fires(snap: &Snapshot, rule_id: &str, catalog: &[Rule]) -> bool {
    evaluate(snap, catalog).iter().any(|f| f.rule_id == rule_id)
}

/// One host's value for a drift dimension (Go's `DriftCell`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct DriftCell {
    pub host: String,
    pub value: String,
}

/// A per-host JDK-version matrix (Go's `DriftJDK`).
pub fn drift_jdk(hosts: &[HostSnapshot]) -> Vec<DriftCell> {
    drift_matrix(hosts, jdk_value)
}

/// A per-host version matrix for one app bundle ID (Go's `DriftApp`).
pub fn drift_app(hosts: &[HostSnapshot], bundle_id: &str) -> Vec<DriftCell> {
    drift_matrix(hosts, |h| app_value(h, bundle_id))
}

fn drift_matrix(hosts: &[HostSnapshot], value: impl Fn(&HostSnapshot) -> String) -> Vec<DriftCell> {
    let mut cells: Vec<DriftCell> = hosts.iter().zip(display_labels(hosts)).map(|(h, host)| DriftCell { host, value: value(h) }).collect();
    cells.sort_by(|a, b| a.host.cmp(&b.host));
    cells
}

fn jdk_value(h: &HostSnapshot) -> String {
    if h.empty {
        return "unknown".to_string();
    }
    let jdks = &h.snap.toolchains.jdks;
    if jdks.is_empty() {
        return "none".to_string();
    }
    let mut seen = HashSet::new();
    let mut vs = Vec::new();
    for j in jdks {
        let mut v = if j.release_string.is_empty() { j.version_major.to_string() } else { j.release_string.clone() };
        if !j.vendor.is_empty() {
            v = format!("{v} ({})", j.vendor);
        }
        if seen.insert(v.clone()) {
            vs.push(v);
        }
    }
    vs.sort();
    vs.join(", ")
}

fn app_value(h: &HostSnapshot, bundle_id: &str) -> String {
    if h.empty {
        return "unknown".to_string();
    }
    match h.snap.apps.iter().flatten().find(|a| a.bundle_id == bundle_id) {
        Some(a) if !a.app_version.is_empty() => a.app_version.clone(),
        Some(_) => "installed".to_string(),
        None => "absent".to_string(),
    }
}

/// One rule finding deduplicated across the hosts that trip it (Go's `FleetFinding`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct FleetFinding {
    pub rule_id: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub subject: String,
    pub severity: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub message: String,
    pub hosts: Vec<String>,
}

/// Evaluates `catalog` against every host's snapshot and groups the findings by (rule ID,
/// subject) with the distinct hosts that trip each (Go's `RollupFindings`): most widespread
/// first, then by severity, then rule ID. Hosts without a usable snapshot are skipped.
pub fn rollup_findings(hosts: &[HostSnapshot], catalog: &[Rule]) -> Vec<FleetFinding> {
    let mut by_key: HashMap<(String, String), usize> = HashMap::new();
    let mut seen: Vec<HashSet<String>> = Vec::new();
    let mut out: Vec<FleetFinding> = Vec::new();
    for (h, label) in hosts.iter().zip(display_labels(hosts)) {
        if h.empty {
            continue;
        }
        for f in evaluate(&h.snap, catalog) {
            let key = (f.rule_id.clone(), f.subject.clone());
            let i = *by_key.entry(key).or_insert_with(|| {
                out.push(FleetFinding {
                    rule_id: f.rule_id.clone(),
                    subject: f.subject.clone(),
                    severity: f.severity.as_str().to_string(),
                    message: f.message.clone(),
                    hosts: Vec::new(),
                });
                seen.push(HashSet::new());
                out.len() - 1
            });
            if seen[i].insert(label.clone()) {
                out[i].hosts.push(label.clone());
            }
        }
    }
    for f in &mut out {
        f.hosts.sort();
    }
    out.sort_by(|a, b| {
        b.hosts
            .len()
            .cmp(&a.hosts.len())
            .then_with(|| finding_sev_rank(&a.severity).cmp(&finding_sev_rank(&b.severity)))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    out
}

fn finding_sev_rank(s: &str) -> u8 {
    match s {
        "high" => 0,
        "medium" => 1,
        "low" => 2,
        _ => 3,
    }
}

/// One advisory step in a reconciliation plan (Go's `ReconcileStep`): descriptive text, never a
/// runnable command.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ReconcileStep {
    /// jdk, brew, node, python, go, ruby, env.
    pub category: String,
    /// install, upgrade, note.
    pub action: String,
    pub detail: String,
}

fn step(category: &str, action: &str, detail: String) -> ReconcileStep {
    ReconcileStep { category: category.to_string(), action: action.to_string(), detail }
}

/// The ordered, advisory steps that make the `from` toolchain match `to` (Go's `Reconcile`).
/// They name target vendors and releases rather than install commands: the plan is print-only.
pub fn reconcile(from: &Toolchains, to: &Toolchains) -> Vec<ReconcileStep> {
    let mut steps = reconcile_jdks(from, to);
    steps.extend(reconcile_brew(from, to));
    steps.extend(reconcile_runtime("node", &from.node, &to.node));
    steps.extend(reconcile_runtime("python", &from.python, &to.python));
    steps.extend(reconcile_runtime("go", &from.go, &to.go));
    steps.extend(reconcile_runtime("ruby", &from.ruby, &to.ruby));
    steps.extend(reconcile_env(from, to));
    steps
}

/// The first JDK seen per major version, in major order (Go's `jdkByMajor` and `sortedInts`).
fn jdk_by_major(jdks: &[JdkInstall]) -> BTreeMap<i64, &JdkInstall> {
    let mut m = BTreeMap::new();
    for j in jdks {
        m.entry(j.version_major).or_insert(j);
    }
    m
}

fn reconcile_jdks(from: &Toolchains, to: &Toolchains) -> Vec<ReconcileStep> {
    let from_majors = jdk_by_major(&from.jdks);
    let to_majors = jdk_by_major(&to.jdks);
    let mut steps = Vec::new();
    for (m, j) in &to_majors {
        if !from_majors.contains_key(m) {
            steps.push(step(
                "jdk",
                "install",
                format!(
                    "install a JDK {m} to match target (target has {}, vendor {}, via {})",
                    jdk_release(j),
                    or_na(&j.vendor),
                    or_na(&j.source)
                ),
            ));
        }
    }
    for m in from_majors.keys() {
        if !to_majors.contains_key(m) {
            steps.push(step("jdk", "note", format!("you have JDK {m} that the target does not")));
        }
    }
    steps
}

fn reconcile_brew(from: &Toolchains, to: &Toolchains) -> Vec<ReconcileStep> {
    // Go's map keeps the last formula per name.
    let from_f: HashMap<&str, &BrewFormula> = from.brew.formulae.iter().map(|f| (f.name.as_str(), f)).collect();
    let mut tf: Vec<&BrewFormula> = to.brew.formulae.iter().collect();
    tf.sort_by(|a, b| a.name.cmp(&b.name));
    let mut steps = Vec::new();
    for f in tf {
        match from_f.get(f.name.as_str()) {
            None => steps.push(step("brew", "install", format!("install Homebrew formula {} (target {})", f.name, or_na(&f.version)))),
            Some(cur) if !f.version.is_empty() && cur.version != f.version => steps.push(step(
                "brew",
                "upgrade",
                format!("align Homebrew formula {}: target {}, you have {}", f.name, f.version, or_na(&cur.version)),
            )),
            Some(_) => {}
        }
    }
    steps
}

fn reconcile_runtime(lang: &str, from: &[RuntimeInstall], to: &[RuntimeInstall]) -> Vec<ReconcileStep> {
    let tv = active_runtime_version(to);
    let fv = active_runtime_version(from);
    if tv.is_empty() || tv == fv {
        return Vec::new();
    }
    vec![step(lang, "note", format!("target uses {lang} {tv}; you have {}", or_na(fv)))]
}

fn reconcile_env(from: &Toolchains, to: &Toolchains) -> Vec<ReconcileStep> {
    let mut steps = Vec::new();
    if !to.env.java_home.is_empty() && from.env.java_home != to.env.java_home {
        steps.push(step(
            "env",
            "note",
            format!("target JAVA_HOME points at {}; yours is {}", to.env.java_home, or_na(&from.env.java_home)),
        ));
    }
    if !to.active_jvm_manager.is_empty() && from.active_jvm_manager != to.active_jvm_manager {
        steps.push(step(
            "env",
            "note",
            format!("target's active JVM manager is {}; yours is {}", to.active_jvm_manager, or_na(&from.active_jvm_manager)),
        ));
    }
    steps
}

fn active_runtime_version(rs: &[RuntimeInstall]) -> &str {
    rs.iter().find(|r| r.active).or(rs.first()).map_or("", |r| r.version.as_str())
}

fn jdk_release(j: &JdkInstall) -> String {
    if j.release_string.is_empty() {
        format!("{}.{}.{}", j.version_major, j.version_minor, j.version_patch)
    } else {
        j.release_string.clone()
    }
}

fn or_na(s: &str) -> &str {
    if s.is_empty() { "n/a" } else { s }
}

/// One change that co-occurred in the snapshot where a symptom first appeared (Go's `CoChange`).
/// It is correlational context, not an identified cause.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CoChange {
    pub section: String,
    pub kind: String,
    pub key: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub before: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub after: String,
}

/// The outcome of a symptom bisection over a snapshot series (Go's `BisectResult`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BisectResult {
    /// `clean`, `already-firing` or `found`.
    pub status: String,
    pub rule_id: String,
    pub snapshots: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub first_bad_id: String,
    /// Go's `omitempty` never drops a struct: the zero time prints when nothing fired.
    pub first_bad_time: GoTime,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub prev_id: String,
    #[serde(rename = "co_occurring_changes", skip_serializing_if = "Vec::is_empty")]
    pub changes: Vec<CoChange>,
}

/// Go's `fleet.BisectSymptom`: walks an oldest-first series for the first snapshot where
/// `rule_id` fires, then, when there is a predecessor, the changes that co-occurred in it.
/// Snapshots are periodic, so the result is bounded by capture cadence.
pub fn bisect_symptom(series: &[Snapshot], rule_id: &str, catalog: &[Rule]) -> BisectResult {
    let mut r = BisectResult {
        status: "clean".into(),
        rule_id: rule_id.into(),
        snapshots: i64::try_from(series.len()).unwrap_or(i64::MAX),
        first_bad_id: String::new(),
        first_bad_time: GoTime::zero(),
        prev_id: String::new(),
        changes: Vec::new(),
    };
    let Some(first_bad) = series.iter().position(|s| rule_fires(s, rule_id, catalog)) else { return r };
    r.first_bad_id = series[first_bad].id.clone();
    r.first_bad_time = series[first_bad].taken_at;
    if first_bad == 0 {
        // Firing in the oldest snapshot: nothing earlier to compare.
        r.status = "already-firing".into();
        return r;
    }
    r.status = "found".into();
    let prev = &series[first_bad - 1];
    r.prev_id = prev.id.clone();
    for sec in diff::compare(prev, &series[first_bad]).sections {
        for c in sec.changes {
            r.changes.push(CoChange {
                section: sec.name.clone(),
                kind: c.kind.as_str().into(),
                key: c.key,
                before: c.before,
                after: c.after,
            });
        }
    }
    r
}

#[cfg(test)]
mod tests;
