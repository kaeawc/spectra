//! The structural diff between two snapshots (Go's `internal/diff`). Each category has its own
//! equality rule, as in `docs/design/system-inventory.md#diff-semantics`.
//!
//! The result serializes as Go's untagged structs do (`AID`, `Sections`, `Changes`, ...), and a
//! section with no changes prints `"Changes": null`, as Go's never-appended nil slice does. Go
//! orders the changes of a keyed set by key (removed and changed first, then added); so does this.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use spectra_base::gojson::GoTime;
use spectra_host::toolchain::{JdkInstall, RuntimeInstall};
use spectra_macos::updates::InstallEntry;

use crate::snapshot::Snapshot;

/// Classifies one diff entry (Go's `ChangeKind`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChangeKind {
    Added,
    Removed,
    Changed,
}

impl ChangeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ChangeKind::Added => "added",
            ChangeKind::Removed => "removed",
            ChangeKind::Changed => "changed",
        }
    }
}

/// One leaf difference within a category (Go's `Change`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    #[serde(rename = "Kind")]
    pub kind: ChangeKind,
    /// The identity key: bundle ID, formula name, port string, sysctl key, ...
    #[serde(rename = "Key", default)]
    pub key: String,
    /// Empty for [`ChangeKind::Added`].
    #[serde(rename = "Before", default)]
    pub before: String,
    /// Empty for [`ChangeKind::Removed`].
    #[serde(rename = "After", default)]
    pub after: String,
}

/// Changes under one logical category (Go's `Section`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Section {
    #[serde(rename = "Name", default)]
    pub name: String,
    /// `null` when empty: Go's nil slice.
    #[serde(rename = "Changes", serialize_with = "nil_if_empty", default, deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub changes: Vec<Change>,
}

fn nil_if_empty<S: serde::Serializer>(changes: &[Change], serializer: S) -> std::result::Result<S::Ok, S::Error> {
    if changes.is_empty() { serializer.serialize_none() } else { changes.serialize(serializer) }
}

/// The full diff between two snapshots (Go's `Result`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Result {
    #[serde(rename = "AID", default)]
    pub a_id: String,
    #[serde(rename = "BID", default)]
    pub b_id: String,
    #[serde(rename = "Sections", default, deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub sections: Vec<Section>,
}

impl Result {
    /// Go's `HasChanges`: whether any section holds a change.
    pub fn has_changes(&self) -> bool {
        self.sections.iter().any(|s| !s.changes.is_empty())
    }
}

fn change(kind: ChangeKind, key: impl Into<String>, before: impl Into<String>, after: impl Into<String>) -> Change {
    Change { kind, key: key.into(), before: before.into(), after: after.into() }
}

fn section(name: &str, changes: Vec<Change>) -> Section {
    Section { name: name.to_string(), changes }
}

/// Go's `Compare`: the diff of `a` and `b`. Sections with no changes are kept, so callers know
/// which categories were evaluated.
pub fn compare(a: &Snapshot, b: &Snapshot) -> Result {
    Result {
        a_id: a.id.clone(),
        b_id: b.id.clone(),
        sections: vec![
            diff_host(a, b),
            diff_apps(a, b),
            diff_jdks(a, b),
            diff_brew_formulae(a, b),
            diff_active_runtimes(a, b),
            diff_listening_ports(a, b),
            diff_vpn(a, b),
            diff_path_dirs(a, b),
            diff_system_limits(a, b),
            diff_sysctls(a, b),
            diff_install_history(a, b),
        ],
    }
}

fn diff_host(a: &Snapshot, b: &Snapshot) -> Section {
    let (ha, hb) = (&a.host, &b.host);
    let fields = [
        ("hostname", ha.hostname.clone(), hb.hostname.clone()),
        ("os_version", ha.os_version.clone(), hb.os_version.clone()),
        ("os_build", ha.os_build.clone(), hb.os_build.clone()),
        ("cpu_brand", ha.cpu_brand.clone(), hb.cpu_brand.clone()),
        ("cpu_cores", ha.cpu_cores.to_string(), hb.cpu_cores.to_string()),
        ("ram_bytes", ha.ram_bytes.to_string(), hb.ram_bytes.to_string()),
        ("memory.compressor_occupied", ha.memory.compressor_occupied.to_string(), hb.memory.compressor_occupied.to_string()),
        ("memory.compressor_stored", ha.memory.compressor_stored.to_string(), hb.memory.compressor_stored.to_string()),
        ("memory.swap_used", ha.memory.swap.used_bytes.to_string(), hb.memory.swap.used_bytes.to_string()),
        ("memory.pressure_level", ha.memory.pressure_level.as_str().to_string(), hb.memory.pressure_level.as_str().to_string()),
        ("time_machine.destinations", tm_destination_keys(a).join(","), tm_destination_keys(b).join(",")),
        ("time_machine.local_snapshots", tm_snapshot_keys(a).join(","), tm_snapshot_keys(b).join(",")),
        ("arch", ha.architecture.clone(), hb.architecture.clone()),
        ("spectra_version", ha.spectra_version.clone(), hb.spectra_version.clone()),
    ];
    let changes = fields
        .into_iter()
        .filter(|(_, before, after)| before != after)
        .map(|(key, before, after)| change(ChangeKind::Changed, key, before, after))
        .collect();
    section("host", changes)
}

/// Each destination's ID, else its name, else its mount point; destinations with none are
/// skipped.
fn tm_destination_keys(s: &Snapshot) -> Vec<String> {
    let Some(tm) = &s.host.time_machine else { return Vec::new() };
    let mut keys: Vec<String> = tm
        .destinations
        .iter()
        .map(|d| [&d.id, &d.name, &d.mount_point].into_iter().find(|k| !k.is_empty()).cloned().unwrap_or_default())
        .filter(|k| !k.is_empty())
        .collect();
    keys.sort();
    keys
}

fn tm_snapshot_keys(s: &Snapshot) -> Vec<String> {
    let Some(tm) = &s.host.time_machine else { return Vec::new() };
    let mut keys: Vec<String> = tm.local_snapshots.iter().filter(|l| !l.name.is_empty()).map(|l| l.name.clone()).collect();
    keys.sort();
    keys
}

struct AppInfo<'a> {
    version: &'a str,
    hardened_runtime: bool,
    gatekeeper_status: &'a str,
    team_id: &'a str,
}

/// The apps by bundle ID, falling back to path; a later app with the same key replaces an
/// earlier one.
fn app_map(s: &Snapshot) -> BTreeMap<&str, AppInfo<'_>> {
    let mut map = BTreeMap::new();
    for r in s.apps.iter().flatten() {
        let key = if r.bundle_id.is_empty() { r.path.as_str() } else { r.bundle_id.as_str() };
        map.insert(
            key,
            AppInfo {
                version: &r.app_version,
                hardened_runtime: r.hardened_runtime,
                gatekeeper_status: &r.gatekeeper_status,
                team_id: &r.team_id,
            },
        );
    }
    map
}

fn bool_string(v: bool) -> &'static str {
    if v { "true" } else { "false" }
}

fn unsigned_if_empty(team: &str) -> &str {
    if team.is_empty() { "(unsigned)" } else { team }
}

/// Matches by bundle ID (path when there is none): added, removed, version-changed and
/// security-changed apps.
fn diff_apps(a: &Snapshot, b: &Snapshot) -> Section {
    let (map_a, map_b) = (app_map(a), app_map(b));
    let mut changes = Vec::new();
    for (&k, ia) in &map_a {
        let Some(ib) = map_b.get(k) else {
            changes.push(change(ChangeKind::Removed, k, ia.version, ""));
            continue;
        };
        if ia.version != ib.version {
            changes.push(change(ChangeKind::Changed, k, ia.version, ib.version));
        }
        if ia.hardened_runtime != ib.hardened_runtime {
            changes.push(change(
                ChangeKind::Changed,
                format!("{k}:hardened-runtime"),
                bool_string(ia.hardened_runtime),
                bool_string(ib.hardened_runtime),
            ));
        }
        if ia.gatekeeper_status != ib.gatekeeper_status && !ia.gatekeeper_status.is_empty() && !ib.gatekeeper_status.is_empty() {
            changes.push(change(ChangeKind::Changed, format!("{k}:gatekeeper"), ia.gatekeeper_status, ib.gatekeeper_status));
        }
        if ia.team_id != ib.team_id {
            changes.push(change(ChangeKind::Changed, format!("{k}:team-id"), unsigned_if_empty(ia.team_id), unsigned_if_empty(ib.team_id)));
        }
    }
    for (&k, ib) in &map_b {
        if !map_a.contains_key(k) {
            changes.push(change(ChangeKind::Added, k, "", ib.version));
        }
    }
    section("apps", changes)
}

type JdkKey = (i64, i64, i64, String);

fn jdk_map(s: &Snapshot) -> BTreeMap<JdkKey, &JdkInstall> {
    s.toolchains.jdks.iter().map(|j| ((j.version_major, j.version_minor, j.version_patch, j.vendor.clone()), j)).collect()
}

/// Matches by (major.minor.patch, vendor): the same identity at a different path is compatible,
/// a different identity is drift.
fn diff_jdks(a: &Snapshot, b: &Snapshot) -> Section {
    let label = |j: &JdkInstall| format!("{}.{}.{}/{}@{}", j.version_major, j.version_minor, j.version_patch, j.vendor, j.source);
    let (set_a, set_b) = (jdk_map(a), jdk_map(b));
    let mut changes = Vec::new();
    for (k, ja) in &set_a {
        if !set_b.contains_key(k) {
            changes.push(change(ChangeKind::Removed, label(ja), ja.path.as_str(), ""));
        }
    }
    for (k, jb) in &set_b {
        if !set_a.contains_key(k) {
            changes.push(change(ChangeKind::Added, label(jb), "", jb.path.as_str()));
        }
    }
    section("jdks", changes)
}

fn formula_map(s: &Snapshot) -> BTreeMap<&str, &str> {
    s.toolchains.brew.formulae.iter().map(|f| (f.name.as_str(), f.version.as_str())).collect()
}

/// Matches by formula name: added, removed and version-changed.
fn diff_brew_formulae(a: &Snapshot, b: &Snapshot) -> Section {
    let (map_a, map_b) = (formula_map(a), formula_map(b));
    let mut changes = Vec::new();
    for (&name, &va) in &map_a {
        match map_b.get(name) {
            None => changes.push(change(ChangeKind::Removed, name, va, "")),
            Some(&vb) if va != vb => changes.push(change(ChangeKind::Changed, name, va, vb)),
            Some(_) => {}
        }
    }
    for (&name, &vb) in &map_b {
        if !map_a.contains_key(name) {
            changes.push(change(ChangeKind::Added, name, "", vb));
        }
    }
    section("brew_formulae", changes)
}

fn port_keys(s: &Snapshot) -> std::collections::BTreeSet<String> {
    s.network.listening_ports.iter().map(|p| format!("{}:{}", p.proto, p.port)).collect()
}

/// Matches by (proto, port): added and removed.
fn diff_listening_ports(a: &Snapshot, b: &Snapshot) -> Section {
    let (set_a, set_b) = (port_keys(a), port_keys(b));
    let mut changes: Vec<Change> = set_a.difference(&set_b).map(|k| change(ChangeKind::Removed, k.as_str(), "", "")).collect();
    changes.extend(set_b.difference(&set_a).map(|k| change(ChangeKind::Added, k.as_str(), "", "")));
    section("listening_ports", changes)
}

/// Reports when the VPN's active state changes.
fn diff_vpn(a: &Snapshot, b: &Snapshot) -> Section {
    let (before, after) = (a.network.vpn_active, b.network.vpn_active);
    let changes =
        if before == after { Vec::new() } else { vec![change(ChangeKind::Changed, "vpn_active", bool_string(before), bool_string(after))] };
    section("vpn", changes)
}

/// The position of each directory; a repeated one keeps its last.
fn positions(dirs: &[String]) -> BTreeMap<&str, usize> {
    dirs.iter().enumerate().map(|(i, d)| (d.as_str(), i)).collect()
}

/// Sequence-compares the `PATH` directories: order matters for shadowing.
fn diff_path_dirs(a: &Snapshot, b: &Snapshot) -> Section {
    let (pa, pb) = (&a.toolchains.env.path_dirs, &b.toolchains.env.path_dirs);
    let (pos_a, pos_b) = (positions(pa), positions(pb));
    let mut changes = Vec::new();
    for d in pa {
        if !pos_b.contains_key(d.as_str()) {
            changes.push(change(ChangeKind::Removed, d.as_str(), format!("pos {}", pos_a[d.as_str()]), ""));
        }
    }
    for d in pb {
        match pos_a.get(d.as_str()) {
            None => changes.push(change(ChangeKind::Added, d.as_str(), "", format!("pos {}", pos_b[d.as_str()]))),
            Some(&from) if from != pos_b[d.as_str()] => {
                changes.push(change(ChangeKind::Changed, d.as_str(), format!("pos {from}"), format!("pos {}", pos_b[d.as_str()])));
            }
            Some(_) => {}
        }
    }
    section("path_dirs", changes)
}

/// Compares every key that appears in either snapshot.
fn diff_sysctls(a: &Snapshot, b: &Snapshot) -> Section {
    let mut changes = Vec::new();
    for (k, va) in &a.sysctls {
        match b.sysctls.get(k) {
            None => changes.push(change(ChangeKind::Removed, k.as_str(), va.as_str(), "")),
            Some(vb) if va != vb => changes.push(change(ChangeKind::Changed, k.as_str(), va.as_str(), vb.as_str())),
            Some(_) => {}
        }
    }
    for (k, vb) in &b.sysctls {
        if !a.sysctls.contains_key(k) {
            changes.push(change(ChangeKind::Added, k.as_str(), "", vb.as_str()));
        }
    }
    section("sysctls", changes)
}

fn diff_system_limits(a: &Snapshot, b: &Snapshot) -> Section {
    let (la, lb) = (&a.system_limits, &b.system_limits);
    let rows = [
        ("pty", la.pty.pct, lb.pty.pct),
        ("files", la.files.pct, lb.files.pct),
        ("procs", la.procs.pct, lb.procs.pct),
        ("procs_per_uid", la.procs_per_uid.pct, lb.procs_per_uid.pct),
    ];
    let changes = rows
        .into_iter()
        .filter_map(|(name, before, after)| {
            let (before, after) = (format!("{before:.1}"), format!("{after:.1}"));
            (before != after).then(|| change(ChangeKind::Changed, format!("{name}:pct"), before, after))
        })
        .collect();
    section("system_limits", changes)
}

fn install_entries(s: &Snapshot) -> &[InstallEntry] {
    s.updates.history.entries.as_deref().unwrap_or_default()
}

/// Go's `time.Time.Format` of `t` with `2006-01-02 15:04:05`, in its own offset.
fn format_date(t: &GoTime) -> String {
    let dt = t.offset.to_datetime(t.instant);
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", dt.year(), dt.month(), dt.day(), dt.hour(), dt.minute(), dt.second())
}

/// Go's `installEntryKey`: the identity of one install, the date in UTC.
fn install_entry_key(e: &InstallEntry) -> String {
    let date = GoTime::utc(e.install_date.instant);
    [e.name.clone(), e.version.clone(), e.source.clone(), date.to_string(), e.package_ids.join(",")].join("\0")
}

fn install_entry_label(e: &InstallEntry) -> String {
    let mut parts = vec![format_date(&e.install_date)];
    if !e.version.is_empty() {
        parts.push(format!("version {}", e.version));
    }
    if !e.source.is_empty() {
        parts.push(e.source.clone());
    }
    parts.join(" \u{b7} ")
}

/// New install-history entries in `b`, in its order.
fn diff_install_history(a: &Snapshot, b: &Snapshot) -> Section {
    let seen: std::collections::HashSet<String> = install_entries(a).iter().map(install_entry_key).collect();
    let changes = install_entries(b)
        .iter()
        .filter(|e| !seen.contains(&install_entry_key(e)))
        .map(|e| change(ChangeKind::Added, e.name.as_str(), "", install_entry_label(e)))
        .collect();
    section("install_history", changes)
}

fn active_version(runtimes: &[RuntimeInstall]) -> &str {
    runtimes.iter().find(|r| r.active).map_or("", |r| r.version.as_str())
}

/// Compares the active version of each language runtime: node, python, go and ruby.
fn diff_active_runtimes(a: &Snapshot, b: &Snapshot) -> Section {
    let (ta, tb) = (&a.toolchains, &b.toolchains);
    let langs = [("node", &ta.node, &tb.node), ("python", &ta.python, &tb.python), ("go", &ta.go, &tb.go), ("ruby", &ta.ruby, &tb.ruby)];
    let mut changes = Vec::new();
    for (name, ra, rb) in langs {
        let (va, vb) = (active_version(ra), active_version(rb));
        if va == vb {
            continue;
        }
        changes.push(match (va.is_empty(), vb.is_empty()) {
            (true, false) => change(ChangeKind::Added, name, "", vb),
            (false, true) => change(ChangeKind::Removed, name, va, ""),
            _ => change(ChangeKind::Changed, name, va, vb),
        });
    }
    section("active_runtimes", changes)
}

#[cfg(test)]
mod tests;
