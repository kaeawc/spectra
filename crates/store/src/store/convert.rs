//! Snapshot to store rows (Go's `convert.go`).

use spectra_base::gojson;

use super::{AppInput, GrantedPermRow, LoginItemRow, ProcessSnapshotRow, SnapshotInput};
use crate::snapshot::Snapshot;

/// Go's `FromSnapshot`: the snapshot as a [`SnapshotInput`], its full JSON included. The
/// machine id falls back to the hostname.
pub fn from_snapshot(s: &Snapshot) -> SnapshotInput {
    let machine_uuid = if s.host.machine_uuid.is_empty() { s.host.hostname.clone() } else { s.host.machine_uuid.clone() };
    let apps = s.apps.as_deref().unwrap_or_default().iter().map(from_result).collect();
    SnapshotInput {
        id: s.id.clone(),
        machine_uuid,
        taken_at: s.taken_at,
        kind: s.kind.clone(),
        tag: s.tag.clone(),
        name: String::new(),
        spectra_ver: s.host.spectra_version.clone(),
        hostname: s.host.hostname.clone(),
        os_name: s.host.os_name.clone(),
        os_version: s.host.os_version.clone(),
        os_build: s.host.os_build.clone(),
        cpu_brand: s.host.cpu_brand.clone(),
        cpu_cores: s.host.cpu_cores,
        ram_bytes: s.host.ram_bytes,
        architecture: s.host.architecture.clone(),
        apps,
        snapshot_json: gojson::to_vec(s).unwrap_or_default(),
    }
}

/// Go's `ProcessesFromSnapshot`.
pub fn processes_from_snapshot(s: &Snapshot) -> Vec<ProcessSnapshotRow> {
    s.processes
        .iter()
        .map(|p| ProcessSnapshotRow {
            pid: p.pid,
            ppid: p.ppid,
            command: p.command.clone(),
            rss_kib: p.rss_kib,
            cpu_pct: p.cpu_pct,
            app_path: p.app_path.clone(),
        })
        .collect()
}

/// Go's `LoginItemsFromSnapshot`: every app's login items.
pub fn login_items_from_snapshot(s: &Snapshot) -> Vec<LoginItemRow> {
    let apps = s.apps.as_deref().unwrap_or_default();
    apps.iter()
        .flat_map(|r| {
            r.login_items.iter().map(move |li| LoginItemRow {
                snapshot_id: String::new(),
                bundle_id: r.bundle_id.clone(),
                plist_path: li.path.clone(),
                label: li.label.clone(),
                scope: li.scope.clone(),
                daemon: li.daemon,
                run_at_load: li.run_at_load,
                keep_alive: li.keep_alive,
            })
        })
        .collect()
}

/// Go's `GrantedPermsFromSnapshot`: every app's TCC grants.
pub fn granted_perms_from_snapshot(s: &Snapshot) -> Vec<GrantedPermRow> {
    let apps = s.apps.as_deref().unwrap_or_default();
    apps.iter()
        .flat_map(|r| {
            r.granted_permissions.iter().map(move |svc| GrantedPermRow {
                snapshot_id: String::new(),
                bundle_id: r.bundle_id.clone(),
                service: svc.clone(),
            })
        })
        .collect()
}

fn from_result(r: &spectra_macos::detect::Result) -> AppInput {
    AppInput {
        bundle_id: r.bundle_id.clone(),
        app_name: app_name(&r.path),
        app_path: r.path.clone(),
        ui: r.ui.clone(),
        runtime: r.runtime.clone(),
        packaging: r.packaging.clone(),
        confidence: r.confidence.clone(),
        app_version: r.app_version.clone(),
        architectures: r.architectures.clone(),
        result_json: gojson::to_vec(r).unwrap_or_default(),
    }
}

/// Go's `appName`: `filepath.Base(path)` without `.app`.
pub(crate) fn app_name(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    let base = if trimmed.is_empty() { if path.is_empty() { "." } else { "/" } } else { trimmed.rsplit('/').next().unwrap_or(trimmed) };
    base.strip_suffix(".app").unwrap_or(base).to_string()
}
