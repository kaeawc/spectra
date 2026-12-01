//! Storage, Spotlight and update rules (Go's `storage_facts.go`, `storage_footprint.go` and
//! `update_facts.go`).

use std::sync::Arc;

use spectra_base::clock::Clock;
use spectra_base::gojson::GoTime;
use spectra_host::process::Info as ProcessInfo;
use spectra_host::storagestate::{
    AREA_CORE_SIMULATOR, AREA_DERIVED_DATA, AREA_IOS_DEVICE_SUPPORT, Mount, SnapshotKind, SpotlightStatus, SpotlightVolume, State,
};
use spectra_macos::updates::{InstallLogEntry, MajorUpdatePrepared, parse_major_update_prepared, parse_os_controller_transition};
use spectra_store::snapshot::Snapshot;

use super::gofmt::{date, fixed};
use super::jvm_rules::finding;
use super::types::{Finding, Rule, Severity};

const NANOS_PER_HOUR: i128 = 3_600_000_000_000;
const STAGED_MAJOR_UPDATE_AGE: i128 = 7 * 24 * NANOS_PER_HOUR;
const LARGE_SPOTLIGHT_RSS_KIB: i64 = 1024 * 1024;
const STALE_MAJOR_PREPARED_AGE: i128 = 30 * 24 * NANOS_PER_HOUR;

fn nanos_since(now: jiff::Timestamp, then: &GoTime) -> i128 {
    // Go's Time.Sub saturates at the Duration range.
    let d = now.as_nanosecond() - then.instant.as_nanosecond();
    d.clamp(i128::from(i64::MIN), i128::from(i64::MAX))
}

pub(crate) fn storage_staged_major_update(clock: Arc<dyn Clock>) -> Rule {
    Rule::new("storage.staged_major_update", Severity::Info, move |s: &Snapshot| staged_major_update_findings(s, clock.now())).with_meta(
        "A staged macOS upgrade snapshot has been sitting on disk for more than 7 days.",
        "Run `spectra storage --snapshots` and configure or run Time Machine before continuing the macOS upgrade.",
    )
}

pub(crate) fn storage_data_volume_near_full() -> Rule {
    Rule::new("storage.data_volume_near_full", Severity::Medium, |s: &Snapshot| {
        s.storage
            .mounts
            .iter()
            .filter(|m| m.apfs_role == "data" && m.capacity.used_percent > 90.0)
            .map(|m| capacity_finding("storage.data_volume_near_full", Severity::Medium, m, "APFS Data volume is more than 90% full."))
            .collect()
    })
    .with_meta("APFS data volume is more than 90% full.", "Run `spectra storage` and free space on the Data volume.")
}

pub(crate) fn storage_system_volume_near_full() -> Rule {
    Rule::new("storage.system_volume_near_full", Severity::High, |s: &Snapshot| {
        s.storage
            .mounts
            .iter()
            .filter(|m| m.apfs_role == "system" && m.capacity.used_percent > 95.0)
            .map(|m| capacity_finding("storage.system_volume_near_full", Severity::High, m, "APFS system volume is more than 95% full."))
            .collect()
    })
    .with_meta(
        "APFS system volume is more than 95% full.",
        "Run `spectra storage`; verify staged macOS updates and system volume snapshots.",
    )
}

pub(crate) fn spotlight_large_resident_indexer() -> Rule {
    Rule::new("spotlight.large_resident_indexer", Severity::Medium, |s: &Snapshot| {
        let uptime_hours = s.host.uptime_seconds as f64 / 3600.0;
        if uptime_hours <= 6.0 || !spotlight_enabled(&s.storage.spotlight) {
            return Vec::new();
        }
        let Some(proc) = largest_mds_stores(&s.processes) else { return Vec::new() };
        if proc.rss_kib <= LARGE_SPOTLIGHT_RSS_KIB {
            return Vec::new();
        }
        vec![finding(
            "spotlight.large_resident_indexer",
            Severity::Medium,
            format!("PID {} (mds_stores)", proc.pid),
            format!(
                "Spotlight indexer has accumulated {} GiB RSS after {}h uptime; index may be corrupt.",
                fixed(proc.rss_kib as f64 / (1024.0 * 1024.0), 1),
                fixed(uptime_hours, 1)
            ),
            "Run `spectra storage --spotlight`; if indexing remains stuck, consider `sudo mdutil -E <volume>`.".into(),
        )]
    })
    .with_meta(
        "Spotlight indexer RSS exceeds 1 GiB after 6h uptime while indexing is enabled.",
        "Run `spectra storage --spotlight`; if indexing remains stuck, consider `sudo mdutil -E <volume>`.",
    )
}

fn capacity_finding(rule_id: &str, severity: Severity, mount: &Mount, message: &str) -> Finding {
    finding(
        rule_id,
        severity,
        mount.mount_point.clone(),
        message.to_string(),
        "Run `spectra storage` to inspect mount capacity, flags, and APFS role.".into(),
    )
}

fn spotlight_enabled(volumes: &[SpotlightVolume]) -> bool {
    volumes.iter().any(|v| v.status == SpotlightStatus::Enabled)
}

fn largest_mds_stores(processes: &[ProcessInfo]) -> Option<&ProcessInfo> {
    let mut largest: Option<&ProcessInfo> = None;
    for proc in processes {
        let is_mds = proc.command == "mds_stores" || proc.bsd_name == "mds_stores" || proc.full_command_line.contains("mds_stores");
        if !is_mds || proc.rss_kib <= largest.map_or(0, |p| p.rss_kib) {
            continue;
        }
        largest = Some(proc);
    }
    largest
}

/// Go's `stagedMajorUpdateFindings`.
pub(crate) fn staged_major_update_findings(s: &Snapshot, now: jiff::Timestamp) -> Vec<Finding> {
    if has_latest_time_machine_backup(s) {
        return Vec::new();
    }
    for volume in &s.storage.volumes {
        for snap in &volume.snapshots {
            if snap.kind != SnapshotKind::MsuPrepare || snap.created_at.is_zero() {
                continue;
            }
            if nanos_since(now, &snap.created_at) <= STAGED_MAJOR_UPDATE_AGE {
                continue;
            }
            return vec![finding(
                "storage.staged_major_update",
                Severity::Info,
                volume.mount_point.clone(),
                "Staged macOS upgrade has been sitting on disk for >7 days. On Macs without a Time Machine destination this can drive an fseventsd leak.".into(),
                "Run `spectra storage --snapshots`; configure a Time Machine destination or complete/cancel the staged macOS upgrade.".into(),
            )];
        }
    }
    Vec::new()
}

fn has_latest_time_machine_backup(s: &Snapshot) -> bool {
    s.host.time_machine.as_ref().is_some_and(|tm| tm.destinations.iter().any(|d| !d.last_backup.is_zero()))
}

pub(crate) fn updates_stale_major_prepared(clock: Arc<dyn Clock>) -> Rule {
    Rule::new("updates.stale_major_prepared", Severity::Info, move |s: &Snapshot| {
        let now = if s.taken_at.is_zero() { clock.now() } else { s.taken_at.instant };
        stale_major_prepared_findings(s, now)
    })
    .with_meta(
        "A prepared major macOS update is older than 30 days without a matching OS transition.",
        "Run `spectra updates --since 30d`; complete the update or remove the pending update with explicit admin approval.",
    )
}

fn stale_major_prepared_findings(s: &Snapshot, now: jiff::Timestamp) -> Vec<Finding> {
    let entries: &[InstallLogEntry] = s.updates.entries.as_deref().unwrap_or(&[]);
    let transitions: Vec<String> = entries
        .iter()
        .filter_map(|e| parse_os_controller_transition(&e.message))
        .map(|t| t.current_label)
        .filter(|l| !l.is_empty())
        .collect();
    let mut out = Vec::new();
    for entry in entries {
        let Some(mut prepared) = parse_major_update_prepared(&entry.message) else { continue };
        prepared.prepared_at = entry.timestamp;
        if nanos_since(now, &prepared.prepared_at) <= STALE_MAJOR_PREPARED_AGE || transition_matches(&transitions, &prepared) {
            continue;
        }
        out.push(finding(
            "updates.stale_major_prepared",
            Severity::Info,
            prepared.asset_id.clone(),
            format!(
                "Prepared major macOS update {} {} has been staged since {} with no matching OS transition.",
                prepared.title,
                prepared.version,
                date(&prepared.prepared_at)
            ),
            "Run `spectra updates --since 30d`; complete the update or remove the pending update with explicit admin approval.".into(),
        ));
    }
    out
}

fn transition_matches(labels: &[String], prepared: &MajorUpdatePrepared) -> bool {
    labels.iter().any(|l| l.contains(prepared.version.as_str()) || l.contains(prepared.title.as_str()))
}

const ONE_GIB: i64 = 1 << 30;
const STORAGE_FOOTPRINT_RULE_ID: &str = "library-storage-footprint";

struct ReclaimableArea {
    area: &'static str,
    path: String,
    threshold: i64,
    fix: &'static str,
}

fn footprint_areas() -> [ReclaimableArea; 4] {
    [
        ReclaimableArea {
            area: AREA_DERIVED_DATA,
            path: format!("~/Library/{AREA_DERIVED_DATA}"),
            threshold: 10 * ONE_GIB,
            fix: "delete ~/Library/Developer/Xcode/DerivedData (Xcode rebuilds it on the next build)",
        },
        ReclaimableArea {
            area: AREA_CORE_SIMULATOR,
            path: format!("~/Library/{AREA_CORE_SIMULATOR}"),
            threshold: 20 * ONE_GIB,
            fix: "run `xcrun simctl delete unavailable` and remove unused runtimes in Xcode > Settings > Platforms",
        },
        ReclaimableArea {
            area: AREA_IOS_DEVICE_SUPPORT,
            path: format!("~/Library/{AREA_IOS_DEVICE_SUPPORT}"),
            threshold: 10 * ONE_GIB,
            fix: "delete old OS versions under ~/Library/Developer/Xcode/iOS DeviceSupport (re-copied when that device reconnects)",
        },
        ReclaimableArea {
            area: "",
            path: "~/Library/Caches".into(),
            threshold: 10 * ONE_GIB,
            fix: "clear the ~/Library/Caches entries cache-triage classifies as safe",
        },
    ]
}

/// Go's `ruleStorageFootprint`: regenerable `~/Library` areas over their thresholds.
pub(crate) fn storage_footprint() -> Rule {
    Rule::new(STORAGE_FOOTPRINT_RULE_ID, Severity::Low, |s: &Snapshot| {
        let offenders = storage_offenders(&s.storage);
        if offenders.is_empty() {
            return Vec::new();
        }
        let total: i64 = offenders.iter().map(|o| o.1).sum();
        let parts: Vec<String> = offenders.iter().map(|o| format!("{} {}", o.0, format_gib(o.1))).collect();
        let fixes: Vec<&str> = offenders.iter().map(|o| o.2).collect();
        let mut msg = format!("{} of regenerable ~/Library data is over threshold: {}.", format_gib(total), parts.join(", "));
        let age = footprint_age(s);
        if !age.is_empty() {
            msg.push_str(&format!(" {age}."));
        }
        vec![finding(
            STORAGE_FOOTPRINT_RULE_ID,
            Severity::Low,
            "~/Library".into(),
            msg,
            format!("Run `spectra storage cache-triage` to see what is safe to reclaim, then: {}.", fixes.join("; ")),
        )]
    })
    .with_meta(
        "Regenerable ~/Library data (DerivedData, CoreSimulator, iOS DeviceSupport, Caches) is over its threshold.",
        "Run `spectra storage cache-triage`, then clear the named areas.",
    )
}

fn storage_offenders(st: &State) -> Vec<(String, i64, &'static str)> {
    // Go fills a map seeded with "" => AppCachesBytes from the slice, so a later duplicate name
    // wins, and an entry named "" replaces the caches size.
    let size_of = |area: &str| -> i64 {
        let found = st.user_library_reclaimable.iter().rev().find(|r| r.name == area).map(|r| r.bytes);
        found.unwrap_or(if area.is_empty() { st.app_caches_bytes } else { 0 })
    };
    let mut out = Vec::new();
    for a in footprint_areas() {
        if a.area.is_empty() && st.user_library_bytes == 0 {
            continue;
        }
        let b = size_of(a.area);
        if b >= a.threshold {
            out.push((a.path, b, a.fix));
        }
    }
    out.sort_by_key(|o| std::cmp::Reverse(o.1));
    out
}

fn format_gib(b: i64) -> String {
    format!("{} GiB", fixed(b as f64 / ONE_GIB as f64, 1))
}

/// Go's `footprintAge`: "Measured 3h ago", or "" when either time is unknown.
pub(crate) fn footprint_age(s: &Snapshot) -> String {
    let as_of = &s.storage.user_footprint_as_of;
    if as_of.is_zero() || s.taken_at.is_zero() {
        return String::new();
    }
    let age = nanos_since(s.taken_at.instant, as_of);
    const MINUTE: i128 = 60_000_000_000;
    if age < MINUTE {
        "Measured just now".into()
    } else if age < NANOS_PER_HOUR {
        format!("Measured {}m ago", age / MINUTE)
    } else if age < 48 * NANOS_PER_HOUR {
        format!("Measured {}h ago", age / NANOS_PER_HOUR)
    } else {
        format!("Measured {}d ago", age / (24 * NANOS_PER_HOUR))
    }
}
