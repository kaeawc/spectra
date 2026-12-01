//! `backup.destinationless_scheduler_leak` (Go's `backup_facts.go`).

use spectra_host::process::Info as ProcessInfo;
use spectra_host::storagestate::{SnapshotKind, Volume};
use spectra_macos::services::LaunchJob;
use spectra_store::snapshot::Snapshot;

use super::gofmt::format_bytes;
use super::jvm_rules::finding;
use super::types::{Rule, Severity};

/// Go's `BackupFacts`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct BackupFacts {
    pub tm_destination_count: usize,
    pub backupd_auto_loaded: bool,
    pub has_msu_prepare_snapshot: bool,
    pub fseventsd_rss_bytes: i64,
    pub uptime_hours: f64,
}

const FSEVENTSD_CRITICAL_RSS_BYTES: i64 = 2 * 1024 * 1024 * 1024;

/// Go's `BackupFactsFor`.
pub fn backup_facts_for(s: &Snapshot) -> BackupFacts {
    BackupFacts {
        tm_destination_count: s.host.time_machine.as_ref().map_or(0, |tm| tm.destinations.len()),
        backupd_auto_loaded: backupd_auto_loaded(s.services.jobs()),
        has_msu_prepare_snapshot: has_msu_prepare_snapshot(&s.storage.volumes),
        fseventsd_rss_bytes: largest_process_by_name(&s.processes, "fseventsd").map_or(0, process_rss_bytes),
        uptime_hours: s.host.uptime_seconds as f64 / 3600.0,
    }
}

pub(crate) fn backup_destinationless_scheduler_leak() -> Rule {
    Rule::new("backup.destinationless_scheduler_leak", Severity::Medium, |s: &Snapshot| {
        let facts = backup_facts_for(s);
        if facts.tm_destination_count != 0 || !facts.backupd_auto_loaded || !facts.has_msu_prepare_snapshot {
            return Vec::new();
        }
        let severity = if facts.fseventsd_rss_bytes > FSEVENTSD_CRITICAL_RSS_BYTES { Severity::High } else { Severity::Medium };
        vec![finding(
            "backup.destinationless_scheduler_leak",
            severity,
            "Time Machine scheduler".into(),
            format!(
                "backupd is scheduled with no destination on a Mac with a staged macOS upgrade. This is a known fseventsd memory-leak pattern; fseventsd is currently {} RSS.",
                format_bytes(facts.fseventsd_rss_bytes)
            ),
            "Remediation: `sudo tmutil disable` (or configure a destination) and `sudo killall -HUP fseventsd`.".into(),
        )]
    })
    .with_meta(
        "backupd-auto is loaded with no Time Machine destination while an MSUPrepare snapshot is present.",
        "Configure a Time Machine destination, or run `sudo tmutil disable` and `sudo killall -HUP fseventsd`.",
    )
}

fn backupd_auto_loaded(jobs: &[LaunchJob]) -> bool {
    jobs.iter().any(|j| j.label == "com.apple.backupd-auto" && (j.pid > 0 || !j.plist_path.is_empty()))
}

fn has_msu_prepare_snapshot(volumes: &[Volume]) -> bool {
    volumes
        .iter()
        .flat_map(|v| &v.snapshots)
        .any(|s| s.kind == SnapshotKind::MsuPrepare || s.name == "com.apple.os.update-MSUPrepareUpdate")
}

fn largest_process_by_name<'a>(processes: &'a [ProcessInfo], name: &str) -> Option<&'a ProcessInfo> {
    let mut largest: Option<&ProcessInfo> = None;
    for proc in processes {
        let matches = proc.command == name || proc.bsd_name == name || proc.full_command_line.contains(name);
        if !matches || proc.rss_kib <= largest.map_or(0, |p| p.rss_kib) {
            continue;
        }
        largest = Some(proc);
    }
    largest
}

fn process_rss_bytes(proc: &ProcessInfo) -> i64 {
    if proc.rss_kib <= 0 { 0 } else { proc.rss_kib.wrapping_mul(1024) }
}
