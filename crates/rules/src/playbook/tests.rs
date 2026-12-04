//! Ported from `internal/playbook/playbook_test.go` and `fseventsd_test.go`.

use spectra_base::gojson::GoDuration;
use spectra_host::memstate::{MemoryState, SwapUsage};
use spectra_host::process::Info as ProcessInfo;
use spectra_host::storagestate::snapshots::SnapshotKind;
use spectra_host::storagestate::{ApfsSnapshot, State as StorageState, Volume};
use spectra_macos::logquery::{LogEntry, LogResult};
use spectra_macos::services::{LaunchInventory, LaunchJob};
use spectra_macos::timemachine::TimeMachineState;
use spectra_store::snapshot::{HostInfo, Snapshot};

use super::*;

#[test]
fn default_catalog_contains_expected_playbooks() {
    let ids: Vec<String> = default_catalog().list().into_iter().map(|p| p.id).collect();
    assert_eq!(ids, ["fseventsd-leak", "jvm-memory", "network-failure", "storage-bloat", "terminal-spawning", "toolchain-drift"]);
}

#[test]
fn default_catalog_definitions_validate() {
    for pb in default_catalog().list() {
        validate(&pb).unwrap_or_else(|e| panic!("validate {}: {e}", pb.id));
        assert!(!pb.references().is_empty(), "{} has no references", pb.id);
        assert!(pb.steps().iter().any(|s| !s.commands().is_empty()), "{} has no commands", pb.id);
    }
}

fn valid_playbook(id: &str) -> Playbook {
    Playbook {
        id: id.into(),
        title: "Title".into(),
        symptom: "Symptom".into(),
        steps: Some(vec![Step {
            id: "step".into(),
            title: "Step".into(),
            commands: Some(vec![Command { args: Some(vec!["jvm".into()]), ..Command::default() }]),
            ..Step::default()
        }]),
        ..Playbook::default()
    }
}

#[test]
fn static_catalog_rejects_duplicate_ids() {
    let err = StaticCatalog::new(vec![valid_playbook("same"), valid_playbook("same")]).expect_err("duplicate");
    assert_eq!(err, "duplicate playbook id \"same\"");
}

#[test]
fn validate_rejects_empty_command() {
    let mut pb = valid_playbook("bad");
    pb.steps.as_mut().expect("steps")[0].commands = Some(vec![Command::default()]);
    assert_eq!(validate(&pb), Err("playbook \"bad\" step \"step\" has an empty command".to_string()));
}

#[test]
fn catalog_returns_copies() {
    let c = StaticCatalog::new(vec![valid_playbook("one")]).expect("catalog");
    let mut rows = c.list();
    rows[0].id = "mutated".into();
    assert_eq!(c.get("one").map(|p| p.id), Some("one".to_string()));
}

const GIB: u64 = 1024 * 1024 * 1024;

fn incident_snapshot() -> Snapshot {
    Snapshot {
        id: "incident-2026-05-fseventsd".into(),
        kind: "live".into(),
        host: HostInfo {
            hostname: "incident-mac".into(),
            memory: MemoryState {
                physical_bytes: 128 * GIB,
                compressor_occupied: 70 * GIB,
                compressor_stored: 80 * GIB,
                swap: SwapUsage { used_bytes: 60 * GIB, ..SwapUsage::default() },
                ..MemoryState::default()
            },
            time_machine: Some(TimeMachineState { scheduler_loaded: true, ..TimeMachineState::default() }),
            ..HostInfo::default()
        },
        processes: vec![
            ProcessInfo {
                pid: 321,
                command: "fseventsd".into(),
                full_command_line: "/System/Library/PrivateFrameworks/FSEvents.framework/Versions/A/Support/fseventsd".into(),
                rss_kib: 14 * 1024 * 1024,
                ..ProcessInfo::default()
            },
            ProcessInfo { pid: 10, command: "backupd".into(), rss_kib: 1024, ..ProcessInfo::default() },
        ],
        storage: StorageState {
            volumes: vec![Volume {
                mount_point: "/".into(),
                snapshots: vec![ApfsSnapshot {
                    name: "com.apple.os.update-MSUPrepareUpdate".into(),
                    kind: SnapshotKind::MsuPrepare,
                    ..ApfsSnapshot::default()
                }],
                ..Volume::default()
            }],
            ..StorageState::default()
        },
        services: LaunchInventory {
            jobs: Some(vec![LaunchJob {
                label: "com.apple.backupd-auto".into(),
                domain: "system".into(),
                plist_path: "/System/Library/LaunchDaemons/com.apple.backupd-auto.plist".into(),
                ..LaunchJob::default()
            }]),
            ..LaunchInventory::default()
        },
        ..Snapshot::default()
    }
}

#[test]
fn analyze_fseventsd_leak_incident() {
    let entry = |msg: &str| LogEntry { message_type: "Error".into(), event_message: msg.into(), ..LogEntry::default() };
    let logs = LogResult { entries: Some(vec![entry("fs_snapshot_list failed"), entry("backup failed")]), ..LogResult::default() };
    let report = analyze_fseventsd_leak(&incident_snapshot(), &logs);
    assert!(report.matched, "{report:?}");
    assert_eq!(report.rule_id, FSEVENTSD_LEAK_RULE_ID);
    assert_eq!(report.remediation, FSEVENTSD_LEAK_REMEDIATION);
    assert_eq!(
        report.finding,
        "backup.destinationless_scheduler_leak matched: fseventsd RSS 14.0 GiB, swap 47%, TM destinations 0, backupd-auto loaded=true, MSUPrepare snapshot=true, backupd errors=2."
    );
    assert_eq!(report.signals.fs_snapshot_list_failed, 1);
}

#[test]
fn analyze_fseventsd_leak_healthy_exits_at_memory() {
    let mut s = incident_snapshot();
    s.host.memory.compressor_occupied = 0;
    s.host.memory.swap.used_bytes = 0;
    let report = analyze_fseventsd_leak(&s, &LogResult::default());
    assert!(!report.matched);
    assert_eq!(report.exit_reason, "no memory pressure detected.");
}

#[test]
fn formats_bytes_and_error_rates() {
    assert_eq!(format_bytes(14 * 1024 * 1024 * 1024), "14.0 GiB");
    assert_eq!(format_bytes(300 * 1024 * 1024), "300 MiB");
    assert_eq!(format_bytes(512), "512 B");
    assert_eq!(format_backupd_error_rate(36, GoDuration(24 * 3_600_000_000_000)), "36 errors / 24h0m0s (= 1.5/h)");
    assert_eq!(format_backupd_error_rate(3, GoDuration(0)), "3 errors");
}

#[test]
fn linux_list_leaves_out_the_macos_only_playbooks() {
    use spectra_base::hostos::Kind;
    let ids = |os| for_os(default_catalog().list(), os).into_iter().map(|pb| pb.id).collect::<Vec<_>>();
    assert!(ids(Kind::Darwin).contains(&"fseventsd-leak".to_string()));
    let linux = ids(Kind::Linux);
    assert!(!linux.contains(&"fseventsd-leak".to_string()), "{linux:?}");
    assert_eq!(linux.len() + MACOS_ONLY.len(), ids(Kind::Darwin).len());
}
