//! The fseventsd backup-leak analysis (Go's `internal/playbook/fseventsd.go`): memory pressure,
//! a top-3 fseventsd, Time Machine with no destination, a loaded `backupd-auto` and a staged
//! `MSUPrepareUpdate` snapshot together are the `backup.destinationless_scheduler_leak` finding.

use serde::Serialize;
use spectra_base::gojson::GoDuration;
use spectra_host::process::Info as ProcessInfo;
use spectra_host::storagestate::Volume;
use spectra_host::storagestate::snapshots::SnapshotKind;
use spectra_macos::logquery::LogResult;
use spectra_macos::services::LaunchJob;
use spectra_store::snapshot::Snapshot;

/// Go's `FSEventsdLeakRuleID`.
pub const FSEVENTSD_LEAK_RULE_ID: &str = "backup.destinationless_scheduler_leak";

/// Go's `FSEventsdLeakRemediation`.
pub const FSEVENTSD_LEAK_REMEDIATION: [&str; 3] = ["sudo tmutil disable", "sudo killall backupd", "sudo killall -HUP fseventsd"];

/// Go's `FSEventsdLeakReport`.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct FseventsdLeakReport {
    pub rule_id: String,
    pub matched: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub exit_reason: String,
    pub signals: FseventsdLeakSignals,
    pub steps: Vec<FseventsdLeakStep>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub remediation: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub finding: String,
}

/// Go's `FSEventsdLeakSignals`.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct FseventsdLeakSignals {
    pub memory_pressure: bool,
    pub compressor_ratio: f64,
    pub swap_ratio: f64,
    pub fseventsd_top3: bool,
    pub fseventsd_rss_bytes: i64,
    pub tm_destination_count: i64,
    pub backupd_auto_loaded: bool,
    pub msu_prepare_snapshot: bool,
    pub backupd_error_count: i64,
    pub fs_snapshot_list_failed: i64,
}

/// Go's `FSEventsdLeakStep`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct FseventsdLeakStep {
    pub id: String,
    pub command: Vec<String>,
    pub passed: bool,
    pub summary: String,
}

/// Go's `AnalyzeFSEventsdLeak`.
pub fn analyze_fseventsd_leak(s: &Snapshot, logs: &LogResult) -> FseventsdLeakReport {
    let signals = fseventsd_signals(s, logs);
    let mut report = FseventsdLeakReport {
        rule_id: FSEVENTSD_LEAK_RULE_ID.into(),
        steps: fseventsd_steps(&signals),
        signals,
        ..FseventsdLeakReport::default()
    };
    let sig = &report.signals;
    if !sig.memory_pressure {
        report.exit_reason = "no memory pressure detected.".into();
        return report;
    }
    report.matched = sig.fseventsd_top3 && sig.tm_destination_count == 0 && sig.backupd_auto_loaded && sig.msu_prepare_snapshot;
    if report.matched {
        report.remediation = FSEVENTSD_LEAK_REMEDIATION.iter().map(|s| s.to_string()).collect();
        report.finding = fseventsd_finding(&report.signals);
    }
    report
}

fn fseventsd_signals(s: &Snapshot, logs: &LogResult) -> FseventsdLeakSignals {
    let mem = &s.host.memory;
    let compressor_ratio = ratio(mem.compressor_occupied, mem.physical_bytes);
    let swap_ratio = ratio(mem.swap.used_bytes, mem.physical_bytes);
    let fseventsd = largest_process_by_name(&s.processes, "fseventsd");
    let (errors, snapshot_failures) = backupd_log_counts(logs);
    let destinations = s.host.time_machine.as_ref().map_or(0, |tm| tm.destinations.len());
    FseventsdLeakSignals {
        memory_pressure: compressor_ratio > 0.25 || swap_ratio > 0.10,
        compressor_ratio,
        swap_ratio,
        fseventsd_top3: process_in_top_rss(&s.processes, "fseventsd", 3),
        fseventsd_rss_bytes: fseventsd.map_or(0, process_rss_bytes),
        tm_destination_count: i64::try_from(destinations).unwrap_or(i64::MAX),
        backupd_auto_loaded: backupd_auto_loaded(s.services.jobs()),
        msu_prepare_snapshot: has_msu_prepare_snapshot(&s.storage.volumes),
        backupd_error_count: errors,
        fs_snapshot_list_failed: snapshot_failures,
    }
}

fn step(id: &str, command: &[&str], passed: bool, summary: String) -> FseventsdLeakStep {
    FseventsdLeakStep { id: id.into(), command: command.iter().map(|s| s.to_string()).collect(), passed, summary }
}

fn fseventsd_steps(s: &FseventsdLeakSignals) -> Vec<FseventsdLeakStep> {
    vec![
        step(
            "memory",
            &["memory", "--json"],
            s.memory_pressure,
            format!("compressor={:.0}% swap={:.0}%", s.compressor_ratio * 100.0, s.swap_ratio * 100.0),
        ),
        step(
            "process",
            &["process", "--min-rss=1GB", "--sort=rss", "--json"],
            s.fseventsd_top3,
            format!("fseventsd RSS: {}", format_bytes(s.fseventsd_rss_bytes)),
        ),
        step("timemachine", &["timemachine", "--json"], s.tm_destination_count == 0, format!("destinations={}", s.tm_destination_count)),
        step(
            "storage",
            &["storage", "--snapshots", "--json"],
            s.msu_prepare_snapshot,
            format!("MSUPrepare snapshot={}", s.msu_prepare_snapshot),
        ),
        step(
            "services",
            &["services", "--label", "com.apple.backupd-auto", "--json"],
            s.backupd_auto_loaded,
            format!("backupd-auto loaded={}", s.backupd_auto_loaded),
        ),
        step(
            "logs",
            &["logs", "--process", "backupd", "--level", "Error", "--last", "24h", "--top", "50", "--json"],
            s.backupd_error_count > 0,
            format!("backupd errors={} fs_snapshot_list failed={}", s.backupd_error_count, s.fs_snapshot_list_failed),
        ),
    ]
}

fn fseventsd_finding(s: &FseventsdLeakSignals) -> String {
    format!(
        "{FSEVENTSD_LEAK_RULE_ID} matched: fseventsd RSS {}, swap {:.0}%, TM destinations {}, backupd-auto loaded={}, MSUPrepare snapshot={}, backupd errors={}.",
        format_bytes(s.fseventsd_rss_bytes),
        s.swap_ratio * 100.0,
        s.tm_destination_count,
        s.backupd_auto_loaded,
        s.msu_prepare_snapshot,
        s.backupd_error_count
    )
}

fn backupd_log_counts(logs: &LogResult) -> (i64, i64) {
    let (mut errors, mut failures) = (0, 0);
    for e in logs.entries.iter().flatten() {
        if e.message_type.eq_ignore_ascii_case("Error") || e.message_type.eq_ignore_ascii_case("Fault") {
            errors += 1;
        }
        if e.event_message.contains("fs_snapshot_list failed") {
            failures += 1;
        }
    }
    (errors, failures)
}

fn process_name_matches(p: &ProcessInfo, name: &str) -> bool {
    p.command == name || p.bsd_name == name || p.full_command_line.contains(name)
}

/// Go's `processInTopRSS`, through Go's unstable `sort.Slice` so equal RSS rows rank as Go's do.
fn process_in_top_rss(procs: &[ProcessInfo], name: &str, n: usize) -> bool {
    let mut rows: Vec<&ProcessInfo> = procs.iter().collect();
    spectra_host::gosort::slice(&mut rows, |a, b| a.rss_kib > b.rss_kib);
    rows.iter().take(n).any(|p| process_name_matches(p, name))
}

/// Go's `largestProcessByName`: `None` stands for Go's zero `process.Info`.
fn largest_process_by_name<'a>(procs: &'a [ProcessInfo], name: &str) -> Option<&'a ProcessInfo> {
    let mut largest: Option<&ProcessInfo> = None;
    for p in procs {
        if !process_name_matches(p, name) || p.rss_kib <= largest.map_or(0, |l| l.rss_kib) {
            continue;
        }
        largest = Some(p);
    }
    largest
}

fn process_rss_bytes(p: &ProcessInfo) -> i64 {
    if p.rss_kib <= 0 { 0 } else { p.rss_kib.saturating_mul(1024) }
}

fn backupd_auto_loaded(jobs: &[LaunchJob]) -> bool {
    jobs.iter().any(|j| j.label == "com.apple.backupd-auto" && (j.pid > 0 || !j.plist_path.is_empty()))
}

fn has_msu_prepare_snapshot(volumes: &[Volume]) -> bool {
    volumes
        .iter()
        .flat_map(|v| v.snapshots.iter())
        .any(|s| s.kind == SnapshotKind::MsuPrepare || s.name == "com.apple.os.update-MSUPrepareUpdate")
}

fn ratio(n: u64, d: u64) -> f64 {
    if d == 0 { 0.0 } else { n as f64 / d as f64 }
}

/// Go's `FormatBytes`.
pub fn format_bytes(bytes: i64) -> String {
    const GIB: i64 = 1024 * 1024 * 1024;
    const MIB: i64 = 1024 * 1024;
    if bytes >= GIB {
        return format!("{:.1} GB", bytes as f64 / GIB as f64);
    }
    if bytes >= MIB {
        return format!("{:.0} MB", bytes as f64 / MIB as f64);
    }
    format!("{bytes} B")
}

/// Go's `FormatBackupdErrorRate`.
pub fn format_backupd_error_rate(count: i64, window: GoDuration) -> String {
    if window.0 <= 0 {
        return format!("{count} errors");
    }
    const HOUR: i64 = 3_600_000_000_000;
    let r = window.0 % HOUR;
    let rounded = if r + r < HOUR { window.0 - r } else { window.0 + HOUR - r };
    format!("{count} errors / {} (= {:.1}/h)", go_duration_string(rounded), count as f64 / (window.0 as f64 / HOUR as f64))
}

/// Go's `Duration.String` for a whole number of hours, the only kind
/// [`format_backupd_error_rate`] prints.
fn go_duration_string(ns: i64) -> String {
    const HOUR: i64 = 3_600_000_000_000;
    if ns == 0 {
        return "0s".into();
    }
    format!("{}h0m0s", ns / HOUR)
}
