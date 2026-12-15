//! App posture rules and `process-memory-hog` (Go's `catalog.go` app rules and
//! `process_memory.go`).

use std::path::Path;
use std::sync::Arc;

use spectra_base::fs::Fs;
use spectra_intel::{Dataset, category};
use spectra_store::snapshot::Snapshot;

use super::catalog::app_display_name;
use super::gofmt::{fixed, quote};
use super::intel::contacts_at_least;
use super::jvm_rules::finding;
use super::types::{Rule, Severity};

fn apps(s: &Snapshot) -> &[spectra_macos::detect::Result] {
    s.apps.as_deref().unwrap_or(&[])
}

pub(crate) fn app_no_hardened_runtime() -> Rule {
    Rule::new("app-no-hardened-runtime", Severity::Medium, |s: &Snapshot| {
        apps(s)
            .iter()
            .filter(|a| !a.team_id.is_empty() && !a.mas_receipt && !a.hardened_runtime)
            .map(|a| {
                let name = app_display_name(&a.path);
                finding(
                    "app-no-hardened-runtime",
                    Severity::Medium,
                    name.clone(),
                    format!(
                        "{name} is signed (team {}) but lacks hardened runtime \u{2014} cannot be notarized and disables key exploit mitigations.",
                        a.team_id
                    ),
                    "Enable the Hardened Runtime capability in Xcode signing settings.".into(),
                )
            })
            .collect()
    })
}

pub(crate) fn app_unsigned() -> Rule {
    Rule::new("app-unsigned", Severity::Medium, |s: &Snapshot| {
        apps(s)
            .iter()
            .filter(|a| a.team_id.is_empty())
            .map(|a| {
                let name = app_display_name(&a.path);
                finding(
                    "app-unsigned",
                    Severity::Medium,
                    name.clone(),
                    format!("{name} has no code-signing Team ID \u{2014} it is unsigned and bypasses Gatekeeper's signature checks."),
                    "Only install apps from trusted, signed sources. If this app is expected to be unsigned, dismiss this finding.".into(),
                )
            })
            .collect()
    })
}

pub(crate) fn app_debuggable_posture() -> Rule {
    Rule::new("app-debuggable-posture", Severity::High, |s: &Snapshot| {
        apps(s)
            .iter()
            .filter(|a| a.entitlements.iter().any(|e| e == "get-task-allow"))
            .map(|a| {
                let name = app_display_name(&a.path);
                finding(
                    "app-debuggable-posture",
                    Severity::High,
                    name.clone(),
                    format!("{name} is signed with the get-task-allow entitlement \u{2014} any process running as this user can attach a debugger, read its memory, or inject code, defeating the hardened runtime. This is a Debug-only entitlement that must not ship."),
                    "Remove com.apple.security.get-task-allow from Release builds; Xcode adds it automatically only for development signing.".into(),
                )
            })
            .collect()
    })
}

/// Go's `ruleLoginItemDangling`: a login-item plist on disk whose app bundle is gone.
pub(crate) fn login_item_dangling(fs: Arc<dyn Fs>) -> Rule {
    Rule::new("login-item-dangling", Severity::Info, move |s: &Snapshot| {
        let mut out = Vec::new();
        for app in apps(s) {
            for item in &app.login_items {
                if item.path.is_empty() || fs.metadata(Path::new(&item.path)).is_err() {
                    continue;
                }
                if item.path.starts_with(app.path.as_str()) || fs.metadata(Path::new(&app.path)).is_ok() {
                    continue;
                }
                out.push(finding(
                    "login-item-dangling",
                    Severity::Info,
                    item.label.clone(),
                    format!(
                        "Login item {} ({}) references app {} which no longer exists.",
                        quote(&item.label),
                        item.path,
                        quote(&app.path)
                    ),
                    format!("Remove the plist: sudo rm {}", quote(&item.path)),
                ));
            }
        }
        out
    })
}

const TCC_TO_NS_KEY: &[(&str, &str)] = &[
    ("Camera", "NSCameraUsageDescription"),
    ("Microphone", "NSMicrophoneUsageDescription"),
    ("Contacts", "NSContactsUsageDescription"),
    ("PhotoLibrary", "NSPhotoLibraryUsageDescription"),
    ("PhotoLibraryAdd", "NSPhotoLibraryAddUsageDescription"),
    ("Calendar", "NSCalendarsUsageDescription"),
    ("Reminders", "NSRemindersUsageDescription"),
    ("Bluetooth", "NSBluetoothAlwaysUsageDescription"),
    ("SpeechRecognition", "NSSpeechRecognitionUsageDescription"),
    ("FaceID", "NSFaceIDUsageDescription"),
    ("Motion", "NSMotionUsageDescription"),
    ("HealthShare", "NSHealthShareUsageDescription"),
    ("HealthUpdate", "NSHealthUpdateUsageDescription"),
    ("HomeKit", "NSHomeKitUsageDescription"),
    ("NearbyInteraction", "NSNearbyInteractionUsageDescription"),
    ("UserTracking", "NSUserTrackingUsageDescription"),
    ("FocusStatus", "NSFocusStatusUsageDescription"),
    ("LocalNetwork", "NSLocalNetworkUsageDescription"),
];

/// Go's `rulePermissionMismatch`: a TCC grant with no matching usage description.
pub(crate) fn permission_mismatch() -> Rule {
    Rule::new("permission-mismatch", Severity::Medium, |s: &Snapshot| {
        let mut out = Vec::new();
        for app in apps(s) {
            for svc in &app.granted_permissions {
                let Some((_, ns_key)) = TCC_TO_NS_KEY.iter().find(|(k, _)| k == svc) else { continue };
                if app.privacy_descriptions.contains_key(*ns_key) {
                    continue;
                }
                let name = app_display_name(&app.path);
                out.push(finding(
                    "permission-mismatch",
                    Severity::Medium,
                    name.clone(),
                    format!("{name} has {svc} granted (TCC) but no {ns_key} in Info.plist."),
                    format!("Add {ns_key} to {}/Contents/Info.plist, or revoke the TCC grant if this permission is unintended.", app.path),
                ));
            }
        }
        out
    })
}

/// Go's `ruleSparseFileInflation`: apparent size more than 10x the on-disk allocation.
pub(crate) fn sparse_file_inflation() -> Rule {
    Rule::new("sparse-file-inflation", Severity::Info, |s: &Snapshot| {
        let mut out = Vec::new();
        for app in apps(s) {
            let (actual, apparent) = (app.bundle_size_bytes, app.apparent_size_bytes);
            if actual < 1024 * 1024 || apparent <= actual.wrapping_mul(10) {
                continue;
            }
            let name = app_display_name(&app.path);
            const GIB: f64 = (1u64 << 30) as f64;
            out.push(finding(
                "sparse-file-inflation",
                Severity::Info,
                name.clone(),
                format!(
                    "{name} apparent size {} GiB vs {} GiB actual ({}\u{d7}) \u{2014} likely a sparse disk image.",
                    fixed(apparent as f64 / GIB, 1),
                    fixed(actual as f64 / GIB, 1),
                    fixed(apparent as f64 / actual as f64, 0)
                ),
                "If this is a Docker or VM disk image, run `docker system prune` or compact the image to reclaim logical space.".into(),
            ));
        }
        out
    })
}

/// Go's `ruleGatekeeperRejected`: an explicit `spctl --assess` rejection.
pub(crate) fn gatekeeper_rejected() -> Rule {
    Rule::new("app-gatekeeper-rejected", Severity::High, |s: &Snapshot| {
        apps(s)
            .iter()
            .filter(|a| a.gatekeeper_status == "rejected")
            .map(|a| {
                let name = app_display_name(&a.path);
                finding(
                    "app-gatekeeper-rejected",
                    Severity::High,
                    name.clone(),
                    format!("{name} is rejected by Gatekeeper \u{2014} it would be blocked from running on an unmodified macOS system."),
                    "Re-sign and notarize the app with a valid Apple Developer ID certificate, or remove it if it is no longer needed."
                        .into(),
                )
            })
            .collect()
    })
}

const APP_MANY_TRACKERS_ADVERTISEMENT_MIN: usize = 4;

/// An app whose recorded network endpoints reach at least four distinct Advertisement trackers
/// in the embedded Exodus dataset.
pub(crate) fn app_many_trackers() -> Rule {
    Rule::new("app-many-trackers", Severity::Info, |s: &Snapshot| {
        let dataset = Dataset::embedded();
        let mut out = Vec::new();
        for app in apps(s) {
            let hosts: Vec<&str> = app.network_endpoints.as_deref().unwrap_or(&[]).iter().map(String::as_str).collect();
            if !contacts_at_least(dataset, &hosts, category::ADVERTISEMENT, APP_MANY_TRACKERS_ADVERTISEMENT_MIN) {
                continue;
            }
            let summary = dataset.summarize(hosts.iter().copied(), std::iter::empty::<&str>());
            let ad_count = summary.count(category::ADVERTISEMENT);
            let names: Vec<&str> = summary
                .by_category
                .get(category::ADVERTISEMENT)
                .map(|trackers| trackers.iter().map(|t| t.name.as_str()).collect())
                .unwrap_or_default();
            let name = app_display_name(&app.path);
            out.push(finding(
                "app-many-trackers",
                Severity::Info,
                name.clone(),
                format!(
                    "{name} contacts {ad_count} Advertisement trackers ({}) (Exodus dataset_version {}).",
                    names.join(", "),
                    dataset.version()
                ),
                "Check the app's privacy settings and consider whether this advertising contact is expected; if it is not, consider removing the app or limiting its network access."
                    .into(),
            ));
        }
        out
    })
}

const PROCESS_MEMORY_HOG_RAM_PERCENT: u64 = 25;
const PROCESS_MEMORY_HOG_FLOOR_KIB: i64 = 2 * 1024 * 1024;

/// Go's `ruleProcessMemoryHog`: a resident set over 2 GiB and a quarter of RAM.
pub(crate) fn process_memory_hog() -> Rule {
    Rule::new("process-memory-hog", Severity::Medium, |s: &Snapshot| {
        let ram_bytes = s.host.ram_bytes;
        if ram_bytes == 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        for proc in &s.processes {
            if proc.rss_kib < PROCESS_MEMORY_HOG_FLOOR_KIB {
                continue;
            }
            // Go's uint64 arithmetic wraps.
            let rss_bytes = (proc.rss_kib as u64).wrapping_mul(1024);
            let pct = rss_bytes.wrapping_mul(100) / ram_bytes;
            if pct < PROCESS_MEMORY_HOG_RAM_PERCENT {
                continue;
            }
            let name = if proc.command.is_empty() { "process" } else { proc.command.as_str() };
            out.push(finding(
                "process-memory-hog",
                Severity::Medium,
                format!("{name} pid {}", proc.pid),
                format!("{name} (pid {}) is resident in {} MiB ({pct}% of system RAM).", proc.pid, proc.rss_kib / 1024),
                "Investigate the process's memory growth; restart it or cap its heap/cache if this footprint is unexpected.".into(),
            ));
        }
        out
    })
}
