//! Persistence (the `persist` feature): the store crate's SQLite database at the path the shell
//! passes. Each [`crate::Engine::persist`] writes one `mobile` snapshot (the report as its JSON,
//! the registered apps as its apps) and reconciles the tracker findings against the store's
//! issues, all in one transaction. The store's own seams create the file; nothing else here
//! touches the filesystem.

use std::collections::BTreeMap;
use std::path::Path;

use spectra_base::gojson::GoTime;
use spectra_store::store::{AppInput, Db, FindingInput, Options, SnapshotInput};

use crate::types::{AppMetadata, Finding, MobileError, Report};

/// The snapshot kind mobile snapshots are stored under.
pub const SNAPSHOT_KIND: &str = "mobile";

pub(crate) fn open(path: &str, opts: Options) -> Result<Db, MobileError> {
    if path.is_empty() {
        return Err(MobileError::InvalidConfig("store_path is empty".to_string()));
    }
    Db::open_with_options(Path::new(path), opts).map_err(|e| MobileError::Store(e.to_string()))
}

/// Saves `report` and its findings; returns the touched issue ids.
pub(crate) fn save(
    db: &Db,
    device_id: &str,
    apps: &BTreeMap<u32, AppMetadata>,
    report: &Report,
    report_json: &str,
) -> Result<Vec<String>, MobileError> {
    let micros = i64::try_from(report.generated_at_micros).map_err(|_| MobileError::InvalidConfig("timestamp out of range".to_string()))?;
    let taken = jiff::Timestamp::from_microsecond(micros).map_err(|e| MobileError::InvalidConfig(format!("timestamp: {e}")))?;
    let snap = SnapshotInput {
        id: format!("{SNAPSHOT_KIND}-{device_id}-{}", report.generated_at_micros),
        machine_uuid: device_id.to_string(),
        taken_at: GoTime::utc(taken),
        kind: SNAPSHOT_KIND.to_string(),
        spectra_ver: env!("CARGO_PKG_VERSION").to_string(),
        hostname: device_id.to_string(),
        os_name: std::env::consts::OS.to_string(),
        architecture: std::env::consts::ARCH.to_string(),
        apps: apps.values().map(|a| AppInput { bundle_id: a.app_id.clone(), app_name: a.label.clone(), ..AppInput::default() }).collect(),
        snapshot_json: report_json.as_bytes().to_vec(),
        ..SnapshotInput::default()
    };
    let findings: Vec<FindingInput> = report.findings.iter().map(finding_input).collect();
    db.save_snapshot_and_upsert_issues(&snap, device_id, &findings).map_err(|e| MobileError::Store(e.to_string()))
}

/// The issue subject is app and tracker, so one app's contact with one tracker stays one issue
/// across runs.
fn finding_input(f: &Finding) -> FindingInput {
    let app = match (&f.app_id, f.app_uid) {
        (Some(id), _) => id.clone(),
        (None, Some(uid)) => format!("uid:{uid}"),
        (None, None) => "unattributed".to_string(),
    };
    FindingInput {
        rule_id: f.rule_id.clone(),
        subject: format!("{app}/{}", f.tracker.name),
        severity: f.severity.as_str().to_string(),
        message: f.message.clone(),
        fix: String::new(),
    }
}
