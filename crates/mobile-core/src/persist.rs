//! Persistence (the `persist` feature): the store crate's SQLite database at the path the shell
//! passes. Each [`crate::Engine::persist`] writes one `mobile` snapshot (the report as its JSON,
//! the registered apps as its apps) and reconciles the tracker findings against the store's
//! issues, all in one transaction, then, with [`crate::EngineConfig::keep_snapshots`], prunes
//! the device's older `mobile` snapshots. The store's own seams create the file; nothing else
//! here touches the filesystem.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicI64, Ordering};

use jiff::Timestamp;
use spectra_base::clock::Clock;
use spectra_base::gojson::GoTime;
use spectra_store::store::{AppInput, Db, FindingInput, Options, SnapshotInput};

use crate::types::{AppMetadata, Finding, MobileError, Report};

/// The snapshot kind mobile snapshots are stored under.
pub const SNAPSHOT_KIND: &str = "mobile";

/// The store's clock: the `now_micros` the shell passed to the persist in progress, so issue
/// timestamps agree with the report's. [`crate::Engine::persist`] sets it under its persist lock
/// before each save.
#[derive(Debug, Default)]
pub(crate) struct PersistClock(AtomicI64);

impl PersistClock {
    pub(crate) fn set(&self, micros: u64) {
        self.0.store(i64::try_from(micros).unwrap_or(i64::MAX), Ordering::SeqCst);
    }
}

impl Clock for PersistClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_microsecond(self.0.load(Ordering::SeqCst)).unwrap_or(Timestamp::UNIX_EPOCH)
    }
}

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
    let id = snapshot_id(device_id, report.generated_at_micros);
    // A restarted engine has no last-persist to compare with, and the store's insert ignores a
    // duplicate id, so without this the new report would be dropped while the call returned Ok.
    match db.get_snapshot(&id) {
        Ok(_) => {
            return Err(MobileError::InvalidTimestamp(format!("a snapshot at {} µs is already stored", report.generated_at_micros)));
        }
        Err(spectra_store::store::Error::NotFound) => {}
        Err(e) => return Err(MobileError::Store(e.to_string())),
    }
    let snap = SnapshotInput {
        id,
        machine_uuid: device_id.to_string(),
        taken_at: GoTime::utc(taken),
        kind: SNAPSHOT_KIND.to_string(),
        spectra_ver: env!("CARGO_PKG_VERSION").to_string(),
        hostname: device_id.to_string(),
        os_name: std::env::consts::OS.to_string(),
        architecture: std::env::consts::ARCH.to_string(),
        apps: apps.values().map(app_input).collect(),
        snapshot_json: report_json.as_bytes().to_vec(),
        ..SnapshotInput::default()
    };
    let findings: Vec<FindingInput> = report.findings.iter().map(finding_input).collect();
    db.save_snapshot_and_refresh_issues(&snap, device_id, &findings).map_err(|e| MobileError::Store(e.to_string()))
}

/// The id [`save`] gives the snapshot of `device_id`'s report generated at `micros`.
pub(crate) fn snapshot_id(device_id: &str, micros: u64) -> String {
    format!("{SNAPSHOT_KIND}-{device_id}-{micros}")
}

/// Deletes `device_id`'s `mobile` snapshots beyond the newest `keep`, never `keep_id` (the one
/// just saved, which a clock rollback can make the oldest); returns how many. The
/// issues keep their snapshot ids as plain text (no foreign key, no join on read), so an issue
/// whose first or last snapshot was pruned still lists. Every issue the latest report found
/// points at the snapshot just saved, which is always kept.
pub(crate) fn prune(db: &Db, device_id: &str, keep: u32, keep_id: &str) -> Result<i64, MobileError> {
    db.prune_snapshots_of_kind(device_id, SNAPSHOT_KIND, keep, Some(keep_id)).map_err(|e| MobileError::Store(e.to_string()))
}

/// Mobile apps have no bundle path; the uid keys the snapshot's app row instead.
fn app_input(a: &AppMetadata) -> AppInput {
    AppInput { bundle_id: a.app_id.clone(), app_name: a.label.clone(), app_path: format!("mobile:uid:{}", a.uid), ..AppInput::default() }
}

/// The issue subject is the app uid and tracker, so one app's contact with one tracker stays one
/// issue across runs, before and after its metadata arrives. The app id is in the message.
fn finding_input(f: &Finding) -> FindingInput {
    let app = f.app_uid.map_or_else(|| "unattributed".to_string(), |uid| format!("uid:{uid}"));
    FindingInput {
        rule_id: f.rule_id.clone(),
        subject: format!("{app}/{}", f.tracker.name),
        severity: f.severity.as_str().to_string(),
        message: f.message.clone(),
        fix: String::new(),
    }
}
