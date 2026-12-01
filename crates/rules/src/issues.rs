//! Persisted issues (Go's `internal/issues`): rule findings reconciled with the issues table, and
//! the issue lifecycle (acknowledge, dismiss, record a fix).
//!
//! [`Service`] reaches the database and the snapshot it evaluates through the [`Store`],
//! [`SnapshotStore`] and [`SnapshotSource`] seams; [`spectra_store::store::Db`] implements the
//! two store traits.

use serde::Serialize;
use spectra_store::snapshot::Snapshot;
use spectra_store::store::{
    self as store, AppliedFixInput, AppliedFixRow, Db, FindingInput, GrantedPermRow, IssueRow, IssueStatus, LoginItemRow,
    ProcessSnapshotRow, SnapshotInput,
};

use crate::rules::Finding;

#[cfg(test)]
mod tests;

/// The persistence boundary [`Service`] uses (Go's `Store`).
pub trait Store {
    /// `status` "" lists every status.
    fn list_issues(&self, machine_uuid: &str, status: &str) -> Result<Vec<IssueRow>, store::Error>;
    fn update_issue_status(&self, id: &str, status: &str) -> Result<(), store::Error>;
    fn upsert_issues(&self, machine_uuid: &str, snapshot_id: &str, findings: &[FindingInput]) -> Result<Vec<String>, store::Error>;
    fn record_applied_fix(&self, fix: &AppliedFixInput) -> Result<String, store::Error>;
    fn list_applied_fixes(&self, issue_id: &str) -> Result<Vec<AppliedFixRow>, store::Error>;
}

/// Persists the snapshot a live check captured (Go's `SnapshotStore`).
pub trait SnapshotStore {
    fn save_snapshot(&self, snap: &SnapshotInput) -> Result<(), store::Error>;
    fn save_snapshot_processes(&self, snapshot_id: &str, processes: &[ProcessSnapshotRow]) -> Result<(), store::Error>;
    fn save_login_items(&self, snapshot_id: &str, items: &[LoginItemRow]) -> Result<(), store::Error>;
    fn save_granted_perms(&self, snapshot_id: &str, perms: &[GrantedPermRow]) -> Result<(), store::Error>;
}

/// A live or previously stored snapshot (Go's `SnapshotSource`). Errors are the text Go prints.
pub trait SnapshotSource {
    fn live(&self) -> Result<Snapshot, String>;
    fn stored(&self, id: &str) -> Result<Snapshot, String>;
}

impl Store for Db {
    fn list_issues(&self, machine_uuid: &str, status: &str) -> Result<Vec<IssueRow>, store::Error> {
        Db::list_issues(self, machine_uuid, status)
    }

    fn update_issue_status(&self, id: &str, status: &str) -> Result<(), store::Error> {
        Db::update_issue_status(self, id, status)
    }

    fn upsert_issues(&self, machine_uuid: &str, snapshot_id: &str, findings: &[FindingInput]) -> Result<Vec<String>, store::Error> {
        Db::upsert_issues(self, machine_uuid, snapshot_id, findings)
    }

    fn record_applied_fix(&self, fix: &AppliedFixInput) -> Result<String, store::Error> {
        Db::record_applied_fix(self, fix)
    }

    fn list_applied_fixes(&self, issue_id: &str) -> Result<Vec<AppliedFixRow>, store::Error> {
        Db::list_applied_fixes(self, issue_id)
    }
}

impl SnapshotStore for Db {
    fn save_snapshot(&self, snap: &SnapshotInput) -> Result<(), store::Error> {
        Db::save_snapshot(self, snap)
    }

    fn save_snapshot_processes(&self, snapshot_id: &str, processes: &[ProcessSnapshotRow]) -> Result<(), store::Error> {
        Db::save_snapshot_processes(self, snapshot_id, processes)
    }

    fn save_login_items(&self, snapshot_id: &str, items: &[LoginItemRow]) -> Result<(), store::Error> {
        Db::save_login_items(self, snapshot_id, items)
    }

    fn save_granted_perms(&self, snapshot_id: &str, perms: &[GrantedPermRow]) -> Result<(), store::Error> {
        Db::save_granted_perms(self, snapshot_id, perms)
    }
}

/// Evaluates rules against a snapshot (Go's `Engine`).
pub type Engine<'a> = &'a dyn Fn(&Snapshot) -> Vec<Finding>;

/// Why [`Service::check`] failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckError {
    /// The snapshot could not be read or captured.
    Snapshot(String),
    /// The database refused the snapshot or the findings.
    Store(store::Error),
}

impl std::fmt::Display for CheckError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CheckError::Snapshot(s) => f.write_str(s),
            CheckError::Store(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for CheckError {}

/// Issue lifecycle operations (Go's `Service`). `snapshot_store` is `None` when a live check
/// should not persist its snapshot.
pub struct Service<'a> {
    pub store: &'a dyn Store,
    pub snapshot_store: Option<&'a dyn SnapshotStore>,
    pub snapshots: Option<&'a dyn SnapshotSource>,
    pub engine: Option<Engine<'a>>,
}

impl<'a> Service<'a> {
    /// A service with only the issue store (the lifecycle methods).
    pub fn new(store: &'a dyn Store) -> Self {
        Service { store, snapshot_store: None, snapshots: None, engine: None }
    }
}

/// What [`Service::check`] evaluates (Go's `CheckOptions`): a stored snapshot by id, or "" for a
/// live one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CheckOptions {
    pub snapshot_id: String,
}

/// The persisted result of a rule evaluation (Go's `CheckResult`).
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct CheckResult {
    pub snapshot: Snapshot,
    pub machine_uuid: String,
    pub findings: Vec<Finding>,
    pub issue_ids: Vec<String>,
}

impl Service<'_> {
    /// Go's `Check`: evaluates the rules against a stored or live snapshot (persisting a live one
    /// when a snapshot store is set) and upserts the findings as issues.
    ///
    /// # Panics
    ///
    /// When `snapshots` or `engine` is unset, as Go's nil interfaces would.
    pub fn check(&self, opts: &CheckOptions) -> Result<CheckResult, CheckError> {
        let source = self.snapshots.expect("issues: Service.check needs a snapshot source");
        let engine = self.engine.expect("issues: Service.check needs an engine");
        let snap = if opts.snapshot_id.is_empty() {
            let snap = source.live().map_err(CheckError::Snapshot)?;
            if let Some(dst) = self.snapshot_store {
                persist_snapshot(dst, &snap).map_err(CheckError::Store)?;
            }
            snap
        } else {
            source.stored(&opts.snapshot_id).map_err(CheckError::Snapshot)?
        };
        let findings = engine(&snap);
        let machine = machine_uuid(&snap);
        let issue_ids = self.store.upsert_issues(&machine, &snap.id, &finding_inputs(&findings)).map_err(CheckError::Store)?;
        Ok(CheckResult { snapshot: snap, machine_uuid: machine, findings, issue_ids })
    }

    /// Go's `List`.
    pub fn list(&self, machine_uuid: &str, status: &str) -> Result<Vec<IssueRow>, store::Error> {
        self.store.list_issues(machine_uuid, status)
    }

    /// Go's `Update`.
    pub fn update(&self, id: &str, status: IssueStatus) -> Result<(), store::Error> {
        self.store.update_issue_status(id, status.as_str())
    }

    /// Go's `Acknowledge`.
    pub fn acknowledge(&self, id: &str) -> Result<(), store::Error> {
        self.update(id, IssueStatus::Acknowledged)
    }

    /// Go's `Dismiss`.
    pub fn dismiss(&self, id: &str) -> Result<(), store::Error> {
        self.update(id, IssueStatus::Dismissed)
    }

    /// Go's `RecordFix`.
    pub fn record_fix(&self, fix: &AppliedFixInput) -> Result<String, store::Error> {
        self.store.record_applied_fix(fix)
    }

    /// Go's `FixHistory`.
    pub fn fix_history(&self, issue_id: &str) -> Result<Vec<AppliedFixRow>, store::Error> {
        self.store.list_applied_fixes(issue_id)
    }
}

/// Go's `FindingInputs`.
pub fn finding_inputs(findings: &[Finding]) -> Vec<FindingInput> {
    findings
        .iter()
        .map(|f| FindingInput {
            rule_id: f.rule_id.clone(),
            subject: f.subject.clone(),
            severity: f.severity.as_str().to_string(),
            message: f.message.clone(),
            fix: f.fix.clone(),
        })
        .collect()
}

/// Go's `MachineUUID`: the machine UUID, else the hostname, else "local".
pub fn machine_uuid(snap: &Snapshot) -> String {
    if !snap.host.machine_uuid.is_empty() {
        return snap.host.machine_uuid.clone();
    }
    if !snap.host.hostname.is_empty() {
        return snap.host.hostname.clone();
    }
    "local".to_string()
}

/// Go's `persistSnapshot`: only the snapshot row's failure counts; the rows hanging off it are
/// best effort.
fn persist_snapshot(dst: &dyn SnapshotStore, snap: &Snapshot) -> Result<(), store::Error> {
    dst.save_snapshot(&store::from_snapshot(snap))?;
    let _ = dst.save_snapshot_processes(&snap.id, &store::processes_from_snapshot(snap));
    let _ = dst.save_login_items(&snap.id, &store::login_items_from_snapshot(snap));
    let _ = dst.save_granted_perms(&snap.id, &store::granted_perms_from_snapshot(snap));
    Ok(())
}
