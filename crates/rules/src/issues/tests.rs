//! Ported from `internal/issues/service_test.go`.

use std::cell::RefCell;

use spectra_base::gojson::GoTime;
use spectra_store::snapshot::{HostInfo, KIND_LIVE, Snapshot};
use spectra_store::store::{
    self as store, AppliedFixInput, AppliedFixRow, FindingInput, GrantedPermRow, IssueRow, IssueStatus, LoginItemRow, ProcessSnapshotRow,
    SnapshotInput,
};

use super::*;
use crate::rules::{Finding, Severity};

#[derive(Default)]
struct FakeStore {
    list_rows: Vec<IssueRow>,
    upsert_ids: Vec<String>,
    upsert_err: Option<store::Error>,
    fix_id: String,
    history_rows: Vec<AppliedFixRow>,
    calls: RefCell<Calls>,
}

#[derive(Default)]
struct Calls {
    list: Option<(String, String)>,
    upsert: Option<(String, String, Vec<FindingInput>)>,
    updated: Option<(String, String)>,
    recorded: Option<AppliedFixInput>,
    history: Option<String>,
}

impl Store for FakeStore {
    fn list_issues(&self, machine_uuid: &str, status: &str) -> Result<Vec<IssueRow>, store::Error> {
        self.calls.borrow_mut().list = Some((machine_uuid.into(), status.into()));
        Ok(self.list_rows.clone())
    }

    fn update_issue_status(&self, id: &str, status: &str) -> Result<(), store::Error> {
        self.calls.borrow_mut().updated = Some((id.into(), status.into()));
        Ok(())
    }

    fn upsert_issues(&self, machine_uuid: &str, snapshot_id: &str, findings: &[FindingInput]) -> Result<Vec<String>, store::Error> {
        self.calls.borrow_mut().upsert = Some((machine_uuid.into(), snapshot_id.into(), findings.to_vec()));
        match &self.upsert_err {
            Some(e) => Err(e.clone()),
            None => Ok(self.upsert_ids.clone()),
        }
    }

    fn record_applied_fix(&self, fix: &AppliedFixInput) -> Result<String, store::Error> {
        self.calls.borrow_mut().recorded = Some(fix.clone());
        Ok(self.fix_id.clone())
    }

    fn list_applied_fixes(&self, issue_id: &str) -> Result<Vec<AppliedFixRow>, store::Error> {
        self.calls.borrow_mut().history = Some(issue_id.into());
        Ok(self.history_rows.clone())
    }
}

#[derive(Default)]
struct FakeSnapshots {
    live: Snapshot,
    stored: Snapshot,
    live_called: RefCell<bool>,
    stored_called: RefCell<String>,
}

impl SnapshotSource for FakeSnapshots {
    fn live(&self) -> Result<Snapshot, String> {
        *self.live_called.borrow_mut() = true;
        Ok(self.live.clone())
    }

    fn stored(&self, id: &str) -> Result<Snapshot, String> {
        *self.stored_called.borrow_mut() = id.into();
        Ok(self.stored.clone())
    }
}

#[derive(Default)]
struct FakeSnapshotStore {
    saved: RefCell<(String, bool, bool, bool)>,
}

impl SnapshotStore for FakeSnapshotStore {
    fn save_snapshot(&self, snap: &SnapshotInput) -> Result<(), store::Error> {
        self.saved.borrow_mut().0 = snap.id.clone();
        Ok(())
    }

    fn save_snapshot_processes(&self, _: &str, _: &[ProcessSnapshotRow]) -> Result<(), store::Error> {
        self.saved.borrow_mut().1 = true;
        Ok(())
    }

    fn save_login_items(&self, _: &str, _: &[LoginItemRow]) -> Result<(), store::Error> {
        self.saved.borrow_mut().2 = true;
        Ok(())
    }

    fn save_granted_perms(&self, _: &str, _: &[GrantedPermRow]) -> Result<(), store::Error> {
        self.saved.borrow_mut().3 = true;
        Ok(())
    }
}

fn test_snap() -> Snapshot {
    Snapshot {
        id: "snap-1".into(),
        taken_at: GoTime::parse_rfc3339("2026-05-07T12:00:00Z").expect("time"),
        kind: KIND_LIVE.into(),
        host: HostInfo {
            machine_uuid: "machine-1".into(),
            hostname: "host-1".into(),
            os_name: "macOS".into(),
            os_version: "15.6".into(),
            ..HostInfo::default()
        },
        ..Snapshot::default()
    }
}

#[test]
fn check_live_persists_snapshot_and_findings() {
    let st = FakeStore { upsert_ids: vec!["issue-1".into()], ..FakeStore::default() };
    let snap_store = FakeSnapshotStore::default();
    let source = FakeSnapshots { live: test_snap(), ..FakeSnapshots::default() };
    let finding = Finding {
        rule_id: "rule-1".into(),
        subject: "subject-1".into(),
        severity: Severity::High,
        message: "message".into(),
        fix: "fix".into(),
    };
    let engine = |_: &Snapshot| vec![finding.clone()];
    let svc = Service { store: &st, snapshot_store: Some(&snap_store), snapshots: Some(&source), engine: Some(&engine) };
    let got = svc.check(&CheckOptions::default()).expect("check");
    assert!(*source.live_called.borrow());
    assert_eq!(*snap_store.saved.borrow(), ("snap-1".to_string(), true, true, true));
    assert_eq!((got.machine_uuid.as_str(), got.snapshot.id.as_str(), got.issue_ids), ("machine-1", "snap-1", vec!["issue-1".to_string()]));
    let want = vec![FindingInput {
        rule_id: "rule-1".into(),
        subject: "subject-1".into(),
        severity: "high".into(),
        message: "message".into(),
        fix: "fix".into(),
    }];
    assert_eq!(st.calls.borrow().upsert, Some(("machine-1".to_string(), "snap-1".to_string(), want)));
}

#[test]
fn check_stored_does_not_persist_snapshot() {
    let st = FakeStore::default();
    let snap_store = FakeSnapshotStore::default();
    let source = FakeSnapshots { stored: test_snap(), ..FakeSnapshots::default() };
    let engine = |_: &Snapshot| Vec::new();
    let svc = Service { store: &st, snapshot_store: Some(&snap_store), snapshots: Some(&source), engine: Some(&engine) };
    svc.check(&CheckOptions { snapshot_id: "snap-1".into() }).expect("check");
    assert_eq!(*source.stored_called.borrow(), "snap-1");
    assert_eq!(snap_store.saved.borrow().0, "", "a stored check saves no snapshot");
}

#[test]
fn check_returns_upsert_error() {
    let want = store::Error::Other("upsert failed".into());
    let st = FakeStore { upsert_err: Some(want.clone()), ..FakeStore::default() };
    let source = FakeSnapshots { live: test_snap(), ..FakeSnapshots::default() };
    let engine = |_: &Snapshot| Vec::new();
    let svc = Service { store: &st, snapshot_store: None, snapshots: Some(&source), engine: Some(&engine) };
    assert_eq!(svc.check(&CheckOptions::default()), Err(CheckError::Store(want)));
}

#[test]
fn lifecycle_methods_use_store() {
    let st = FakeStore {
        list_rows: vec![IssueRow { id: "issue-1".into(), ..IssueRow::default() }],
        fix_id: "fix-1".into(),
        history_rows: vec![AppliedFixRow { id: "fix-1".into(), ..AppliedFixRow::default() }],
        ..FakeStore::default()
    };
    let svc = Service::new(&st);
    let rows = svc.list("machine-1", IssueStatus::Open.as_str()).expect("list");
    assert_eq!(rows.len(), 1);
    assert_eq!(st.calls.borrow().list, Some(("machine-1".to_string(), "open".to_string())));
    svc.acknowledge("issue-1").expect("ack");
    assert_eq!(st.calls.borrow().updated, Some(("issue-1".to_string(), "acknowledged".to_string())));
    svc.dismiss("issue-2").expect("dismiss");
    assert_eq!(st.calls.borrow().updated, Some(("issue-2".to_string(), "dismissed".to_string())));
    let id = svc.record_fix(&AppliedFixInput { issue_id: "issue-2".into(), command: "fix".into(), ..AppliedFixInput::default() });
    assert_eq!(id.expect("record"), "fix-1");
    assert_eq!(st.calls.borrow().recorded.as_ref().map(|f| f.issue_id.as_str()), Some("issue-2"));
    let history = svc.fix_history("issue-2").expect("history");
    assert_eq!(history.len(), 1);
    assert_eq!(st.calls.borrow().history.as_deref(), Some("issue-2"));
}

#[test]
fn machine_uuid_fallbacks() {
    let with = |uuid: &str, host: &str| Snapshot {
        host: HostInfo { machine_uuid: uuid.into(), hostname: host.into(), ..HostInfo::default() },
        ..Snapshot::default()
    };
    assert_eq!(machine_uuid(&with("uuid", "host")), "uuid");
    assert_eq!(machine_uuid(&with("", "host")), "host");
    assert_eq!(machine_uuid(&Snapshot::default()), "local");
}

#[test]
fn check_through_a_real_store_files_and_refreshes_issues() {
    let dir = std::env::temp_dir().join(format!("spectra-issues-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let db = Db::open(&dir.join("spectra.db")).expect("open");
    let source = FakeSnapshots { live: test_snap(), ..FakeSnapshots::default() };
    let engine =
        |_: &Snapshot| vec![Finding { rule_id: "rule-1".into(), severity: Severity::Medium, message: "m".into(), ..Finding::default() }];
    let svc = Service { store: &db, snapshot_store: Some(&db), snapshots: Some(&source), engine: Some(&engine) };
    let first = svc.check(&CheckOptions::default()).expect("check");
    assert_eq!(first.issue_ids.len(), 1);
    assert_eq!(db.get_snapshot("snap-1").expect("persisted").id, "snap-1");
    let rows = svc.list("machine-1", "").expect("list");
    assert_eq!((rows.len(), rows[0].id.as_str(), rows[0].status.as_str()), (1, first.issue_ids[0].as_str(), "open"));
    let _ = std::fs::remove_dir_all(&dir);
}
