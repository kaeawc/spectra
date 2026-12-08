//! The issues and applied_fixes tables: the recommendations engine's findings over time.

use rusqlite::{OptionalExtension, Transaction, params};
use serde::Serialize;
use spectra_base::gojson::GoTime;

use super::{Db, Error, gotime};

/// An issue's lifecycle state (Go's `IssueStatus`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IssueStatus {
    Open,
    Acknowledged,
    Dismissed,
    Fixed,
    Closed,
}

impl IssueStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            IssueStatus::Open => "open",
            IssueStatus::Acknowledged => "acknowledged",
            IssueStatus::Dismissed => "dismissed",
            IssueStatus::Fixed => "fixed",
            IssueStatus::Closed => "closed",
        }
    }
}

/// Go's `IssueStatuses`: every status in lifecycle order.
pub fn issue_statuses() -> [IssueStatus; 5] {
    [IssueStatus::Open, IssueStatus::Acknowledged, IssueStatus::Dismissed, IssueStatus::Fixed, IssueStatus::Closed]
}

/// Go's `ParseIssueStatus`; the error lists the valid values.
pub fn parse_issue_status(s: &str) -> Result<IssueStatus, Error> {
    if let Some(st) = issue_statuses().into_iter().find(|v| v.as_str() == s) {
        return Ok(st);
    }
    let names: Vec<&str> = issue_statuses().iter().map(|v| v.as_str()).collect();
    Err(Error::InvalidIssueStatus(format!("store: invalid issue status {} (valid: {})", spectra_host::goerr::quote(s), names.join(", "))))
}

/// One row of issues (Go's `IssueRow`, no JSON tags). `status` is the stored text.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct IssueRow {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "RuleID")]
    pub rule_id: String,
    #[serde(rename = "MachineUUID")]
    pub machine_uuid: String,
    #[serde(rename = "Subject")]
    pub subject: String,
    #[serde(rename = "Severity")]
    pub severity: String,
    #[serde(rename = "Message")]
    pub message: String,
    #[serde(rename = "Fix")]
    pub fix: String,
    #[serde(rename = "Status")]
    pub status: String,
    #[serde(rename = "FirstSeenSnapshotID")]
    pub first_seen_snapshot_id: String,
    #[serde(rename = "LastSeenSnapshotID")]
    pub last_seen_snapshot_id: String,
    #[serde(rename = "CreatedAt")]
    pub created_at: GoTime,
    #[serde(rename = "UpdatedAt")]
    pub updated_at: GoTime,
}

/// One row of applied_fixes (Go's `AppliedFixRow`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct AppliedFixRow {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "IssueID")]
    pub issue_id: String,
    #[serde(rename = "AppliedAt")]
    pub applied_at: GoTime,
    #[serde(rename = "AppliedBy")]
    pub applied_by: String,
    #[serde(rename = "Command")]
    pub command: String,
    #[serde(rename = "Output")]
    pub output: String,
    #[serde(rename = "ExitCode")]
    pub exit_code: i64,
}

/// A rules-engine finding to reconcile against issues (Go's `FindingInput`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FindingInput {
    pub rule_id: String,
    pub subject: String,
    pub severity: String,
    pub message: String,
    pub fix: String,
}

/// One fix attempt to record (Go's `AppliedFixInput`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppliedFixInput {
    pub issue_id: String,
    pub applied_by: String,
    pub command: String,
    pub output: String,
    pub exit_code: i64,
}

impl Db {
    /// Go's `UpsertIssues`: an open or acknowledged issue matching (rule, machine, subject) is
    /// refreshed; a dismissed one suppresses the finding; otherwise a new open issue is
    /// inserted. Returns the touched ids.
    pub fn upsert_issues(&self, machine_uuid: &str, snapshot_id: &str, findings: &[FindingInput]) -> Result<Vec<String>, Error> {
        self.in_tx(|tx| self.upsert_issues_tx(tx, machine_uuid, snapshot_id, findings, false))
    }

    pub(crate) fn upsert_issues_tx(
        &self,
        tx: &Transaction<'_>,
        machine_uuid: &str,
        snapshot_id: &str,
        findings: &[FindingInput],
        refresh_messages: bool,
    ) -> Result<Vec<String>, Error> {
        let now = self.now_string();
        let mut ids = Vec::new();
        for f in findings {
            let existing: Option<String> = tx
                .query_row(
                    "SELECT id FROM issues
                     WHERE rule_id=? AND machine_uuid=? AND subject=?
                       AND status IN ('open','acknowledged')
                     LIMIT 1",
                    params![f.rule_id, machine_uuid, f.subject],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| Error::wrap("store: lookup issue", super::sqlite_text(&e)))?;
            if let Some(id) = existing {
                // Opt-in: a finding's text can improve after the issue opened (the caller learned
                // more about its subject); other callers keep the first message.
                let message = refresh_messages.then_some(f.message.as_str());
                tx.execute(
                    "UPDATE issues SET last_seen_snapshot_id=?1, updated_at=?2, message=COALESCE(?3, message) WHERE id=?4",
                    params![snapshot_id, now, message, id],
                )
                .map_err(|e| Error::wrap("store: update issue", super::sqlite_text(&e)))?;
                ids.push(id);
                continue;
            }
            let dismissed: Option<String> = tx
                .query_row(
                    "SELECT id FROM issues
                     WHERE rule_id=? AND machine_uuid=? AND subject=? AND status='dismissed'
                     LIMIT 1",
                    params![f.rule_id, machine_uuid, f.subject],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| Error::wrap("store: lookup dismissed issue", super::sqlite_text(&e)))?;
            if dismissed.is_some() {
                continue;
            }
            let id = self.new_id();
            tx.execute(
                "INSERT INTO issues
                    (id, rule_id, machine_uuid, subject, severity, message, fix,
                     status, first_seen_snapshot_id, last_seen_snapshot_id, created_at, updated_at)
                 VALUES (?,?,?,?,?,?,?,'open',?,?,?,?)",
                params![id, f.rule_id, machine_uuid, f.subject, f.severity, f.message, f.fix, snapshot_id, snapshot_id, now, now],
            )
            .map_err(|e| Error::wrap("store: insert issue", super::sqlite_text(&e)))?;
            ids.push(id);
        }
        Ok(ids)
    }

    /// Go's `ListIssues`: `machine_uuid`'s issues, newest-updated first, up to 500; `status`
    /// "" lists every status.
    pub fn list_issues(&self, machine_uuid: &str, status: &str) -> Result<Vec<IssueRow>, Error> {
        let mut q = String::from(
            "SELECT id, rule_id, machine_uuid, subject, severity, message, fix, status,
                    COALESCE(first_seen_snapshot_id,''), COALESCE(last_seen_snapshot_id,''),
                    created_at, updated_at
             FROM issues WHERE machine_uuid=?",
        );
        let mut args = vec![machine_uuid.to_string()];
        if !status.is_empty() {
            q.push_str(" AND status=?");
            args.push(status.to_string());
        }
        q.push_str(" ORDER BY updated_at DESC LIMIT 500");
        let conn = self.conn();
        let mut stmt = conn.prepare(&q)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(args.iter()), |r| {
            Ok(IssueRow {
                id: r.get(0)?,
                rule_id: r.get(1)?,
                machine_uuid: r.get(2)?,
                subject: r.get(3)?,
                severity: r.get(4)?,
                message: r.get(5)?,
                fix: r.get(6)?,
                status: r.get(7)?,
                first_seen_snapshot_id: r.get(8)?,
                last_seen_snapshot_id: r.get(9)?,
                created_at: gotime::read_opt(r.get(10)?),
                updated_at: gotime::read_opt(r.get(11)?),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Go's `UpdateIssueStatus`: rejects an invalid status; [`Error::NotFound`] for no such id.
    pub fn update_issue_status(&self, id: &str, status: &str) -> Result<(), Error> {
        let status = parse_issue_status(status)?;
        let now = self.now_string();
        let n = self.conn().execute("UPDATE issues SET status=?, updated_at=? WHERE id=?", params![status.as_str(), now, id])?;
        if n == 0 {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    /// Go's `RecordAppliedFix`: inserts a fix attempt and returns its id.
    pub fn record_applied_fix(&self, fix: &AppliedFixInput) -> Result<String, Error> {
        let id = self.new_id();
        let now = self.now_string();
        self.conn().execute(
            "INSERT INTO applied_fixes (id, issue_id, applied_at, applied_by, command, output, exit_code)
             VALUES (?,?,?,?,?,?,?)",
            params![id, fix.issue_id, now, fix.applied_by, fix.command, fix.output, fix.exit_code],
        )?;
        Ok(id)
    }

    /// Go's `ListAppliedFixes`: one issue's fix history, newest first.
    pub fn list_applied_fixes(&self, issue_id: &str) -> Result<Vec<AppliedFixRow>, Error> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, issue_id, applied_at, applied_by, command, output, exit_code
             FROM applied_fixes WHERE issue_id=? ORDER BY applied_at DESC",
        )?;
        let rows = stmt.query_map([issue_id], |r| {
            Ok(AppliedFixRow {
                id: r.get(0)?,
                issue_id: r.get(1)?,
                applied_at: gotime::read_opt(r.get(2)?),
                applied_by: r.get(3)?,
                command: r.get(4)?,
                output: r.get(5)?,
                exit_code: r.get(6)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}
