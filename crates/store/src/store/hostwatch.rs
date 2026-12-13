//! The daemon's host_samples and alerts tables (Go's `hostwatch.go`).

use rusqlite::{OptionalExtension, params};
use serde::Serialize;
use spectra_base::gojson::GoTime;

use super::{Db, Error, days_before_nano, from_unix_nano, unix_nano};

/// One stored host sample (Go's `HostSampleRow`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostSampleRow {
    pub at: GoTime,
    pub json: Vec<u8>,
}

/// One alert (Go's `AlertRow`, no JSON tags).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct AlertRow {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "Key")]
    pub key: String,
    #[serde(rename = "Severity")]
    pub severity: String,
    #[serde(rename = "Title")]
    pub title: String,
    #[serde(rename = "Detail")]
    pub detail: String,
    #[serde(rename = "State")]
    pub state: String,
    #[serde(rename = "FiredAt")]
    pub fired_at: GoTime,
    #[serde(rename = "ResolvedAt")]
    pub resolved_at: Option<GoTime>,
    #[serde(rename = "AckedAt")]
    pub acked_at: Option<GoTime>,
}

const ALERT_COLUMNS: &str = "id,key,severity,title,detail,state,fired_at_nano,resolved_at_nano,acked_at_nano";

fn alert_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<AlertRow> {
    Ok(AlertRow {
        id: r.get(0)?,
        key: r.get(1)?,
        severity: r.get(2)?,
        title: r.get(3)?,
        detail: r.get(4)?,
        state: r.get(5)?,
        fired_at: from_unix_nano(r.get(6)?),
        resolved_at: r.get::<_, Option<i64>>(7)?.map(from_unix_nano),
        acked_at: r.get::<_, Option<i64>>(8)?.map(from_unix_nano),
    })
}

impl Db {
    /// Go's `SaveHostSample`: upserts the sample taken at `at`.
    pub fn save_host_sample(&self, at: GoTime, data: &[u8]) -> Result<(), Error> {
        self.conn()
            .execute(
                "INSERT INTO host_samples(at_nano,sample_json) VALUES(?,?) ON CONFLICT(at_nano) DO UPDATE SET sample_json=excluded.sample_json",
                params![unix_nano(at.instant), data],
            )
            .map_err(|e| Error::wrap("store: save host sample", super::sqlite_text(&e)))?;
        Ok(())
    }

    /// Go's `ListHostSamples`: samples at or after `since`, newest first; `limit` outside
    /// 1..=2000 means 2000.
    pub fn list_host_samples(&self, since: GoTime, limit: i64) -> Result<Vec<HostSampleRow>, Error> {
        let limit = if limit <= 0 || limit > 2000 { 2000 } else { limit };
        let conn = self.conn();
        let mut stmt = conn
            .prepare("SELECT at_nano,sample_json FROM host_samples WHERE at_nano>=? ORDER BY at_nano DESC LIMIT ?")
            .map_err(|e| Error::wrap("store: list host samples", super::sqlite_text(&e)))?;
        let rows = stmt
            .query_map(params![unix_nano(since.instant), limit], |r| {
                // Go scans the column into []byte, which accepts text and blob alike.
                let json = match r.get_ref(1)? {
                    rusqlite::types::ValueRef::Blob(b) | rusqlite::types::ValueRef::Text(b) => b.to_vec(),
                    _ => Vec::new(),
                };
                Ok(HostSampleRow { at: from_unix_nano(r.get(0)?), json })
            })
            .map_err(|e| Error::wrap("store: list host samples", super::sqlite_text(&e)))?;
        rows.collect::<rusqlite::Result<_>>().map_err(|e| Error::wrap("store: scan host sample", super::sqlite_text(&e)))
    }

    /// Each sample in `[from, until]`, oldest first, handed to `visit` one row at a time so a
    /// week of samples is never held at once. `visit` returning false stops the scan.
    pub fn scan_host_samples(&self, from: GoTime, until: GoTime, visit: &mut dyn FnMut(GoTime, &[u8]) -> bool) -> Result<(), Error> {
        let wrap = |e: rusqlite::Error| Error::wrap("store: scan host samples", super::sqlite_text(&e));
        let conn = self.conn();
        let mut stmt = conn
            .prepare("SELECT at_nano,sample_json FROM host_samples WHERE at_nano>=? AND at_nano<=? ORDER BY at_nano ASC")
            .map_err(wrap)?;
        let mut rows = stmt.query(params![unix_nano(from.instant), unix_nano(until.instant)]).map_err(wrap)?;
        while let Some(r) = rows.next().map_err(wrap)? {
            let json = match r.get_ref(1).map_err(wrap)? {
                rusqlite::types::ValueRef::Blob(b) | rusqlite::types::ValueRef::Text(b) => b,
                _ => &[],
            };
            if !visit(from_unix_nano(r.get(0).map_err(wrap)?), json) {
                break;
            }
        }
        Ok(())
    }

    /// Go's `PruneHostSamples`: samples older than `keep_days` (0 keeps 7).
    pub fn prune_host_samples(&self, keep_days: i64) -> Result<i64, Error> {
        let keep_days = if keep_days <= 0 { 7 } else { keep_days };
        let n = self
            .conn()
            .execute("DELETE FROM host_samples WHERE at_nano<?", [days_before_nano(self.now(), keep_days)])
            .map_err(|e| Error::wrap("store: prune host samples", super::sqlite_text(&e)))?;
        Ok(i64::try_from(n).unwrap_or(i64::MAX))
    }

    /// Go's `UpsertAlert`.
    pub fn upsert_alert(&self, a: &AlertRow) -> Result<(), Error> {
        self.conn()
            .execute(
                &format!(
                    "INSERT INTO alerts({ALERT_COLUMNS}) VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET severity=excluded.severity,title=excluded.title,detail=excluded.detail,state=excluded.state,resolved_at_nano=excluded.resolved_at_nano,acked_at_nano=excluded.acked_at_nano"
                ),
                params![
                    a.id,
                    a.key,
                    a.severity,
                    a.title,
                    a.detail,
                    a.state,
                    unix_nano(a.fired_at.instant),
                    a.resolved_at.map(|t| unix_nano(t.instant)),
                    a.acked_at.map(|t| unix_nano(t.instant))
                ],
            )
            .map_err(|e| Error::wrap("store: upsert alert", super::sqlite_text(&e)))?;
        Ok(())
    }

    /// The alerts that fired, were acknowledged or were cleared within `[from, until]`, newest
    /// fired first, at most `limit`.
    pub fn list_alerts_between(&self, from: GoTime, until: GoTime, limit: i64) -> Result<Vec<AlertRow>, Error> {
        let wrap = |e: rusqlite::Error| Error::wrap("store: list alerts", super::sqlite_text(&e));
        let (from, until) = (unix_nano(from.instant), unix_nano(until.instant));
        let conn = self.conn();
        let mut stmt = conn
            .prepare(&format!(
                "SELECT {ALERT_COLUMNS} FROM alerts WHERE fired_at_nano BETWEEN ?1 AND ?2 OR acked_at_nano BETWEEN ?1 AND ?2 OR resolved_at_nano BETWEEN ?1 AND ?2 ORDER BY fired_at_nano DESC LIMIT ?3"
            ))
            .map_err(wrap)?;
        let rows = stmt.query_map(params![from, until, limit], alert_row).map_err(wrap)?;
        rows.collect::<rusqlite::Result<_>>().map_err(wrap)
    }

    /// Go's `ListAlerts`: newest fired first; `state` "" or `all` lists every state.
    pub fn list_alerts(&self, state: &str, limit: i64) -> Result<Vec<AlertRow>, Error> {
        let limit = if limit <= 0 || limit > 2000 { 2000 } else { limit };
        let conn = self.conn();
        let filtered = !state.is_empty() && state != "all";
        let q = format!(
            "SELECT {ALERT_COLUMNS} FROM alerts{} ORDER BY fired_at_nano DESC LIMIT ?",
            if filtered { " WHERE state=?" } else { "" }
        );
        let mut stmt = conn.prepare(&q).map_err(|e| Error::wrap("store: list alerts", super::sqlite_text(&e)))?;
        let rows = if filtered { stmt.query_map(params![state, limit], alert_row) } else { stmt.query_map(params![limit], alert_row) }
            .map_err(|e| Error::wrap("store: list alerts", super::sqlite_text(&e)))?;
        rows.collect::<rusqlite::Result<_>>().map_err(|e| Error::wrap("store: scan alert", super::sqlite_text(&e)))
    }

    /// Go's `AckAlert`: stamps the alert acknowledged at `at` and returns it;
    /// [`Error::NotFound`] for no such id.
    pub fn ack_alert(&self, id: &str, at: GoTime) -> Result<AlertRow, Error> {
        let conn = self.conn();
        let n = conn
            .execute("UPDATE alerts SET acked_at_nano=? WHERE id=?", params![unix_nano(at.instant), id])
            .map_err(|e| Error::wrap("store: ack alert", super::sqlite_text(&e)))?;
        if n == 0 {
            return Err(Error::NotFound);
        }
        conn.query_row(&format!("SELECT {ALERT_COLUMNS} FROM alerts WHERE id=?"), [id], alert_row).optional()?.ok_or(Error::NotFound)
    }

    /// Go's `PruneResolvedAlerts`: resolved alerts older than `keep_days` (0 keeps 30).
    pub fn prune_resolved_alerts(&self, keep_days: i64) -> Result<i64, Error> {
        let keep_days = if keep_days <= 0 { 30 } else { keep_days };
        let n = self
            .conn()
            .execute("DELETE FROM alerts WHERE state='resolved' AND resolved_at_nano<?", [days_before_nano(self.now(), keep_days)])
            .map_err(|e| Error::wrap("store: prune alerts", super::sqlite_text(&e)))?;
        Ok(i64::try_from(n).unwrap_or(i64::MAX))
    }
}
