//! The process_metrics and app_churn tables: 1-minute aggregates flushed from the ring buffer.

use rusqlite::params;
use serde::Serialize;
use spectra_base::gojson::GoTime;

use super::{Db, Error, gotime};

/// One 1-minute aggregate from process_metrics (Go's `ProcessMetricRow`, no JSON tags).
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct ProcessMetricRow {
    #[serde(rename = "PID")]
    pub pid: i64,
    #[serde(rename = "MinuteAt")]
    pub minute_at: GoTime,
    #[serde(rename = "AvgRSSKiB")]
    pub avg_rss_kib: i64,
    #[serde(rename = "MaxRSSKiB")]
    pub max_rss_kib: i64,
    #[serde(rename = "AvgCPUPct")]
    pub avg_cpu_pct: f64,
    #[serde(rename = "MaxCPUPct")]
    pub max_cpu_pct: f64,
    #[serde(rename = "SampleCount")]
    pub sample_count: i64,
}

/// A 1-minute per-app process churn aggregate (Go's `AppChurnRow`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct AppChurnRow {
    pub minute_at: GoTime,
    pub app_path: String,
    pub spawns: i64,
    pub exits: i64,
    pub failed_spawns: i64,
}

fn limit_or_default(limit: i64) -> i64 {
    if limit <= 0 { 1000 } else { limit }
}

fn metric_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ProcessMetricRow> {
    Ok(ProcessMetricRow {
        pid: r.get(0)?,
        minute_at: gotime::read_opt(r.get(1)?),
        avg_rss_kib: r.get(2)?,
        max_rss_kib: r.get(3)?,
        avg_cpu_pct: r.get(4)?,
        max_cpu_pct: r.get(5)?,
        sample_count: r.get(6)?,
    })
}

fn churn_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<AppChurnRow> {
    Ok(AppChurnRow {
        minute_at: gotime::read_opt(r.get(0)?),
        app_path: r.get(1)?,
        spawns: r.get(2)?,
        exits: r.get(3)?,
        failed_spawns: r.get(4)?,
    })
}

impl Db {
    /// Go's `SaveProcessMetrics`: upserts, since a later flush may carry a fuller aggregate for a
    /// minute already written.
    pub fn save_process_metrics(&self, aggs: &[ProcessMetricRow]) -> Result<(), Error> {
        if aggs.is_empty() {
            return Ok(());
        }
        self.in_tx(|tx| {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO process_metrics
                        (pid, minute_at, avg_rss_kib, max_rss_kib, avg_cpu_pct, max_cpu_pct, sample_count)
                     VALUES (?,?,?,?,?,?,?)
                     ON CONFLICT(pid, minute_at) DO UPDATE SET
                        avg_rss_kib=excluded.avg_rss_kib,
                        max_rss_kib=excluded.max_rss_kib,
                        avg_cpu_pct=excluded.avg_cpu_pct,
                        max_cpu_pct=excluded.max_cpu_pct,
                        sample_count=excluded.sample_count",
                )
                .map_err(|e| Error::wrap("store: prepare process_metrics", super::sqlite_text(&e)))?;
            for a in aggs {
                stmt.execute(params![
                    a.pid,
                    gotime::rfc3339_utc(a.minute_at.instant),
                    a.avg_rss_kib,
                    a.max_rss_kib,
                    a.avg_cpu_pct,
                    a.max_cpu_pct,
                    a.sample_count
                ])?;
            }
            Ok(())
        })
    }

    /// Go's `GetProcessMetrics`: `pid`'s rows, newest first; `limit` 0 caps at 1000.
    pub fn get_process_metrics(&self, pid: i64, limit: i64) -> Result<Vec<ProcessMetricRow>, Error> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT pid, minute_at, avg_rss_kib, max_rss_kib, avg_cpu_pct, max_cpu_pct, sample_count
             FROM process_metrics WHERE pid=?
             ORDER BY minute_at DESC LIMIT ?",
        )?;
        let rows = stmt.query_map(params![pid, limit_or_default(limit)], metric_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Go's `GetAllProcessMetrics`: the newest rows across pids; `limit` 0 caps at 1000.
    pub fn get_all_process_metrics(&self, limit: i64) -> Result<Vec<ProcessMetricRow>, Error> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT pid, minute_at, avg_rss_kib, max_rss_kib, avg_cpu_pct, max_cpu_pct, sample_count
             FROM process_metrics
             ORDER BY minute_at DESC LIMIT ?",
        )?;
        let rows = stmt.query_map([limit_or_default(limit)], metric_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Go's `SaveAppChurn`: upserts 1-minute app churn aggregates.
    pub fn save_app_churn(&self, rows: &[AppChurnRow]) -> Result<(), Error> {
        if rows.is_empty() {
            return Ok(());
        }
        self.in_tx(|tx| {
            for r in rows {
                tx.execute(
                    "INSERT INTO app_churn (ts, app_path, spawns, exits, failed_spawns)
                     VALUES (?,?,?,?,?)
                     ON CONFLICT(ts, app_path) DO UPDATE SET
                        spawns=excluded.spawns,
                        exits=excluded.exits,
                        failed_spawns=excluded.failed_spawns",
                    params![gotime::rfc3339_utc(r.minute_at.instant), r.app_path, r.spawns, r.exits, r.failed_spawns],
                )?;
            }
            Ok(())
        })
    }

    /// Go's `GetAppChurn`: `app_path`'s newest rows; `limit` 0 caps at 1000.
    pub fn get_app_churn(&self, app_path: &str, limit: i64) -> Result<Vec<AppChurnRow>, Error> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT ts, app_path, spawns, exits, failed_spawns
             FROM app_churn WHERE app_path=?
             ORDER BY ts DESC LIMIT ?",
        )?;
        let rows = stmt.query_map(params![app_path, limit_or_default(limit)], churn_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Go's `GetAllAppChurn`: the newest rows across apps; `limit` 0 caps at 1000.
    pub fn get_all_app_churn(&self, limit: i64) -> Result<Vec<AppChurnRow>, Error> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT ts, app_path, spawns, exits, failed_spawns
             FROM app_churn
             ORDER BY ts DESC LIMIT ?",
        )?;
        let rows = stmt.query_map([limit_or_default(limit)], churn_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}
