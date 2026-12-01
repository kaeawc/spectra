//! A snapshot's indexed child rows: snapshot_processes, login_items and granted_perms.

use rusqlite::{Transaction, params};
use serde::Serialize;

use super::{Db, Error, bool_int};

/// One row of snapshot_processes (Go's `ProcessSnapshotRow`, no JSON tags).
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct ProcessSnapshotRow {
    #[serde(rename = "PID")]
    pub pid: i64,
    #[serde(rename = "PPID")]
    pub ppid: i64,
    #[serde(rename = "Command")]
    pub command: String,
    #[serde(rename = "RSSKiB")]
    pub rss_kib: i64,
    #[serde(rename = "CPUPct")]
    pub cpu_pct: f64,
    #[serde(rename = "AppPath")]
    pub app_path: String,
}

/// One row of login_items (Go's `LoginItemRow`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct LoginItemRow {
    #[serde(rename = "SnapshotID")]
    pub snapshot_id: String,
    #[serde(rename = "BundleID")]
    pub bundle_id: String,
    #[serde(rename = "PlistPath")]
    pub plist_path: String,
    #[serde(rename = "Label")]
    pub label: String,
    #[serde(rename = "Scope")]
    pub scope: String,
    #[serde(rename = "Daemon")]
    pub daemon: bool,
    #[serde(rename = "RunAtLoad")]
    pub run_at_load: bool,
    #[serde(rename = "KeepAlive")]
    pub keep_alive: bool,
}

/// One row of granted_perms (Go's `GrantedPermRow`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct GrantedPermRow {
    #[serde(rename = "SnapshotID")]
    pub snapshot_id: String,
    #[serde(rename = "BundleID")]
    pub bundle_id: String,
    #[serde(rename = "Service")]
    pub service: String,
}

/// A snapshot's indexed child rows (Go's `SnapshotRows`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SnapshotRows {
    pub processes: Vec<ProcessSnapshotRow>,
    pub login_items: Vec<LoginItemRow>,
    pub granted_perms: Vec<GrantedPermRow>,
}

impl Db {
    /// Go's `SaveSnapshotProcesses` (`INSERT OR IGNORE`, so repeatable).
    pub fn save_snapshot_processes(&self, snap_id: &str, procs: &[ProcessSnapshotRow]) -> Result<(), Error> {
        if procs.is_empty() {
            return Ok(());
        }
        self.in_tx(|tx| save_snapshot_processes_tx(tx, snap_id, procs))
    }

    /// Go's `GetSnapshotProcesses`: largest RSS first.
    pub fn get_snapshot_processes(&self, snap_id: &str) -> Result<Vec<ProcessSnapshotRow>, Error> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT pid, ppid, command, rss_kib, cpu_pct, app_path
             FROM snapshot_processes WHERE snapshot_id=? ORDER BY rss_kib DESC",
        )?;
        let rows = stmt.query_map([snap_id], |r| {
            Ok(ProcessSnapshotRow {
                pid: r.get(0)?,
                ppid: r.get(1)?,
                command: r.get(2)?,
                rss_kib: r.get(3)?,
                cpu_pct: r.get(4)?,
                app_path: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Go's `SaveLoginItems` (`INSERT OR IGNORE`).
    pub fn save_login_items(&self, snap_id: &str, items: &[LoginItemRow]) -> Result<(), Error> {
        if items.is_empty() {
            return Ok(());
        }
        self.in_tx(|tx| save_login_items_tx(tx, snap_id, items))
    }

    /// Go's `GetLoginItems`: by plist path.
    pub fn get_login_items(&self, snap_id: &str) -> Result<Vec<LoginItemRow>, Error> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT bundle_id, plist_path, label, scope, daemon, run_at_load, keep_alive
             FROM login_items WHERE snapshot_id=? ORDER BY plist_path",
        )?;
        let rows = stmt.query_map([snap_id], |r| {
            Ok(LoginItemRow {
                snapshot_id: snap_id.to_string(),
                bundle_id: r.get(0)?,
                plist_path: r.get(1)?,
                label: r.get(2)?,
                scope: r.get(3)?,
                daemon: r.get::<_, i64>(4)? != 0,
                run_at_load: r.get::<_, i64>(5)? != 0,
                keep_alive: r.get::<_, i64>(6)? != 0,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Go's `SaveGrantedPerms` (`INSERT OR IGNORE`).
    pub fn save_granted_perms(&self, snap_id: &str, perms: &[GrantedPermRow]) -> Result<(), Error> {
        if perms.is_empty() {
            return Ok(());
        }
        self.in_tx(|tx| save_granted_perms_tx(tx, snap_id, perms))
    }

    /// Go's `GetGrantedPerms`: by bundle id, then service.
    pub fn get_granted_perms(&self, snap_id: &str) -> Result<Vec<GrantedPermRow>, Error> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT bundle_id, service FROM granted_perms
             WHERE snapshot_id=? ORDER BY bundle_id, service",
        )?;
        let rows = stmt
            .query_map([snap_id], |r| Ok(GrantedPermRow { snapshot_id: snap_id.to_string(), bundle_id: r.get(0)?, service: r.get(1)? }))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

pub(crate) fn save_snapshot_processes_tx(tx: &Transaction<'_>, snap_id: &str, procs: &[ProcessSnapshotRow]) -> Result<(), Error> {
    if procs.is_empty() {
        return Ok(());
    }
    let mut stmt = tx
        .prepare(
            "INSERT OR IGNORE INTO snapshot_processes
              (snapshot_id, pid, ppid, command, rss_kib, cpu_pct, app_path)
             VALUES (?,?,?,?,?,?,?)",
        )
        .map_err(|e| Error::wrap("store: prepare snapshot_processes", super::sqlite_text(&e)))?;
    for p in procs {
        stmt.execute(params![snap_id, p.pid, p.ppid, p.command, p.rss_kib, p.cpu_pct, p.app_path])?;
    }
    Ok(())
}

pub(crate) fn save_login_items_tx(tx: &Transaction<'_>, snap_id: &str, items: &[LoginItemRow]) -> Result<(), Error> {
    if items.is_empty() {
        return Ok(());
    }
    let mut stmt = tx
        .prepare(
            "INSERT OR IGNORE INTO login_items
              (snapshot_id, bundle_id, plist_path, label, scope, daemon, run_at_load, keep_alive)
             VALUES (?,?,?,?,?,?,?,?)",
        )
        .map_err(|e| Error::wrap("store: prepare login_items", super::sqlite_text(&e)))?;
    for it in items {
        stmt.execute(params![
            snap_id,
            it.bundle_id,
            it.plist_path,
            it.label,
            it.scope,
            bool_int(it.daemon),
            bool_int(it.run_at_load),
            bool_int(it.keep_alive)
        ])?;
    }
    Ok(())
}

pub(crate) fn save_granted_perms_tx(tx: &Transaction<'_>, snap_id: &str, perms: &[GrantedPermRow]) -> Result<(), Error> {
    if perms.is_empty() {
        return Ok(());
    }
    let mut stmt = tx
        .prepare("INSERT OR IGNORE INTO granted_perms (snapshot_id, bundle_id, service) VALUES (?,?,?)")
        .map_err(|e| Error::wrap("store: prepare granted_perms", super::sqlite_text(&e)))?;
    for p in perms {
        stmt.execute(params![snap_id, p.bundle_id, p.service])?;
    }
    Ok(())
}
