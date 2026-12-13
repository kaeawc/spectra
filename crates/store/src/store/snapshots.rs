//! The hosts, snapshots and snapshot_apps tables.

use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use spectra_base::gojson::{self, GoTime};

use super::rows::{SnapshotRows, save_granted_perms_tx, save_login_items_tx, save_snapshot_processes_tx};
use super::{Db, Error, FindingInput, gotime};

/// A lightweight row from the snapshots table (Go's `SnapshotRow`, which has no JSON tags).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SnapshotRow {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "MachineUUID")]
    pub machine_uuid: String,
    #[serde(rename = "TakenAt")]
    pub taken_at: GoTime,
    #[serde(rename = "Kind")]
    pub kind: String,
    #[serde(rename = "Tag")]
    pub tag: String,
    /// Optional human label, used for baselines.
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "SpectraVer")]
    pub spectra_ver: String,
    #[serde(rename = "AppCount")]
    pub app_count: i64,
}

/// A summary row from the hosts table (Go's `HostRow`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct HostRow {
    pub machine_uuid: String,
    pub hostname: String,
    pub os_name: String,
    pub os_version: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub os_build: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub cpu_brand: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub cpu_cores: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub ram_bytes: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub architecture: String,
    pub first_seen: GoTime,
    pub last_seen: GoTime,
    pub snapshot_count: i64,
}

/// A lightweight per-app row from snapshot_apps (Go's `AppRow`, no JSON tags).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct AppRow {
    #[serde(rename = "AppName")]
    pub app_name: String,
    #[serde(rename = "AppPath")]
    pub app_path: String,
    #[serde(rename = "UI")]
    pub ui: String,
    #[serde(rename = "Runtime")]
    pub runtime: String,
    #[serde(rename = "Packaging")]
    pub packaging: String,
    #[serde(rename = "Confidence")]
    pub confidence: String,
    #[serde(rename = "AppVersion")]
    pub app_version: String,
}

/// The data needed to persist a snapshot (Go's `SnapshotInput`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SnapshotInput {
    pub id: String,
    pub machine_uuid: String,
    pub taken_at: GoTime,
    pub kind: String,
    pub tag: String,
    /// Optional label for baselines.
    pub name: String,
    pub spectra_ver: String,
    pub hostname: String,
    pub os_name: String,
    pub os_version: String,
    pub os_build: String,
    pub cpu_brand: String,
    pub cpu_cores: i64,
    pub ram_bytes: u64,
    pub architecture: String,
    pub apps: Vec<AppInput>,
    /// The full snapshot as compact Go JSON; empty stores NULL.
    pub snapshot_json: Vec<u8>,
}

/// The per-app data to store (Go's `AppInput`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppInput {
    pub bundle_id: String,
    pub app_name: String,
    pub app_path: String,
    pub ui: String,
    pub runtime: String,
    pub packaging: String,
    pub confidence: String,
    pub app_version: String,
    /// Empty is Go's nil slice, stored as `null`.
    pub architectures: Vec<String>,
    /// The full `detect.Result` as compact Go JSON; empty is Go's nil, stored as `null`.
    pub result_json: Vec<u8>,
}

const SNAPSHOT_COLUMNS: &str = "id, machine_uuid, taken_at, kind, COALESCE(tag,''), COALESCE(name,''), COALESCE(spectra_ver,''), app_count";

fn snapshot_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SnapshotRow> {
    Ok(SnapshotRow {
        id: row.get(0)?,
        machine_uuid: row.get(1)?,
        taken_at: gotime::read_opt(row.get(2)?),
        kind: row.get(3)?,
        tag: row.get(4)?,
        name: row.get(5)?,
        spectra_ver: row.get(6)?,
        app_count: row.get(7)?,
    })
}

impl Db {
    /// Go's `SaveSnapshot`: upserts the host and inserts the snapshot and its apps in one
    /// transaction.
    pub fn save_snapshot(&self, snap: &SnapshotInput) -> Result<(), Error> {
        self.in_tx(|tx| save_snapshot_tx(tx, snap))
    }

    /// Go's `SaveSnapshotWithRows`: the snapshot and its indexed rows, all or none.
    pub fn save_snapshot_with_rows(&self, snap: &SnapshotInput, rows: &SnapshotRows) -> Result<(), Error> {
        self.in_tx(|tx| {
            save_snapshot_tx(tx, snap)?;
            run_snapshot_tx_hook()?;
            save_snapshot_processes_tx(tx, &snap.id, &rows.processes)?;
            save_login_items_tx(tx, &snap.id, &rows.login_items)?;
            save_granted_perms_tx(tx, &snap.id, &rows.granted_perms)
        })
    }

    /// Go's `SaveSnapshotAndUpsertIssues`: the snapshot and the issue reconciliation, all or
    /// none; returns the touched issue ids.
    pub fn save_snapshot_and_upsert_issues(
        &self,
        snap: &SnapshotInput,
        machine_uuid: &str,
        findings: &[FindingInput],
    ) -> Result<Vec<String>, Error> {
        self.in_tx(|tx| {
            save_snapshot_tx(tx, snap)?;
            run_snapshot_tx_hook()?;
            self.upsert_issues_tx(tx, machine_uuid, &snap.id, findings, false)
        })
    }

    /// [`Db::save_snapshot_and_upsert_issues`], but an issue already open for a finding takes the
    /// finding's current message (the caller's text improved since the issue opened).
    pub fn save_snapshot_and_refresh_issues(
        &self,
        snap: &SnapshotInput,
        machine_uuid: &str,
        findings: &[FindingInput],
    ) -> Result<Vec<String>, Error> {
        self.in_tx(|tx| {
            save_snapshot_tx(tx, snap)?;
            run_snapshot_tx_hook()?;
            self.upsert_issues_tx(tx, machine_uuid, &snap.id, findings, true)
        })
    }

    /// Runs `f` in one transaction, committed only when it succeeds (Go's `inTx`).
    pub(crate) fn in_tx<T>(&self, f: impl FnOnce(&Transaction<'_>) -> Result<T, Error>) -> Result<T, Error> {
        let mut conn = self.conn();
        let tx = conn.transaction().map_err(|e| Error::wrap("store: begin tx", super::sqlite_text(&e)))?;
        let out = f(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    /// Go's `ListHosts`: known hosts, most recently seen first.
    pub fn list_hosts(&self) -> Result<Vec<HostRow>, Error> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT h.machine_uuid, h.hostname, h.os_name, h.os_version,
                    COALESCE(h.os_build, ''), COALESCE(h.cpu_brand, ''),
                    COALESCE(h.cpu_cores, 0), COALESCE(h.ram_bytes, 0),
                    COALESCE(h.architecture, ''), h.first_seen, h.last_seen,
                    COUNT(sn.id)
             FROM hosts h
             LEFT JOIN snapshots sn ON sn.machine_uuid = h.machine_uuid
             GROUP BY h.machine_uuid, h.hostname, h.os_name, h.os_version,
                      h.os_build, h.cpu_brand, h.cpu_cores, h.ram_bytes,
                      h.architecture, h.first_seen, h.last_seen
             ORDER BY h.last_seen DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(HostRow {
                machine_uuid: row.get(0)?,
                hostname: row.get(1)?,
                os_name: row.get(2)?,
                os_version: row.get(3)?,
                os_build: row.get(4)?,
                cpu_brand: row.get(5)?,
                cpu_cores: row.get(6)?,
                ram_bytes: row.get(7)?,
                architecture: row.get(8)?,
                first_seen: gotime::read_opt(row.get(9)?),
                last_seen: gotime::read_opt(row.get(10)?),
                snapshot_count: row.get(11)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Go's `ListSnapshots`: up to 100 rows, newest first; `machine_uuid` "" lists every host.
    pub fn list_snapshots(&self, machine_uuid: &str) -> Result<Vec<SnapshotRow>, Error> {
        let conn = self.conn();
        let rows = if machine_uuid.is_empty() {
            let mut stmt = conn.prepare(&format!("SELECT {SNAPSHOT_COLUMNS} FROM snapshots ORDER BY taken_at DESC LIMIT 100"))?;
            stmt.query_map([], snapshot_row)?.collect::<rusqlite::Result<Vec<_>>>()?
        } else {
            let mut stmt =
                conn.prepare(&format!("SELECT {SNAPSHOT_COLUMNS} FROM snapshots WHERE machine_uuid=? ORDER BY taken_at DESC LIMIT 100"))?;
            stmt.query_map([machine_uuid], snapshot_row)?.collect::<rusqlite::Result<Vec<_>>>()?
        };
        Ok(rows)
    }

    /// The snapshots taken within `[from, until]`, newest first, at most `limit`. `taken_at` is
    /// stored as text with its own offset, so the window is applied to each parsed time rather
    /// than in SQL.
    pub fn list_snapshots_between(&self, from: GoTime, until: GoTime, limit: usize) -> Result<Vec<SnapshotRow>, Error> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!("SELECT {SNAPSHOT_COLUMNS} FROM snapshots"))?;
        let mut rows: Vec<SnapshotRow> = stmt
            .query_map([], snapshot_row)?
            .filter(|r| r.as_ref().map_or(true, |r| r.taken_at.instant >= from.instant && r.taken_at.instant <= until.instant))
            .collect::<rusqlite::Result<_>>()?;
        rows.sort_by_key(|r| std::cmp::Reverse(r.taken_at.instant));
        rows.truncate(limit);
        Ok(rows)
    }

    /// Go's `GetSnapshot`; [`Error::NotFound`] when absent.
    pub fn get_snapshot(&self, id: &str) -> Result<SnapshotRow, Error> {
        let conn = self.conn();
        let row = conn.query_row(&format!("SELECT {SNAPSHOT_COLUMNS} FROM snapshots WHERE id=?"), [id], snapshot_row).optional()?;
        row.ok_or(Error::NotFound)
    }

    /// Go's `GetSnapshotJSON`: the full snapshot JSON; `None` for a row saved without one,
    /// [`Error::NotFound`] when the row is absent.
    pub fn get_snapshot_json(&self, id: &str) -> Result<Option<Vec<u8>>, Error> {
        let conn = self.conn();
        let raw: Option<Option<String>> =
            conn.query_row("SELECT snapshot_json FROM snapshots WHERE id=?", [id], |r| r.get(0)).optional()?;
        match raw {
            None => Err(Error::NotFound),
            Some(v) => Ok(v.map(String::into_bytes)),
        }
    }

    /// Go's `MostRecentSnapshotOlderThan`: the newest stored snapshot JSON at or before `cutoff`.
    /// Returned raw (Go decodes it into a `snapshot.Snapshot`); [`Error::NotFound`] when none.
    pub fn most_recent_snapshot_older_than(&self, cutoff: GoTime) -> Result<Vec<u8>, Error> {
        let conn = self.conn();
        let raw: Option<String> = conn
            .query_row(
                "SELECT snapshot_json
                 FROM snapshots
                 WHERE taken_at <= ? AND snapshot_json IS NOT NULL AND snapshot_json != ''
                 ORDER BY taken_at DESC
                 LIMIT 1",
                [gotime::write(GoTime::utc(cutoff.instant))],
                |r| r.get(0),
            )
            .optional()?;
        let raw = raw.ok_or(Error::NotFound)?;
        // Go decodes the blob here; one that is not a JSON object fails the same way.
        if !matches!(serde_json::from_str::<serde_json::Value>(&raw), Ok(serde_json::Value::Object(_) | serde_json::Value::Null)) {
            return Err(Error::Other("store: decode snapshot: invalid snapshot JSON".to_string()));
        }
        Ok(raw.into_bytes())
    }

    /// Go's `DeleteSnapshot`: the snapshot and its child rows; [`Error::NotFound`] when absent.
    pub fn delete_snapshot(&self, id: &str) -> Result<(), Error> {
        let conn = self.conn();
        for table in ["snapshot_processes", "login_items", "granted_perms", "snapshot_apps"] {
            conn.execute(&format!("DELETE FROM {table} WHERE snapshot_id=?"), [id])
                .map_err(|e| Error::Other(format!("store: delete {table} for {id}: {}", super::sqlite_text(&e))))?;
        }
        let n = conn
            .execute("DELETE FROM snapshots WHERE id=?", [id])
            .map_err(|e| Error::Other(format!("store: delete snapshot {id}: {}", super::sqlite_text(&e))))?;
        if n == 0 {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    /// Go's `GetSnapshotApps`: the per-app rows, by name.
    pub fn get_snapshot_apps(&self, snap_id: &str) -> Result<Vec<AppRow>, Error> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT app_name, app_path, ui, runtime, packaging, confidence, app_version
             FROM snapshot_apps WHERE snapshot_id=? ORDER BY app_name",
        )?;
        let rows = stmt.query_map([snap_id], |row| {
            let s = |i: usize| -> rusqlite::Result<String> { row.get::<_, Option<String>>(i).map(Option::unwrap_or_default) };
            Ok(AppRow {
                app_name: row.get(0)?,
                app_path: row.get(1)?,
                ui: s(2)?,
                runtime: s(3)?,
                packaging: s(4)?,
                confidence: s(5)?,
                app_version: s(6)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Go's `PruneSnapshots`: untagged live snapshots beyond `keep_n` per machine (0 keeps 100).
    pub fn prune_snapshots(&self, keep_n: i64) -> Result<i64, Error> {
        self.prune_where(keep_n, "kind='live' AND COALESCE(tag,'')=''")
    }

    /// Go's `PruneAutoSnapshots`: `auto`-tagged snapshots beyond `keep_n` per machine.
    pub fn prune_auto_snapshots(&self, keep_n: i64) -> Result<i64, Error> {
        self.prune_where(keep_n, "tag='auto'")
    }

    /// `machine_uuid`'s snapshots of `kind` beyond the newest `keep_n` (by `taken_at`, then id),
    /// with their child rows, in one transaction; returns how many snapshots went. `keep_n` 0
    /// deletes them all. Issues keep the snapshot ids they recorded.
    ///
    /// `keep_id` names a snapshot that is never deleted even when it is older than `keep_n`
    /// others (a clock that went backwards); it counts as one of the `keep_n`, so the newest
    /// `keep_n - 1` others stay beside it. An id that is not that machine's snapshot of `kind`
    /// changes nothing.
    pub fn prune_snapshots_of_kind(&self, machine_uuid: &str, kind: &str, keep_n: u32, keep_id: Option<&str>) -> Result<i64, Error> {
        const DOOMED: &str = "SELECT id FROM snapshots WHERE machine_uuid=?1 AND kind=?2 AND id<>?4
                                ORDER BY taken_at DESC, id DESC LIMIT -1 OFFSET ?3";
        self.in_tx(|tx| {
            let keep_id = keep_id.unwrap_or("");
            let pinned: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM snapshots WHERE machine_uuid=?1 AND kind=?2 AND id=?3",
                    params![machine_uuid, kind, keep_id],
                    |r| r.get(0),
                )
                .map_err(|e| Error::Other(format!("store: prune {kind} {machine_uuid}: {}", super::sqlite_text(&e))))?;
            let keep_n = if pinned > 0 { keep_n.saturating_sub(1) } else { keep_n };
            for table in ["snapshot_processes", "login_items", "granted_perms", "snapshot_apps"] {
                tx.execute(&format!("DELETE FROM {table} WHERE snapshot_id IN ({DOOMED})"), params![machine_uuid, kind, keep_n, keep_id])
                    .map_err(|e| Error::Other(format!("store: prune {table} {machine_uuid}: {}", super::sqlite_text(&e))))?;
            }
            let n = tx
                .execute(&format!("DELETE FROM snapshots WHERE id IN ({DOOMED})"), params![machine_uuid, kind, keep_n, keep_id])
                .map_err(|e| Error::Other(format!("store: prune {kind} {machine_uuid}: {}", super::sqlite_text(&e))))?;
            Ok(i64::try_from(n).unwrap_or(i64::MAX))
        })
    }

    /// The ids of `machine_uuid`'s snapshots of `kind`, oldest first (by `taken_at`, then id),
    /// with no row limit: a caller that keeps every snapshot of a kind can read them all back.
    pub fn list_snapshot_ids_of_kind(&self, machine_uuid: &str, kind: &str) -> Result<Vec<String>, Error> {
        let conn = self.conn();
        let mut stmt = conn.prepare("SELECT id FROM snapshots WHERE machine_uuid=?1 AND kind=?2 ORDER BY taken_at ASC, id ASC")?;
        let rows = stmt.query_map(params![machine_uuid, kind], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    fn prune_where(&self, keep_n: i64, filter: &str) -> Result<i64, Error> {
        let keep_n = if keep_n <= 0 { 100 } else { keep_n };
        let conn = self.conn();
        let machines: Vec<String> = {
            let mut stmt = conn.prepare(&format!("SELECT DISTINCT machine_uuid FROM snapshots WHERE {filter}"))?;
            stmt.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?
        };
        let mut total = 0;
        for m in &machines {
            let prune = format!(
                "SELECT id FROM snapshots WHERE {filter} AND machine_uuid=?
                    AND id NOT IN (SELECT id FROM snapshots WHERE {filter} AND machine_uuid=? ORDER BY taken_at DESC LIMIT ?)"
            );
            for table in ["snapshot_processes", "login_items", "granted_perms", "snapshot_apps"] {
                conn.execute(&format!("DELETE FROM {table} WHERE snapshot_id IN ({prune})"), params![m, m, keep_n])
                    .map_err(|e| Error::Other(format!("store: prune {table} {m}: {}", super::sqlite_text(&e))))?;
            }
            let n = conn
                .execute(
                    &format!(
                        "DELETE FROM snapshots WHERE {filter} AND machine_uuid=?
                           AND id NOT IN (SELECT id FROM snapshots WHERE {filter} AND machine_uuid=? ORDER BY taken_at DESC LIMIT ?)"
                    ),
                    params![m, m, keep_n],
                )
                .map_err(|e| Error::Other(format!("store: prune {m}: {}", super::sqlite_text(&e))))?;
            total += i64::try_from(n).unwrap_or(i64::MAX);
        }
        Ok(total)
    }
}

fn save_snapshot_tx(tx: &Transaction<'_>, snap: &SnapshotInput) -> Result<(), Error> {
    upsert_host(tx, snap)?;
    insert_snapshot(tx, snap)?;
    if snap.apps.is_empty() {
        return Ok(());
    }
    let mut stmt = tx
        .prepare(
            "INSERT OR IGNORE INTO snapshot_apps
                (snapshot_id, bundle_id, app_name, app_path, ui, runtime,
                 packaging, confidence, app_version, architectures, result_json)
             VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        )
        .map_err(|e| Error::wrap("store: prepare snapshot_apps", super::sqlite_text(&e)))?;
    for a in &snap.apps {
        let arch = if a.architectures.is_empty() {
            b"null".to_vec()
        } else {
            gojson::to_vec(&a.architectures).map_err(|e| Error::Other(e.to_string()))?
        };
        let result = if a.result_json.is_empty() { "null".to_string() } else { String::from_utf8_lossy(&a.result_json).into_owned() };
        stmt.execute(params![
            snap.id,
            a.bundle_id,
            a.app_name,
            a.app_path,
            a.ui,
            a.runtime,
            a.packaging,
            a.confidence,
            a.app_version,
            String::from_utf8_lossy(&arch),
            result
        ])?;
    }
    Ok(())
}

fn upsert_host(tx: &Transaction<'_>, s: &SnapshotInput) -> Result<(), Error> {
    let ram = i64::try_from(s.ram_bytes)
        .map_err(|_| Error::Other("sql: converting argument $8 type: uint64 values with high bit set are not supported".to_string()))?;
    let seen = gotime::write(s.taken_at);
    tx.execute(
        "INSERT INTO hosts
            (machine_uuid, hostname, os_name, os_version, os_build,
             cpu_brand, cpu_cores, ram_bytes, architecture, first_seen, last_seen)
         VALUES (?,?,?,?,?,?,?,?,?,?,?)
         ON CONFLICT(machine_uuid) DO UPDATE SET
            hostname     = excluded.hostname,
            os_version   = excluded.os_version,
            os_build     = excluded.os_build,
            cpu_brand    = excluded.cpu_brand,
            cpu_cores    = excluded.cpu_cores,
            ram_bytes    = excluded.ram_bytes,
            architecture = excluded.architecture,
            last_seen    = excluded.last_seen",
        params![s.machine_uuid, s.hostname, s.os_name, s.os_version, s.os_build, s.cpu_brand, s.cpu_cores, ram, s.architecture, seen, seen],
    )?;
    Ok(())
}

fn insert_snapshot(tx: &Transaction<'_>, s: &SnapshotInput) -> Result<(), Error> {
    let name = (!s.name.is_empty()).then_some(s.name.as_str());
    let json = (!s.snapshot_json.is_empty()).then(|| String::from_utf8_lossy(&s.snapshot_json).into_owned());
    let app_count = i64::try_from(s.apps.len()).unwrap_or(i64::MAX);
    tx.execute(
        "INSERT OR IGNORE INTO snapshots (id, machine_uuid, taken_at, kind, tag, name, spectra_ver, app_count, snapshot_json)
         VALUES (?,?,?,?,?,?,?,?,?)",
        params![s.id, s.machine_uuid, gotime::write(s.taken_at), s.kind, s.tag, name, s.spectra_ver, app_count, json],
    )?;
    Ok(())
}

#[cfg(test)]
pub(crate) type TxHook = Box<dyn Fn() -> Result<(), Error>>;

#[cfg(test)]
thread_local! {
    /// Runs inside the combined snapshot transactions after the snapshot row is written, so
    /// tests can fail (or panic) mid-transaction (Go's `testHookInSnapshotTx`).
    pub(crate) static SNAPSHOT_TX_HOOK: std::cell::RefCell<Option<TxHook>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn run_snapshot_tx_hook() -> Result<(), Error> {
    SNAPSHOT_TX_HOOK.with(|h| h.borrow().as_ref().map_or(Ok(()), |f| f()))
}

#[cfg(not(test))]
fn run_snapshot_tx_hook() -> Result<(), Error> {
    Ok(())
}
