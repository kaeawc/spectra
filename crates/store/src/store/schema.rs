//! The schema and its migration (Go's `schema`, `migrate` and `applyPragmas`).

use rusqlite::Connection;

use super::Error;

/// Go's `applyPragmas`, plus the per-connection pragmas Go passes in the DSN.
pub(super) fn apply_pragmas(conn: &Connection) -> Result<(), Error> {
    for (name, value) in [("journal_mode", "WAL"), ("synchronous", "NORMAL"), ("foreign_keys", "ON")] {
        conn.pragma_update(None, name, value).map_err(|e| {
            Error::Other(format!(
                "store: pragma {}: {}",
                spectra_host::goerr::quote(&format!("PRAGMA {name}={value}")),
                super::sqlite_text(&e)
            ))
        })?;
    }
    Ok(())
}

/// Go's `migrate`: creates missing tables and adds columns older databases lack. Idempotent.
pub(super) fn migrate(conn: &Connection) -> Result<(), Error> {
    // jvm_samples shipped briefly with second-resolution at_unix; the nanosecond shape replaces it.
    if has_column(conn, "jvm_samples", "at_unix") {
        conn.execute_batch("DROP TABLE IF EXISTS jvm_samples")?;
    }
    conn.execute_batch(SCHEMA)?;
    // Columns added after release; failures mean the column is already there.
    let _ = conn.execute_batch("ALTER TABLE snapshots ADD COLUMN tag TEXT NOT NULL DEFAULT ''");
    let _ = conn.execute_batch("ALTER TABLE snapshots ADD COLUMN snapshot_json TEXT");
    // Sample tables predating process-lifetime keying get proc_start_unix=0 (unknown).
    for table in ["jvm_samples", "fd_samples", "jvm_nmt_samples"] {
        if has_column(conn, table, "proc_start_unix") {
            continue;
        }
        conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN proc_start_unix INTEGER NOT NULL DEFAULT 0"))
            .map_err(|e| Error::Other(format!("store: add {table}.proc_start_unix: {}", super::sqlite_text(&e))))?;
    }
    Ok(())
}

/// Go's `hasColumn`: whether `table` exists with `column`. `table` must be a trusted identifier.
pub(super) fn has_column(conn: &Connection, table: &str, column: &str) -> bool {
    let Ok(mut stmt) = conn.prepare(&format!("PRAGMA table_info({table})")) else { return false };
    let Ok(names) = stmt.query_map([], |row| row.get::<_, String>(1)) else { return false };
    names.flatten().any(|n| n == column)
}

/// Go's `schema`, verbatim.
pub(super) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS hosts (
    machine_uuid  TEXT PRIMARY KEY,
    hostname      TEXT NOT NULL,
    os_name       TEXT NOT NULL,
    os_version    TEXT NOT NULL,
    os_build      TEXT,
    cpu_brand     TEXT,
    cpu_cores     INTEGER,
    ram_bytes     INTEGER,
    architecture  TEXT,
    first_seen    DATETIME NOT NULL,
    last_seen     DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS snapshots (
    id            TEXT PRIMARY KEY,
    machine_uuid  TEXT NOT NULL,
    taken_at      DATETIME NOT NULL,
    kind          TEXT NOT NULL DEFAULT 'live',
    tag           TEXT NOT NULL DEFAULT '',
    name          TEXT,
    spectra_ver   TEXT,
    app_count     INTEGER NOT NULL DEFAULT 0,
    snapshot_json TEXT,
    FOREIGN KEY (machine_uuid) REFERENCES hosts(machine_uuid)
);

CREATE INDEX IF NOT EXISTS idx_snapshots_machine ON snapshots(machine_uuid, taken_at DESC);

CREATE TABLE IF NOT EXISTS snapshot_apps (
    snapshot_id   TEXT NOT NULL,
    bundle_id     TEXT,
    app_name      TEXT NOT NULL,
    app_path      TEXT NOT NULL,
    ui            TEXT,
    runtime       TEXT,
    packaging     TEXT,
    confidence    TEXT,
    app_version   TEXT,
    architectures TEXT,    -- JSON array
    result_json   TEXT NOT NULL, -- full detect.Result marshalled
    PRIMARY KEY (snapshot_id, app_path),
    FOREIGN KEY (snapshot_id) REFERENCES snapshots(id)
);

CREATE INDEX IF NOT EXISTS idx_snapshot_apps_bundle ON snapshot_apps(bundle_id);

CREATE TABLE IF NOT EXISTS snapshot_processes (
    snapshot_id TEXT NOT NULL,
    pid         INTEGER NOT NULL,
    ppid        INTEGER NOT NULL DEFAULT 0,
    command     TEXT NOT NULL DEFAULT '',
    rss_kib     INTEGER NOT NULL DEFAULT 0,
    cpu_pct     REAL NOT NULL DEFAULT 0,
    app_path    TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (snapshot_id, pid),
    FOREIGN KEY (snapshot_id) REFERENCES snapshots(id)
);

CREATE INDEX IF NOT EXISTS idx_snapshot_processes_snap ON snapshot_processes(snapshot_id);
CREATE INDEX IF NOT EXISTS idx_snapshot_processes_app  ON snapshot_processes(app_path) WHERE app_path != '';

CREATE TABLE IF NOT EXISTS login_items (
    snapshot_id  TEXT NOT NULL,
    bundle_id    TEXT NOT NULL DEFAULT '',
    plist_path   TEXT NOT NULL,
    label        TEXT NOT NULL DEFAULT '',
    scope        TEXT NOT NULL DEFAULT '',
    daemon       INTEGER NOT NULL DEFAULT 0,
    run_at_load  INTEGER NOT NULL DEFAULT 0,
    keep_alive   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (snapshot_id, plist_path),
    FOREIGN KEY (snapshot_id) REFERENCES snapshots(id)
);

CREATE INDEX IF NOT EXISTS idx_login_items_snap   ON login_items(snapshot_id);
CREATE INDEX IF NOT EXISTS idx_login_items_bundle ON login_items(bundle_id) WHERE bundle_id != '';

CREATE TABLE IF NOT EXISTS granted_perms (
    snapshot_id  TEXT NOT NULL,
    bundle_id    TEXT NOT NULL,
    service      TEXT NOT NULL,
    PRIMARY KEY (snapshot_id, bundle_id, service),
    FOREIGN KEY (snapshot_id) REFERENCES snapshots(id)
);

CREATE INDEX IF NOT EXISTS idx_granted_perms_snap   ON granted_perms(snapshot_id);
CREATE INDEX IF NOT EXISTS idx_granted_perms_bundle ON granted_perms(bundle_id);

CREATE TABLE IF NOT EXISTS process_metrics (
    pid          INTEGER NOT NULL,
    minute_at    DATETIME NOT NULL,
    avg_rss_kib  INTEGER NOT NULL DEFAULT 0,
    max_rss_kib  INTEGER NOT NULL DEFAULT 0,
    avg_cpu_pct  REAL NOT NULL DEFAULT 0,
    max_cpu_pct  REAL NOT NULL DEFAULT 0,
    sample_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (pid, minute_at)
);

CREATE INDEX IF NOT EXISTS idx_process_metrics_pid ON process_metrics(pid, minute_at DESC);

CREATE TABLE IF NOT EXISTS app_churn (
    ts            DATETIME NOT NULL,
    app_path      TEXT NOT NULL,
    spawns        INTEGER NOT NULL DEFAULT 0,
    exits         INTEGER NOT NULL DEFAULT 0,
    failed_spawns INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (ts, app_path)
);

CREATE INDEX IF NOT EXISTS idx_app_churn_app ON app_churn(app_path, ts DESC);

CREATE TABLE IF NOT EXISTS jvm_samples (
    pid          INTEGER NOT NULL,
    proc_start_unix INTEGER NOT NULL DEFAULT 0,
    at_nano      INTEGER NOT NULL,
    old_gen_pct  REAL NOT NULL DEFAULT 0,
    fgc          INTEGER NOT NULL DEFAULT 0,
    fgct         REAL NOT NULL DEFAULT 0,
    heap_mb      INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (pid, at_nano)
);

CREATE INDEX IF NOT EXISTS idx_jvm_samples_pid ON jvm_samples(pid, at_nano DESC);

-- Per-category NMT committed KiB (JSON object) for a jvm_samples row. Kept in a
-- side table so the jvm_samples shape and its readers stay unchanged; rows
-- exist only for samples taken while NMT was enabled.
CREATE TABLE IF NOT EXISTS jvm_nmt_samples (
    pid            INTEGER NOT NULL,
    proc_start_unix INTEGER NOT NULL DEFAULT 0,
    at_nano        INTEGER NOT NULL,
    committed_json TEXT NOT NULL,
    PRIMARY KEY (pid, at_nano)
);

CREATE TABLE IF NOT EXISTS fd_samples (
    pid          INTEGER NOT NULL,
    proc_start_unix INTEGER NOT NULL DEFAULT 0,
    at_nano      INTEGER NOT NULL,
    open_fds     INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (pid, at_nano)
);

CREATE INDEX IF NOT EXISTS idx_fd_samples_pid ON fd_samples(pid, at_nano DESC);

CREATE TABLE IF NOT EXISTS host_samples (
    at_nano INTEGER PRIMARY KEY,
    sample_json BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    key TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT NOT NULL,
    state TEXT NOT NULL,
    fired_at_nano INTEGER NOT NULL,
    resolved_at_nano INTEGER,
    acked_at_nano INTEGER
);
CREATE INDEX IF NOT EXISTS idx_alerts_state ON alerts(state, fired_at_nano DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_resolved ON alerts(resolved_at_nano);

CREATE TABLE IF NOT EXISTS issues (
    id                     TEXT PRIMARY KEY,
    rule_id                TEXT NOT NULL,
    machine_uuid           TEXT NOT NULL,
    subject                TEXT NOT NULL DEFAULT '',
    severity               TEXT NOT NULL,
    message                TEXT NOT NULL,
    fix                    TEXT NOT NULL DEFAULT '',
    status                 TEXT NOT NULL DEFAULT 'open',
    first_seen_snapshot_id TEXT,
    last_seen_snapshot_id  TEXT,
    created_at             DATETIME NOT NULL,
    updated_at             DATETIME NOT NULL,
    FOREIGN KEY (machine_uuid) REFERENCES hosts(machine_uuid)
);

CREATE INDEX IF NOT EXISTS idx_issues_machine ON issues(machine_uuid, status, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_issues_rule ON issues(rule_id, status);

CREATE TABLE IF NOT EXISTS applied_fixes (
    id         TEXT PRIMARY KEY,
    issue_id   TEXT NOT NULL,
    applied_at DATETIME NOT NULL,
    applied_by TEXT NOT NULL DEFAULT '',
    command    TEXT NOT NULL DEFAULT '',
    output     TEXT NOT NULL DEFAULT '',
    exit_code  INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (issue_id) REFERENCES issues(id)
);

CREATE INDEX IF NOT EXISTS idx_applied_fixes_issue ON applied_fixes(issue_id, applied_at DESC);
"#;
