//! Cross-implementation databases: the Go store's `go-written.db` and this store's
//! `rust-written.db` (crates/store/tests/fixtures) both read, in either build, into the
//! checked-in `xdb-reads.txt` (`internal/store/xdb_test.go` is the Go half).
//!
//! Regenerate: `go test ./internal/store -run XDB -xdb-update` (Go fixture and the dump), then
//! `SPECTRA_XDB_UPDATE=1 cargo test -p kae-spectra-store xdb` (Rust fixture).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use spectra_base::env::{Env, SystemEnv};
use spectra_base::fs::{Fs, OsFs};
use spectra_base::gojson::{self, GoTime};
use spectra_base::idgen::Sequence;

use super::{TempDir, fake_clock, t};
use crate::snapshot::{FdSample, JvmSample};
use crate::store::*;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn options() -> Options {
    Options { clock: Some(fake_clock("2026-11-20T10:00:00Z")), ids: Some(Arc::new(Sequence::new("xdb"))) }
}

/// Go's `xdbSeed`, row for row.
fn seed(db: &Db) -> Result<(), Error> {
    let a = SnapshotInput {
        id: "snap-a".into(),
        machine_uuid: "UUID-A".into(),
        taken_at: t("2026-11-20T09:00:00.123456789Z"),
        kind: "live".into(),
        spectra_ver: "v1".into(),
        hostname: "a.local".into(),
        os_name: "macOS".into(),
        os_version: "26.1".into(),
        os_build: "25B78".into(),
        cpu_brand: "Apple M4".into(),
        cpu_cores: 10,
        ram_bytes: 32 << 30,
        architecture: "arm64".into(),
        apps: vec![AppInput {
            bundle_id: "com.example.Foo".into(),
            app_name: "Foo".into(),
            app_path: "/Applications/Foo.app".into(),
            ui: "Electron".into(),
            runtime: "Node+Chromium".into(),
            packaging: "Squirrel".into(),
            confidence: "high".into(),
            app_version: "1.2.3".into(),
            architectures: vec!["arm64".into(), "x86_64".into()],
            result_json: br#"{"Path":"/Applications/Foo.app","UI":"Electron"}"#.to_vec(),
        }],
        snapshot_json: br#"{"id":"snap-a","taken_at":"2026-11-20T09:00:00.123456789Z","kind":"live","note":"<&>"}"#.to_vec(),
        ..SnapshotInput::default()
    };
    let b = SnapshotInput {
        id: "snap-b".into(),
        taken_at: t("2026-11-20T09:30:00Z"),
        kind: "baseline".into(),
        name: "pre-incident".into(),
        snapshot_json: Vec::new(),
        apps: vec![AppInput {
            app_name: "Bar".into(),
            app_path: "/Applications/Bar.app".into(),
            ui: "AppKit".into(),
            ..AppInput::default()
        }],
        ..a.clone()
    };
    let c = SnapshotInput {
        id: "snap-c".into(),
        machine_uuid: "UUID-B".into(),
        taken_at: t("2026-11-19T08:00:00Z"),
        kind: "live".into(),
        tag: "auto".into(),
        hostname: "b.local".into(),
        os_name: "Ubuntu".into(),
        os_version: "24.04".into(),
        architecture: "amd64".into(),
        snapshot_json: br#"{"id":"snap-c"}"#.to_vec(),
        ..SnapshotInput::default()
    };
    let rows = SnapshotRows {
        processes: vec![
            ProcessSnapshotRow {
                pid: 412,
                ppid: 1,
                command: "Foo".into(),
                rss_kib: 184_320,
                cpu_pct: 1.25,
                app_path: "/Applications/Foo.app".into(),
            },
            ProcessSnapshotRow { pid: 1, command: "launchd".into(), rss_kib: 4096, ..ProcessSnapshotRow::default() },
        ],
        login_items: vec![LoginItemRow {
            bundle_id: "com.example.Foo".into(),
            plist_path: "/Library/LaunchAgents/com.example.Foo.plist".into(),
            label: "com.example.Foo".into(),
            scope: "user".into(),
            run_at_load: true,
            keep_alive: true,
            ..LoginItemRow::default()
        }],
        granted_perms: ["kTCCServiceCamera", "kTCCServiceMicrophone"]
            .map(|s| GrantedPermRow { bundle_id: "com.example.Foo".into(), service: s.into(), ..GrantedPermRow::default() })
            .to_vec(),
    };
    db.save_snapshot_with_rows(&a, &rows)?;
    db.save_snapshot(&b)?;
    db.save_snapshot(&c)?;
    seed_issues_and_metrics(db)?;
    seed_samples(db)
}

fn seed_issues_and_metrics(db: &Db) -> Result<(), Error> {
    let finding = |rule: &str, subject: &str, severity: &str, message: &str, fix: &str| FindingInput {
        rule_id: rule.into(),
        subject: subject.into(),
        severity: severity.into(),
        message: message.into(),
        fix: fix.into(),
    };
    let ids = db.upsert_issues(
        "UUID-A",
        "snap-a",
        &[finding("app-unsigned", "Foo", "medium", "not signed", "sign it"), finding("jvm-heap", "PID 42", "high", "old gen 95%", "")],
    )?;
    db.update_issue_status(&ids[0], "acknowledged")?;
    db.record_applied_fix(&AppliedFixInput {
        issue_id: ids[1].clone(),
        applied_by: "user".into(),
        command: "kill 42".into(),
        output: "ok".into(),
        exit_code: 1,
    })?;
    db.save_process_metrics(&[
        ProcessMetricRow {
            pid: 412,
            minute_at: t("2026-11-20T09:00:00Z"),
            avg_rss_kib: 1000,
            max_rss_kib: 1200,
            avg_cpu_pct: 1.5,
            max_cpu_pct: 2.25,
            sample_count: 30,
        },
        ProcessMetricRow {
            pid: 412,
            minute_at: t("2026-11-20T09:01:00Z"),
            avg_rss_kib: 2000,
            max_rss_kib: 2400,
            avg_cpu_pct: 2.5,
            max_cpu_pct: 3.0,
            sample_count: 60,
        },
    ])?;
    db.save_app_churn(&[
        AppChurnRow {
            minute_at: t("2026-11-20T09:00:00Z"),
            app_path: "/Applications/Foo.app".into(),
            spawns: 3,
            exits: 1,
            failed_spawns: 0,
        },
        AppChurnRow {
            minute_at: t("2026-11-20T09:01:00Z"),
            app_path: "/Applications/Foo.app".into(),
            spawns: 1,
            exits: 2,
            failed_spawns: 1,
        },
    ])
}

fn seed_samples(db: &Db) -> Result<(), Error> {
    let start = t("2026-11-20T08:00:00Z");
    db.save_jvm_samples(&[
        JvmSample {
            pid: 42,
            proc_start: start,
            at: t("2026-11-20T09:00:00.5Z"),
            old_gen_pct: 55.5,
            fgc: 3,
            fgct: 1.25,
            heap_mb: 256,
            nmt_committed_kib: BTreeMap::from([("Thread".into(), 2048), ("Class".into(), 1024)]),
            ..JvmSample::default()
        },
        JvmSample {
            pid: 42,
            proc_start: start,
            at: t("2026-11-20T09:01:00Z"),
            nmt_only: true,
            nmt_committed_kib: BTreeMap::from([("Internal".into(), 10)]),
            ..JvmSample::default()
        },
    ])?;
    db.save_fd_samples(&[FdSample { pid: 42, proc_start: start, at: t("2026-11-20T09:00:00.5Z"), open_fds: 77 }])?;
    db.save_host_sample(t("2026-11-20T09:00:00Z"), br#"{"cpu":1}"#)?;
    let alert = |id: &str, key: &str, sev: &str, title: &str, detail: &str, state: &str, fired: &str| AlertRow {
        id: id.into(),
        key: key.into(),
        severity: sev.into(),
        title: title.into(),
        detail: detail.into(),
        state: state.into(),
        fired_at: t(fired),
        ..AlertRow::default()
    };
    db.upsert_alert(&AlertRow {
        resolved_at: Some(t("2026-11-20T09:10:00Z")),
        ..alert("al-1", "load.high", "warn", "high load", "load 12", "resolved", "2026-11-20T09:05:00Z")
    })?;
    db.upsert_alert(&alert("al-2", "mem.low", "crit", "low memory", "1 GiB free", "firing", "2026-11-20T09:06:00Z"))
}

fn nmt(m: &BTreeMap<String, i64>) -> String {
    if m.is_empty() { "null".into() } else { String::from_utf8(gojson::to_vec(m).expect("json")).expect("utf8") }
}

fn opt(t: Option<GoTime>) -> String {
    t.map_or_else(|| "<nil>".into(), |t| t.to_string())
}

/// Go's `xdbDump`, line for line.
fn dump(db: &Db) -> String {
    let mut out = String::new();
    let mut add = |line: String| {
        out.push_str(&line);
        out.push('\n');
    };
    for h in db.list_hosts().expect("hosts") {
        add(format!(
            "host {}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            h.machine_uuid,
            h.hostname,
            h.os_name,
            h.os_version,
            h.os_build,
            h.cpu_brand,
            h.cpu_cores,
            h.ram_bytes,
            h.architecture,
            h.first_seen,
            h.last_seen,
            h.snapshot_count
        ));
    }
    for s in db.list_snapshots("").expect("snapshots") {
        dump_snapshot(db, &s, &mut add);
    }
    add(format!("machine UUID-B {}", db.list_snapshots("UUID-B").expect("by machine").len()));
    let older: serde_json::Value =
        serde_json::from_slice(&db.most_recent_snapshot_older_than(t("2026-11-20T09:15:00Z")).expect("older")).expect("json");
    add(format!("older {}", older["id"].as_str().unwrap_or_default()));
    assert_eq!(db.most_recent_snapshot_older_than(t("2026-01-01T00:00:00Z")), Err(Error::NotFound));
    dump_issues(db, &mut add);
    dump_samples(db, &mut add);
    for line in dump_raw(db) {
        add(line);
    }
    out
}

fn dump_snapshot(db: &Db, s: &SnapshotRow, add: &mut impl FnMut(String)) {
    add(format!("snapshot {}|{}|{}|{}|{}|{}|{}|{}", s.id, s.machine_uuid, s.taken_at, s.kind, s.tag, s.name, s.spectra_ver, s.app_count));
    match db.get_snapshot_json(&s.id).expect("json") {
        None => add(format!("json {} <nil>", s.id)),
        Some(raw) => add(format!("json {} {}", s.id, String::from_utf8_lossy(&raw))),
    }
    for a in db.get_snapshot_apps(&s.id).expect("apps") {
        add(format!(
            "app {}|{}|{}|{}|{}|{}|{}|{}",
            s.id, a.app_name, a.app_path, a.ui, a.runtime, a.packaging, a.confidence, a.app_version
        ));
    }
    for p in db.get_snapshot_processes(&s.id).expect("procs") {
        add(format!("proc {}|{}|{}|{}|{}|{}|{}", s.id, p.pid, p.ppid, p.command, p.rss_kib, p.cpu_pct, p.app_path));
    }
    for li in db.get_login_items(&s.id).expect("login items") {
        add(format!(
            "login {}|{}|{}|{}|{}|{}|{}|{}",
            li.snapshot_id, li.bundle_id, li.plist_path, li.label, li.scope, li.daemon, li.run_at_load, li.keep_alive
        ));
    }
    for p in db.get_granted_perms(&s.id).expect("perms") {
        add(format!("perm {}|{}|{}", p.snapshot_id, p.bundle_id, p.service));
    }
}

fn dump_issues(db: &Db, add: &mut impl FnMut(String)) {
    for i in db.list_issues("UUID-A", "").expect("issues") {
        add(format!(
            "issue {}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            i.id,
            i.rule_id,
            i.machine_uuid,
            i.subject,
            i.severity,
            i.message,
            i.fix,
            i.status,
            i.first_seen_snapshot_id,
            i.last_seen_snapshot_id,
            i.created_at,
            i.updated_at
        ));
        for f in db.list_applied_fixes(&i.id).expect("fixes") {
            add(format!("fix {}|{}|{}|{}|{}|{}|{}", f.id, f.issue_id, f.applied_at, f.applied_by, f.command, f.output, f.exit_code));
        }
    }
    for m in db.get_all_process_metrics(0).expect("metrics") {
        add(format!(
            "metric {}|{}|{}|{}|{}|{}|{}",
            m.pid, m.minute_at, m.avg_rss_kib, m.max_rss_kib, m.avg_cpu_pct, m.max_cpu_pct, m.sample_count
        ));
    }
    for c in db.get_all_app_churn(0).expect("churn") {
        add(format!("churn {}|{}|{}|{}|{}", c.minute_at, c.app_path, c.spawns, c.exits, c.failed_spawns));
    }
}

fn dump_samples(db: &Db, add: &mut impl FnMut(String)) {
    let start = t("2026-11-20T08:00:00Z");
    let mut jvms = db.get_recent_jvm_samples(42, start, 0).expect("jvm");
    db.load_nmt_samples(42, &mut jvms).expect("nmt");
    for s in &jvms {
        add(format!(
            "jvm {}|{}|{}|{}|{}|{}|{}|{}",
            s.pid,
            s.proc_start,
            s.at,
            s.old_gen_pct,
            s.fgc,
            s.fgct,
            s.heap_mb,
            nmt(&s.nmt_committed_kib)
        ));
    }
    for s in db.load_nmt_only_samples(42, start).expect("nmt-only") {
        add(format!("nmtonly {}|{}|{}", s.pid, s.at, nmt(&s.nmt_committed_kib)));
    }
    for s in db.get_recent_fd_samples(42, start, 0).expect("fd") {
        add(format!("fd {}|{}|{}|{}", s.pid, s.proc_start, s.at, s.open_fds));
    }
    for s in db.list_host_samples(GoTime::zero(), 0).expect("host samples") {
        add(format!("hostsample {}|{}", s.at, String::from_utf8_lossy(&s.json)));
    }
    for a in db.list_alerts("all", 0).expect("alerts") {
        add(format!(
            "alert {}|{}|{}|{}|{}|{}|{}|{}|{}",
            a.id,
            a.key,
            a.severity,
            a.title,
            a.detail,
            a.state,
            a.fired_at,
            opt(a.resolved_at),
            opt(a.acked_at)
        ));
    }
}

/// Go's `xdbDumpRaw`: the stored text, byte for byte.
fn dump_raw(db: &Db) -> Vec<String> {
    const QUERIES: [&str; 12] = [
        "SELECT 'raw snapshot ' || id || '|' || CAST(taken_at AS TEXT) || '|' || COALESCE(name, '<null>') || '|' || COALESCE(snapshot_json, '<null>') FROM snapshots ORDER BY id",
        "SELECT 'raw host ' || machine_uuid || '|' || CAST(first_seen AS TEXT) || '|' || CAST(last_seen AS TEXT) || '|' || ram_bytes FROM hosts ORDER BY machine_uuid",
        "SELECT 'raw app ' || snapshot_id || '|' || app_path || '|' || architectures || '|' || result_json FROM snapshot_apps ORDER BY snapshot_id, app_path",
        "SELECT 'raw issue ' || id || '|' || CAST(created_at AS TEXT) || '|' || CAST(updated_at AS TEXT) FROM issues ORDER BY id",
        "SELECT 'raw fix ' || id || '|' || CAST(applied_at AS TEXT) FROM applied_fixes ORDER BY id",
        "SELECT 'raw metric ' || pid || '|' || CAST(minute_at AS TEXT) FROM process_metrics ORDER BY minute_at",
        "SELECT 'raw churn ' || CAST(ts AS TEXT) || '|' || app_path FROM app_churn ORDER BY ts",
        "SELECT 'raw jvm ' || pid || '|' || proc_start_unix || '|' || at_nano FROM jvm_samples ORDER BY at_nano",
        "SELECT 'raw nmt ' || pid || '|' || proc_start_unix || '|' || at_nano || '|' || committed_json FROM jvm_nmt_samples ORDER BY at_nano",
        "SELECT 'raw fd ' || pid || '|' || proc_start_unix || '|' || at_nano FROM fd_samples ORDER BY at_nano",
        "SELECT 'raw hostsample ' || at_nano || '|' || typeof(sample_json) FROM host_samples ORDER BY at_nano",
        "SELECT 'raw alert ' || id || '|' || fired_at_nano || '|' || COALESCE(resolved_at_nano, '<null>') || '|' || COALESCE(acked_at_nano, '<null>') FROM alerts ORDER BY id",
    ];
    db.with_connection(|c| {
        let mut out = Vec::new();
        for q in QUERIES {
            let mut stmt = c.prepare(q).expect(q);
            out.extend(stmt.query_map([], |r| r.get::<_, String>(0)).expect(q).map(|r| r.expect(q)));
        }
        out
    })
}

/// A temp copy of a fixture, since opening one writes (WAL, migrations).
fn copy_fixture(dir: &TempDir, name: &str) -> PathBuf {
    let dst = dir.path().join(name);
    std::fs::copy(fixtures().join(name), &dst).unwrap_or_else(|e| panic!("{name}: {e} (regenerate the fixtures; see this file's header)"));
    dst
}

fn read_dump(path: &Path) -> String {
    dump(&Db::open_with_options(path, options()).unwrap_or_else(|e| panic!("open {}: {e}", path.display())))
}

fn first_difference(want: &str, got: &str) -> String {
    let (w, g): (Vec<&str>, Vec<&str>) = (want.lines().collect(), got.lines().collect());
    let mut out = String::new();
    for i in 0..w.len().max(g.len()) {
        let (wl, gl) = (w.get(i).copied().unwrap_or(""), g.get(i).copied().unwrap_or(""));
        if wl != gl {
            let _ = write!(out, "line {}\nwant: {wl}\n got: {gl}", i + 1);
            break;
        }
    }
    out
}

/// Writes `rust-written.db` when `SPECTRA_XDB_UPDATE=1`.
fn write_rust_fixture() {
    let dir = TempDir::new();
    let path = dir.path().join("rust-written.db");
    {
        let db = Db::open_with_options(&path, options()).expect("open");
        seed(&db).expect("seed");
        db.with_connection(|c| c.execute_batch("VACUUM")).expect("vacuum");
    }
    std::fs::copy(&path, fixtures().join("rust-written.db")).expect("write rust-written.db");
}

#[test]
fn reads_both_builds_databases() {
    if SystemEnv.var("SPECTRA_XDB_UPDATE").as_deref() == Some("1") {
        write_rust_fixture();
    }
    let want =
        OsFs.read_to_string(&fixtures().join("xdb-reads.txt")).expect("xdb-reads.txt (go test ./internal/store -run XDB -xdb-update)");
    let dir = TempDir::new();
    for name in ["go-written.db", "rust-written.db"] {
        let got = read_dump(&copy_fixture(&dir, name));
        assert!(got == want, "{name} reads differently from xdb-reads.txt:\n{}", first_difference(&want, &got));
    }
}

#[test]
fn a_fresh_database_reads_into_the_same_dump() {
    let dir = TempDir::new();
    let path = dir.path().join("fresh.db");
    seed(&Db::open_with_options(&path, options()).expect("open")).expect("seed");
    let want = OsFs.read_to_string(&fixtures().join("xdb-reads.txt")).expect("xdb-reads.txt");
    let got = read_dump(&path);
    assert!(got == want, "a fresh Rust database reads differently:\n{}", first_difference(&want, &got));
}
