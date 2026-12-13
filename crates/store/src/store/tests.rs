//! The ported `internal/store` tests: `store_test.go`, `hostwatch_test.go` and
//! `snapshot_tx_test.go` here, the sample-history tests in [`samples`].

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use spectra_base::clock::FakeClock;
use spectra_base::gojson::GoTime;
use spectra_base::idgen::Sequence;

use super::*;
use crate::snapshot::Snapshot;

mod samples;
mod xdb;

/// A fresh directory removed on drop (Go's `t.TempDir`).
pub(super) struct TempDir(PathBuf);

impl TempDir {
    pub(super) fn new() -> TempDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!("spectra-store-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        TempDir(dir)
    }

    pub(super) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// An open database in its own temp dir; the dir outlives the db (field order).
pub(super) struct TestDb {
    pub db: Db,
    _dir: TempDir,
}

impl std::ops::Deref for TestDb {
    type Target = Db;
    fn deref(&self) -> &Db {
        &self.db
    }
}

pub(super) fn open_test_db() -> TestDb {
    open_test_db_with(Options::default())
}

pub(super) fn open_test_db_with(opts: Options) -> TestDb {
    let dir = TempDir::new();
    let db = Db::open_with_options(&dir.path().join("test.db"), opts).expect("open");
    TestDb { db, _dir: dir }
}

pub(super) fn t(s: &str) -> GoTime {
    GoTime::parse_rfc3339(s).expect("time")
}

pub(super) fn fake_clock(s: &str) -> Arc<FakeClock> {
    Arc::new(FakeClock::new(t(s).instant))
}

fn sample_input() -> SnapshotInput {
    SnapshotInput {
        id: "snap-20260503T120000Z-0001".into(),
        machine_uuid: "TEST-UUID-1234".into(),
        taken_at: t("2026-05-03T12:00:00Z"),
        kind: "live".into(),
        spectra_ver: "v0.1.0".into(),
        hostname: "test.local".into(),
        os_name: "macOS".into(),
        os_version: "15.6.1".into(),
        os_build: "24G90".into(),
        cpu_brand: "Apple M1".into(),
        cpu_cores: 8,
        ram_bytes: 16 * 1024 * 1024 * 1024,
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
            result_json: br#"{"ui":"Electron"}"#.to_vec(),
            ..AppInput::default()
        }],
        ..SnapshotInput::default()
    }
}

fn with(f: impl FnOnce(&mut SnapshotInput)) -> SnapshotInput {
    let mut s = sample_input();
    f(&mut s);
    s
}

#[test]
fn save_and_list_snapshot() {
    let db = open_test_db();
    let input = sample_input();
    db.save_snapshot(&input).expect("save");
    let rows = db.list_snapshots("").expect("list");
    assert_eq!(rows.len(), 1);
    assert_eq!((rows[0].id.as_str(), rows[0].app_count, rows[0].kind.as_str()), (input.id.as_str(), 1, "live"));
}

#[test]
fn snapshot_tag_round_trip() {
    let db = open_test_db();
    let input = with(|s| s.tag = "auto".into());
    db.save_snapshot(&input).expect("save");
    assert_eq!(db.get_snapshot(&input.id).expect("get").tag, "auto");
    assert_eq!(db.list_snapshots("").expect("list")[0].tag, "auto");
}

#[test]
fn get_snapshot() {
    let db = open_test_db();
    let input = sample_input();
    db.save_snapshot(&input).expect("save");
    let row = db.get_snapshot(&input.id).expect("get");
    assert_eq!(row.spectra_ver, input.spectra_ver);
    assert_eq!(row.taken_at, input.taken_at);
}

#[test]
fn get_snapshot_not_found() {
    let db = open_test_db();
    assert_eq!(db.get_snapshot("no-such-id"), Err(Error::NotFound));
    assert_eq!(Error::NotFound.to_string(), "store: not found");
}

#[test]
fn get_snapshot_apps() {
    let db = open_test_db();
    db.save_snapshot(&sample_input()).expect("save");
    let apps = db.get_snapshot_apps("snap-20260503T120000Z-0001").expect("apps");
    assert_eq!(apps.len(), 1);
    assert_eq!(apps[0].ui, "Electron");
}

#[test]
fn idempotent_save() {
    let db = open_test_db();
    let input = sample_input();
    db.save_snapshot(&input).expect("save");
    db.save_snapshot(&input).expect("second save (INSERT OR IGNORE)");
    assert_eq!(db.list_snapshots("").expect("list").len(), 1);
}

#[test]
fn list_snapshots_between_applies_the_window_before_the_limit() {
    let db = open_test_db();
    let at = |id: &str, taken: &str| with(|s| (s.id, s.taken_at) = (id.into(), GoTime::parse_rfc3339(taken).expect("time")));
    db.save_snapshot(&at("before", "2026-01-01T09:59:00Z")).expect("before");
    db.save_snapshot(&at("early", "2026-01-01T10:30:00Z")).expect("early");
    db.save_snapshot(&at("inside", "2026-01-01T10:45:00Z")).expect("inside");
    db.save_snapshot(&at("newer", "2026-01-02T00:00:00Z")).expect("newer");
    let ids = |limit| {
        db.list_snapshots_between(t("2026-01-01T10:00:00Z"), t("2026-01-01T11:00:00Z"), limit)
            .expect("list")
            .into_iter()
            .map(|r| r.id)
            .collect::<Vec<_>>()
    };
    assert_eq!(ids(10), ["inside", "early"]);
    assert_eq!(ids(1), ["inside"]);
}

#[test]
fn list_snapshots_by_machine() {
    let db = open_test_db();
    db.save_snapshot(&with(|s| (s.id, s.machine_uuid) = ("snap-A".into(), "UUID-A".into()))).expect("a");
    db.save_snapshot(&with(|s| (s.id, s.machine_uuid) = ("snap-B".into(), "UUID-B".into()))).expect("b");
    let rows = db.list_snapshots("UUID-A").expect("list");
    assert_eq!(rows.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), ["snap-A"]);
}

#[test]
fn list_hosts() {
    let db = open_test_db();
    let older = with(|s| {
        (s.id, s.machine_uuid, s.hostname) = ("snap-old".into(), "UUID-OLD".into(), "old.local".into());
        s.taken_at = t("2026-05-03T12:00:00Z");
    });
    db.save_snapshot(&older).expect("older");
    let mut newer = with(|s| {
        (s.id, s.machine_uuid, s.hostname) = ("snap-new".into(), "UUID-NEW".into(), "new.local".into());
        s.taken_at = t("2026-05-04T12:00:00Z");
    });
    db.save_snapshot(&newer).expect("newer");
    newer.id = "snap-new-2".into();
    newer.taken_at = t("2026-05-04T13:00:00Z");
    db.save_snapshot(&newer).expect("newer 2");

    let rows = db.list_hosts().expect("hosts");
    assert_eq!(rows.len(), 2);
    assert_eq!((rows[0].machine_uuid.as_str(), rows[0].hostname.as_str(), rows[0].snapshot_count), ("UUID-NEW", "new.local", 2));
    assert_eq!(rows[0].last_seen, newer.taken_at);
    assert_eq!(rows[1].machine_uuid, "UUID-OLD");
}

#[test]
fn baseline_name_round_trip() {
    let db = open_test_db();
    let input = with(|s| (s.kind, s.name) = ("baseline".into(), "pre-incident".into()));
    db.save_snapshot(&input).expect("save");
    let row = db.get_snapshot(&input.id).expect("get");
    assert_eq!((row.name.as_str(), row.kind.as_str()), ("pre-incident", "baseline"));
    assert_eq!(db.list_snapshots("").expect("list")[0].name, "pre-incident");
}

#[test]
fn prune_snapshots_keeps_baselines() {
    let db = open_test_db();
    for i in 1..=3 {
        db.save_snapshot(&with(|s| s.id = format!("snap-live-{i:02}"))).expect("live");
    }
    db.save_snapshot(&with(|s| (s.id, s.kind) = ("snap-baseline-01".into(), "baseline".into()))).expect("baseline");
    assert_eq!(db.prune_snapshots(2).expect("prune"), 1);
    assert_eq!(db.get_snapshot("snap-baseline-01").expect("baseline kept").kind, "baseline");
}

#[test]
fn prune_snapshots_keeps_auto_tagged_live_snapshots() {
    let db = open_test_db();
    for i in 1..=3 {
        db.save_snapshot(&with(|s| {
            s.id = format!("snap-live-{i:02}");
            s.taken_at = t(&format!("2026-05-03T12:{i:02}:00Z"));
        }))
        .expect("live");
    }
    db.save_snapshot(&with(|s| (s.id, s.tag) = ("snap-auto".into(), "auto".into()))).expect("auto");
    assert_eq!(db.prune_snapshots(2).expect("prune"), 1);
    db.get_snapshot("snap-auto").expect("auto snapshot kept by live retention");
}

#[test]
fn prune_auto_snapshots_keeps_manual_live_and_baselines() {
    let db = open_test_db();
    for i in 1..=3 {
        db.save_snapshot(&with(|s| {
            (s.id, s.tag) = (format!("snap-auto-{i:02}"), "auto".into());
            s.taken_at = t(&format!("2026-05-03T12:{i:02}:00Z"));
        }))
        .expect("auto");
    }
    db.save_snapshot(&with(|s| s.id = "snap-manual".into())).expect("manual");
    db.save_snapshot(&with(|s| (s.id, s.kind) = ("snap-baseline".into(), "baseline".into()))).expect("baseline");
    assert_eq!(db.prune_auto_snapshots(2).expect("prune"), 1);
    assert_eq!(db.get_snapshot("snap-auto-01"), Err(Error::NotFound));
    for id in ["snap-auto-02", "snap-auto-03", "snap-manual", "snap-baseline"] {
        db.get_snapshot(id).unwrap_or_else(|e| panic!("{id} missing after auto prune: {e}"));
    }
}

#[test]
fn prune_snapshots_of_kind_keeps_the_newest_of_that_kind_and_machine() {
    let db = open_test_db();
    for i in 1..=4 {
        db.save_snapshot(&with(|s| {
            (s.id, s.kind) = (format!("snap-mobile-{i:02}"), "mobile".into());
            s.taken_at = t(&format!("2026-05-03T12:{i:02}:00Z"));
        }))
        .expect("mobile");
    }
    db.save_snapshot(&with(|s| (s.id, s.kind) = ("snap-live".into(), "live".into()))).expect("live");
    db.save_snapshot(&with(|s| {
        (s.id, s.kind, s.machine_uuid) = ("snap-mobile-other".into(), "mobile".into(), "OTHER-UUID".into());
    }))
    .expect("other machine");

    assert_eq!(db.prune_snapshots_of_kind("TEST-UUID-1234", "mobile", 2, None).expect("prune"), 2);
    for gone in ["snap-mobile-01", "snap-mobile-02"] {
        assert_eq!(db.get_snapshot(gone), Err(Error::NotFound), "{gone}");
        assert!(db.get_snapshot_apps(gone).expect("apps").is_empty(), "{gone} child rows");
    }
    for kept in ["snap-mobile-03", "snap-mobile-04", "snap-live", "snap-mobile-other"] {
        db.get_snapshot(kept).unwrap_or_else(|e| panic!("{kept} missing after prune: {e}"));
    }
    assert_eq!(db.get_snapshot_apps("snap-mobile-04").expect("apps").len(), 1);
    assert_eq!(db.prune_snapshots_of_kind("TEST-UUID-1234", "mobile", 2, None).expect("again"), 0);
    assert_eq!(db.prune_snapshots_of_kind("TEST-UUID-1234", "mobile", 0, None).expect("all"), 2);
    db.get_snapshot("snap-live").expect("other kind kept");
}

#[test]
fn list_snapshot_ids_of_kind_lists_one_machine_and_kind_oldest_first() {
    let db = open_test_db();
    for (id, at) in [("snap-mobile-b", "2026-05-03T12:02:00Z"), ("snap-mobile-a", "2026-05-03T12:01:00Z")] {
        db.save_snapshot(&with(|s| (s.id, s.kind, s.taken_at) = (id.into(), "mobile".into(), t(at)))).expect("mobile");
    }
    db.save_snapshot(&with(|s| (s.id, s.kind) = ("snap-live".into(), "live".into()))).expect("live");
    db.save_snapshot(&with(|s| {
        (s.id, s.kind, s.machine_uuid) = ("snap-mobile-other".into(), "mobile".into(), "OTHER-UUID".into());
    }))
    .expect("other machine");

    assert_eq!(db.list_snapshot_ids_of_kind("TEST-UUID-1234", "mobile").expect("list"), ["snap-mobile-a", "snap-mobile-b"]);
    assert!(db.list_snapshot_ids_of_kind("NO-SUCH", "mobile").expect("none").is_empty());
}

#[test]
fn most_recent_snapshot_older_than() {
    let db = open_test_db();
    for (id, at) in [("snap-old", "2026-05-01T12:00:00Z"), ("snap-want", "2026-05-02T12:00:00Z"), ("snap-new", "2026-05-03T12:00:00Z")] {
        let mut input = with(|s| (s.id, s.taken_at) = (id.into(), t(at)));
        let snap = Snapshot { id: id.into(), taken_at: t(at), kind: "live".into(), ..Snapshot::default() };
        input.snapshot_json = spectra_base::gojson::to_vec(&snap).expect("json");
        db.save_snapshot(&input).expect("save");
    }
    let raw = db.most_recent_snapshot_older_than(t("2026-05-02T12:30:00Z")).expect("found");
    let v: serde_json::Value = serde_json::from_slice(&raw).expect("json");
    assert_eq!(v["id"], "snap-want");
    assert_eq!(db.most_recent_snapshot_older_than(t("2026-05-01T11:00:00Z")), Err(Error::NotFound));
}

#[test]
fn prune_snapshots_no_op() {
    let db = open_test_db();
    db.save_snapshot(&sample_input()).expect("save");
    assert_eq!(db.prune_snapshots(100).expect("prune"), 0);
}

#[test]
fn prune_snapshots_zero_keep_defaults_to_100() {
    let db = open_test_db();
    for i in 1..=5 {
        db.save_snapshot(&with(|s| s.id = format!("snap-{i:02}"))).expect("save");
    }
    assert_eq!(db.prune_snapshots(0).expect("prune"), 0);
}

fn seed_snapshot(db: &Db) -> String {
    let input = sample_input();
    db.save_snapshot(&input).expect("seed");
    input.id
}

fn finding(rule: &str, subject: &str, severity: &str, message: &str, fix: &str) -> FindingInput {
    FindingInput { rule_id: rule.into(), subject: subject.into(), severity: severity.into(), message: message.into(), fix: fix.into() }
}

#[test]
fn upsert_issues_new_and_refresh() {
    let db = open_test_db();
    let snap = seed_snapshot(&db);
    let findings = [
        finding("app-unsigned", "MyApp", "medium", "not signed", "sign it"),
        finding("jvm-eol-version", "PID 123 (old.App)", "medium", "JDK 9", "upgrade"),
    ];
    let ids = db.upsert_issues("TEST-UUID-1234", &snap, &findings).expect("upsert");
    assert_eq!(ids.len(), 2);
    assert_eq!(db.upsert_issues("TEST-UUID-1234", &snap, &findings).expect("refresh"), ids, "refresh must not change ids");
    let rows = db.list_issues("TEST-UUID-1234", "").expect("list");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].status, "open");
}

#[test]
fn refresh_issues_updates_the_open_message_but_plain_upsert_keeps_it() {
    let db = open_test_db();
    let snap = sample_input();
    let first = [finding("rule-A", "S1", "medium", "first text", "")];
    let ids = db.save_snapshot_and_upsert_issues(&snap, "TEST-UUID-1234", &first).expect("save");
    let later = [finding("rule-A", "S1", "medium", "better text", "")];
    assert_eq!(db.upsert_issues("TEST-UUID-1234", &snap.id, &later).expect("plain"), ids);
    assert_eq!(db.list_issues("TEST-UUID-1234", "").expect("list")[0].message, "first text");
    let mut next = sample_input();
    next.id = format!("{}-2", snap.id);
    assert_eq!(db.save_snapshot_and_refresh_issues(&next, "TEST-UUID-1234", &later).expect("refresh"), ids);
    let rows = db.list_issues("TEST-UUID-1234", "").expect("list");
    assert_eq!((rows.len(), rows[0].message.as_str()), (1, "better text"));
}

#[test]
fn list_issues_filter_by_status() {
    let db = open_test_db();
    let snap = seed_snapshot(&db);
    let ids = db
        .upsert_issues("TEST-UUID-1234", &snap, &[finding("rule-A", "S1", "medium", "m1", ""), finding("rule-B", "S2", "high", "m2", "")])
        .expect("upsert");
    db.update_issue_status(&ids[0], "acknowledged").expect("ack");
    assert_eq!(db.list_issues("TEST-UUID-1234", "open").expect("open").len(), 1);
    assert_eq!(db.list_issues("TEST-UUID-1234", "acknowledged").expect("ack").len(), 1);
}

#[test]
fn update_issue_status_rejects_invalid_status() {
    let db = open_test_db();
    let snap = seed_snapshot(&db);
    let ids = db.upsert_issues("TEST-UUID-1234", &snap, &[finding("rule-A", "S1", "medium", "m1", "")]).expect("upsert");
    for bad in ["", "resolved", "OPEN", "open "] {
        assert!(matches!(db.update_issue_status(&ids[0], bad), Err(Error::InvalidIssueStatus(_))), "{bad:?}");
    }
    assert_eq!(db.list_issues("TEST-UUID-1234", "open").expect("open").len(), 1);
}

#[test]
fn parse_issue_status_lists_valid_values() {
    for v in issue_statuses() {
        assert_eq!(parse_issue_status(v.as_str()), Ok(v));
    }
    let err = parse_issue_status("resolved").expect_err("invalid");
    assert!(matches!(err, Error::InvalidIssueStatus(_)));
    assert_eq!(err.to_string(), r#"store: invalid issue status "resolved" (valid: open, acknowledged, dismissed, fixed, closed)"#);
}

#[test]
fn update_issue_status_not_found() {
    let db = open_test_db();
    assert_eq!(db.update_issue_status("no-such-id", "closed"), Err(Error::NotFound));
}

#[test]
fn record_and_list_applied_fixes() {
    let db = open_test_db();
    let snap = seed_snapshot(&db);
    let ids = db.upsert_issues("TEST-UUID-1234", &snap, &[finding("rule-X", "App", "info", "bloat", "clean")]).expect("upsert");
    let fix = AppliedFixInput {
        issue_id: ids[0].clone(),
        applied_by: "user".into(),
        command: "docker system prune".into(),
        output: "Deleted 10 GiB".into(),
        exit_code: 0,
    };
    assert!(!db.record_applied_fix(&fix).expect("record").is_empty());
    let fixes = db.list_applied_fixes(&ids[0]).expect("list");
    assert_eq!(fixes.len(), 1);
    assert_eq!(fixes[0].command, "docker system prune");
}

#[test]
fn store_options_control_issue_ids_and_timestamps() {
    let at = t("2026-05-07T12:34:56Z");
    let db = open_test_db_with(Options { clock: Some(fake_clock("2026-05-07T12:34:56Z")), ids: Some(Arc::new(Sequence::new("issue"))) });
    let snap = seed_snapshot(&db);
    let ids = db.upsert_issues("TEST-UUID-1234", &snap, &[finding("rule-Z", "App", "low", "minor", "")]).expect("upsert");
    assert_eq!(ids, ["issue-1"]);
    assert_eq!(db.list_issues("TEST-UUID-1234", "").expect("list")[0].created_at, at);
    let fix_id = db
        .record_applied_fix(&AppliedFixInput { issue_id: ids[0].clone(), command: "fix".into(), ..AppliedFixInput::default() })
        .expect("fix");
    assert_eq!(fix_id, "issue-2");
}

#[test]
fn upsert_issues_does_not_reopen_or_duplicate_dismissed() {
    let db = open_test_db();
    let snap = seed_snapshot(&db);
    let findings = [finding("rule-Y", "App", "low", "minor", "")];
    let ids = db.upsert_issues("TEST-UUID-1234", &snap, &findings).expect("upsert");
    db.update_issue_status(&ids[0], "dismissed").expect("dismiss");
    assert!(db.upsert_issues("TEST-UUID-1234", &snap, &findings).expect("again").is_empty(), "dismissed issue must stay suppressed");
    let rows = db.list_issues("TEST-UUID-1234", "").expect("list");
    assert_eq!(rows.len(), 1);
    assert_eq!((rows[0].id.as_str(), rows[0].status.as_str()), (ids[0].as_str(), "dismissed"));
}

#[test]
fn app_name_strips_dot_app() {
    assert_eq!(convert::app_name("/Applications/Slack.app"), "Slack");
    assert_eq!(convert::app_name("/Applications/Google Chrome.app"), "Google Chrome");
    assert_eq!(convert::app_name("/tmp/Foo.app/"), "Foo");
}

#[test]
fn save_and_get_snapshot_processes() {
    let db = open_test_db();
    db.save_snapshot(&SnapshotInput {
        id: "proc-snap-1".into(),
        machine_uuid: "test-machine".into(),
        taken_at: t("2026-05-03T12:00:00Z"),
        kind: "live".into(),
        ..SnapshotInput::default()
    })
    .expect("save");
    let procs = [
        ProcessSnapshotRow {
            pid: 412,
            ppid: 1,
            command: "Slack".into(),
            rss_kib: 184_320,
            cpu_pct: 1.2,
            app_path: "/Applications/Slack.app".into(),
        },
        ProcessSnapshotRow { pid: 1, ppid: 0, command: "launchd".into(), rss_kib: 4096, cpu_pct: 0.0, app_path: String::new() },
    ];
    db.save_snapshot_processes("proc-snap-1", &procs).expect("procs");
    let got = db.get_snapshot_processes("proc-snap-1").expect("get");
    assert_eq!(got.len(), 2);
    assert_eq!((got[0].command.as_str(), got[0].app_path.as_str()), ("Slack", "/Applications/Slack.app"));
}

#[test]
fn save_snapshot_processes_idempotent() {
    let db = open_test_db();
    db.save_snapshot(&SnapshotInput {
        id: "proc-snap-2".into(),
        machine_uuid: "m".into(),
        kind: "live".into(),
        ..SnapshotInput::default()
    })
    .expect("save");
    let procs = [ProcessSnapshotRow { pid: 1, command: "launchd".into(), ..ProcessSnapshotRow::default() }];
    db.save_snapshot_processes("proc-snap-2", &procs).expect("first");
    db.save_snapshot_processes("proc-snap-2", &procs).expect("second (INSERT OR IGNORE)");
}

#[test]
fn processes_from_snapshot_maps_every_process() {
    use spectra_host::process::Info;
    let snap = Snapshot {
        id: "test-snap".into(),
        processes: vec![
            Info { pid: 1, command: "launchd".into(), rss_kib: 4096, ..Info::default() },
            Info {
                pid: 412,
                ppid: 1,
                command: "Slack".into(),
                rss_kib: 184_320,
                cpu_pct: 1.2,
                app_path: "/Applications/Slack.app".into(),
                ..Info::default()
            },
        ],
        ..Snapshot::default()
    };
    let rows = processes_from_snapshot(&snap);
    assert_eq!(rows.iter().map(|r| r.pid).collect::<Vec<_>>(), [1, 412]);
    assert_eq!(rows[1].app_path, "/Applications/Slack.app");
}

fn metric(minute: &str, avg_rss: i64, max_rss: i64, avg_cpu: f64, max_cpu: f64, samples: i64) -> ProcessMetricRow {
    ProcessMetricRow {
        pid: 412,
        minute_at: t(minute),
        avg_rss_kib: avg_rss,
        max_rss_kib: max_rss,
        avg_cpu_pct: avg_cpu,
        max_cpu_pct: max_cpu,
        sample_count: samples,
    }
}

#[test]
fn save_and_get_process_metrics() {
    let db = open_test_db();
    let rows = [metric("2026-05-06T15:04:00Z", 1000, 1200, 1.5, 2.0, 30), metric("2026-05-06T15:05:00Z", 2000, 2400, 2.5, 3.0, 60)];
    db.save_process_metrics(&rows).expect("save");
    let got = db.get_process_metrics(412, 10).expect("get");
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].minute_at, t("2026-05-06T15:05:00Z"));
    assert_eq!((got[0].sample_count, got[0].max_rss_kib), (60, 2400));
    assert_eq!(db.get_all_process_metrics(0).expect("all").len(), 2);
}

#[test]
fn save_process_metrics_upserts_duplicate_minute() {
    let db = open_test_db();
    db.save_process_metrics(&[metric("2026-05-06T15:04:00Z", 1000, 1200, 1.5, 2.0, 30)]).expect("first");
    let second = metric("2026-05-06T15:04:00Z", 1500, 2200, 2.5, 4.0, 60);
    db.save_process_metrics(std::slice::from_ref(&second)).expect("second");
    assert_eq!(db.get_process_metrics(412, 10).expect("get"), [second]);
}

#[test]
fn save_and_read_app_churn() {
    let db = open_test_db();
    let churn = |minute: &str, app: &str, spawns, exits, failed| AppChurnRow {
        minute_at: t(minute),
        app_path: format!("/Applications/{app}.app"),
        spawns,
        exits,
        failed_spawns: failed,
    };
    let mut rows = vec![
        churn("2026-05-06T15:04:00Z", "Foo", 3, 1, 0),
        churn("2026-05-06T15:05:00Z", "Foo", 1, 2, 1),
        churn("2026-05-06T15:04:00Z", "Bar", 5, 4, 2),
    ];
    db.save_app_churn(&rows).expect("save");
    let got = db.get_app_churn("/Applications/Foo.app", 10).expect("foo");
    assert_eq!(got.len(), 2);
    assert_eq!((got[0].spawns, got[0].failed_spawns), (1, 1));
    assert_eq!(db.get_all_app_churn(10).expect("all").len(), 3);
    rows[0].spawns = 7;
    db.save_app_churn(&rows[..1]).expect("upsert");
    assert_eq!(db.get_app_churn("/Applications/Foo.app", 10).expect("foo")[1].spawns, 7);
}

fn login_item(bundle: &str, plist: &str, label: &str, scope: &str) -> LoginItemRow {
    LoginItemRow { bundle_id: bundle.into(), plist_path: plist.into(), label: label.into(), scope: scope.into(), ..LoginItemRow::default() }
}

#[test]
fn save_and_get_login_items() {
    let db = open_test_db();
    let snap = with(|s| s.id = "snap-li-1".into());
    db.save_snapshot(&snap).expect("save");
    let items = [
        LoginItemRow {
            run_at_load: true,
            ..login_item("com.example.app", "/Library/LaunchAgents/com.example.app.plist", "com.example.app", "user")
        },
        LoginItemRow {
            daemon: true,
            keep_alive: true,
            ..login_item("com.example.app", "/Library/LaunchDaemons/com.example.daemon.plist", "com.example.daemon", "system")
        },
    ];
    db.save_login_items(&snap.id, &items).expect("items");
    let got = db.get_login_items(&snap.id).expect("get");
    assert_eq!(got.len(), 2);
    let by_path = |p: &str| got.iter().find(|r| r.plist_path == p).cloned().expect("row");
    assert!(by_path("/Library/LaunchAgents/com.example.app.plist").run_at_load);
    let daemon = by_path("/Library/LaunchDaemons/com.example.daemon.plist");
    assert!(daemon.daemon && daemon.keep_alive);
    assert_eq!(daemon.snapshot_id, snap.id);
}

#[test]
fn save_login_items_idempotent() {
    let db = open_test_db();
    let snap = with(|s| s.id = "snap-li-2".into());
    db.save_snapshot(&snap).expect("save");
    let items = [login_item("com.test", "/Library/LaunchAgents/com.test.plist", "com.test", "")];
    db.save_login_items(&snap.id, &items).expect("first");
    db.save_login_items(&snap.id, &items).expect("second");
    assert_eq!(db.get_login_items(&snap.id).expect("get").len(), 1);
}

#[test]
fn save_and_get_granted_perms() {
    let db = open_test_db();
    let snap = with(|s| s.id = "snap-gp-1".into());
    db.save_snapshot(&snap).expect("save");
    let perm = |b: &str, s: &str| GrantedPermRow { bundle_id: b.into(), service: s.into(), ..GrantedPermRow::default() };
    let perms = [
        perm("com.slack.slack", "kTCCServiceMicrophone"),
        perm("com.slack.slack", "kTCCServiceCamera"),
        perm("com.zoom.xos", "kTCCServiceMicrophone"),
    ];
    db.save_granted_perms(&snap.id, &perms).expect("perms");
    let got = db.get_granted_perms(&snap.id).expect("get");
    assert_eq!(got.len(), 3);
    let slack: Vec<&str> = got.iter().filter(|r| r.bundle_id == "com.slack.slack").map(|r| r.service.as_str()).collect();
    assert_eq!(slack, ["kTCCServiceCamera", "kTCCServiceMicrophone"]);
}

fn app(bundle: &str) -> spectra_macos::detect::Result {
    spectra_macos::detect::Result { bundle_id: bundle.into(), ..spectra_macos::detect::Result::default() }
}

#[test]
fn login_items_from_snapshot() {
    let mut r = app("com.example.app");
    r.login_items = vec![spectra_macos::detect::LoginItem {
        path: "/Library/LaunchAgents/com.example.plist".into(),
        label: "com.example".into(),
        scope: "user".into(),
        run_at_load: true,
        ..spectra_macos::detect::LoginItem::default()
    }];
    let rows = super::login_items_from_snapshot(&Snapshot { id: "snap-conv".into(), apps: Some(vec![r]), ..Snapshot::default() });
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].bundle_id, "com.example.app");
    assert!(rows[0].run_at_load);
}

#[test]
fn granted_perms_from_snapshot() {
    let mut slack = app("com.slack.slack");
    slack.granted_permissions = vec!["kTCCServiceMicrophone".into(), "kTCCServiceCamera".into()];
    let mut zoom = app("com.zoom.xos");
    zoom.granted_permissions = vec!["kTCCServiceMicrophone".into()];
    let rows =
        super::granted_perms_from_snapshot(&Snapshot { id: "snap-gp-conv".into(), apps: Some(vec![slack, zoom]), ..Snapshot::default() });
    assert_eq!(rows.len(), 3);
}

#[test]
fn from_snapshot_falls_back_to_hostname_and_carries_json() {
    let mut snap = Snapshot { id: "snap-x".into(), taken_at: t("2026-05-03T12:00:00Z"), kind: "live".into(), ..Snapshot::default() };
    snap.host.hostname = "box.local".into();
    snap.host.spectra_version = "v1".into();
    let mut r = app("com.example.Foo");
    r.path = "/Applications/Foo.app".into();
    snap.apps = Some(vec![r]);
    let input = from_snapshot(&snap);
    assert_eq!((input.machine_uuid.as_str(), input.spectra_ver.as_str()), ("box.local", "v1"));
    assert_eq!(input.apps[0].app_name, "Foo");
    assert_eq!(input.snapshot_json, spectra_base::gojson::to_vec(&snap).expect("json"));
}

#[test]
fn delete_snapshot_removes_row() {
    let db = open_test_db();
    let input = with(|s| (s.id, s.kind) = ("snap-del-01".into(), "baseline".into()));
    db.save_snapshot(&input).expect("save");
    db.delete_snapshot(&input.id).expect("delete");
    assert_eq!(db.get_snapshot(&input.id), Err(Error::NotFound));
}

#[test]
fn delete_snapshot_not_found() {
    let db = open_test_db();
    assert_eq!(db.delete_snapshot("does-not-exist"), Err(Error::NotFound));
}

#[test]
fn get_snapshot_json_none_for_rows_without_a_blob() {
    let db = open_test_db();
    db.save_snapshot(&sample_input()).expect("save");
    assert_eq!(db.get_snapshot_json("snap-20260503T120000Z-0001"), Ok(None));
    assert_eq!(db.get_snapshot_json("missing"), Err(Error::NotFound));
}

#[test]
fn stores_go_driver_text_for_times() {
    let db = open_test_db();
    db.save_snapshot(&with(|s| s.taken_at = t("2026-05-03T12:00:00.25Z"))).expect("save");
    let (taken, first): (String, String) = db
        .with_connection(|c| {
            c.query_row("SELECT s.taken_at, h.first_seen FROM snapshots s JOIN hosts h USING (machine_uuid)", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
        })
        .expect("row");
    assert_eq!(taken, "2026-05-03 12:00:00.25 +0000 UTC");
    assert_eq!(first, taken);
}

#[test]
fn rows_serialize_like_go() {
    let row =
        SnapshotRow { id: "s".into(), taken_at: t("2026-05-03T12:00:00Z"), kind: "live".into(), app_count: 2, ..SnapshotRow::default() };
    assert_eq!(
        String::from_utf8(spectra_base::gojson::to_vec(&row).expect("json")).expect("utf8"),
        r#"{"ID":"s","MachineUUID":"","TakenAt":"2026-05-03T12:00:00Z","Kind":"live","Tag":"","Name":"","SpectraVer":"","AppCount":2}"#
    );
    let app = AppRow { app_name: "Foo".into(), ..AppRow::default() };
    assert_eq!(
        String::from_utf8(spectra_base::gojson::to_vec(&app).expect("json")).expect("utf8"),
        r#"{"AppName":"Foo","AppPath":"","UI":"","Runtime":"","Packaging":"","Confidence":"","AppVersion":""}"#
    );
}

#[test]
fn pragmas_and_default_path() {
    let db = open_test_db();
    let (fk, sync, mode): (i64, i64, String) = db
        .with_connection(|c| {
            Ok::<_, rusqlite::Error>((
                c.query_row("PRAGMA foreign_keys", [], |r| r.get(0))?,
                c.query_row("PRAGMA synchronous", [], |r| r.get(0))?,
                c.query_row("PRAGMA journal_mode", [], |r| r.get(0))?,
            ))
        })
        .expect("pragmas");
    assert_eq!((fk, sync, mode.as_str()), (1, 1, "wal"));
    let env = spectra_base::env::MapEnv::new([("HOME", "/Users/user")]);
    assert_eq!(default_path(&env), Ok(PathBuf::from("/Users/user/.spectra/spectra.db")));
    assert_eq!(default_path(&spectra_base::env::MapEnv::default()).map_err(|e| e.to_string()), Err("$HOME is not defined".to_string()));
}

#[test]
fn scan_host_samples_visits_the_range_oldest_first_and_stops_when_asked() {
    let db = open_test_db();
    for (at, json) in
        [("2026-01-01T09:59:59Z", "before"), ("2026-01-01T10:30:00Z", "b"), ("2026-01-01T10:00:00Z", "a"), ("2026-01-01T11:00:00Z", "c")]
    {
        db.save_host_sample(t(at), json.as_bytes()).expect("save");
    }
    let (from, until) = (t("2026-01-01T10:00:00Z"), t("2026-01-01T11:00:00Z"));
    let mut seen = Vec::new();
    db.scan_host_samples(from, until, &mut |at, json| {
        seen.push((at.instant, String::from_utf8_lossy(json).into_owned()));
        true
    })
    .expect("scan");
    let want = [("2026-01-01T10:00:00Z", "a"), ("2026-01-01T10:30:00Z", "b"), ("2026-01-01T11:00:00Z", "c")];
    assert_eq!(seen, want.map(|(at, j)| (t(at).instant, j.to_string())));
    let mut n = 0;
    db.scan_host_samples(from, until, &mut |_, _| {
        n += 1;
        false
    })
    .expect("scan");
    assert_eq!(n, 1);
}

#[test]
fn list_alerts_between_keeps_only_alerts_with_an_event_in_the_window_before_the_limit() {
    let db = open_test_db();
    let alert = |id: &str, fired: &str, acked: Option<&str>, resolved: Option<&str>| AlertRow {
        id: id.into(),
        fired_at: t(fired),
        acked_at: acked.map(t),
        resolved_at: resolved.map(t),
        ..AlertRow::default()
    };
    db.upsert_alert(&alert("cleared-inside", "2026-01-01T08:00:00Z", None, Some("2026-01-01T10:10:00Z"))).expect("a");
    db.upsert_alert(&alert("acked-after", "2026-01-01T09:00:00Z", Some("2026-01-01T12:00:00Z"), None)).expect("b");
    db.upsert_alert(&alert("cleared-after", "2026-01-01T09:30:00Z", None, Some("2026-01-01T12:00:00Z"))).expect("c");
    db.upsert_alert(&alert("fired-after", "2026-01-01T11:30:00Z", None, None)).expect("d");
    let ids = |limit| {
        db.list_alerts_between(t("2026-01-01T10:00:00Z"), t("2026-01-01T11:00:00Z"), limit)
            .expect("list")
            .into_iter()
            .map(|a| a.id)
            .collect::<Vec<_>>()
    };
    assert_eq!(ids(1), ["cleared-inside"], "an alert whose only events fall outside the window takes no slot");
    assert_eq!(ids(10), ["cleared-inside"]);
}

#[test]
fn hostwatch_store_crud_and_prune() {
    let at = "2026-01-01T00:00:00Z";
    let db = open_test_db_with(Options { clock: Some(fake_clock(at)), ids: None });
    let days = |n: i64| GoTime::utc(t(at).instant - jiff::SignedDuration::from_hours(24 * n));
    db.save_host_sample(days(8), br#"{"old":1}"#).expect("old");
    db.save_host_sample(t(at), br#"{"now":1}"#).expect("now");
    let rows = db.list_host_samples(GoTime::zero(), 10).expect("list");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].json, br#"{"now":1}"#);
    assert_eq!(db.prune_host_samples(7).expect("prune"), 1);

    let mut a = AlertRow {
        id: "a".into(),
        key: "load.high".into(),
        severity: "warn".into(),
        title: "high".into(),
        detail: "detail".into(),
        state: "firing".into(),
        fired_at: days(40),
        ..AlertRow::default()
    };
    db.upsert_alert(&a).expect("upsert");
    assert_eq!(db.list_alerts("firing", 10).expect("alerts").len(), 1);
    assert!(db.ack_alert("a", t(at)).expect("ack").acked_at.is_some());
    assert_eq!(db.ack_alert("missing", t(at)), Err(Error::NotFound));
    a.state = "resolved".into();
    a.resolved_at = Some(days(31));
    db.upsert_alert(&a).expect("resolve");
    assert_eq!(db.prune_resolved_alerts(30).expect("prune"), 1);
    assert!(db.list_alerts("all", 10).expect("remaining").is_empty());
}

fn tx_rows() -> SnapshotRows {
    SnapshotRows {
        processes: vec![ProcessSnapshotRow { pid: 10, ppid: 1, command: "java".into(), rss_kib: 100, ..ProcessSnapshotRow::default() }],
        login_items: vec![login_item("com.example", "/L/a.plist", "a", "")],
        granted_perms: vec![GrantedPermRow {
            bundle_id: "com.example".into(),
            service: "kTCCServiceCamera".into(),
            ..GrantedPermRow::default()
        }],
    }
}

/// Clears the snapshot-transaction hook when dropped.
struct ResetHook;

impl Drop for ResetHook {
    fn drop(&mut self) {
        snapshots::SNAPSHOT_TX_HOOK.with(|h| *h.borrow_mut() = None);
    }
}

/// Fails the combined snapshot transactions after the snapshot row is written (Go cancels the
/// context there; the observable guarantee is the same: nothing is stored).
fn fail_in_snapshot_tx() -> ResetHook {
    snapshots::SNAPSHOT_TX_HOOK.with(|h| *h.borrow_mut() = Some(Box::new(|| Err(Error::Other("context canceled".into())))));
    ResetHook
}

#[test]
fn save_snapshot_with_rows_is_atomic() {
    let db = open_test_db();
    let snap = sample_input();
    {
        let _hook = fail_in_snapshot_tx();
        assert!(db.save_snapshot_with_rows(&snap, &tx_rows()).is_err(), "a save failed mid-transaction reported success");
    }
    assert!(db.list_snapshots("").expect("list").is_empty());
    assert!(db.get_snapshot_processes(&snap.id).expect("procs").is_empty());

    db.save_snapshot_with_rows(&snap, &tx_rows()).expect("save");
    let counts = (
        db.list_snapshots("").expect("list").len(),
        db.get_snapshot_processes(&snap.id).expect("p").len(),
        db.get_login_items(&snap.id).expect("l").len(),
        db.get_granted_perms(&snap.id).expect("g").len(),
    );
    assert_eq!(counts, (1, 1, 1, 1));
}

#[test]
fn save_snapshot_and_upsert_issues_is_atomic() {
    let db = open_test_db();
    let snap = sample_input();
    let findings = [finding("r1", "s", "high", "m", "")];
    {
        let _hook = fail_in_snapshot_tx();
        assert!(db.save_snapshot_and_upsert_issues(&snap, &snap.machine_uuid, &findings).is_err());
    }
    assert!(db.list_snapshots("").expect("list").is_empty());
    assert!(db.list_issues(&snap.machine_uuid, "").expect("issues").is_empty());

    let ids = db.save_snapshot_and_upsert_issues(&snap, &snap.machine_uuid, &findings).expect("persist");
    assert_eq!(ids.len(), 1);
    let issues = db.list_issues(&snap.machine_uuid, "").expect("issues");
    assert_eq!(db.list_snapshots("").expect("list").len(), 1);
    assert_eq!(issues.iter().map(|i| i.id.clone()).collect::<Vec<_>>(), ids);
}

#[test]
fn prune_snapshots_of_kind_never_deletes_the_kept_id_even_when_it_is_oldest() {
    let db = open_test_db();
    for i in 1..=4 {
        db.save_snapshot(&with(|s| {
            (s.id, s.kind) = (format!("snap-mobile-{i:02}"), "mobile".into());
            s.taken_at = t(&format!("2026-05-03T12:{i:02}:00Z"));
        }))
        .expect("mobile");
    }
    // Oldest of all, as after a clock rollback.
    assert_eq!(db.prune_snapshots_of_kind("TEST-UUID-1234", "mobile", 2, Some("snap-mobile-01")).expect("prune"), 2);
    for gone in ["snap-mobile-02", "snap-mobile-03"] {
        assert_eq!(db.get_snapshot(gone), Err(Error::NotFound), "{gone}");
    }
    for kept in ["snap-mobile-01", "snap-mobile-04"] {
        db.get_snapshot(kept).unwrap_or_else(|e| panic!("{kept} missing: {e}"));
    }
    // An unknown id pins nothing.
    assert_eq!(db.prune_snapshots_of_kind("TEST-UUID-1234", "mobile", 1, Some("nope")).expect("unknown"), 1);
    db.get_snapshot("snap-mobile-04").expect("newest kept");
}
