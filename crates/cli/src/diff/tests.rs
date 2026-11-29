//! `spectra diff` over a seeded database and a fixed live capture, and the text table.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use jiff::Timestamp;
use spectra_base::clock::FakeClock;
use spectra_base::env::MapEnv;
use spectra_base::gojson::GoTime;
use spectra_store::RootedDisk;
use spectra_store::diff::{Result as DiffResult, Section};
use spectra_store::snapshot::{KIND_BASELINE, Snapshot};
use spectra_store::store::{Db, SnapshotInput};

use super::*;
use crate::snapshot::FixedLive;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("spectra-diff-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("home/.spectra")).expect("scratch");
    dir
}

fn stored(id: &str, kind: &str, name: &str, version: &str) -> SnapshotInput {
    let snap = Snapshot {
        id: id.into(),
        kind: kind.into(),
        taken_at: GoTime::utc("2026-11-20T09:00:00Z".parse::<Timestamp>().expect("time")),
        host: spectra_store::snapshot::HostInfo { hostname: "build-mac".into(), os_version: version.into(), ..Default::default() },
        ..Snapshot::default()
    };
    SnapshotInput {
        id: id.into(),
        machine_uuid: "m-1".into(),
        taken_at: snap.taken_at,
        kind: kind.into(),
        name: name.into(),
        hostname: "build-mac".into(),
        snapshot_json: spectra_base::gojson::to_vec(&snap).expect("json"),
        ..SnapshotInput::default()
    }
}

fn args(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

fn run_diff(dir: &Path, live_os_version: &str, a: &[&str]) -> (i32, String, String) {
    let live = Snapshot {
        id: "live-now".into(),
        host: spectra_store::snapshot::HostInfo { hostname: "build-mac".into(), os_version: live_os_version.into(), ..Default::default() },
        ..Snapshot::default()
    };
    let ctx = Ctx {
        env: Arc::new(MapEnv::new([("HOME", "/home")])),
        clock: Arc::new(FakeClock::new("2026-11-23T10:00:00Z".parse().expect("time"))),
        local: Arc::new(RootedDisk(dir.to_path_buf())),
        live_snapshot: Arc::new(FixedLive(live)),
        tz: jiff::tz::TimeZone::UTC,
        ..Ctx::system("test")
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = {
        let mut cli = Cli::new(&ctx, false, &mut out, &mut err);
        run(&mut cli, &args(a))
    };
    (code, String::from_utf8(out).expect("utf8"), String::from_utf8(err).expect("utf8"))
}

fn seed(dir: &Path) {
    let db = Db::open(&dir.join("home/.spectra/spectra.db")).expect("db");
    db.save_snapshot(&stored("snap-a", "live", "", "14.4")).expect("save");
    db.save_snapshot(&stored("snap-b", "live", "", "15.0")).expect("save");
    db.save_snapshot(&stored("snap-base", KIND_BASELINE, "release-1", "14.4")).expect("save");
}

#[test]
fn two_stored_snapshots_in_text_and_json() {
    let dir = scratch("stored");
    seed(&dir);
    let (code, out, err) = run_diff(&dir, "", &["snap-a", "snap-b"]);
    assert_eq!((code, err.as_str()), (0, ""));
    assert_eq!(out, format!("diff  snap-a  \u{2192}  snap-b\n\n=== host ===\n  ~ {:<40}  14.4  \u{2192}  15.0\n\n", "os_version"));
    let (code, out, _) = run_diff(&dir, "", &["--json", "snap-a", "snap-b"]);
    assert_eq!(code, 0);
    assert!(out.starts_with("{\n  \"AID\": \"snap-a\",\n  \"BID\": \"snap-b\",\n  \"Sections\": [\n    {\n      \"Name\": \"host\",\n      \"Changes\": [\n        {\n          \"Kind\": \"changed\",\n          \"Key\": \"os_version\",\n          \"Before\": \"14.4\",\n          \"After\": \"15.0\"\n        }\n      ]\n    },\n    {\n      \"Name\": \"apps\",\n      \"Changes\": null\n"), "{out}");
    let (code, out, _) = run_diff(&dir, "", &["snap-a", "snap-a"]);
    assert_eq!((code, out.as_str()), (0, "no differences\n"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn baseline_against_live() {
    let dir = scratch("baseline");
    seed(&dir);
    // The newest baseline (no operand) and a named one both compare with the live capture.
    for operands in [&["baseline"][..], &["baseline", "release-1"], &["baseline", "snap-base", "live"]] {
        let (code, out, err) = run_diff(&dir, "15.1", operands);
        assert_eq!((code, err.as_str()), (0, ""), "{operands:?}");
        assert!(out.starts_with("diff  snap-base  \u{2192}  live-now\n"), "{out}");
        assert!(out.contains("14.4  \u{2192}  15.1"), "{out}");
    }
    let (code, out, _) = run_diff(&dir, "14.4", &["baseline"]);
    assert_eq!((code, out.as_str()), (0, "no differences\n"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn since_compares_the_newest_older_snapshot_with_live() {
    let dir = scratch("since");
    seed(&dir);
    let (code, out, err) = run_diff(&dir, "16.0", &["--since", "24h"]);
    assert_eq!((code, err.as_str()), (0, ""));
    assert!(out.starts_with("diff  snap-"), "{out}");
    assert!(out.contains("\u{2192}  16.0"), "{out}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn operand_errors_exit_1() {
    let dir = scratch("errors");
    seed(&dir);
    let (code, out, err) = run_diff(&dir, "", &["snap-a", "snap-missing"]);
    assert_eq!((code, out.as_str(), err.as_str()), (1, "", "snapshot \"snap-missing\": not found\n"));
    let (code, _, err) = run_diff(&dir, "", &["baseline", "snap-a"]);
    assert_eq!((code, err.as_str()), (1, "baseline \"snap-a\": snapshot is \"live\", not baseline\n"));
    let _ = std::fs::remove_dir_all(&dir);
}

fn section(name: &str, changes: Vec<(ChangeKind, &str, &str, &str)>) -> Section {
    Section {
        name: name.into(),
        changes: changes
            .into_iter()
            .map(|(kind, key, before, after)| Change { kind, key: key.into(), before: before.into(), after: after.into() })
            .collect(),
    }
}

#[test]
fn text_table() {
    let r = DiffResult {
        a_id: "a".into(),
        b_id: "b".into(),
        sections: vec![
            section("host", vec![]),
            section(
                "apps",
                vec![
                    (ChangeKind::Added, "com.new", "", "2.0"),
                    (ChangeKind::Removed, "com.old", "1.0", ""),
                    (ChangeKind::Changed, "com.app", "1", "2"),
                ],
            ),
            section("vpn", vec![(ChangeKind::Changed, "vpn_active", "false", "true")]),
        ],
    };
    let mut out = Vec::new();
    write_text(&mut out, &r).expect("write");
    let want = format!(
        "diff  a  \u{2192}  b\n\n=== apps ===\n  + {:<40}  2.0\n  - {:<40}  1.0\n  ~ {:<40}  1  \u{2192}  2\n\n=== vpn ===\n  ~ {:<40}  false  \u{2192}  true\n\n",
        "com.new", "com.old", "com.app", "vpn_active"
    );
    assert_eq!(String::from_utf8(out).expect("utf8"), want);
    let mut none = Vec::new();
    write_text(&mut none, &DiffResult { a_id: "a".into(), b_id: "b".into(), sections: vec![section("host", vec![])] }).expect("write");
    assert_eq!(none, b"no differences\n");
}
