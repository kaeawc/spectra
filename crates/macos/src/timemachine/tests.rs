//! Ports of `internal/timemachine/timemachine_test.go`.

use spectra_base::proc::{FakeRunner, Output, match_exact};

use super::*;
use crate::testfs::MemFs;

fn fixture(name: &str) -> &'static str {
    match name {
        "one-local" => include_str!("../../../../internal/timemachine/testdata/one-local.plist"),
        "one-network" => include_str!("../../../../internal/timemachine/testdata/one-network.plist"),
        "mid-backup-status" => include_str!("../../../../internal/timemachine/testdata/mid-backup-status.plist"),
        "local-snapshots" => include_str!("../../../../internal/timemachine/testdata/local-snapshots.plist"),
        "idle-status" => include_str!("../../../../internal/timemachine/testdata/idle-status.plist"),
        _ => include_str!("../../../../internal/timemachine/testdata/empty-array.plist"),
    }
}

// Go: TestParseDestinationsLocal.
#[test]
fn parse_destinations_local() {
    let got = parse_destinations(fixture("one-local").as_bytes()).expect("parse");
    assert_eq!(got.len(), 1);
    let d = &got[0];
    assert_eq!(
        (d.id.as_str(), d.name.as_str(), d.kind.as_str(), d.mount_point.as_str()),
        ("LOCAL-UUID", "Backup SSD", "Local", "/Volumes/Backup")
    );
    assert!(d.bytes_available == 1000 && d.bytes_used == 2000 && d.quota_gb == 500 && d.encrypted, "{d:?}");
    assert_eq!(d.last_backup.to_string(), "2026-05-28T13:38:24Z");
}

// Go: TestParseDestinationsNetwork.
#[test]
fn parse_destinations_network() {
    let got = parse_destinations(fixture("one-network").as_bytes()).expect("parse");
    assert!(got.len() == 1 && got[0].url == "smb://nas/TimeMachine" && got[0].kind == "Network", "{got:?}");
}

// Go: TestParseDestinationsEmptyDict.
#[test]
fn parse_destinations_empty_dict() {
    assert!(parse_destinations(br#"<plist version="1.0"><dict></dict></plist>"#).expect("parse").is_empty());
    assert!(parse_destinations(b"").expect("blank").is_empty());
    assert_eq!(parse_destinations(br#"<plist version="1.0"><string>x</string></plist>"#).err().as_deref(), Some("destination root string"));
}

// Go: TestParseStatusMidBackup.
#[test]
fn parse_status_mid_backup() {
    let got = parse_status(fixture("mid-backup-status").as_bytes()).expect("parse");
    assert!(got.running && got.percent == 42.5 && got.backup_phase == "Copying" && got.destination_id == "LOCAL-UUID", "{got:?}");
    assert_eq!(parse_status(fixture("empty-array").as_bytes()).err().as_deref(), Some("status root []interface {}"));
}

// Go: TestParseLocalSnapshots.
#[test]
fn parse_local_snapshots_fixture() {
    let tz = TimeZone::fixed(jiff::tz::Offset::from_hours(-6).expect("offset"));
    let got = parse_local_snapshots(fixture("local-snapshots").as_bytes(), &tz).expect("parse");
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].name, "com.apple.TimeMachine.2026-05-28-133824.local");
    assert_eq!(got[0].date.to_string(), "2026-05-28T13:38:24-06:00");
    assert_eq!(got[1].volume, "/");
    assert_eq!(snapshot_from_name("/Volumes/X/a.2026-01-02-030405.local", "", &tz).volume, "/Volumes/X");
}

fn runner(dest: Output) -> FakeRunner {
    let r = FakeRunner::new();
    r.on(match_exact(TMUTIL, &["destinationinfo", "-X"]), dest);
    r.on_stdout(match_exact(TMUTIL, &["status", "-X"]), fixture("idle-status"));
    r.on_stdout(match_exact(TMUTIL, &["listlocalsnapshots", "/", "-X"]), fixture("empty-array"));
    r.on_stdout(match_exact("/bin/launchctl", &["print", "system/com.apple.backupd-auto"]), "service active");
    r
}

// Go: TestCollectNoDestinations.
#[test]
fn collect_no_destinations() {
    let r = runner(Output { stdout: b"No destinations configured.".to_vec(), exit_code: 1, ..Output::default() });
    let fs = MemFs::new();
    fs.file(
        "/Library/Preferences/com.apple.TimeMachine.plist",
        r#"<plist version="1.0"><dict><key>AutoBackup</key><false/><key>PreferencesVersion</key><integer>5</integer></dict></plist>"#,
    );
    let now = "2026-05-28T13:38:24Z".parse().expect("time");
    let tz = TimeZone::UTC;
    let got = collect(&Deps { runner: &r, fs: &fs, now, tz: &tz }).expect("collect");
    assert_eq!(got.collected_at, GoTime::utc(now));
    assert!(got.destinations.is_empty() && got.scheduler_loaded && !got.auto_backup_enabled, "{got:?}");
}

// Go: TestCollectPermissionDenied.
#[test]
fn collect_permission_denied() {
    let r = runner(Output { stdout: b"Operation not permitted".to_vec(), exit_code: 1, ..Output::default() });
    let fs = MemFs::new();
    let tz = TimeZone::UTC;
    let got = collect(&Deps { runner: &r, fs: &fs, now: Timestamp::UNIX_EPOCH, tz: &tz });
    assert_eq!(got, Err(Error::NeedsFullDiskAccess));
}

// Go: TestLaunchctlNotLoaded.
#[test]
fn launchctl_not_loaded() {
    let r = FakeRunner::new();
    r.on(
        match_exact("/bin/launchctl", &["print", "system/com.apple.backupd-auto"]),
        Output { stdout: b"Could not find service".to_vec(), exit_code: 113, ..Output::default() },
    );
    assert_eq!(launchctl_loaded(&r, "system/com.apple.backupd-auto"), Ok(false));
}

// Go: TestAnySlice.
#[test]
fn any_slice_wraps_a_scalar() {
    assert_eq!(any_slice(&Value::String("one".into())), vec![Value::String("one".into())]);
}

#[test]
fn date_strings_follow_go_layouts() {
    assert_eq!(parse_date_string("2026-11-22 09:00:00 -0600 CST").map(|t| t.to_string()).as_deref(), Some("2026-11-22T09:00:00-06:00"));
    assert_eq!(parse_date_string("2026-11-24T09:00:00+02:00").map(|t| t.to_string()).as_deref(), Some("2026-11-24T09:00:00+02:00"));
    assert_eq!(parse_date_string("2026-11-21 08:00:00").map(|t| t.to_string()).as_deref(), Some("2026-11-21T08:00:00Z"));
    assert!(parse_date_string("yesterday").is_none());
}
