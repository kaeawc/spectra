#![allow(clippy::disallowed_methods)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use spectra_base::env::MapEnv;

use crate::api::Ctx;

const SNAP_A: &str = r#"{"taken_at":"2026-01-01T00:00:00Z","storage":{"volumes":[{"mount_point":"/","used_bytes":1000}],"user_library_bytes":500,"app_caches_bytes":200,"largest_apps":[{"path":"/Applications/Foo.app","on_disk_bytes":100}]}}"#;
const SNAP_B: &str = r#"{"taken_at":"2026-01-03T00:00:00Z","storage":{"volumes":[{"mount_point":"/","used_bytes":1600}],"user_library_bytes":520,"app_caches_bytes":900,"largest_apps":[{"path":"/Applications/Foo.app","on_disk_bytes":100},{"path":"/Applications/Bar.app","on_disk_bytes":300}]}}"#;

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("spectra-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn spectra(ctx: &Ctx, args: &[&str]) -> (i32, String, String) {
    let args: Vec<String> = args.iter().map(|a| (*a).to_string()).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = crate::run(&args, ctx, &mut out, &mut err);
    (code, String::from_utf8(out).expect("utf8"), String::from_utf8(err).expect("utf8"))
}

fn write(dir: &Path, name: &str, body: &str) -> String {
    let p = dir.join(name);
    std::fs::write(&p, body).expect("write");
    p.to_str().expect("utf8").to_string()
}

// Go: TestRunStorageGrowthHuman and TestRunStorageGrowthJSON.
#[test]
fn growth_prints_text_and_json() {
    let dir = temp("growth");
    let (a, b) = (write(&dir, "a.json", SNAP_A), write(&dir, "b.json", SNAP_B));
    let ctx = Ctx::system("test");
    let (code, out, err) = spectra(&ctx, &["storage", "growth", &a, &b]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("app-caches") && out.contains("Bar.app") && out.contains("days"), "{out}");
    let (code, out, _) = spectra(&ctx, &["storage", "growth", "--json", &a, &b]);
    assert_eq!(code, 0);
    assert!(out.contains("\"deltas\"") && out.contains("\"bytes_per_day\""), "{out}");
    std::fs::remove_dir_all(dir).expect("cleanup");
}

// Go: TestRunStorageGrowthArgValidation.
#[test]
fn growth_validates_its_arguments() {
    let dir = temp("growth-args");
    let a = write(&dir, "a.json", SNAP_A);
    let ctx = Ctx::system("test");
    for args in [vec![], vec![a.as_str()], vec![a.as_str(), a.as_str(), a.as_str()], vec!["--top", "-1", a.as_str(), a.as_str()]] {
        let mut full = vec!["storage", "growth"];
        full.extend(args.iter().copied());
        assert_eq!(spectra(&ctx, &full).0, 2, "{args:?}");
    }
    std::fs::remove_dir_all(dir).expect("cleanup");
}

// Go: TestRunStorageGrowthBadInputs.
#[test]
fn growth_fails_on_bad_inputs() {
    let dir = temp("growth-bad");
    let a = write(&dir, "a.json", SNAP_A);
    let missing = dir.join("nope.json").to_str().expect("utf8").to_string();
    let bad = write(&dir, "bad.json", "not json");
    let no_ts = write(&dir, "nots.json", r#"{"storage":{}}"#);
    let ctx = Ctx::system("test");
    for (x, y) in [(&missing, &a), (&a, &bad), (&a, &no_ts)] {
        assert_eq!(spectra(&ctx, &["storage", "growth", x, y]).0, 1, "{x} {y}");
    }
    std::fs::remove_dir_all(dir).expect("cleanup");
}

// Go: TestRunStorageCacheTriageUsesInjectedHome.
#[test]
fn cache_triage_uses_the_home_in_the_environment() {
    let home = temp("triage-home");
    std::fs::create_dir_all(home.join("Library/Caches/go-build")).expect("mkdir");
    std::fs::write(home.join("Library/Caches/go-build/a.o"), b"obj").expect("write");
    let ctx = Ctx { env: Arc::new(MapEnv::new([("HOME", home.to_str().expect("utf8"))])), ..Ctx::system("test") };
    let (code, out, err) = spectra(&ctx, &["storage", "cache-triage"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("go-build") && out.contains("safe"), "{out}");
    std::fs::remove_dir_all(home).expect("cleanup");
}

// Go: TestRunStorageCacheTriageHomeError and TestRunStorageCacheTriageTooManyArgs.
#[test]
fn cache_triage_errors() {
    let no_home = Ctx { env: Arc::new(MapEnv::default()), ..Ctx::system("test") };
    let (code, _, err) = spectra(&no_home, &["storage", "cache-triage"]);
    assert_eq!(code, 1);
    assert_eq!(err, "cache-triage: resolve home: $HOME is not defined\n");
    assert_eq!(spectra(&no_home, &["storage", "cache-triage", "a", "b"]).0, 2);
}

#[test]
fn db_check_needs_a_path() {
    let (code, out, err) = spectra(&Ctx::system("test"), &["storage", "db-check"]);
    assert_eq!((code, out.as_str()), (2, ""));
    assert_eq!(err, "usage: spectra storage db-check [--json] <path>...  (a SQLite file, or a directory to scan)\n");
}

#[test]
fn rfc3339_in_the_local_zone() {
    let tz = jiff::tz::TimeZone::fixed(jiff::tz::Offset::from_seconds(-6 * 3600).expect("offset"));
    let at = spectra_base::gojson::GoTime::utc("2026-11-23T10:00:00Z".parse().expect("ts"));
    assert_eq!(super::rfc3339_local(&at, &tz), "2026-11-23T04:00:00-06:00");
    assert_eq!(super::rfc3339_local(&at, &jiff::tz::TimeZone::UTC), "2026-11-23T10:00:00Z");
}

#[test]
fn volume_pct_matches_df() {
    // 54 used and 39 available of 100 (7 reserved for root): 54% of the total, but df says 59%.
    assert_eq!(super::df_use_pct(54, 39), 59);
    assert_eq!(super::df_use_pct(50, 50), 50);
    assert_eq!(super::df_use_pct(1, 999), 1);
    assert_eq!(super::df_use_pct(0, 100), 0);
    assert_eq!(super::df_use_pct(-1, 100), 0);
}
