//! Go's `cmd/spectra/bisect_test.go` and `internal/fleet/bisect_test.go`.

use std::sync::Arc;

use jiff::Timestamp;
use spectra_base::env::MapEnv;
use spectra_macos::detect;

use super::*;

fn snap(id: &str, day: u32, team: &str, version: &str) -> Snapshot {
    let taken: Timestamp = format!("2026-08-{day:02}T09:00:00Z").parse().expect("test time");
    Snapshot {
        id: id.into(),
        taken_at: GoTime::utc(taken),
        apps: Some(vec![detect::Result {
            path: "/Applications/Foo.app".into(),
            bundle_id: "com.x.foo".into(),
            team_id: team.into(),
            app_version: version.into(),
            ..Default::default()
        }]),
        ..Snapshot::default()
    }
}

fn builtin_catalog() -> Vec<Rule> {
    let ctx = Ctx::system("test");
    catalog(&ctx)
}

#[test]
fn found() {
    let series = [snap("s1", 1, "TEAM1", "2.3"), snap("s2", 2, "", "2.4"), snap("s3", 3, "", "2.4")];
    let r = bisect_symptom(&series, "app-unsigned", &builtin_catalog());
    assert_eq!(r.status, "found");
    assert_eq!((r.first_bad_id.as_str(), r.prev_id.as_str()), ("s2", "s1"));
    assert_eq!(
        r.changes.iter().map(|c| (c.section.as_str(), c.kind.as_str(), c.key.as_str())).collect::<Vec<_>>(),
        [("apps", "changed", "com.x.foo"), ("apps", "changed", "com.x.foo:team-id")]
    );
    assert_eq!((r.changes[1].before.as_str(), r.changes[1].after.as_str()), ("TEAM1", "(unsigned)"));
}

#[test]
fn clean() {
    let series = [snap("s1", 1, "TEAM1", "2.3"), snap("s2", 2, "TEAM1", "2.3")];
    let r = bisect_symptom(&series, "app-unsigned", &builtin_catalog());
    assert_eq!((r.status.as_str(), r.first_bad_id.as_str(), r.snapshots), ("clean", "", 2));
    assert!(r.first_bad_time.is_zero());
}

#[test]
fn already_firing() {
    let series = [snap("s1", 1, "", "2.4"), snap("s2", 2, "", "2.4")];
    let r = bisect_symptom(&series, "app-unsigned", &builtin_catalog());
    assert_eq!((r.status.as_str(), r.first_bad_id.as_str(), r.prev_id.as_str()), ("already-firing", "s1", ""));
}

fn series3() -> (Vec<Snapshot>, String) {
    (vec![snap("1", 1, "TEAM1", "2.1"), snap("2", 2, "", "2.2"), snap("3", 3, "", "2.3")], "work-mac".into())
}

fn run_bisect(args: &[&str], load: Result<(Vec<Snapshot>, String), String>) -> (i32, String, String) {
    let ctx = Ctx { env: Arc::new(MapEnv::default()), ..Ctx::system("test") };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = {
        let mut cli = Cli::new(&ctx, false, &mut out, &mut err);
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        run_with(&mut cli, &args, &|_| load.clone())
    };
    (code, String::from_utf8(out).expect("utf8"), String::from_utf8(err).expect("utf8"))
}

#[test]
fn run_found() {
    let (code, out, err) = run_bisect(&["app-unsigned"], Ok(series3()));
    assert_eq!((code, err.as_str()), (0, ""));
    assert!(out.starts_with("app-unsigned first tripped in 2 (2026-08-02 09:00) on work-mac.\n"), "{out}");
    assert!(out.contains("(1) \u{2014} correlated, not necessarily the cause:\n"), "{out}");
    assert!(out.contains("  [apps/changed] com.x.foo 2.1 -> 2.2\n"), "{out}");
    assert!(out.contains("  [apps/changed] com.x.foo:team-id TEAM1 -> (unsigned)\n"), "{out}");
    assert!(out.ends_with("Note: snapshots are periodic, so timing is bounded by capture cadence.\n"), "{out}");
}

#[test]
fn run_json() {
    let (code, out, _) = run_bisect(&["--json", "app-unsigned"], Ok(series3()));
    assert_eq!(code, 0);
    assert!(out.starts_with("{\n  \"status\": \"found\",\n  \"rule_id\": \"app-unsigned\",\n  \"snapshots\": 3,\n  \"first_bad_id\": \"2\",\n  \"first_bad_time\": \"2026-08-02T09:00:00Z\",\n  \"prev_id\": \"1\",\n  \"co_occurring_changes\": [\n"), "{out}");
}

#[test]
fn run_clean_and_already_firing_text() {
    let clean = vec![snap("1", 1, "T", "1")];
    let (_, out, _) = run_bisect(&["app-unsigned"], Ok((clean, "h".into())));
    assert_eq!(out, "app-unsigned never fires across the 1 snapshot(s) stored for h.\n");
    let (_, out, _) = run_bisect(&["app-unsigned"], Ok((vec![snap("1", 1, "", "1")], "h".into())));
    assert_eq!(
        out,
        "app-unsigned is already firing in the oldest of 1 snapshot(s) for h (1, 2026-08-01 09:00).\nNo earlier snapshot to bisect against \u{2014} capture started after the symptom.\n"
    );
}

#[test]
fn run_clean_json_prints_the_zero_time() {
    let (_, out, _) = run_bisect(&["--json", "app-unsigned"], Ok((vec![snap("1", 1, "T", "1")], "h".into())));
    assert_eq!(
        out,
        "{\n  \"status\": \"clean\",\n  \"rule_id\": \"app-unsigned\",\n  \"snapshots\": 1,\n  \"first_bad_time\": \"0001-01-01T00:00:00Z\"\n}\n"
    );
}

#[test]
fn unknown_rule_is_a_usage_error() {
    let (code, out, err) = run_bisect(&["no-such-rule"], Ok(series3()));
    assert_eq!((code, out.as_str()), (2, ""));
    assert_eq!(err, "unknown rule id \"no-such-rule\" \u{2014} run `spectra rules` to see available rules\n");
}

#[test]
fn argument_errors_print_usage() {
    let usage = "usage: spectra bisect [--json] [--host <hostname>] <rule-id>\nFind the snapshot where a rule started firing, and what changed alongside it.\n";
    assert_eq!(run_bisect(&[], Ok(series3())), (2, String::new(), usage.to_string()));
    assert_eq!(run_bisect(&["a", "b"], Ok(series3())).0, 2);
    let (code, _, err) = run_bisect(&["-nope"], Ok(series3()));
    assert_eq!(code, 2);
    assert_eq!(err, format!("flag provided but not defined: -nope\n{usage}"));
    assert_eq!(run_bisect(&["-h"], Ok(series3())), (2, String::new(), usage.to_string()));
}

#[test]
fn load_error_and_empty_series() {
    let (code, _, err) = run_bisect(&["app-unsigned"], Err("db locked".into()));
    assert_eq!((code, err.as_str()), (1, "db locked\n"));
    let (code, _, err) = run_bisect(&["app-unsigned"], Ok((Vec::new(), "work-mac".into())));
    assert_eq!((code, err.as_str()), (1, "no snapshots stored for host \"work-mac\"\n"));
}

#[test]
fn host_is_resolved_like_go() {
    let rows = [
        HostRow { hostname: "laptop".into(), machine_uuid: "A".into(), ..Default::default() },
        HostRow { hostname: "work-mac".into(), machine_uuid: "B".into(), ..Default::default() },
    ];
    assert_eq!(resolve_host(&rows, "work-mac").expect("host").machine_uuid, "B");
    assert_eq!(resolve_host(&rows, "nope"), Err("no stored host named \"nope\"".into()));
    assert_eq!(resolve_host(&rows, ""), Err("multiple hosts stored \u{2014} specify --host <hostname>".into()));
    assert_eq!(resolve_host(&rows[..1], "").expect("host").machine_uuid, "A");
    assert_eq!(resolve_host(&[], ""), Err("no hosts in the store \u{2014} run `spectra snapshot` first".into()));
}
