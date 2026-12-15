//! The report tools' argument checks and defaults (Go's `report_tools_test.go`), beyond what the
//! recorded cases prove.

use super::*;
use crate::tools::registry;

fn raw(s: &str) -> Box<RawValue> {
    RawValue::from_string(s.to_string()).expect("json")
}

fn load_of(s: &str) -> Result<load::Options, String> {
    load_options(Some(&raw(s)))
}

fn spawns_of(s: &str) -> Result<spawns::Options, String> {
    spawns_options(Some(&raw(s)), SPAWNS_ARGS)
}

fn idle_of(s: &str) -> Result<idle::Options, String> {
    idle_options(Some(&raw(s)))
}

#[test]
fn load_applies_arguments_over_the_cli_defaults() {
    assert_eq!(load_options(None), Ok(load::Options::default()));
    let o = load_of(r#"{"roots":["/r"],"max_load_per_cpu":2.5,"min_free_gb":0,"backoff_free_gb":1,"path":"/d","min_free_disk_gb":20,"backoff_free_disk_gb":10,"top":50}"#).expect("options");
    assert_eq!(
        (o.roots, o.max_load_per_cpu, o.min_free_gb, o.backoff_free_gb, o.path, o.min_free_disk_gb, o.backoff_free_disk_gb, o.top),
        (vec!["/r".to_string()], 2.5, 0.0, 1.0, "/d".to_string(), 20.0, 10.0, 50)
    );
    // A null leaves the default alone, like a missing key.
    assert_eq!(load_of(r#"{"top":null,"min_free_gb":null}"#), Ok(load::Options::default()));
}

#[test]
fn load_checks_in_go_order() {
    let invalid = "invalid load options: need top >= 1, max_load_per_cpu > 0, min_free_gb and backoff_free_gb >= 0, min_free_disk_gb and backoff_free_disk_gb >= 0, path when a disk threshold is set, sample >= 0, boot_window > 0";
    assert_eq!(load_of(r#"{"top":0}"#), Err(invalid.to_string()));
    assert_eq!(load_of(r#"{"top":51}"#), Err("top must be 1..50".to_string()));
    // The options are validated before the roots are looked at.
    assert_eq!(load_of(r#"{"top":0,"roots":["rel"]}"#), Err(invalid.to_string()));
    assert_eq!(load_of(r#"{"min_free_disk_gb":1}"#), Err(invalid.to_string()));
    assert_eq!(load_of(r#"{"path":"/d","min_free_disk_gb":-1}"#), Err(invalid.to_string()));
    assert_eq!(load_of(r#"{"top":51,"roots":["rel"]}"#), Err("top must be 1..50".to_string()));
    assert_eq!(load_of(r#"{"roots":["rel"]}"#), Err(r#"roots must be absolute paths: "rel""#.to_string()));
    assert_eq!(
        load_of(r#"{"top":"x"}"#),
        Err("invalid params: json: cannot unmarshal string into Go struct field .top of type int".to_string())
    );
}

#[test]
fn orphans_needs_roots_and_a_valid_min_age() {
    let of = |s: &str| orphans_options(Some(&raw(s)), ORPHANS_ARGS);
    assert_eq!(of("{}"), Err("roots is required".to_string()));
    assert_eq!(of(r#"{"roots":["rel"]}"#), Err(r#"roots must be absolute paths: "rel""#.to_string()));
    let o = of(r#"{"roots":["/w"]}"#).expect("options");
    assert_eq!((o.min_age, o.no_daemon), (Duration::from_secs(60), false));
    let o = of(r#"{"roots":["/w"],"min_age":"1h30m","no_daemon":true}"#).expect("options");
    assert_eq!((o.min_age, o.no_daemon), (Duration::from_secs(5400), true));
    assert_eq!(of(r#"{"roots":["/w"],"min_age":"-1s"}"#), Err("min_age must not be negative".to_string()));
    assert_eq!(of(r#"{"roots":["/w"],"min_age":"soon"}"#), Err(r#"min_age: time: invalid duration "soon""#.to_string()));
}

/// `validateOrphansArgs` decodes a struct without `no_daemon`, so `job_start` lets a mistyped one
/// through and the job fails when it runs.
#[test]
fn the_orphans_job_check_does_not_read_no_daemon() {
    let args = r#"{"roots":["/w"],"no_daemon":"yes"}"#;
    assert!(orphans_options(Some(&raw(args)), ORPHANS_JOB_ARGS).is_ok());
    assert_eq!(
        orphans_options(Some(&raw(args)), ORPHANS_ARGS),
        Err("invalid params: json: cannot unmarshal string into Go struct field .no_daemon of type bool".to_string())
    );
}

#[test]
fn spawns_defaults_and_bounds() {
    let o = spawns_of("{}").expect("options");
    assert_eq!((o.interval.0, o.duration.0, o.pid), (250_000_000, 10_000_000_000, 0));
    let o = spawns_of(r#"{"pid":7,"duration_seconds":30,"interval_millis":50}"#).expect("options");
    assert_eq!((o.interval.0, o.duration.0, o.pid), (50_000_000, 30_000_000_000, 7));
    assert_eq!(spawns_of(r#"{"duration_seconds":0}"#), Err("duration_seconds must be 1..30".to_string()));
    assert_eq!(spawns_of(r#"{"duration_seconds":31}"#), Err("duration_seconds must be 1..30".to_string()));
    assert_eq!(spawns_of(r#"{"interval_millis":49}"#), Err("interval_millis must be at least 50".to_string()));
    assert_eq!(spawns_of(r#"{"pid":-1}"#), Err("spawns: interval and duration must be positive and pid must not be negative".to_string()));
    // The default duration is 10s, so an interval past it is too long.
    assert_eq!(spawns_of(r#"{"interval_millis":10001}"#), Err("spawns: interval must not exceed duration".to_string()));
    // `time.Duration(ms) * time.Millisecond` wraps for a huge value, which then is not positive.
    assert_eq!(
        spawns_of(r#"{"interval_millis":9223372036855}"#),
        Err("spawns: interval and duration must be positive and pid must not be negative".to_string())
    );
}

#[test]
fn the_spawns_job_check_lists_its_fields_in_its_own_order() {
    let keys = |args: &[Arg]| args.iter().map(|a| a.key).collect::<Vec<_>>();
    assert_eq!(keys(SPAWNS_ARGS), ["pid", "duration_seconds", "interval_millis"]);
    assert_eq!(keys(SPAWNS_JOB_ARGS), ["duration_seconds", "interval_millis", "pid"]);
}

#[test]
fn idle_needs_roots_or_pids_and_caps_the_window() {
    assert_eq!(idle_of("{}"), Err("pass roots or pids".to_string()));
    assert_eq!(idle_of(r#"{"roots":["rel"]}"#), Err(r#"roots must be absolute paths: "rel""#.to_string()));
    let o = idle_of(r#"{"pids":[1]}"#).expect("options");
    assert_eq!(
        (o.min_age, o.window, o.max_cpu, o.timeout),
        (Duration::from_secs(600), Duration::from_secs(5), 1.0, Duration::from_secs(60))
    );
    let o = idle_of(r#"{"roots":["/w"],"pids":[3],"min_age":"1m","max_cpu":5,"window":"30s"}"#).expect("options");
    assert_eq!((o.min_age, o.window, o.max_cpu, o.pids), (Duration::from_secs(60), Duration::from_secs(30), 5.0, vec![3]));
    assert_eq!(idle_of(r#"{"pids":[1],"window":"31s"}"#), Err("window must be at most 30s".to_string()));
    let invalid = "invalid idle options: need min_age >= 0, max_cpu > 0, window >= 100ms, timeout > window";
    assert_eq!(idle_of(r#"{"pids":[1],"window":"99ms"}"#), Err(invalid.to_string()));
    assert_eq!(idle_of(r#"{"pids":[1],"window":"-1s"}"#), Err(invalid.to_string()));
    assert_eq!(idle_of(r#"{"pids":[1],"min_age":"-1s"}"#), Err(invalid.to_string()));
    assert_eq!(idle_of(r#"{"pids":[1],"max_cpu":0}"#), Err(invalid.to_string()));
    assert_eq!(idle_of(r#"{"pids":[0]}"#), Err("invalid idle options: invalid pid 0".to_string()));
    assert_eq!(idle_of(r#"{"pids":[1],"min_age":"x"}"#), Err(r#"min_age: time: invalid duration "x""#.to_string()));
}

/// Go's `Duration.Round(100ms)` rounds halves away from zero.
#[test]
fn elapsed_time_rounds_to_a_tenth_of_a_second() {
    let ms = Duration::from_millis;
    assert_eq!(round_100ms(ms(1249)), ms(1200));
    assert_eq!(round_100ms(ms(1250)), ms(1300));
    assert_eq!(round_100ms(ms(49)), ms(0));
    assert_eq!(round_100ms(ms(50)), ms(100));
}

#[test]
fn a_report_with_an_infinity_cannot_be_marshalled() {
    assert!(finite(&[1.0, 0.0, -2.5]).is_none());
    let res = finite(&[1.0, f64::INFINITY]).expect("refused");
    assert!(res.is_error);
    assert_eq!(res.text(), "marshal tool result: json: unsupported value: +Inf");
    assert_eq!(finite(&[f64::NAN]).expect("refused").text(), "marshal tool result: json: unsupported value: NaN");
}

#[test]
fn the_tools_are_registered_and_the_slow_ones_are_jobs() {
    let reg = registry(spectra_cli::api::Ctx::system("dev"));
    for tool in ["load", "orphans", "lineage", "devices", "owner", "spawns", "idle"] {
        assert!(reg.is_registered(tool), "{tool} is not registered");
    }
    for tool in ["load", "orphans", "spawns", "idle"] {
        assert!(reg.job(tool).is_some(), "{tool} is not a job tool");
    }
    for tool in ["lineage", "devices", "owner"] {
        assert!(reg.job(tool).is_none(), "{tool} cannot be a job");
    }
}
