//! Go's `cmd/spectra/anomalies_test.go`.

use jiff::{SignedDuration, Timestamp};
use spectra_base::gojson::GoTime;

use super::*;

fn rows(pid: i64, values: &[i64]) -> Vec<ProcessMetricRow> {
    let base: Timestamp = "2026-08-06T00:00:00Z".parse().expect("test time");
    values
        .iter()
        .enumerate()
        .map(|(i, &v)| ProcessMetricRow {
            pid,
            minute_at: GoTime::utc(base + SignedDuration::from_mins(i64::try_from(i).expect("index"))),
            avg_rss_kib: v,
            ..ProcessMetricRow::default()
        })
        .collect()
}

/// A noisy ~600 MiB baseline, then a spike to ~2.1 GiB (in KiB).
fn spike() -> Vec<ProcessMetricRow> {
    rows(8123, &[600_000, 610_000, 595_000, 605_000, 600_000, 615_000, 590_000, 2_100_000])
}

fn run_anomalies(args: &[&str], load: Result<Vec<ProcessMetricRow>, String>, names: &[(i64, &str)]) -> (i32, String, String) {
    let ctx = Ctx::system("test");
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let names: BTreeMap<i64, String> = names.iter().map(|&(p, n)| (p, n.to_string())).collect();
    let code = {
        let mut cli = Cli::new(&ctx, false, &mut out, &mut err);
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        run_with(&mut cli, &args, &|| load.clone(), &|| names.clone())
    };
    (code, String::from_utf8(out).expect("utf8"), String::from_utf8(err).expect("utf8"))
}

#[test]
fn flags_a_spike() {
    let (code, out, err) = run_anomalies(&[], Ok(spike()), &[(8123, "com.corp.helper")]);
    assert_eq!((code, err.as_str()), (0, ""));
    assert!(out.starts_with("Process RSS anomalies vs rolling baseline (1):\n"), "{out}");
    assert!(out.contains("pid 8123 (com.corp.helper) RSS 2.0 GiB is +"), "{out}");
    assert!(out.contains("\u{3c3} vs baseline (~") && out.contains(" MiB, 7 samples)"), "{out}");
}

#[test]
fn labels_an_exited_process() {
    let (_, out, _) = run_anomalies(&[], Ok(spike()), &[]);
    assert!(out.contains("pid 8123 (exited)"), "{out}");
}

#[test]
fn clean_when_nothing_deviates() {
    let flat = rows(1, &[600_000, 610_000, 595_000, 605_000, 600_000, 615_000, 590_000, 600_000]);
    let (code, out, _) = run_anomalies(&[], Ok(flat), &[]);
    assert_eq!((code, out.as_str()), (0, "No process RSS anomalies vs their rolling baselines.\n"));
}

#[test]
fn json_prints_findings_or_null() {
    let (code, out, _) = run_anomalies(&["--json"], Ok(spike()), &[]);
    assert_eq!(code, 0);
    assert!(out.starts_with("[\n  {\n    \"key\": \"8123\",\n    \"latest\": 2100000,\n    \"baseline_mean\": "), "{out}");
    let flat = rows(1, &[600_000, 610_000, 595_000, 605_000, 600_000, 615_000, 590_000, 600_000]);
    let (_, none, _) = run_anomalies(&["-json"], Ok(flat), &[]);
    assert_eq!(none, "null\n", "Go's nil slice");
}

#[test]
fn empty_metrics_fail() {
    let (code, out, err) = run_anomalies(&[], Ok(Vec::new()), &[]);
    assert_eq!((code, out.as_str()), (1, ""));
    assert_eq!(err, "no process metrics stored \u{2014} process anomaly analysis is unavailable in the local-only core\n");
}

#[test]
fn rejects_bad_parameters() {
    for (args, want) in [
        (&["-z", "0"][..], "-z must be a positive number\n"),
        (&["-z", "-2"], "-z must be a positive number\n"),
        (&["-z", "NaN"], "-z must be a positive number\n"),
        (&["--min-samples", "1"], "--min-samples must be >= 2 (a baseline needs at least two points for variance)\n"),
    ] {
        let (code, out, err) = run_anomalies(args, Ok(spike()), &[]);
        assert_eq!((code, out.as_str(), err.as_str()), (2, "", want), "{args:?}");
    }
}

#[test]
fn load_errors_are_wrapped() {
    let (code, _, err) = run_anomalies(&[], Err("db locked".into()), &[]);
    assert_eq!((code, err.as_str()), (1, "load metrics: db locked\n"));
}

#[test]
fn names_are_resolved_even_for_json() {
    let seen = std::cell::Cell::new(false);
    let report = collect_with(&Options::default(), &|| Ok(spike()), &|| {
        seen.set(true);
        BTreeMap::new()
    })
    .expect("report");
    assert!(seen.get());
    assert_eq!(report.findings.len(), 1);
}

#[test]
fn series_are_one_per_pid_in_pid_order() {
    let mut r = rows(9, &[1, 2]);
    r.extend(rows(3, &[5]));
    let series = build_rss_series(&r);
    assert_eq!(series.iter().map(|s| (s.key.as_str(), s.points.len())).collect::<Vec<_>>(), [("3", 1), ("9", 2)]);
}

#[test]
fn size_text() {
    assert_eq!(mib_from_kib(512.0), "0 MiB");
    assert_eq!(mib_from_kib(1536.0), "2 MiB");
    assert_eq!(mib_from_kib(2.5 * 1024.0), "2 MiB", "half rounds to even, as Go's %.0f does");
    assert_eq!(mib_from_kib(1024.0 * 1024.0), "1.0 GiB");
    assert_eq!(mib_from_kib(1_500_000.0), "1.4 GiB");
}
