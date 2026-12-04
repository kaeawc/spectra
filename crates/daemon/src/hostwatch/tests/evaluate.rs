use std::collections::BTreeMap;

use spectra_base::hostos::Kind;

use super::at;
use crate::hostwatch::{Condition, Config, KindStat, LimitUsage, Sample, evaluate};

fn base_sample(secs: i64) -> Sample {
    Sample {
        at: at(secs),
        ncpu: 4,
        load1: 1.0,
        memory_pressure: "normal".into(),
        data_free_gb: 100.0,
        kinds: Some(BTreeMap::new()),
        limits: Some(BTreeMap::new()),
        ..Sample::default()
    }
}

fn window(n: usize, change: impl Fn(&mut Sample, usize)) -> Vec<Sample> {
    (0..n)
        .map(|i| {
            let mut s = base_sample(i as i64 * 60);
            change(&mut s, i);
            s
        })
        .collect()
}

fn has(cs: &[Condition], key: &str, severity: &str) -> bool {
    cs.iter().any(|c| c.key == key && c.severity == severity)
}

// Go: TestEvaluateRules.
#[test]
fn evaluate_rules() {
    let cfg = Config::default();
    let cases: Vec<(&str, Vec<Sample>, &str, &str, bool)> = vec![
        ("load needs two", window(1, |s, _| s.load1 = 13.0), "load.high", "critical", false),
        ("load critical", window(2, |s, _| s.load1 = 13.0), "load.high", "critical", true),
        ("load climbing", window(4, |s, i| s.load1 = (2 + i * 3) as f64), "load.climbing", "warn", true),
        ("memory warn sustain", window(2, |s, _| s.memory_pressure = "warn".into()), "memory.pressure", "warn", true),
        ("memory critical immediate", window(1, |s, _| s.memory_pressure = "critical".into()), "memory.pressure", "critical", true),
        ("swap growth", window(2, |s, i| s.swap_used_mb = (i * 1100) as f64), "memory.swap_growth", "warn", true),
        (
            "limits",
            window(1, |s, _| {
                s.limits.get_or_insert_with(BTreeMap::new).insert("files".into(), LimitUsage { current: 1, limit: 1, pct: 91.0 });
            }),
            "limit:files",
            "critical",
            true,
        ),
        ("disk", window(1, |s, _| s.data_free_gb = 4.0), "disk.free", "critical", true),
        ("thermal", window(2, |s, _| s.thermal_throttled = true), "thermal.throttled", "warn", true),
        (
            "kind cpu",
            window(3, |s, _| {
                s.kinds.get_or_insert_with(BTreeMap::new).insert("gradle".into(), KindStat { count: 1, cpu_pct: 650.0, rss_mb: 100.0 });
            }),
            "kind.cpu:gradle",
            "warn",
            true,
        ),
        (
            "kind count",
            window(2, |s, _| {
                let k = s.kinds.get_or_insert_with(BTreeMap::new);
                k.insert("codex".into(), KindStat { count: 4, ..KindStat::default() });
                k.insert("claude".into(), KindStat { count: 4, ..KindStat::default() });
            }),
            "kind.count:agents",
            "warn",
            true,
        ),
        (
            "clear",
            window(3, |s, i| {
                if i < 2 {
                    s.load1 = 13.0
                }
            }),
            "load.high",
            "critical",
            false,
        ),
    ];
    for (name, w, key, sev, want) in cases {
        assert_eq!(has(&evaluate(&cfg, &w, Kind::Darwin), key, sev), want, "{name}");
    }
}

#[test]
fn conditions_are_sorted_by_key_and_texts_match_go() {
    let cfg = Config::default();
    let w = window(2, |s, _| {
        s.load1 = 13.0;
        s.data_free_gb = 4.0;
        s.memory_pressure = "critical".into();
        s.swap_used_mb = 1536.4;
    });
    let got = evaluate(&cfg, &w, Kind::Darwin);
    let keys: Vec<&str> = got.iter().map(|c| c.key.as_str()).collect();
    assert_eq!(keys, ["disk.free", "load.high", "memory.pressure"], "{got:?}");
    let by = |k: &str| got.iter().find(|c| c.key == k).expect(k);
    assert_eq!(by("load.high").detail, "1-minute load 13.0 across 4 CPUs");
    assert_eq!(by("disk.free").detail, "4.0 GB free");
    assert_eq!(by("memory.pressure").detail, "swap 1536 MiB");
    assert_eq!(by("memory.pressure").title, "Memory pressure is critical");
    assert!(evaluate(&cfg, &[], Kind::Darwin).is_empty());
}

fn disk(free_gb: f64, pct: Option<f64>, os: Kind) -> Option<Condition> {
    let w = window(1, |s, _| {
        s.data_free_gb = free_gb;
        s.data_free_pct = pct;
    });
    evaluate(&Config::default(), &w, os).into_iter().find(|c| c.key == "disk.free")
}

#[test]
fn disk_alert_needs_a_low_percent_when_the_size_is_known() {
    // A 10 GiB disk with 4.2 GiB (42%) free is not full.
    assert_eq!(disk(4.2, Some(42.0), Kind::Linux), None);
    assert_eq!(disk(1.5, Some(15.0), Kind::Linux).map(|c| c.severity), Some("warn".to_string()));
    let c = disk(0.8, Some(8.0), Kind::Linux).expect("critical");
    assert_eq!((c.severity.as_str(), c.title.as_str(), c.detail.as_str()), ("critical", "Disk nearly full", "0.8 GB free (8%)"));
    // A 500 GiB disk alerts on the absolute thresholds as before.
    assert_eq!(disk(4.0, Some(0.8), Kind::Darwin).map(|c| c.severity), Some("critical".to_string()));
    assert_eq!(disk(19.0, Some(3.8), Kind::Darwin).map(|c| c.severity), Some("warn".to_string()));
    assert_eq!(disk(30.0, Some(6.0), Kind::Darwin), None);
}

#[test]
fn disk_alert_words_the_disk_per_os() {
    let c = disk(4.0, None, Kind::Darwin).expect("darwin");
    assert_eq!((c.title.as_str(), c.detail.as_str()), ("Data disk nearly full", "4.0 GB free"));
    assert_eq!(disk(10.0, None, Kind::Darwin).expect("darwin warn").title, "Data disk low");
    assert_eq!(disk(4.0, None, Kind::Linux).expect("linux").title, "Disk nearly full");
    assert_eq!(disk(10.0, None, Kind::Linux).expect("linux warn").title, "Disk low");
}

#[test]
fn avail_pct_is_over_the_whole_disk() {
    use crate::hostwatch::platform::avail_pct_of;
    assert_eq!(avail_pct_of(30, 100), Some(30.0));
    assert_eq!(avail_pct_of(0, 0), None);
}

#[test]
fn configured_disk_thresholds_alert_on_absolute_gb_alone() {
    let mut cfg = Config::default();
    cfg.disk.warn_gb = 200.0;
    cfg.disk.critical_gb = 150.0;
    let sev = |free_gb: f64, pct: f64| {
        let w = window(1, |s, _| {
            s.data_free_gb = free_gb;
            s.data_free_pct = Some(pct);
        });
        evaluate(&cfg, &w, Kind::Linux).into_iter().find(|c| c.key == "disk.free").map(|c| c.severity)
    };
    assert_eq!(sev(180.0, 36.0), Some("warn".to_string()));
    assert_eq!(sev(140.0, 14.0), Some("critical".to_string()));
    assert_eq!(sev(250.0, 50.0), None);
}
