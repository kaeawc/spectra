use std::collections::BTreeMap;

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
        assert_eq!(has(&evaluate(&cfg, &w), key, sev), want, "{name}");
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
    let got = evaluate(&cfg, &w);
    let keys: Vec<&str> = got.iter().map(|c| c.key.as_str()).collect();
    assert_eq!(keys, ["disk.free", "load.high", "memory.pressure"], "{got:?}");
    let by = |k: &str| got.iter().find(|c| c.key == k).expect(k);
    assert_eq!(by("load.high").detail, "1-minute load 13.0 across 4 CPUs");
    assert_eq!(by("disk.free").detail, "4.0 GB free");
    assert_eq!(by("memory.pressure").detail, "swap 1536 MB");
    assert_eq!(by("memory.pressure").title, "Memory pressure is critical");
    assert!(evaluate(&cfg, &[]).is_empty());
}
