//! thermal: `pmset -g therm` field parsing.
use spectra_host::thermal::parse_pmset_therm;
use tear_pbt::prelude::*;

fn opt() -> Gen<Option<i64>> {
    gens::option(gens::i64_range(0..=1000))
}

#[tear_pbt::test]
fn limits_round_trip() {
    property(gens::tuple((opt(), opt(), opt(), opt(), opt())), |_cx, (sched, cpus, speed, thermal, perf)| {
        let mut text = String::from("Note: No thermal warning level has been recorded\n");
        let fields = [("CPU_Scheduler_Limit", sched), ("CPU_Available_CPUs", cpus), ("CPU_Speed_Limit", speed)];
        for (k, v) in fields {
            if let Some(v) = v {
                text.push_str(&format!("  {k} \t= {v}\n"));
            }
        }
        if let Some(v) = thermal {
            text.push_str(&format!("Thermal warning level: {v}\n"));
        }
        if let Some(v) = perf {
            text.push_str(&format!("Note: Performance warning level = {v}\n"));
        }
        let l = parse_pmset_therm(&text);
        prop_assert_eq!(
            (l.scheduler_limit, l.available_cpus, l.speed_limit, l.thermal_warning, l.performance_warning),
            (sched, cpus, speed, thermal, perf)
        );
    })
    .check();
}

/// A later occurrence of a field replaces an earlier one.
#[tear_pbt::test]
fn last_occurrence_wins() {
    property(gens::vec(gens::i64_range(0..=100), 1..=4), |_cx, vals| {
        let text: String = vals.iter().map(|v| format!("CPU_Speed_Limit = {v}\n")).collect();
        prop_assert_eq!(parse_pmset_therm(&text).speed_limit, vals.last().copied());
    })
    .check();
}

#[tear_pbt::test]
fn never_panics() {
    const V: &[&str] = &[
        "CPU_Speed_Limit",
        "CPU_Scheduler_Limit",
        "CPU_Available_CPUs",
        "=",
        " ",
        "\n",
        "\t",
        "100",
        "Note:",
        "No ",
        "no",
        "Thermal warning level",
        "performance WARNING level",
        "99999999999999999999",
        "-1",
        "é",
        "İ",
        "ß",
    ];
    let g = gens::vec(gens::constant_from(V.to_vec()), 0..=16).map(|v| v.concat());
    property(g, |_cx, s| {
        let _ = parse_pmset_therm(&s);
    })
    .check();
}
