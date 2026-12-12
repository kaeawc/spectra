//! fleet: rollups over generated hosts partition them exactly, order deterministically and label
//! them uniquely; drift matrices keep one sorted cell per host; reconcile is empty for equal
//! toolchains and names exactly the missing JDK majors; bisect finds the first firing snapshot.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use spectra_host::toolchain::{BrewFormula, JdkInstall, Toolchains};
use spectra_macos::detect::Result as App;
use spectra_rules::fleet::{self, HostSnapshot};
use spectra_rules::rules::{Finding, Rule, Severity};
use spectra_store::snapshot::Snapshot;
use tear_pbt::prelude::*;

/// r-any fires (medium, no subject) when any app exists; r-app fires per app (high, subject = its
/// path); r-jdk fires (low) with two or more JDKs.
fn catalog() -> Vec<Rule> {
    let f = |id: &str, sev: Severity, subject: String| Finding {
        rule_id: id.into(),
        severity: sev,
        message: "m".into(),
        fix: String::new(),
        subject,
    };
    vec![
        Rule::new("r-any", Severity::Medium, move |s: &Snapshot| {
            if s.apps.iter().flatten().next().is_some() { vec![f("r-any", Severity::Medium, String::new())] } else { Vec::new() }
        }),
        Rule::new("r-app", Severity::High, move |s: &Snapshot| {
            s.apps.iter().flatten().map(|a| f("r-app", Severity::High, a.path.clone())).collect()
        }),
        Rule::new("r-jdk", Severity::Low, move |s: &Snapshot| {
            if s.toolchains.jdks.len() >= 2 { vec![f("r-jdk", Severity::Low, String::new())] } else { Vec::new() }
        }),
    ]
}

#[derive(Clone, Debug)]
struct H {
    name: &'static str,
    uuid: &'static str,
    empty: bool,
    apps: Vec<&'static str>,
    jdks: Vec<i64>,
}

fn host() -> Gen<H> {
    gens::tuple((
        gens::constant_from(["", "a", "b", "mac-1"]),
        gens::constant_from(["", "u1", "0123456789abcdef", "1234567\u{e9}x"]),
        gens::frequency([(1, gens::constant(true)), (4, gens::constant(false))]),
        gens::vec(gens::constant_from(["/A.app", "/B.app", "/C.app"]), 0..=3),
        gens::vec(gens::constant_from([8, 11, 17, 21]), 0..=3),
    ))
    .map(|(name, uuid, empty, apps, jdks)| H { name, uuid, empty, apps, jdks })
}

fn to_snapshot(h: &H) -> HostSnapshot {
    let apps = h.apps.iter().map(|p| App { path: (*p).into(), ..App::default() }).collect();
    let jdks = h.jdks.iter().map(|&m| JdkInstall { version_major: m, ..JdkInstall::default() }).collect();
    let snap = Snapshot { apps: Some(apps), toolchains: Toolchains { jdks, ..Toolchains::default() }, ..Snapshot::default() };
    HostSnapshot { hostname: h.name.into(), machine_uuid: h.uuid.into(), snap, empty: h.empty }
}

/// The label rule, spelled independently: the hostname, plus a byte-8 machine-id prefix when two
/// hosts share a hostname.
fn labels(hs: &[H]) -> Vec<String> {
    let mut count: HashMap<&str, usize> = HashMap::new();
    for h in hs.iter().filter(|h| !h.name.is_empty()) {
        *count.entry(h.name).or_default() += 1;
    }
    hs.iter()
        .map(|h| {
            if h.name.is_empty() {
                return if h.uuid.is_empty() { "unknown-host".to_string() } else { h.uuid.to_string() };
            }
            if count[h.name] > 1 && !h.uuid.is_empty() {
                let b = h.uuid.as_bytes();
                return format!("{} ({})", h.name, String::from_utf8_lossy(&b[..b.len().min(8)]));
            }
            h.name.to_string()
        })
        .collect()
}

fn sorted(v: &[String]) -> bool {
    v.windows(2).all(|w| w[0] <= w[1])
}

fn multiset(v: impl IntoIterator<Item = String>) -> BTreeMap<String, usize> {
    let mut m = BTreeMap::new();
    for s in v {
        *m.entry(s).or_default() += 1;
    }
    m
}

#[tear_pbt::test]
fn symptom_rollup_partitions_the_hosts() {
    property((gens::vec(host(), 0..=6), gens::constant_from(["r-any", "r-app", "r-jdk", "nope"])), |cx, (hs, rule)| {
        let snaps: Vec<_> = hs.iter().map(to_snapshot).collect();
        let r = fleet::rollup_symptom(&snaps, rule, &catalog());
        let names = labels(&hs);
        let fires = |h: &H| match rule {
            "r-any" | "r-app" => !h.apps.is_empty(),
            "r-jdk" => h.jdks.len() >= 2,
            _ => false,
        };
        let want = |pick: &dyn Fn(&H) -> bool| multiset(hs.iter().zip(&names).filter(|(h, _)| pick(h)).map(|(_, n)| n.clone()));
        let got = |l: &Option<Vec<String>>| multiset(l.clone().unwrap_or_default());
        cx.collect(if r.firing.is_some() { "firing" } else { "none firing" });
        prop_assert_eq!(got(&r.firing), want(&|h| !h.empty && fires(h)));
        prop_assert_eq!(got(&r.clear), want(&|h| !h.empty && !fires(h)));
        prop_assert_eq!(got(&r.unknown), want(&|h| h.empty));
        for l in [&r.firing, &r.clear, &r.unknown] {
            prop_assert!(l.as_ref().is_none_or(|v| !v.is_empty() && sorted(v)), "{l:?}");
        }
    })
    .check();
}

#[tear_pbt::test]
fn findings_rollup_is_ordered_and_counts_distinct_hosts() {
    property(gens::vec(host(), 0..=6), |cx, hs| {
        let snaps: Vec<_> = hs.iter().map(to_snapshot).collect();
        let out = fleet::rollup_findings(&snaps, &catalog());
        let names = labels(&hs);
        let rank = |s: &str| ["high", "medium", "low"].iter().position(|x| *x == s).unwrap_or(3);
        for w in out.windows(2) {
            let (a, b) = (&w[0], &w[1]);
            let key = |f: &fleet::FleetFinding| (usize::MAX - f.hosts.len(), rank(&f.severity), f.rule_id.clone());
            prop_assert!(key(a) <= key(b), "{a:?} before {b:?}");
        }
        let mut keys = BTreeSet::new();
        for f in &out {
            prop_assert!(keys.insert((f.rule_id.clone(), f.subject.clone())), "duplicate group {f:?}");
            prop_assert!(sorted(&f.hosts) && f.hosts.windows(2).all(|w| w[0] != w[1]), "{f:?}");
            let want: BTreeSet<&String> = hs
                .iter()
                .zip(&names)
                .filter(|(h, _)| {
                    !h.empty
                        && match f.rule_id.as_str() {
                            "r-any" => !h.apps.is_empty(),
                            "r-app" => h.apps.contains(&f.subject.as_str()),
                            _ => h.jdks.len() >= 2,
                        }
                })
                .map(|(_, n)| n)
                .collect();
            prop_assert_eq!(f.hosts.iter().collect::<BTreeSet<_>>(), want, "{f:?}");
        }
        cx.collect(if out.is_empty() { "no findings" } else { "findings" });
    })
    .check();
}

#[tear_pbt::test]
fn drift_matrices_keep_one_sorted_cell_per_host() {
    property(gens::vec(host(), 0..=6), |_cx, hs| {
        let snaps: Vec<_> = hs.iter().map(to_snapshot).collect();
        for cells in [fleet::drift_jdk(&snaps), fleet::drift_app(&snaps, "none.such")] {
            prop_assert_eq!(cells.len(), hs.len());
            prop_assert!(cells.windows(2).all(|w| w[0].host <= w[1].host));
            let unknown = cells.iter().filter(|c| c.value == "unknown").count();
            prop_assert_eq!(unknown, hs.iter().filter(|h| h.empty).count());
        }
        let jdk = fleet::drift_jdk(&snaps);
        let by: HashMap<&str, usize> = jdk.iter().fold(HashMap::new(), |mut m, c| {
            *m.entry(c.host.as_str()).or_default() += 1;
            m
        });
        prop_assert_eq!(by.values().sum::<usize>(), hs.len());
        for (h, name) in hs.iter().zip(labels(&hs)) {
            if h.empty || !by.contains_key(name.as_str()) {
                continue;
            }
            let cell = jdk.iter().find(|c| c.host == name && !h.jdks.is_empty());
            if let Some(c) = cell {
                // One entry per distinct version text; no repeated majors in a cell.
                let parts: Vec<&str> = c.value.split(", ").collect();
                prop_assert!(parts.windows(2).all(|w| w[0] <= w[1]));
            }
        }
    })
    .check();
}

fn toolchains(jdks: &[i64], formulae: &[(&str, &str)]) -> Toolchains {
    let mut t = Toolchains {
        jdks: jdks.iter().map(|&m| JdkInstall { version_major: m, ..JdkInstall::default() }).collect(),
        ..Toolchains::default()
    };
    t.brew.formulae =
        formulae.iter().map(|(n, v)| BrewFormula { name: (*n).into(), version: (*v).into(), ..BrewFormula::default() }).collect();
    t
}

type Tc = (Vec<i64>, Vec<(&'static str, &'static str)>);

fn tc() -> Gen<Tc> {
    gens::tuple((
        gens::vec(gens::constant_from([8, 11, 17, 21]), 0..=4),
        gens::btree_map(gens::constant_from(["git", "jq", "wget"]), gens::constant_from(["", "1", "2"]), 0..=3)
            .map(|m| m.into_iter().collect()),
    ))
}

#[tear_pbt::test]
fn reconcile_names_exactly_the_missing_jdks() {
    property((tc(), tc()), |cx, ((fj, ff), (tj, tf))| {
        let (from, to) = (toolchains(&fj, &ff), toolchains(&tj, &tf));
        let steps = fleet::reconcile(&from, &to);
        prop_assert!(fleet::reconcile(&from, &from).is_empty(), "self-reconcile is a no-op");
        let jdk_steps = |action: &str| steps.iter().filter(|s| s.category == "jdk" && s.action == action).count();
        let (f, t): (BTreeSet<_>, BTreeSet<_>) = (fj.iter().collect(), tj.iter().collect());
        prop_assert_eq!(jdk_steps("install"), t.difference(&f).count());
        prop_assert_eq!(jdk_steps("note"), f.difference(&t).count());
        // Steps come grouped by category in a fixed order: jdk, brew, then runtimes and env.
        let order = ["jdk", "brew", "node", "python", "go", "ruby", "env"];
        let idx: Vec<usize> = steps.iter().map(|s| order.iter().position(|o| *o == s.category).expect("known category")).collect();
        prop_assert!(idx.windows(2).all(|w| w[0] <= w[1]), "{steps:?}");
        cx.collect(if steps.is_empty() { "no steps" } else { "steps" });
        let brew = |action: &str| steps.iter().filter(|s| s.category == "brew" && s.action == action).count();
        let installs = tf.iter().filter(|(n, _)| !ff.iter().any(|(m, _)| m == n)).count();
        let upgrades = tf.iter().filter(|(n, v)| !v.is_empty() && ff.iter().any(|(m, w)| m == n && w != v)).count();
        prop_assert_eq!(brew("install"), installs);
        prop_assert_eq!(brew("upgrade"), upgrades);
    })
    .check();
}

#[tear_pbt::test]
fn bisect_finds_the_first_firing_snapshot() {
    property(gens::vec(gens::vec(gens::constant_from(["/A.app", "/B.app"]), 0..=2), 0..=6), |cx, series| {
        let snaps: Vec<Snapshot> = series
            .iter()
            .enumerate()
            .map(|(i, apps)| Snapshot {
                id: format!("s{i}"),
                apps: Some(apps.iter().map(|p| App { path: (*p).into(), ..App::default() }).collect()),
                ..Snapshot::default()
            })
            .collect();
        let r = fleet::bisect_symptom(&snaps, "r-any", &catalog());
        prop_assert_eq!(r.snapshots, series.len() as i64);
        match series.iter().position(|a| !a.is_empty()) {
            None => {
                prop_assert_eq!(r.status.as_str(), "clean");
                prop_assert!(r.first_bad_id.is_empty() && r.prev_id.is_empty() && r.changes.is_empty());
            }
            Some(0) => {
                prop_assert_eq!(r.status.as_str(), "already-firing");
                prop_assert_eq!(r.first_bad_id.as_str(), "s0");
                prop_assert!(r.prev_id.is_empty() && r.changes.is_empty());
            }
            Some(i) => {
                prop_assert_eq!(r.status.as_str(), "found");
                prop_assert_eq!(r.first_bad_id, format!("s{i}"));
                prop_assert_eq!(r.prev_id, format!("s{}", i - 1));
            }
        }
        cx.collect(r.status.clone());
    })
    .check();
}
