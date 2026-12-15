use std::collections::BTreeMap;

use spectra_intel::{Dataset, category};
use spectra_store::snapshot::Snapshot;

use super::*;
use crate::rules::cel_env::{Activation, compile, eval_bool};
use crate::rules::snapshot_activation;

const TRACKERS: &str = r#"[
{"id":1,"name":"Ads One","categories":["Advertisement"],"website":"","code_signature":"com.adsone.","network_signature":"adsone\\.example","creation_date":"2020-01-01"},
{"id":2,"name":"Ads Two","categories":["Advertisement","Profiling"],"website":"","code_signature":"","network_signature":"adstwo\\.example","creation_date":"2020-01-01"},
{"id":3,"name":"Stats","categories":["Analytics"],"website":"","code_signature":"io.stats.","network_signature":"stats\\.example","creation_date":"2020-01-01"}
]"#;
const PROVENANCE: &str = r#"{"dataset_version":"2026.01.02","source":"Exodus Privacy","url":"","retrieved_at":"","licenses":[],
"license_file":"","attribution":"","file":"","tracker_count":3,"sha256":""}"#;

fn dataset() -> Dataset {
    match Dataset::parse(TRACKERS, PROVENANCE) {
        Ok(d) => d,
        Err(e) => panic!("fixture: {e}"),
    }
}

#[test]
fn facts_count_distinct_trackers_by_category() {
    let d = dataset();
    let facts = tracker_facts(
        &d,
        ["a.adsone.example", "b.adsone.example", "adstwo.example", "unrelated.example"],
        ["com.adsone.Banner", "io.stats.Counter"],
    );
    let Data::Map(m, _) = &facts else { panic!("{facts:?}") };
    assert_eq!(m["count"], Data::Int(3));
    assert_eq!(m["names"], Data::List(vec![Data::str("Ads One"), Data::str("Ads Two"), Data::str("Stats")], "string"));
    let want: BTreeMap<String, Data> =
        [("Advertisement", 2), ("Analytics", 1), ("Profiling", 1)].into_iter().map(|(k, n)| (k.to_string(), Data::Int(n))).collect();
    assert_eq!(m["categories"], Data::Map(want, "int"));
    assert_eq!(m["dataset_version"], Data::str("2026.01.02"));
}

#[test]
fn contacts_at_least_counts_ad_networks() {
    let d = dataset();
    let hosts = ["adsone.example", "cdn.adstwo.example", "stats.example"];
    assert!(contacts_at_least(&d, &hosts, category::ADVERTISEMENT, 2));
    assert!(!contacts_at_least(&d, &hosts, category::ADVERTISEMENT, 3));
    assert!(!contacts_at_least(&d, &["notadsone.example"], category::ADVERTISEMENT, 1));
}

#[test]
fn embedded_dataset_advertisement_hosts_are_distinct() {
    let hosts = ["appboy.com", "flurry.com", "mopub.com", "comscore.com", "applovin.com"];
    let d = Dataset::embedded();
    let summary = d.summarize(hosts.iter().copied(), std::iter::empty::<&str>());
    let names: Vec<&str> = summary.trackers.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(summary.count(category::ADVERTISEMENT), hosts.len(), "trackers: {names:?}");
    assert_eq!(summary.trackers.len(), hosts.len(), "trackers: {names:?}");
    for host in hosts {
        let found = d.trackers_for_domain(host);
        assert_eq!(found.len(), 1, "{host}: {:?}", found.iter().map(|t| &t.name).collect::<Vec<_>>());
        assert!(found[0].has_category(category::ADVERTISEMENT), "{host}: {:?}", found[0].categories);
    }
}

#[test]
fn a_cel_match_reads_the_facts() {
    let d = dataset();
    let facts = tracker_facts(&d, ["adsone.example", "adstwo.example"], []);
    let m = match compile(r#"item.trackers.categories["Advertisement"] >= 2"#) {
        Ok(m) => m,
        Err(e) => panic!("compile: {e}"),
    };
    let item = Data::Map([("trackers".to_string(), facts)].into_iter().collect(), "interface {}");
    assert_eq!(eval_bool(&m, &Activation::new(&BTreeMap::new()), Some(&item)), Some(true));
}

fn projected_trackers(app: &Data) -> BTreeMap<String, Data> {
    let Data::Map(m, _) = app else { panic!("app projection: {app:?}") };
    let Some(Data::Map(trackers, _)) = m.get("trackers") else { panic!("app.trackers missing: {m:?}") };
    trackers.clone()
}

#[test]
fn snapshot_activation_projects_trackers_per_app() {
    // `appboy.com` is Braze in the embedded dataset (Advertisement; see
    // `embedded_dataset_advertisement_hosts_are_distinct`).
    let tracked = spectra_macos::detect::Result {
        network_endpoints: Some(vec!["appboy.com".to_string()]),
        ..spectra_macos::detect::Result::default()
    };
    let plain = spectra_macos::detect::Result::default();
    let s = Snapshot { apps: Some(vec![tracked, plain]), ..Snapshot::default() };
    let act = snapshot_activation(&s);
    let Some(Data::List(apps, _)) = act.get("apps") else { panic!("apps projection: {:?}", act.get("apps")) };
    assert_eq!(apps.len(), 2);
    let version = Dataset::embedded().version().to_string();

    let trackers = projected_trackers(&apps[0]);
    assert_eq!(trackers["count"], Data::Int(1));
    let Data::Map(categories, _) = &trackers["categories"] else { panic!("categories: {:?}", trackers["categories"]) };
    assert_eq!(categories["Advertisement"], Data::Int(1));
    assert_eq!(trackers["dataset_version"], Data::str(&version));

    let trackers = projected_trackers(&apps[1]);
    assert_eq!(trackers["count"], Data::Int(0));
    assert_eq!(trackers["names"], Data::List(Vec::new(), "string"));
    let Data::Map(categories, _) = &trackers["categories"] else { panic!("categories: {:?}", trackers["categories"]) };
    assert_eq!(categories["Advertisement"], Data::Int(0));
    assert_eq!(trackers["dataset_version"], Data::str(&version));

    let m = match compile(r#"item.trackers.categories["Advertisement"] >= 1"#) {
        Ok(m) => m,
        Err(e) => panic!("compile: {e}"),
    };
    assert_eq!(eval_bool(&m, &Activation::new(&BTreeMap::new()), Some(&apps[0])), Some(true));
    assert_eq!(eval_bool(&m, &Activation::new(&BTreeMap::new()), Some(&apps[1])), Some(false));
}

#[test]
fn absent_categories_are_zero_not_missing() {
    let d = dataset();
    let facts = tracker_facts(&d, ["stats.example"], []);
    let item = Data::Map([("trackers".to_string(), facts)].into_iter().collect(), "interface {}");
    for (expr, want) in [
        (r#"item.trackers.categories["Advertisement"] >= 4"#, false),
        (r#"!(item.trackers.categories["Advertisement"] >= 4)"#, true),
        (r#"item.trackers.categories["Analytics"] == 1"#, true),
    ] {
        let m = match compile(expr) {
            Ok(m) => m,
            Err(e) => panic!("compile: {e}"),
        };
        assert_eq!(eval_bool(&m, &Activation::new(&BTreeMap::new()), Some(&item)), Some(want), "{expr}");
    }
}
