use std::collections::BTreeMap;

use spectra_intel::{Dataset, category};

use super::*;
use crate::rules::cel_env::{Activation, compile, eval_bool};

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
