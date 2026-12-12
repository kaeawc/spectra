//! summaries: grouping by category against a plain model, and `summarize` as the union of the
//! hostname and class-name lookups.

use std::collections::BTreeMap;

use spectra_intel::{Dataset, Provenance, Tracker, summarize};
use tear_pbt::prelude::*;

const CATEGORIES: [&str; 4] = ["Advertisement", "Analytics", "Crash reporting", "Location"];

fn tracker(id: u32, categories: Vec<String>, network: &str, code: &str) -> Tracker {
    Tracker {
        id,
        name: format!("t{id}"),
        categories,
        website: String::new(),
        code_signature: code.into(),
        network_signature: network.into(),
        creation_date: String::new(),
    }
}

fn trackers() -> Gen<Vec<Tracker>> {
    // A small id range, so the same id repeats.
    let item = gens::tuple((gens::u32_range(1..=5), gens::vec(gens::constant_from(CATEGORIES).map(String::from), 0..=3)));
    gens::vec(item.map(|(id, cats)| tracker(id, cats, "", "")), 0..=8)
}

#[tear_pbt::test]
fn grouping_matches_a_model() {
    property(trackers(), |cx, ts| {
        let refs: Vec<&Tracker> = ts.iter().collect();
        let s = summarize(refs.clone());
        prop_assert_eq!(s.trackers.len(), ts.len());
        // The model: per category, the trackers naming it, first of each id.
        let mut model: BTreeMap<&str, Vec<u32>> = BTreeMap::new();
        for t in &ts {
            for c in &t.categories {
                let list = model.entry(c.as_str()).or_default();
                if !list.contains(&t.id) {
                    list.push(t.id);
                }
            }
        }
        cx.collect(if model.is_empty() { "uncategorised" } else { "categorised" });
        let got: BTreeMap<&str, Vec<u32>> = s.by_category.iter().map(|(k, v)| (*k, v.iter().map(|t| t.id).collect())).collect();
        prop_assert_eq!(&got, &model);
        for c in CATEGORIES {
            prop_assert_eq!(s.count(c), model.get(c).map_or(0, Vec::len));
        }
        prop_assert_eq!(s.count("No such category"), 0);
        let counts = s.category_counts();
        prop_assert_eq!(counts.len(), model.len());
        prop_assert!(counts.iter().all(|(k, n)| *n == model[k].len()));
    })
    .check();
}

#[tear_pbt::test]
fn an_empty_or_uncategorised_set_has_no_groups() {
    property(gens::vec(gens::u32_range(1..=9), 0..=5), |_cx, ids| {
        let ts: Vec<Tracker> = ids.iter().map(|i| tracker(*i, Vec::new(), "", "")).collect();
        let s = summarize(ts.iter().collect());
        prop_assert!(s.by_category.is_empty() && s.category_counts().is_empty());
        prop_assert_eq!(s.trackers.len(), ids.len());
    })
    .check();
}

const SITES: [(&str, &str); 4] =
    [("ads\\.example", "com.ads."), ("stats\\.example", "com.stats"), ("geo\\.example|loc\\.example", "com.geo."), ("crash\\.example", "")];

fn dataset() -> Dataset {
    let ts = SITES
        .iter()
        .enumerate()
        .map(|(i, (net, code))| {
            tracker(u32::try_from(i + 1).expect("few"), vec![CATEGORIES[i].to_owned(), CATEGORIES[(i + 1) % 4].to_owned()], net, code)
        })
        .collect();
    Dataset::from_parts(ts, Provenance::default())
}

fn host() -> Gen<&'static str> {
    gens::constant_from(["ads.example", "www.stats.example", "loc.example", "crash.example.com", "none.test", "ADS.EXAMPLE."])
}

fn class() -> Gen<&'static str> {
    gens::constant_from(["com.ads.Foo", "com.stats.Foo", "com.statsx.Foo", "Lcom/geo/Foo;", "com/geo", "org.other"])
}

#[tear_pbt::test]
fn summarize_is_the_union_of_the_host_and_class_lookups() {
    let ds = dataset();
    property((gens::vec(host(), 0..=4), gens::vec(class(), 0..=4)), |cx, (hosts, classes)| {
        let s = ds.summarize(hosts.iter().copied(), classes.iter().copied());
        let mut want: Vec<u32> = ds
            .trackers_for_domains(hosts.iter().copied())
            .iter()
            .chain(&ds.trackers_for_classes(classes.iter().copied()))
            .map(|t| t.id)
            .collect();
        want.sort_unstable();
        want.dedup();
        cx.collect(if want.is_empty() { "empty" } else { "found" });
        prop_assert_eq!(s.trackers.iter().map(|t| t.id).collect::<Vec<_>>(), want);
        // Every found tracker is counted once under each category it has.
        for c in CATEGORIES {
            prop_assert_eq!(s.count(c), s.trackers.iter().filter(|t| t.has_category(c)).count());
        }
        let regrouped = summarize(s.trackers.clone());
        prop_assert_eq!(regrouped, s);
    })
    .check();
}

#[tear_pbt::test]
fn embedded_categories_are_sorted_distinct_and_cover_every_tracker() {
    let ds = Dataset::embedded();
    let cats = ds.categories();
    assert!(cats.windows(2).all(|w| w[0] < w[1]), "{cats:?}");
    assert!(ds.trackers().iter().flat_map(|t| &t.categories).all(|c| cats.contains(&c.as_str())));
    assert!(ds.trackers().windows(2).all(|w| w[0].id < w[1].id), "ids ascend and are unique");
    assert_eq!(ds.provenance().tracker_count, ds.trackers().len());
}
