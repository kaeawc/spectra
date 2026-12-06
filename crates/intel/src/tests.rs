use sha2::{Digest, Sha256};

use super::*;

const FIXTURE: &str = r#"[
{"id":1,"name":"Example Ads","categories":["Advertisement","Profiling"],"website":"https://ads.example","code_signature":"com.example.ads.","network_signature":"example\\.com|adserver\\.example\\.net","creation_date":"2020-01-01"},
{"id":2,"name":"Other Ads","categories":["Advertisement"],"website":"","code_signature":"com.otherads.|.adsegment.","network_signature":"\\.otherads\\.io","creation_date":"2020-01-02"},
{"id":3,"name":"Metrics","categories":["Analytics"],"website":"","code_signature":"io.metrics.","network_signature":"","creation_date":"2020-01-03"},
{"id":4,"name":"Broken","categories":["Analytics"],"website":"","code_signature":"com.broken.(|","network_signature":"ok\\.broken\\.org|.*||broken(\\.com","creation_date":"2020-01-04"},
{"id":5,"name":"Wildcard","categories":["Location"],"website":"","code_signature":"","network_signature":"tiles[0-9]*\\.maps\\.example|cdn\\.wild\\..*","creation_date":"2020-01-05"}
]"#;

const FIXTURE_PROVENANCE: &str = r#"{"dataset_version":"2026.01.02","source":"Exodus Privacy","url":"https://reports.exodus-privacy.eu.org/api/trackers",
"retrieved_at":"2026-01-02T03:04:05Z","licenses":["ODbL-1.0","DbCL-1.0"],"license_file":"LICENSE-ODbL","attribution":"a",
"file":"exodus-trackers.json","tracker_count":5,"sha256":"00"}"#;

fn fixture() -> Dataset {
    match Dataset::parse(FIXTURE, FIXTURE_PROVENANCE) {
        Ok(d) => d,
        Err(e) => panic!("fixture: {e}"),
    }
}

fn ids(ts: &[&Tracker]) -> Vec<u32> {
    ts.iter().map(|t| t.id).collect()
}

#[test]
fn domain_matches_the_signature_host() {
    let d = fixture();
    assert_eq!(ids(&d.trackers_for_domain("example.com")), [1]);
    assert_eq!(ids(&d.trackers_for_domain("adserver.example.net")), [1]);
    assert_eq!(ids(&d.trackers_for_domain("EXAMPLE.COM.")), [1]);
}

#[test]
fn domain_matches_subdomains() {
    let d = fixture();
    assert_eq!(ids(&d.trackers_for_domain("cdn.example.com")), [1]);
    assert_eq!(ids(&d.trackers_for_domain("a.b.example.com")), [1]);
    // A leading `\.` in the source requires a subdomain.
    assert_eq!(ids(&d.trackers_for_domain("api.otherads.io")), [2]);
    assert!(d.trackers_for_domain("otherads.io").is_empty());
}

#[test]
fn domain_does_not_match_a_suffix_lookalike() {
    let d = fixture();
    assert!(d.trackers_for_domain("notexample.com").is_empty());
    assert!(d.trackers_for_domain("example.community").is_empty());
    assert!(d.trackers_for_domain("myadserver.example.net").is_empty());
    assert!(d.trackers_for_domain("").is_empty());
}

#[test]
fn domain_keeps_the_source_wildcards() {
    let d = fixture();
    assert_eq!(ids(&d.trackers_for_domain("tiles12.maps.example")), [5]);
    assert_eq!(ids(&d.trackers_for_domain("cdn.wild.anything.net")), [5]);
}

#[test]
fn empty_network_signature_matches_nothing() {
    let d = fixture();
    // Tracker 3 has no network signature; only its classes find it.
    assert!(d.trackers_for_domains(["metrics.io", "io"]).iter().all(|t| t.id != 3));
}

#[test]
fn classes_match_code_signatures() {
    let d = fixture();
    assert_eq!(ids(&d.trackers_for_classes(["com.example.ads.AdView"])), [1]);
    assert_eq!(ids(&d.trackers_for_classes(["Lcom/example/ads/AdView;"])), [1]);
    assert_eq!(ids(&d.trackers_for_classes(["io/metrics/Tracker", "com.example.ads.Banner"])), [1, 3]);
    // Prefixes are anchored at the start of the name; a leading `.` searches anywhere.
    assert!(d.trackers_for_classes(["org.com.example.ads.AdView"]).is_empty());
    assert_eq!(ids(&d.trackers_for_classes(["net.vendor.adsegment.Pixel"])), [2]);
    assert!(d.trackers_for_classes(["com.example.app.MainActivity", ""]).is_empty());
}

#[test]
fn summary_counts_distinct_trackers_per_category() {
    let d = fixture();
    let s = d.summarize(
        ["example.com", "cdn.example.com", "adserver.example.net", "api.otherads.io", "notexample.com"],
        ["com.example.ads.AdView", "io.metrics.Tracker"],
    );
    assert_eq!(ids(&s.trackers), [1, 2, 3]);
    assert_eq!(s.count(category::ADVERTISEMENT), 2);
    assert_eq!(s.count(category::PROFILING), 1);
    assert_eq!(s.count(category::ANALYTICS), 1);
    assert_eq!(s.count(category::LOCATION), 0);
    let counts: Vec<(&str, usize)> = s.category_counts().into_iter().collect();
    assert_eq!(counts, [("Advertisement", 2), ("Analytics", 1), ("Profiling", 1)]);
}

#[test]
fn invalid_and_match_everything_signatures_are_skipped() {
    let d = fixture();
    // Tracker 4: `com.broken.(` and `broken(\.com` do not compile, `.*` matches everything;
    // `ok\.broken\.org` still works and the stray `|` is ignored.
    assert_eq!(d.skipped_signatures(), 3);
    assert_eq!(ids(&d.trackers_for_domain("ok.broken.org")), [4]);
    assert!(d.trackers_for_domain("anything.test").is_empty());
    assert!(d.trackers_for_classes(["com.broken.X"]).is_empty());
}

#[test]
fn split_respects_groups_classes_and_escapes() {
    assert_eq!(split_alternatives(r"a|(b|c)|[|]|d\|e"), ["a", "(b|c)", "[|]", r"d\|e"]);
    assert_eq!(split_alternatives(""), [""]);
}

#[test]
fn parse_errors_name_the_file() {
    assert!(Dataset::parse("{", FIXTURE_PROVENANCE).is_err_and(|e| e.starts_with("intel: trackers:")));
    assert!(Dataset::parse("[]", "nope").is_err_and(|e| e.starts_with("intel: provenance:")));
}

#[test]
fn embedded_dataset_matches_its_provenance() {
    let d = Dataset::embedded();
    assert_eq!(d.load_error(), None);
    let p = d.provenance();
    assert_eq!(d.version(), p.dataset_version);
    assert_eq!(p.source, "Exodus Privacy");
    assert_eq!(p.licenses, ["ODbL-1.0", "DbCL-1.0"]);
    assert_eq!(p.file, "exodus-trackers.json");
    assert_eq!(p.tracker_count, d.trackers().len());
    let sum: String = Sha256::digest(EMBEDDED_TRACKERS.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(p.sha256, sum);
    assert!(d.trackers().windows(2).all(|w| w[0].id < w[1].id));
    // The combined sets build (no per-pattern fallback) and the source's signatures all compile:
    // a refresh that brings in one that doesn't still loads, but fails here so its review sees it.
    assert!(d.network.set.is_some() && d.code.set.is_some());
    assert_eq!(d.skipped_signatures(), 0);
}

#[test]
fn embedded_dataset_finds_well_known_sdks() {
    let d = Dataset::embedded();
    let firebase = d.trackers_for_classes(["com.google.firebase.analytics.FirebaseAnalytics"]);
    assert!(firebase.iter().any(|t| t.name.contains("Firebase")), "{firebase:?}");
    let ads = d.trackers_for_domain("googleads.g.doubleclick.net");
    assert!(ads.iter().any(|t| t.has_category(category::ADVERTISEMENT)), "{ads:?}");
}

fn one(net: &str, code: &str) -> Dataset {
    let t = Tracker {
        id: 1,
        name: "T".into(),
        categories: vec![],
        website: String::new(),
        code_signature: code.into(),
        network_signature: net.into(),
        creation_date: String::new(),
    };
    Dataset::from_parts(vec![t], Provenance::default())
}

#[test]
fn leading_bare_dot_is_a_domain_boundary() {
    let d = one(r".chartbeat\.com|.prebid.org", "");
    assert_eq!(d.skipped_signatures(), 0);
    assert_eq!(d.trackers_for_domain("chartbeat.com").len(), 1);
    assert_eq!(d.trackers_for_domain("x.chartbeat.com").len(), 1);
    assert_eq!(d.trackers_for_domain("prebid.org").len(), 1);
    assert!(d.trackers_for_domain("notchartbeat.com").is_empty());
}

#[test]
fn network_match_must_end_at_the_end_of_the_host() {
    let d = one(r"googleads\.g\.doubleclick\.net|adservice\.google\..*|\.alimama\.", "");
    assert_eq!(d.trackers_for_domain("googleads.g.doubleclick.net").len(), 1);
    assert_eq!(d.trackers_for_domain("a.googleads.g.doubleclick.net").len(), 1);
    assert!(d.trackers_for_domain("googleads.g.doubleclick.net.attacker.example").is_empty());
    // Alternatives that end open stay open.
    assert_eq!(d.trackers_for_domain("adservice.google.co.uk").len(), 1);
    assert_eq!(d.trackers_for_domain("x.alimama.com").len(), 1);
}

#[test]
fn code_prefix_ends_at_a_package_boundary() {
    let d = one("", "com.tune|com.dotted.");
    assert_eq!(d.trackers_for_classes(["com.tune"]).len(), 1);
    assert_eq!(d.trackers_for_classes(["com.tune.Foo"]).len(), 1);
    assert_eq!(d.trackers_for_classes(["com/tune/Foo$Inner"]).len(), 1);
    assert_eq!(d.trackers_for_classes(["Lcom/tune;"]).len(), 1);
    assert!(d.trackers_for_classes(["com.tunein.radio"]).is_empty());
    assert_eq!(d.trackers_for_classes(["com.dotted.X"]).len(), 1);
}

#[test]
fn bare_wildcards_are_skipped_as_match_everything() {
    let d = one(r".|.+|.*|ok\.example", r".|.+|.*|com.ok");
    assert_eq!(d.skipped_signatures(), 6);
    assert!(d.trackers_for_domain("a").is_empty());
    assert_eq!(d.trackers_for_domain("ok.example").len(), 1);
    assert!(d.trackers_for_classes(["com.x.y"]).is_empty());
    assert_eq!(d.trackers_for_classes(["com.ok.Y"]).len(), 1);
}

#[test]
fn fallback_matcher_keeps_each_pattern_with_its_owner() {
    // The invalid pattern keeps the combined set from building; the fallback drops it and must
    // not shift the owners of the patterns after it.
    let m = Matcher::build(vec![(0, "(".into()), (1, "a".into()), (2, "b".into())]);
    assert!(m.set.is_none());
    let mut hit = [false; 3];
    m.mark("b", &mut hit);
    assert_eq!(hit, [false, false, true]);
}

#[test]
fn documented_example_host_matches() {
    let d = Dataset::embedded();
    assert!(!d.trackers_for_domain("googleads.g.doubleclick.net").is_empty());
    assert!(d.trackers_for_domain("googleads.g.doubleclick.net.attacker.example").is_empty());
}

#[test]
fn lookups_return_id_order_for_unsorted_input() {
    let json = r#"[
{"id":9,"name":"Nine","categories":["Analytics"],"website":"","code_signature":"","network_signature":"shared\\.example","creation_date":"2020-01-01"},
{"id":2,"name":"Two","categories":["Analytics"],"website":"","code_signature":"","network_signature":"shared\\.example","creation_date":"2020-01-01"}
]"#;
    let d = match Dataset::parse(json, FIXTURE_PROVENANCE) {
        Ok(d) => d,
        Err(e) => panic!("parse: {e}"),
    };
    assert_eq!(ids(&d.trackers_for_domain("shared.example")), [2, 9]);
}

#[test]
fn a_default_package_descriptor_normalizes() {
    assert_eq!(normalize_class("LFoo;").as_deref(), Some("Foo"));
    assert_eq!(normalize_class("Lcom/example/Foo;").as_deref(), Some("com.example.Foo"));
    assert_eq!(normalize_class("Lcom.example.Foo").as_deref(), Some("Lcom.example.Foo"));
    assert_eq!(normalize_class("LFoo").as_deref(), Some("LFoo"));
}

#[test]
fn code_signature_dots_are_literal() {
    let d = fixture();
    assert_eq!(ids(&d.trackers_for_classes(["com.example.ads.Banner"])), [1]);
    // `com.example.ads.` ends in a package dot, not any character.
    assert!(d.trackers_for_classes(["com.example.adsfoo.Banner"]).is_empty());
    // Inner dots are literal too.
    assert!(d.trackers_for_classes(["comXexampleXads.Banner"]).is_empty());
}

#[test]
fn network_signature_dots_between_labels_are_literal() {
    let json = r#"[
{"id":1,"name":"Prebid","categories":["Advertisement"],"website":"","code_signature":"","network_signature":".prebid.org|api.factual.com","creation_date":"2020-01-01"}
]"#;
    let d = match Dataset::parse(json, FIXTURE_PROVENANCE) {
        Ok(d) => d,
        Err(e) => panic!("parse: {e}"),
    };
    assert_eq!(ids(&d.trackers_for_domain("prebid.org")), [1]);
    assert_eq!(ids(&d.trackers_for_domain("cdn.prebid.org")), [1]);
    assert_eq!(ids(&d.trackers_for_domain("api.factual.com")), [1]);
    assert!(d.trackers_for_domain("prebidXorg").is_empty());
    assert!(d.trackers_for_domain("apiXfactual.com").is_empty());
}

#[test]
fn alternatives_split_outside_nested_classes() {
    assert_eq!(split_alternatives(r"[a[b]|c]|ok\.example"), [r"[a[b]|c]", r"ok\.example"]);
    assert_eq!(split_alternatives(r"a\|b|c"), [r"a\|b", "c"]);
}
