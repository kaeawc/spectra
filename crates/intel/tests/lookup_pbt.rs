//! lookups: hostname and class-name matching against plain-string models, invariance under case,
//! slashes, descriptors and dots, and the embedded data's set algebra.

use spectra_intel::{Dataset, Provenance, Tracker};
use tear_pbt::prelude::*;

fn tracker(id: u32, network: &str, code: &str) -> Tracker {
    Tracker {
        id,
        name: format!("t{id}"),
        categories: vec!["Analytics".into()],
        website: String::new(),
        code_signature: code.into(),
        network_signature: network.into(),
        creation_date: String::new(),
    }
}

fn ids(found: &[&Tracker]) -> Vec<u32> {
    found.iter().map(|t| t.id).collect()
}

fn escaped(domain: &str) -> String {
    domain.replace('.', "\\.")
}

const DOMAINS: [&str; 4] = ["example.com", "tracker.net", "a-b.example.org", "fidzup"];

fn label() -> Gen<&'static str> {
    gens::constant_from(["www", "cdn", "not", "a", "example", "com", "tracker", "net", "org", "x1"])
}

/// A hostname built from labels, a domain and decorations, in any letter case.
fn host() -> Gen<String> {
    let tail = gens::constant_from(["", "", ".", "..", "community", ".evil.example", "x"]);
    let pad = gens::constant_from(["", " ", "\t"]);
    gens::tuple((gens::vec(label(), 0..=2), gens::constant_from(DOMAINS), tail, gens::bool(), pad)).map(|(labels, d, tail, upper, pad)| {
        let mut parts: Vec<&str> = labels;
        parts.push(d);
        let h = format!("{pad}{}{tail}{pad}", parts.join("."));
        if upper { h.to_uppercase() } else { h }
    })
}

fn model_host_matches(host: &str, domain: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    h == domain || h.ends_with(&format!(".{domain}"))
}

fn dataset() -> Dataset {
    let trackers: Vec<Tracker> =
        DOMAINS.iter().enumerate().map(|(i, d)| tracker(u32::try_from(i + 1).expect("few"), &escaped(d), "")).collect();
    Dataset::from_parts(trackers, Provenance::default())
}

#[tear_pbt::test]
fn a_domain_signature_matches_the_domain_and_its_subdomains_only() {
    let ds = dataset();
    property(host(), |cx, h| {
        let want: Vec<u32> = (0..).zip(DOMAINS).filter(|(_, d)| model_host_matches(&h, d)).map(|(i, _)| i + 1).collect();
        cx.collect(if want.is_empty() { "miss" } else { "hit" });
        prop_assert_eq!(ids(&ds.trackers_for_domain(&h)), want);
    })
    .check();
}

#[tear_pbt::test]
fn a_leading_dot_means_the_domain_or_a_subdomain() {
    let ds = Dataset::from_parts(vec![tracker(1, ".chartbeat\\.com", "")], Provenance::default());
    property(host(), |_cx, h| {
        let want = model_host_matches(&h, "chartbeat.com");
        prop_assert!(!want || !ds.trackers_for_domain(&h).is_empty());
        let plain = format!("{}chartbeat.com", if h.len() % 2 == 0 { "not" } else { "" });
        prop_assert_eq!(!ds.trackers_for_domain(&plain).is_empty(), model_host_matches(&plain, "chartbeat.com"));
    })
    .check();
}

const CODE_SIGS: [&str; 4] = ["com.tune", "com.foo.", "com.foo.bar", "com.x.Foo$Bar"];

fn segment() -> Gen<&'static str> {
    gens::constant_from(["com", "tune", "tunein", "foo", "bar", "Foo", "Foo$Bar", "x", "radio"])
}

fn class_segments() -> Gen<Vec<&'static str>> {
    gens::vec(segment(), 1..=5)
}

fn model_class_matches(class: &str, sig: &str) -> bool {
    match class.strip_prefix(sig) {
        None => false,
        Some(rest) => sig.ends_with('.') || rest.is_empty() || rest.starts_with(['.', '$', ';']),
    }
}

#[tear_pbt::test]
fn a_package_signature_ends_at_a_package_boundary() {
    let trackers: Vec<Tracker> =
        CODE_SIGS.iter().enumerate().map(|(i, s)| tracker(u32::try_from(i + 1).expect("few"), "", &escaped_code(s))).collect();
    let ds = Dataset::from_parts(trackers, Provenance::default());
    property(class_segments(), |cx, segs| {
        let dotted = segs.join(".");
        let want: Vec<u32> = (0..).zip(CODE_SIGS).filter(|(_, s)| model_class_matches(&dotted, s)).map(|(i, _)| i + 1).collect();
        cx.collect(if want.is_empty() { "miss" } else { "hit" });
        // Dotted, slashed and descriptor spellings are one class.
        let slashed = segs.join("/");
        let descriptor = format!("L{slashed};");
        for spelling in [&dotted, &slashed, &descriptor] {
            prop_assert_eq!(ids(&ds.trackers_for_classes([spelling.as_str()])), want.clone(), "{spelling}");
        }
    })
    .check();
}

fn escaped_code(sig: &str) -> String {
    // `$` ends the class name in a regex; the data escapes it.
    sig.replace('$', "\\$")
}

#[tear_pbt::test]
fn skipped_alternatives_are_counted_and_the_rest_still_match() {
    let bad = gens::vec(gens::constant_from([".*", ".+", "*", "?", "+", ""]), 0..=3);
    let good = gens::vec(gens::constant_from(DOMAINS), 1..=3);
    property((good, bad, gens::bool()), |_cx, (good, bad, leading)| {
        let mut alts: Vec<String> = good.iter().map(|d| escaped(d)).collect();
        alts.extend(bad.iter().map(ToString::to_string));
        if leading {
            alts.rotate_right(bad.len());
        }
        let ds = Dataset::from_parts(vec![tracker(1, &alts.join("|"), "")], Provenance::default());
        prop_assert_eq!(ds.skipped_signatures(), bad.iter().filter(|b| !b.is_empty()).count());
        for d in DOMAINS {
            prop_assert_eq!(!ds.trackers_for_domain(d).is_empty(), good.contains(&d), "{d}");
        }
        prop_assert!(ds.trackers_for_domain("unrelated.test").is_empty());
    })
    .check();
}

#[tear_pbt::test]
fn signature_soup_builds_and_answers_without_panicking() {
    let token =
        gens::constant_from(["a", "b", ".", "\\.", "*", "+", "?", "|", "(", ")", "[", "]", "^", "$", "\\", "{2}", "com", "(?i)", "-"]);
    let soup =
        gens::string_of(gens::constant_from(['a', 'b', '.', '\\', '*', '|', '(', ')', '[', ']', '^', '$', '+', '?', '{', '}']), 0..=8);
    property((gens::vec(token, 0..=4), soup, host(), class_segments()), |_cx, (tokens, soup, h, segs)| {
        let ds = Dataset::from_parts(vec![tracker(1, &tokens.concat(), &soup)], Provenance::default());
        prop_assert!(ds.trackers_for_domain(&h).len() <= 1);
        prop_assert!(ds.trackers_for_classes([segs.join(".").as_str()]).len() <= 1);
    })
    .check();
}

#[tear_pbt::test]
fn lookups_are_a_union_over_hosts_in_id_order() {
    let ds = dataset();
    property((gens::vec(host(), 0..=4), gens::vec(host(), 0..=4)), |_cx, (a, b)| {
        let all = |hs: &[String]| ids(&ds.trackers_for_domains(hs.iter().map(String::as_str)));
        let each = |hs: &[String]| {
            let mut u: Vec<u32> = hs.iter().flat_map(|h| ids(&ds.trackers_for_domain(h))).collect();
            u.sort_unstable();
            u.dedup();
            u
        };
        let both: Vec<String> = a.iter().chain(&b).cloned().collect();
        let swapped: Vec<String> = b.iter().chain(&a).cloned().collect();
        prop_assert_eq!(all(&both), each(&both));
        prop_assert_eq!(all(&swapped), all(&both));
        prop_assert_eq!(all(&both.iter().chain(&both).cloned().collect::<Vec<_>>()), all(&both));
        let (xs, ys) = (all(&a), all(&both));
        prop_assert!(xs.iter().all(|i| ys.contains(i)), "more hosts, fewer trackers");
    })
    .check();
}

// --- The embedded dataset --------------------------------------------------------------------

/// Hostnames from the embedded trackers' own websites and signatures, plus decorations.
fn vocabulary() -> &'static Vec<String> {
    static WORDS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    WORDS.get_or_init(|| {
        let ds = Dataset::embedded();
        let mut out = vec!["example.com".to_owned(), "graph.facebook.com".to_owned(), "app-measurement.com".to_owned()];
        for t in ds.trackers() {
            let host = t.website.split("//").nth(1).and_then(|r| r.split(['/', '?']).next()).unwrap_or_default();
            if !host.is_empty() {
                out.push(host.to_owned());
            }
            out.extend(
                t.network_signature
                    .split('|')
                    .filter(|a| a.chars().all(|c| c.is_ascii_alphanumeric() || c == '\\' || c == '.' || c == '-'))
                    .map(|a| a.replace('\\', "")),
            );
        }
        out.dedup();
        out
    })
}

fn embedded_host() -> Gen<String> {
    gens::usize_range(0..=10_000).map(|i| vocabulary()[i % vocabulary().len()].clone())
}

#[tear_pbt::test]
fn embedded_lookups_ignore_case_whitespace_and_a_trailing_dot() {
    property((embedded_host(), gens::bool(), gens::bool()), |cx, (h, upper, dot)| {
        let ds = Dataset::embedded();
        let decorated = format!(" {}{} ", if upper { h.to_uppercase() } else { h.clone() }, if dot { "." } else { "" });
        let (a, b) = (ds.trackers_for_domain(&h.to_ascii_lowercase()), ds.trackers_for_domain(&decorated));
        cx.collect(if a.is_empty() { "miss" } else { "hit" });
        prop_assert_eq!(ids(&a), ids(&b), "{decorated:?}");
    })
    .check();
}

#[tear_pbt::test]
fn embedded_class_lookups_ignore_the_spelling() {
    let words = gens::vec(
        gens::constant_from(["com", "google", "firebase", "analytics", "facebook", "appsflyer", "adjust", "sdk", "Foo", "x"]),
        1..=5,
    );
    property(words, |cx, segs| {
        let ds = Dataset::embedded();
        let dotted = ids(&ds.trackers_for_classes([segs.join(".").as_str()]));
        cx.collect(if dotted.is_empty() { "miss" } else { "hit" });
        prop_assert_eq!(ids(&ds.trackers_for_classes([format!("L{};", segs.join("/")).as_str()])), dotted);
    })
    .check();
}
