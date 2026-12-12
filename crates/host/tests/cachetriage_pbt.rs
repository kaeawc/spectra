//! cachetriage: subdirectory classification.
use spectra_host::cachetriage::{Class, classify, risky_marker};
use tear_pbt::prelude::*;

const SAFE: [&str; 5] = ["go-build", "npm", "Cargo", "GRADLE", "pip"];
const RISKY: [&str; 5] = ["Cookies", "my.sqlite", "AccountStore", "LevelDB", "x.DB"];

fn name_gen() -> Gen<String> {
    let part = gens::one_of(vec![
        gens::constant_from(SAFE.to_vec()).map(String::from),
        gens::constant_from(RISKY.to_vec()).map(String::from),
        gens::string_of(gens::constant_from(['a', 'z', '-', '.', 'Q']), 0..=5),
    ]);
    gens::vec(part, 0..=3).map(|v| v.concat())
}

/// Markers beat everything, an incomplete scan beats a safe-looking name, and a plain name is
/// regenerable.
#[tear_pbt::test]
fn classify_precedence() {
    property(
        gens::tuple((name_gen(), gens::vec(gens::constant_from(vec!["a.db", "b.sqlite"]), 0..=2), gens::bool())),
        |cx, (name, markers, incomplete)| {
            let (class, why) = classify(&name, &markers, incomplete);
            let lname = name.to_lowercase();
            let named_safe = SAFE.iter().any(|s| lname.contains(&s.to_lowercase()));
            let want = if !markers.is_empty() || incomplete {
                Class::Risky
            } else if named_safe {
                Class::Safe
            } else {
                Class::Regenerable
            };
            cx.collect(format!("{want:?}"));
            prop_assert_eq!(class, want);
            prop_assert!(!why.is_empty());
            if !markers.is_empty() {
                prop_assert!(markers.iter().all(|m| why.contains(m)));
            }
        },
    )
    .check();
}

/// Matching ignores case, and a name that already holds a fragment still holds it when wrapped.
#[tear_pbt::test]
fn risky_marker_is_case_insensitive_substring() {
    property(gens::tuple((name_gen(), name_gen(), name_gen())), |_cx, (pre, mid, post)| {
        let m = risky_marker(&mid);
        prop_assert_eq!(risky_marker(&mid.to_uppercase()), m);
        if let Some(f) = m {
            let wrapped = risky_marker(&format!("{pre}{mid}{post}"));
            prop_assert!(wrapped.is_some(), "{f} lost inside {pre}{mid}{post}");
        }
        if let Some(f) = risky_marker(&pre) {
            prop_assert!(pre.to_lowercase().contains(f));
        }
    })
    .check();
}
