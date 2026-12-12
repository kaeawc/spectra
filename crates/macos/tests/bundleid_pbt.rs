//! bundleid::valid: the allowlist applied before a bundle id reaches a sqlite3 query.

use spectra_macos::bundleid;
use tear_pbt::prelude::*;

fn ident() -> Gen<String> {
    gens::string_of(
        gens::constant_from(['a', 'Z', '0', '.', '-', '_', ' ', ';', '\'', '"', '\n', '\u{e9}', '\u{ff21}', '\0', '/', '%']),
        0..=10,
    )
}

#[tear_pbt::test]
fn valid_matches_the_ascii_allowlist_model() {
    property(ident(), |cx, s| {
        let want = !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_');
        cx.collect(if want { "valid" } else { "invalid" });
        prop_assert_eq!(bundleid::valid(&s), want, "{s:?}");
    })
    .check();
}

#[tear_pbt::test]
fn valid_is_closed_under_concatenation_and_rejects_any_stray_char() {
    property((ident(), ident()), |_cx, (a, b)| {
        let joined = format!("{a}{b}");
        if bundleid::valid(&a) && bundleid::valid(&b) {
            prop_assert!(bundleid::valid(&joined), "{joined:?}");
        }
        if bundleid::valid(&joined) {
            prop_assert!(a.is_empty() || bundleid::valid(&a));
            prop_assert!(b.is_empty() || bundleid::valid(&b));
        }
    })
    .check();
}
