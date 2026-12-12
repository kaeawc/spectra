//! gostrings: Go's ToLower, ToUpper and EqualFold agree with ASCII rules on ASCII, are
//! reflexive and symmetric, and keep simple (1:1) mappings.

use spectra_macos::gostrings::{go_equal_fold, go_to_lower, go_to_upper};
use tear_pbt::prelude::*;

fn ascii() -> Gen<String> {
    gens::string_of(gens::char_range(' '..='~'), 0..=12)
}

/// Mostly letters from scripts with case, plus the troublemakers.
fn unicode() -> Gen<String> {
    let ch = gens::frequency([
        (3, gens::char_range('a'..='z')),
        (2, gens::char_range('A'..='Z')),
        (2, gens::char_range('\u{c0}'..='\u{24f}')),
        (2, gens::char_range('\u{370}'..='\u{4ff}')),
        (1, gens::char_range('\u{10a0}'..='\u{10ff}')),
        (1, gens::char_range('\u{1e00}'..='\u{1fff}')),
        (1, gens::constant_from(['\u{130}', '\u{131}', '\u{17f}', '\u{212a}', '\u{212b}', '\u{3c2}', '\u{1e9e}', '\u{df}', '\u{1c5}'])),
    ]);
    gens::string_of(ch, 0..=8)
}

#[tear_pbt::test]
fn ascii_matches_std_ascii_case_rules() {
    property((ascii(), ascii()), |_cx, (a, b)| {
        prop_assert_eq!(go_to_lower(&a), a.to_ascii_lowercase());
        prop_assert_eq!(go_to_upper(&a), a.to_ascii_uppercase());
        prop_assert_eq!(go_equal_fold(&a, &b), a.eq_ignore_ascii_case(&b), "{a:?} {b:?}");
    })
    .check();
}

#[tear_pbt::test]
fn equal_fold_is_reflexive_and_symmetric() {
    property((unicode(), unicode()), |_cx, (a, b)| {
        prop_assert!(go_equal_fold(&a, &a));
        prop_assert_eq!(go_equal_fold(&a, &b), go_equal_fold(&b, &a), "{a:?} {b:?}");
    })
    .check();
}

#[tear_pbt::test]
fn simple_mappings_keep_the_rune_count() {
    property(unicode(), |_cx, s| {
        let n = s.chars().count();
        prop_assert_eq!(go_to_lower(&s).chars().count(), n, "{s:?}");
        prop_assert_eq!(go_to_upper(&s).chars().count(), n, "{s:?}");
    })
    .check();
}

#[tear_pbt::test]
fn case_changes_stay_equal_under_fold() {
    // U+0130 and U+0131 map to ASCII i/I in Go's simple tables but are not in that fold orbit.
    property(unicode(), |_cx, s| {
        if s.contains(['\u{130}', '\u{131}']) {
            return;
        }
        prop_assert!(go_equal_fold(&s, &go_to_lower(&s)), "{s:?} vs lower {:?}", go_to_lower(&s));
        prop_assert!(go_equal_fold(&s, &go_to_upper(&s)), "{s:?} vs upper {:?}", go_to_upper(&s));
    })
    .check();
}

#[tear_pbt::test]
fn lower_and_upper_are_idempotent() {
    property(unicode(), |_cx, s| {
        let l = go_to_lower(&s);
        prop_assert_eq!(go_to_lower(&l), l.clone(), "{s:?}");
        let u = go_to_upper(&s);
        prop_assert_eq!(go_to_upper(&u), u.clone(), "{s:?}");
    })
    .check();
}
