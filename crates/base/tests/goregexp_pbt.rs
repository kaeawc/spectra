//! goregexp: Go-flavoured RE2 translation over the `regex` crate.

use spectra_base::goregexp;
use tear_pbt::prelude::*;

const TOKENS: &[&str] = &[
    "a",
    "b",
    "z",
    "0",
    "9",
    ".",
    "*",
    "+",
    "?",
    "|",
    "(",
    ")",
    "(?:",
    "(?i)",
    "(?P<n>",
    "(?s:",
    "[",
    "]",
    "[^",
    "a-z",
    "-",
    "\\d",
    "\\w",
    "\\s",
    "\\b",
    "\\B",
    "\\pL",
    "\\p{Greek}",
    "\\Q",
    "\\E",
    "\\x41",
    "\\x{263a}",
    "\\",
    "\\\\",
    "^",
    "$",
    "{",
    "}",
    "{2}",
    "{1,3}",
    "{,5}",
    "{1001}",
    "[[:alpha:]]",
    "[[:^digit:]]",
    "*?",
    "\\8",
    "(?x)",
    "\u{e9}",
    " ",
    "\n",
];

/// Arbitrary mixes of the metacharacters, escapes and groups Go's parser has rules for.
fn soup() -> Gen<String> {
    gens::vec(gens::constant_from(TOKENS.to_vec()), 0..=10).map(|v| v.concat())
}

/// Patterns that Go and the crate read the same way: literals, classes, groups, repeats, `|`.
fn safe_atom() -> Gen<String> {
    gens::frequency([
        (
            4,
            gens::constant_from([
                "a", "b", "c", "ab", "x", "1", ".", "[a-c]", "[^b]", "\\d", "\\w", "\\s", "\\.", "(a|b)", "(?:ab|c)", "()",
            ])
            .map(String::from),
        ),
        (1, gens::constant_from(["a*", "b+", "c?", "a{2}", "b{1,2}", "(ab)*", "a*?", "b+?"]).map(String::from)),
    ])
}

fn safe_pattern() -> Gen<String> {
    gens::tuple((gens::vec(safe_atom(), 0..=5), gens::bool(), gens::bool()))
        .map(|(atoms, front, back)| format!("{}{}{}", if front { "^" } else { "" }, atoms.concat(), if back { "$" } else { "" }))
}

fn haystack() -> Gen<String> {
    gens::string_of(gens::constant_from(['a', 'b', 'c', 'x', '1', ' ', '.', '\n']), 0..=10)
}

#[tear_pbt::test]
fn compile_and_translate_agree_and_never_panic() {
    property(soup(), |cx, p| {
        let t = goregexp::translate(&p);
        let c = goregexp::compile(&p);
        cx.collect(if c.is_ok() { "ok" } else { "err" });
        if t.is_err() {
            prop_assert!(c.is_err(), "translate refused {p:?} but compile took it");
        }
        if let Ok(re) = &c {
            // Matching an arbitrary haystack must not panic either.
            let _ = re.is_match("aB0 \u{e9}\n");
        }
    })
    .check();
}

#[tear_pbt::test]
fn errors_use_go_wording() {
    property(soup(), |cx, p| {
        let Err(msg) = goregexp::compile(&p) else { return };
        cx.collect("err");
        prop_assert!(msg.starts_with("error parsing regexp: "), "{msg:?}");
        if let Err(e) = goregexp::translate(&p) {
            prop_assert_eq!(&msg, &e.to_string());
            prop_assert!(msg.ends_with(&format!(": `{}`", e.expr)), "{msg:?}");
            prop_assert!(p.contains(&e.expr) || e.expr == p, "expr {:?} is not part of {p:?}", e.expr);
            // Deterministic.
            prop_assert_eq!(goregexp::translate(&p), Err(e));
        }
    })
    .check();
}

#[tear_pbt::test]
fn safe_subset_matches_like_the_regex_crate() {
    property(gens::tuple((safe_pattern(), haystack())), |cx, (p, h)| {
        let Ok(mine) = goregexp::compile(&p) else {
            cx.collect("refused");
            return;
        };
        let theirs = regex::Regex::new(&p).expect("the crate takes the safe subset");
        cx.collect("compiled");
        prop_assert_eq!(mine.is_match(&h), theirs.is_match(&h), "{p:?} on {h:?}");
        prop_assert_eq!(mine.find(&h).map(|m| (m.start(), m.end())), theirs.find(&h).map(|m| (m.start(), m.end())), "{p:?} on {h:?}");
    })
    .check();
}

#[tear_pbt::test]
fn safe_subset_is_always_accepted() {
    property(safe_pattern(), |_cx, p| {
        prop_assert!(goregexp::compile(&p).is_ok(), "{p:?}: {:?}", goregexp::compile(&p).err());
    })
    .check();
}

#[tear_pbt::test]
fn classes_are_ascii_only_as_in_go() {
    let classes = gens::constant_from(["\\d", "\\w", "\\s", "\\D", "\\W", "\\S", "[\\d]", "[\\w]", "[[:alpha:]]"]);
    let ch = gens::frequency([(3, gens::char_range('\0'..='\u{7f}')), (2, gens::char_range('\u{80}'..='\u{2fff}'))]);
    property(gens::tuple((classes, ch)), |_cx, (class, c)| {
        let re = goregexp::compile(&format!("^{class}$")).expect("a class compiles");
        let s = c.to_string();
        let ascii_only = !class.contains('D') && !class.contains('W') && !class.contains('S');
        if ascii_only && !c.is_ascii() {
            prop_assert!(!re.is_match(&s), "{class} matched non-ASCII {c:?}");
        }
    })
    .check();
}

#[tear_pbt::test]
fn repeat_counts_over_1000_are_refused() {
    property(gens::i64_range(0..=1_200), |_cx, n| {
        let r = goregexp::compile(&format!("a{{{n}}}"));
        prop_assert_eq!(r.is_ok(), n <= 1000, "n={n}: {r:?}");
        if let Err(m) = r {
            prop_assert!(m.contains("invalid repeat count"), "{m}");
        }
    })
    .check();
}
