//! Go-compatible string case handling.
//!
//! The uninstall safety checks compare identifiers and paths the way Go's `strings.ToLower` and
//! `strings.EqualFold` do: one rune at a time, with simple 1:1 case mappings. Rust's
//! `str::to_lowercase` uses full mappings (U+0130 becomes two chars) and ad-hoc folding would treat
//! dotless i as `i`, so both would disagree with Go on which items a bundle id owns.

mod table;

use table::SIMPLE_FOLD;

/// Go's `unicode.SimpleFold`: the next rune in `r`'s case-folding orbit.
fn simple_fold(r: char) -> char {
    let key = r as u32;
    match SIMPLE_FOLD.binary_search_by_key(&key, |&(k, _)| k) {
        Ok(i) => char::from_u32(SIMPLE_FOLD[i].1).unwrap_or(r),
        Err(_) => r,
    }
}

/// Uppercase letters Rust's newer Unicode tables lowercase but Go 1.26's do not, so Go leaves them
/// as they are.
const GO_KEEPS_UPPER: &[(u32, u32)] = &[
    (0x1C89, 0x1C89),
    (0xA7CB, 0xA7CC),
    (0xA7CE, 0xA7CE),
    (0xA7D2, 0xA7D2),
    (0xA7D4, 0xA7D4),
    (0xA7DA, 0xA7DA),
    (0xA7DC, 0xA7DC),
    (0x10D50, 0x10D65),
    (0x16EA0, 0x16EB8),
];

/// Go's `unicode.ToLower`: the simple lowercase mapping, never more than one rune.
fn lower_rune(c: char) -> char {
    if GO_KEEPS_UPPER.iter().any(|&(lo, hi)| (lo..=hi).contains(&(c as u32))) {
        return c;
    }
    let mut it = c.to_lowercase();
    match (it.next(), it.next()) {
        (Some(l), None) => l,
        // Only U+0130 has a multi-char lowercase; Go's simple mapping is plain `i`.
        _ if c == '\u{130}' => 'i',
        _ => c,
    }
}

/// Go's `strings.ToLower`.
pub fn go_to_lower(s: &str) -> String {
    s.chars().map(lower_rune).collect()
}

/// Go's `unicode.ToUpper`: the simple uppercase mapping, never more than one rune. Lowercase
/// letters whose uppercase partner is newer than Go 1.26's tables stay as they are.
fn upper_rune(c: char) -> char {
    let mut it = c.to_uppercase();
    match (it.next(), it.next()) {
        (Some(u), None) if u != c && GO_KEEPS_UPPER.iter().any(|&(lo, hi)| (lo..=hi).contains(&(u as u32))) => c,
        (Some(u), None) => u,
        // Full mappings that expand; Go's simple mapping keeps the rune, except the Greek letters
        // with ypogegrammeni, whose simple uppercase is the prosgegrammeni form.
        _ => match c as u32 {
            r @ (0x1F80..=0x1F87 | 0x1F90..=0x1F97 | 0x1FA0..=0x1FA7) => char::from_u32(r + 8).unwrap_or(c),
            0x1FB3 => '\u{1FBC}',
            0x1FC3 => '\u{1FCC}',
            0x1FF3 => '\u{1FFC}',
            _ => c,
        },
    }
}

/// Go's `strings.ToUpper`.
pub fn go_to_upper(s: &str) -> String {
    s.chars().map(upper_rune).collect()
}

/// Go's `strings.EqualFold`: equality under simple Unicode case folding.
pub fn go_equal_fold(a: &str, b: &str) -> bool {
    let (mut x, mut y) = (a.chars(), b.chars());
    loop {
        match (x.next(), y.next()) {
            (None, None) => return true,
            (Some(r1), Some(r2)) => {
                if r1 == r2 {
                    continue;
                }
                let (lo, hi) = if r1 < r2 { (r1, r2) } else { (r2, r1) };
                if hi.is_ascii() {
                    if lo.is_ascii_uppercase() && hi as u32 == lo as u32 + 32 {
                        continue;
                    }
                    return false;
                }
                let mut r = simple_fold(lo);
                while r != lo && r < hi {
                    r = simple_fold(r);
                }
                if r != hi {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Expectations copied from the output of a Go 1.26.6 program printing strings.ToLower and
    // strings.EqualFold for these inputs.
    #[test]
    fn to_lower_matches_go() {
        let cases = [
            ("ı", "ı"),
            ("İ", "i"),
            ("ſ", "ſ"),
            ("\u{212A}", "k"),
            ("\u{212B}", "å"),
            ("Σ", "σ"),
            ("σ", "σ"),
            ("ς", "ς"),
            ("ΑΣ", "ασ"),
            ("Com.Foo.Mail", "com.foo.mail"),
            ("com.foo.maıl", "com.foo.maıl"),
            ("com.foo.İtem", "com.foo.item"),
            ("😀ABC", "😀abc"),
            ("ǅ", "ǆ"),
            ("ß", "ß"),
            ("ẞ", "ß"),
            ("µ", "µ"),
            ("Ω", "ω"),
        ];
        for (input, want) in cases {
            assert_eq!(go_to_lower(input), want, "ToLower({input:?})");
        }
    }

    #[test]
    fn equal_fold_matches_go() {
        let cases = [
            ("ı", "i", false),
            ("ı", "I", false),
            ("İ", "i", false),
            ("İ", "I", false),
            ("ſ", "s", true),
            ("ſ", "S", true),
            ("\u{212A}", "k", true),
            ("\u{212A}", "K", true),
            ("\u{212B}", "å", true),
            ("\u{212B}", "Å", true),
            ("σ", "ς", true),
            ("Σ", "ς", true),
            ("Σ", "σ", true),
            ("com.foo.mail", "COM.FOO.MAIL", true),
            ("com.foo.maıl", "com.foo.mail", false),
            ("ß", "ẞ", true),
            ("ß", "SS", false),
            ("😀", "😀", true),
            ("ǅ", "ǆ", true),
            ("ǅ", "Ǆ", true),
            ("µ", "μ", true),
            ("µ", "Μ", true),
            ("abc", "ab", false),
            ("İ", "i\u{307}", false),
        ];
        for (a, b, want) in cases {
            assert_eq!(go_equal_fold(a, b), want, "EqualFold({a:?}, {b:?})");
            assert_eq!(go_equal_fold(b, a), want, "EqualFold({b:?}, {a:?})");
        }
    }

    // Go 1.26.6 strings.ToUpper for these inputs.
    #[test]
    fn to_upper_matches_go() {
        let cases = [
            ("cpu (limit)", "CPU (LIMIT)"),
            ("ß", "ß"),
            ("ſ", "S"),
            ("ı", "I"),
            ("ǆ", "Ǆ"),
            ("ǅ", "Ǆ"),
            ("ς", "Σ"),
            ("ﬀ", "ﬀ"),
            ("ŉ", "ŉ"),
            ("\u{1F80}", "\u{1F88}"),
            ("\u{1FB3}", "\u{1FBC}"),
            ("µ", "Μ"),
            ("ɤ", "ɤ"),
            ("\u{A7CD}", "\u{A7CD}"),
        ];
        for (input, want) in cases {
            assert_eq!(go_to_upper(input), want, "ToUpper({input:?})");
        }
    }

    #[test]
    fn newer_unicode_uppercase_is_left_alone_like_go() {
        assert_eq!(go_to_lower("\u{10D50}"), "\u{10D50}");
        assert_eq!(go_to_lower("\u{A7CB}"), "\u{A7CB}");
    }
}
