//! Go's `strconv.Quote` and `strconv.QuoteRune` (the `%q` verb), with `unicode.IsPrint`, so
//! a quoted value reads as the Go build prints it.

use std::fmt::Write as _;

/// `strconv.Quote` (Go's `%q` of a string): double quotes, `\a \b \f \n \r \t \v`, `\xNN` for
/// other ASCII controls and DEL, `\uNNNN` or `\UNNNNNNNN` for runes Go does not print.
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    quote_into(&mut out, s);
    out
}

/// [`quote`], appended to `out`.
pub fn quote_into(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            _ => escape(out, c),
        }
    }
    out.push('"');
}

/// `strconv.QuoteRune` (Go's `%q` of a rune): single quotes, escaped as [`quote`] escapes.
pub fn quote_rune(c: char) -> String {
    let mut out = String::from("'");
    match c {
        '\'' => out.push_str("\\'"),
        _ => escape(&mut out, c),
    }
    out.push('\'');
    out
}

/// One rune of a quoted literal other than its own delimiter.
fn escape(out: &mut String, c: char) {
    match c {
        '\\' => out.push_str("\\\\"),
        '\u{7}' => out.push_str("\\a"),
        '\u{8}' => out.push_str("\\b"),
        '\u{c}' => out.push_str("\\f"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        '\u{b}' => out.push_str("\\v"),
        c if c < ' ' || c == '\u{7f}' => {
            let _ = write!(out, "\\x{:02x}", c as u32);
        }
        c if is_print(c) => out.push(c),
        c if (c as u32) < 0x10000 => {
            let _ = write!(out, "\\u{:04x}", c as u32);
        }
        c => {
            let _ = write!(out, "\\U{:08x}", c as u32);
        }
    }
}

/// Go 1.26's `unicode.IsPrint`: assigned letters, marks, numbers, punctuation, symbols and the
/// ASCII space, from a table generated with Go (std has no category tables). Unassigned code
/// points are not printable.
pub fn is_print(c: char) -> bool {
    let u = c as u32;
    if u < 0x80 {
        return (0x20..0x7f).contains(&u);
    }
    print_table_contains(crate::goquote_print::PRINT, u)
}

/// Whether `u` falls in one of `table`'s sorted, disjoint inclusive ranges.
fn print_table_contains(table: &[(u32, u32)], u: u32) -> bool {
    let i = table.partition_point(|&(_, hi)| hi < u);
    table.get(i).is_some_and(|&(lo, _)| lo <= u)
}

#[cfg(test)]
mod tests {
    use super::*;

    // From the CLI flag port (goconv).
    #[test]
    fn quote_matches_go() {
        assert_eq!(quote("0"), r#""0""#);
        assert_eq!(quote(""), r#""""#);
        assert_eq!(quote("a\"b\\c"), r#""a\"b\\c""#);
        assert_eq!(quote("\n\t\x07\x01\x7f"), r#""\n\t\a\x01\x7f""#);
        assert_eq!(quote("héllo ☺"), "\"héllo ☺\"");
        assert_eq!(quote("\u{a0}\u{200b}\u{85}"), r#""\u00a0\u200b\u0085""#);
    }

    // From the MCP wire port.
    #[test]
    fn quote_is_go_percent_q() {
        assert_eq!(quote("<a&b>\u{2028}é\u{1}"), r#""<a&b>\u2028é\x01""#);
        assert_eq!(quote("tab\there \"q\" \\"), r#""tab\there \"q\" \\""#);
        assert_eq!(quote("\u{feff}\u{a0}"), r#""\ufeff\u00a0""#);
    }

    // Runes the narrower copies printed and Go escapes.
    #[test]
    fn quote_escapes_what_go_does_not_print() {
        assert_eq!(quote("\u{600}\u{e000}\u{fdd0}\u{fffe}\u{2028}\u{3000}"), r#""\u0600\ue000\ufdd0\ufffe\u2028\u3000""#);
        assert_eq!(quote("\u{e0001}\u{10fffd}"), r#""\U000e0001\U0010fffd""#);
        assert_eq!(quote("\u{1f600}\u{301}"), "\"\u{1f600}\u{301}\"");
    }

    #[test]
    fn unassigned_code_points_are_escaped_as_in_go() {
        // strconv.Quote under Go 1.26 (Unicode 15.0).
        assert_eq!(quote("\u{378}"), r#""\u0378""#);
        assert_eq!(quote("\u{2ebf0}"), r#""\U0002ebf0""#, "assigned only in Unicode 15.1");
        assert_eq!(quote("a\u{a0}b"), r#""a\u00a0b""#);
        assert_eq!(quote("\u{e9}\u{263a}\u{1fae8}\u{e01ef}"), "\"\u{e9}\u{263a}\u{1fae8}\u{e01ef}\"");
        assert_eq!(quote("\u{2028}"), r#""\u2028""#);
        assert_eq!(quote_rune(char::from(0x07)), r"'\a'");
        assert_eq!(quote_rune(char::from(0xc3)), "'\u{c3}'");
        assert_eq!(quote_rune(char::from(0xa0)), r"'\u00a0'");
    }

    #[test]
    fn protocol_keeps_the_same_print_table() {
        assert_eq!(include_str!("goquote_print.rs"), include_str!("../../protocol/src/goquote_print.rs"));
    }

    #[test]
    fn the_print_table_is_sorted_and_disjoint() {
        let t = crate::goquote_print::PRINT;
        assert!(t.iter().all(|&(lo, hi)| lo <= hi) && t.windows(2).all(|w| w[0].1 + 1 < w[1].0));
        assert!(!print_table_contains(t, 0x80) && print_table_contains(t, 0xa1) && print_table_contains(t, 0x377));
        assert!(!print_table_contains(t, 0x378) && !print_table_contains(t, 0x10ffff));
    }

    #[test]
    fn quote_rune_matches_go() {
        assert_eq!(quote_rune('A'), "'A'");
        assert_eq!(quote_rune('\u{1}'), r"'\x01'");
        assert_eq!(quote_rune('\n'), r"'\n'");
        assert_eq!(quote_rune('\''), r"'\''");
        assert_eq!(quote_rune('"'), "'\"'");
        assert_eq!(quote_rune('\\'), r"'\\'");
        assert_eq!(quote_rune('é'), "'é'");
        assert_eq!(quote_rune('\u{2028}'), r"'\u2028'");
        assert_eq!(quote_rune('\u{e0001}'), r"'\U000e0001'");
    }
}
