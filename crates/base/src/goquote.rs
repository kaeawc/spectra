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

/// `unicode.IsPrint`: letters, marks, numbers, punctuation, symbols and the ASCII space. The
/// standard library has no category tables, so the rest is listed: controls, spaces, the format
/// (Cf) characters, private use and noncharacters. Unassigned code points count as printable.
pub fn is_print(c: char) -> bool {
    let u = c as u32;
    if u < 0x80 {
        return (0x20..0x7f).contains(&u);
    }
    !(c.is_control()
        || c.is_whitespace()
        || matches!(u, 0xa0 | 0x1680 | 0x2000..=0x200a | 0x2028 | 0x2029 | 0x202f | 0x205f | 0x3000)
        || matches!(
            u,
            0xad | 0x600..=0x605 | 0x61c | 0x6dd | 0x70f | 0x890 | 0x891 | 0x8e2 | 0x180e | 0x200b..=0x200f | 0x202a..=0x202e
                | 0x2060..=0x2064 | 0x2066..=0x206f | 0xfeff | 0xfff9..=0xfffb | 0x110bd | 0x110cd | 0x13430..=0x1343f
                | 0x1bca0..=0x1bca3 | 0x1d173..=0x1d17a | 0xe0001 | 0xe0020..=0xe007f
        )
        || matches!(u, 0xe000..=0xf8ff | 0xf0000..=0xffffd | 0x100000..=0x10fffd)
        || matches!(u, 0xfdd0..=0xfdef)
        || u & 0xfffe == 0xfffe)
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
