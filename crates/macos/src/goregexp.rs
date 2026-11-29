//! Go's `regexp.Compile` over the `regex` crate: both take RE2 syntax. A pattern that fails
//! reports Go's `error parsing regexp: <code>: `<expr>`` text for the errors a typed filter
//! hits (unclosed brackets and groups, a stray `)`, a repetition with nothing to repeat, stacked
//! repetition operators, a repeat count out of range, a backwards class range, a bad capture
//! name). The stacked, count, range and name errors are Go's alone (the `regex` crate accepts
//! `a**`, for one), so [`syntax_error`] finds them first, as Go's parser would.

pub use regex::Regex;

/// Compiles `pattern` as Go's `regexp.Compile` does; `Err` is Go's error text.
pub fn compile(pattern: &str) -> Result<Regex, String> {
    let mut literal_braces = Vec::new();
    if let Some((code, expr)) = syntax_error(pattern, &mut literal_braces) {
        return Err(format!("error parsing regexp: {code}: `{expr}`"));
    }
    if literal_braces.is_empty() {
        return Regex::new(pattern).map_err(|e| go_error(pattern, &e.to_string()));
    }
    // A `{` that Go does not read as a repeat (`{01}`, `{,5}`, `{x`) is a literal there, and the
    // `regex` crate would read some of those as a repeat and reject others.
    let mut escaped = String::with_capacity(pattern.len() + literal_braces.len());
    let mut from = 0;
    for at in literal_braces {
        escaped.push_str(&pattern[from..at]);
        escaped.push('\\');
        from = at;
    }
    escaped.push_str(&pattern[from..]);
    Regex::new(&escaped).map_err(|e| go_error(pattern, &e.to_string()))
}

/// The first error Go's parser raises that the `regex` crate does not: `(code, expr)` as Go's
/// `syntax.Error` has them. Anything else (an unclosed class or group, a missing argument) is
/// left to the crate's own error. `literal_braces` collects where a `{` outside a class or escape
/// is no repeat to Go.
fn syntax_error(p: &str, literal_braces: &mut Vec<usize>) -> Option<(&'static str, String)> {
    let b = p.as_bytes();
    let (mut i, mut last_repeat) = (0, None::<usize>);
    while i < b.len() {
        let mut repeat = None;
        match b[i] {
            b'\\' => {
                if b.get(i + 1) == Some(&b'Q') {
                    i = p[i..].find("\\E").map_or(b.len(), |e| i + e + 2);
                } else {
                    i += 1 + p[i + 1..].chars().next().map_or(0, char::len_utf8);
                }
            }
            b'[' => match class_end(p, i) {
                Ok(Some(end)) => i = end,
                Ok(None) => return None,
                Err(e) => return Some(e),
            },
            b'(' => {
                i += 1;
                if b.get(i) == Some(&b'?') {
                    i += 1;
                    let named = if p[i..].starts_with("P<") {
                        Some(2)
                    } else if p[i..].starts_with('<') {
                        Some(1)
                    } else {
                        None
                    };
                    if let Some(skip) = named {
                        let open = i - 2;
                        let Some(end) = p[i + skip..].find('>') else { return Some(("invalid named capture", p[open..].to_string())) };
                        let name = &p[i + skip..i + skip + end];
                        if name.is_empty() || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') {
                            return Some(("invalid named capture", p[open..i + skip + end + 1].to_string()));
                        }
                    }
                }
            }
            b'*' | b'+' | b'?' => {
                let start = i;
                i += 1;
                if b.get(i) == Some(&b'?') {
                    i += 1;
                }
                if let Some(prev) = last_repeat {
                    return Some(("invalid nested repetition operator", p[prev..i].to_string()));
                }
                repeat = Some(start);
            }
            b'{' => match parse_repeat(&p[i..]) {
                Some((min, max, len)) => {
                    let start = i;
                    if min > 1000 || max > 1000 || (max >= 0 && min > max) {
                        return Some(("invalid repeat count", p[start..start + len].to_string()));
                    }
                    i += len;
                    if b.get(i) == Some(&b'?') {
                        i += 1;
                    }
                    if let Some(prev) = last_repeat {
                        return Some(("invalid nested repetition operator", p[prev..i].to_string()));
                    }
                    repeat = Some(start);
                }
                None => {
                    literal_braces.push(i);
                    i += 1;
                }
            },
            _ => i += p[i..].chars().next().map_or(1, char::len_utf8),
        }
        last_repeat = repeat;
    }
    None
}

/// Where the class opening at `p[open]` ends, or an error for a backwards range. `Ok(None)` when it
/// is never closed, which the `regex` crate reports.
fn class_end(p: &str, open: usize) -> Result<Option<usize>, (&'static str, String)> {
    let b = p.as_bytes();
    let mut i = open + 1;
    if b.get(i) == Some(&b'^') {
        i += 1;
    }
    let mut first = true;
    while i < b.len() {
        match b[i] {
            b']' if !first => return Ok(Some(i + 1)),
            b'[' if b.get(i + 1) == Some(&b':') => i = p[i..].find(":]").map_or(b.len(), |e| i + e + 2),
            b'\\' => i += 1 + p[i + 1..].chars().next().map_or(0, char::len_utf8),
            _ => {
                let Some(lo) = p[i..].chars().next() else { return Ok(None) };
                let after = i + lo.len_utf8();
                if b.get(after) == Some(&b'-')
                    && let Some(hi) = p[after + 1..].chars().next()
                    && hi != ']'
                    && hi != '\\'
                    && lo > hi
                {
                    return Err(("invalid character class range", format!("{lo}-{hi}")));
                }
                i = after;
            }
        }
        first = false;
    }
    Ok(None)
}

/// Go's `parseRepeat`: `{n}`, `{n,}` or `{n,m}` at the start of `s` as `(min, max, length)`, where
/// `max` is -1 for no limit; `None` when it is not a repeat (the `{` is then a literal). A number
/// of 100,000,000 or more reads as out of range, and one with a leading zero (`{01}`) is no repeat.
fn parse_repeat(s: &str) -> Option<(i64, i64, usize)> {
    let b = s.as_bytes();
    let number = |from: usize| -> Option<(i64, usize)> {
        let digits = b[from..].iter().take_while(|c| c.is_ascii_digit()).count();
        (digits > 0 && !(digits > 1 && b[from] == b'0'))
            .then(|| (s[from..from + digits].parse::<i64>().unwrap_or(i64::MAX).min(100_000_000), from + digits))
    };
    let (min, mut i) = number(1)?;
    let mut max = min;
    if b.get(i) == Some(&b',') {
        i += 1;
        match number(i) {
            Some((m, next)) => (max, i) = (m, next),
            None => max = -1,
        }
    }
    (b.get(i) == Some(&b'}')).then_some((min, max, i + 1))
}

/// Go's `syntax.Error` text for the Rust error `msg` on `pattern`.
fn go_error(pattern: &str, msg: &str) -> String {
    let kind = msg.lines().rev().find_map(|l| l.trim().strip_prefix("error: ")).unwrap_or(msg);
    let (code, expr) = match kind {
        "unclosed character class" => ("missing closing ]", pattern.rfind('[').map_or(pattern, |i| &pattern[i..]).to_string()),
        "unclosed group" => ("missing closing )", pattern.to_string()),
        "unopened group" => ("unexpected )", pattern.to_string()),
        "repetition operator missing expression" => ("missing argument to repetition operator", first_repetition(pattern)),
        "incomplete escape sequence, reached end of pattern prematurely" => ("trailing backslash at end of expression", String::new()),
        k if k.starts_with("unrecognized escape sequence") => ("invalid escape sequence", bad_escape(pattern)),
        _ => ("invalid regexp", pattern.to_string()),
    };
    format!("error parsing regexp: {code}: `{expr}`")
}

fn first_repetition(pattern: &str) -> String {
    pattern.chars().find(|c| matches!(c, '*' | '+' | '?' | '{')).map(String::from).unwrap_or_default()
}

fn bad_escape(pattern: &str) -> String {
    let b: Vec<char> = pattern.chars().collect();
    let mut i = 0;
    while i + 1 < b.len() {
        if b[i] == '\\' {
            if !b[i + 1].is_ascii_alphanumeric() || "aAbBdDfnprsStvwWxzQEPpU0123456789".contains(b[i + 1]) {
                i += 2;
                continue;
            }
            return format!("\\{}", b[i + 1]);
        }
        i += 1;
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_read_like_go() {
        assert_eq!(compile("[").err().as_deref(), Some("error parsing regexp: missing closing ]: `[`"));
        assert_eq!(compile("a(b").err().as_deref(), Some("error parsing regexp: missing closing ): `a(b`"));
        assert_eq!(compile("a)").err().as_deref(), Some("error parsing regexp: unexpected ): `a)`"));
        assert_eq!(compile("*a").err().as_deref(), Some("error parsing regexp: missing argument to repetition operator: `*`"));
        assert!(compile(r"Example.*1\.2").is_ok_and(|r| r.is_match("ExampleTool 1.2.3")));
        // Go's alone: the regex crate takes these.
        for (pattern, want) in [
            ("a**", "invalid nested repetition operator: `**`"),
            ("a+*", "invalid nested repetition operator: `+*`"),
            ("a*?*", "invalid nested repetition operator: `*?*`"),
            ("a**?", "invalid nested repetition operator: `**?`"),
            ("a?*", "invalid nested repetition operator: `?*`"),
            ("a{2}*", "invalid nested repetition operator: `{2}*`"),
            ("a*{2}", "invalid nested repetition operator: `*{2}`"),
            ("a{2,1}", "invalid repeat count: `{2,1}`"),
            ("x{1001}", "invalid repeat count: `{1001}`"),
            ("x{1,1001}?", "invalid repeat count: `{1,1001}`"),
            ("(?P<n", "invalid named capture: `(?P<n`"),
            ("a(?P<>x)", "invalid named capture: `(?P<>`"),
            ("(?P<a-b>x)", "invalid named capture: `(?P<a-b>`"),
            ("[z-a]", "invalid character class range: `z-a`"),
            ("[a-c0-9x-b]", "invalid character class range: `x-b`"),
        ] {
            assert_eq!(compile(pattern).err().as_deref(), Some(format!("error parsing regexp: {want}").as_str()), "{pattern}");
        }
        for ok in [
            "a*?",
            "a+?",
            "a??",
            "a{2}?",
            "a{1000}",
            "a{0}",
            "a{0,5}",
            "a*{01}",
            "x{01,1001}",
            "x{1,01}",
            "x{00}",
            "[a-z]",
            "[]a-]",
            "[^]a]",
            "[[:alpha:]-z]",
            r"\**",
            "(?i)a",
            "(?:a)*",
            "(?P<name_1>a)",
            "a|*",
        ] {
            if let Err(e) = compile(ok) {
                assert!(ok == "a|*" && e.contains("missing argument"), "{ok}: {e}");
            }
        }
    }

    #[test]
    fn a_brace_that_is_no_repeat_to_go_is_a_literal() {
        for (pattern, hit, miss) in
            [("x{01}", "x{01}", "x"), ("a*{01}", "aa{01}", "aab"), ("x{01,1001}", "x{01,1001}", "x"), ("x{1,01}", "x{1,01}", "x")]
        {
            let re = compile(pattern).unwrap_or_else(|e| panic!("{pattern}: {e}"));
            assert!(re.is_match(hit), "{pattern} misses {hit:?}");
            assert!(!re.is_match(miss), "{pattern} matches {miss:?}");
        }
        assert!(compile("x{2}").is_ok_and(|re| re.is_match("xx") && !re.is_match("x{2}")));
    }
}
