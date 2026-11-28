//! Go's `regexp.Compile` over the `regex` crate: both take RE2 syntax. A pattern that fails
//! reports Go's `error parsing regexp: <code>: `<expr>`` text for the errors a typed filter
//! hits (unclosed brackets and groups, a stray `)`, a repetition with nothing to repeat).

pub use regex::Regex;

/// Compiles `pattern` as Go's `regexp.Compile` does; `Err` is Go's error text.
pub fn compile(pattern: &str) -> Result<Regex, String> {
    Regex::new(pattern).map_err(|e| go_error(pattern, &e.to_string()))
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
    }
}
