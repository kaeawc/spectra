//! Go's `redact.go`: the password masked in a DSN before it reaches reports or logs.

pub(crate) const REDACTED: &str = "[redacted]";

/// Go's `RedactDSN`: the password in a URL or libpq keyword DSN masked; input that cannot be
/// parsed is redacted whole rather than passed through.
pub fn redact_dsn(dsn: &str) -> String {
    if dsn.is_empty() {
        return String::new();
    }
    if let Some(out) = redact_mysql(dsn) {
        return out;
    }
    if has_url_scheme(dsn) {
        return redact_url(dsn).unwrap_or_else(|| REDACTED.into());
    }
    if dsn.contains('=') {
        return redact_keywords(dsn);
    }
    REDACTED.into()
}

/// Go's `hasURLScheme`: the text starts with a URL scheme and `://`. A keyword DSN that only
/// has `://` inside a value (`application_name=svc://x`) is not a URL.
pub(crate) fn has_url_scheme(s: &str) -> bool {
    let Some((scheme, _)) = s.split_once("://") else { return false };
    let mut chars = scheme.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic()) && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// Go's `redactMySQLDSN`: the password masked in go-sql-driver's native DSN,
/// `user:password@tcp(host:3306)/db?params`, which has no URL scheme. `None` when `dsn` is not
/// that form or carries no password. The split is the driver's `ParseDSN`: the last `/` ends the
/// address, the last `@` before it ends the credentials, and the first `:` in them starts the
/// password, so a password may hold `@`, `:` or `/`. Without a `/` the driver rejects the DSN as
/// missing the slash, but the error still names it, so the last `@` of the whole text ends the
/// credentials. The params are kept as written: the driver has no password parameter (an unknown
/// one becomes a session variable).
///
/// Two shapes share this punctuation and are left to their own redactors unless the text names a
/// driver network (`@tcp(` or `@unix(`), which neither a URL nor a libpq DSN has:
/// `postgres://u@db/x` and `host=db user=a@b dbname=a/b`. A native DSN that parses as a URL
/// (`app://s3cret@tcp(db)/o`, password `//s3cret`) is then read as native; a keyword-looking one
/// (`a=b:pw@tcp(db)/o`, user `a=b`) has its keyword secrets masked first.
pub(crate) fn redact_mysql(dsn: &str) -> Option<String> {
    let native = dsn.contains("@tcp(") || dsn.contains("@unix(");
    let keyword = opens_with_keyword(dsn);
    if !native && (keyword || has_url_scheme(dsn)) {
        return None;
    }
    let masked;
    let dsn = if keyword {
        masked = redact_keywords(dsn);
        masked.as_str()
    } else {
        dsn
    };
    let head = match dsn.rfind('/') {
        Some(0) => return None,
        Some(slash) => &dsn[..slash],
        None => dsn,
    };
    let at = head.rfind('@')?;
    let colon = head[..at].find(':')?;
    Some(format!("{}{REDACTED}{}", &dsn[..=colon], &dsn[at..]))
}

/// Go's `opensWithKeyword`: the text starts with `key=` where `key` is a libpq keyword (ASCII
/// letters, digits and underscores).
fn opens_with_keyword(dsn: &str) -> bool {
    let Some((key, _)) = dsn.trim_start_matches(is_keyword_space).split_once('=') else { return false };
    let key = key.trim_end_matches(is_keyword_space);
    !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// The libpq keywords whose values are masked (Go's `secretKeywords`).
const SECRET_KEYWORDS: [&str; 2] = ["password", "sslpassword"];

/// Go's `strings.EqualFold` against a lowercase ASCII `want`: the only non-ASCII characters whose
/// simple case-folding orbit holds an ASCII letter are the Kelvin sign (`k`) and the long s (`s`).
fn fold_eq(got: &str, want: &str) -> bool {
    let fold = |c: char| match c {
        '\u{212A}' => 'k',
        '\u{17F}' => 's',
        c => c.to_ascii_lowercase(),
    };
    got.chars().map(fold).eq(want.chars())
}

/// libpq's `isspace`: ASCII whitespace only (Go's `isKeywordSpace`).
fn is_keyword_space(c: char) -> bool {
    matches!(c, ' ' | '\t'..='\r')
}

/// One word of a libpq keyword DSN: `value` is as written (quotes included) and `None` for a bare
/// word with no `=`.
pub(crate) struct KeywordToken<'a> {
    pub(crate) key: &'a str,
    pub(crate) value: Option<&'a str>,
}

/// The words of a libpq keyword DSN: whitespace may surround `=`, a value is bare (ending at
/// whitespace) or single-quoted, and a backslash escapes the next character.
pub(crate) fn scan_keywords(dsn: &str) -> Vec<KeywordToken<'_>> {
    let mut out = Vec::new();
    let mut rest = dsn.trim_start_matches(is_keyword_space);
    while !rest.is_empty() {
        let Some(key_end) = rest.find(|c: char| c == '=' || is_keyword_space(c)) else {
            out.push(KeywordToken { key: rest, value: None });
            break;
        };
        let key = &rest[..key_end];
        let after_key = rest[key_end..].trim_start_matches(is_keyword_space);
        let Some(after_eq) = after_key.strip_prefix('=') else {
            out.push(KeywordToken { key, value: None });
            rest = rest[key_end..].trim_start_matches(is_keyword_space);
            continue;
        };
        let (value, tail) = split_keyword_value(after_eq.trim_start_matches(is_keyword_space));
        out.push(KeywordToken { key, value: Some(value) });
        rest = tail.trim_start_matches(is_keyword_space);
    }
    out
}

/// A keyword value as libpq reads it: quotes dropped and backslash escapes resolved.
pub(crate) fn unquote_keyword_value(raw: &str) -> String {
    let (quoted, body) = match raw.strip_prefix('\'') {
        Some(rest) => (true, rest),
        None => (false, raw),
    };
    let mut out = String::with_capacity(body.len());
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.extend(chars.next()),
            '\'' if quoted => break,
            c => out.push(c),
        }
    }
    out
}

/// Go's `redactKeywordDSN`: secret values masked, pairs rejoined with single spaces; a bare word
/// with no `=` is kept as written.
fn redact_keywords(dsn: &str) -> String {
    scan_keywords(dsn)
        .into_iter()
        .map(|t| match t.value {
            None => t.key.to_string(),
            Some(v) => {
                let secret = SECRET_KEYWORDS.iter().any(|k| fold_eq(t.key, k));
                format!("{}={}", t.key, if secret { REDACTED } else { v })
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Go's `splitKeywordValue`: one keyword value cut off the front of `s`, as written with its
/// quotes, and the text after it. An unterminated quote runs to the end of the string.
fn split_keyword_value(s: &str) -> (&str, &str) {
    let quoted = s.starts_with('\'');
    let b = s.as_bytes();
    let mut i = usize::from(quoted);
    while i < b.len() {
        match b[i] {
            b'\\' if i + 1 < b.len() => {
                i += 2;
                continue;
            }
            b'\'' if quoted => return s.split_at(i + 1),
            c if !quoted && is_keyword_space(c as char) => return s.split_at(i),
            _ => {}
        }
        i += 1;
    }
    (s, "")
}

/// Go's `redactURLDSN` for what `url.Parse` accepts: the scheme lowercased, and when the user
/// info has a password, the user name re-escaped and the password replaced. `None` is a parse
/// error.
fn redact_url(dsn: &str) -> Option<String> {
    if dsn.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let (scheme, rest) = dsn.split_once(':')?;
    let mut chars = scheme.chars();
    let first = chars.next()?;
    if !first.is_ascii_alphabetic() || !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) {
        return None;
    }
    let after = rest.strip_prefix("//")?;
    let end = after.find(['/', '?', '#']).unwrap_or(after.len());
    let (authority, tail) = after.split_at(end);
    let (userinfo, host) = match authority.rfind('@') {
        Some(i) => (Some(&authority[..i]), &authority[i + 1..]),
        None => (None, authority),
    };
    if !valid_host(host) {
        return None;
    }
    let lower = scheme.to_ascii_lowercase();
    let tail = redact_tail(tail)?;
    let tail = tail.as_str();
    let Some(userinfo) = userinfo else {
        // url.String writes "//" only before a host or a path.
        let path_empty = tail.split(['?', '#']).next().unwrap_or_default().is_empty();
        let slashes = if host.is_empty() && path_empty { "" } else { "//" };
        return Some(format!("{lower}:{slashes}{authority}{tail}"));
    };
    if !userinfo.chars().all(valid_userinfo_char) {
        return None;
    }
    match userinfo.split_once(':') {
        Some((user, pass)) => {
            unescape(pass)?;
            let user = escape_userinfo(&unescape(user)?);
            Some(format!("{lower}://{user}:{REDACTED}@{host}{tail}"))
        }
        None => {
            let user = escape_userinfo(&unescape(userinfo)?);
            Some(format!("{lower}://{user}@{host}{tail}"))
        }
    }
}

/// The URL query parameters whose values are masked (Go's `secretQueryKeys`).
const SECRET_QUERY_KEYS: [&str; 4] = ["password", "sslpassword", "tlscertificatekeyfilepassword", "sslclientcertificatekeypassword"];

/// The text after the authority (`/path?query`) with the query's secret values masked. The query
/// starts at the first `?` and runs to the end: `#` is not a separator (Go's `redactURLDSN`).
/// `None` is a key that is not valid percent-encoding, which redacts the whole DSN.
fn redact_tail(tail: &str) -> Option<String> {
    let Some((before, query)) = tail.split_once('?') else {
        return Some(tail.to_string());
    };
    Some(format!("{before}?{}", redact_query(query)?))
}

/// Go's `redactQuery`: the value of each secret parameter masked, every other parameter, the
/// order and the separators kept as written. Parameters end at `&` or `;` only, so a secret value
/// runs through any `#`; keys are percent-decoded and compared with Unicode case folding.
fn redact_query(query: &str) -> Option<String> {
    let mut out = String::with_capacity(query.len());
    let mut rest = query;
    while !rest.is_empty() {
        let end = rest.find(['&', ';']).unwrap_or(rest.len());
        let (param, after) = rest.split_at(end);
        match param.split_once('=') {
            Some((raw_key, _)) => {
                let key = unescape(raw_key)?;
                out.push_str(raw_key);
                if SECRET_QUERY_KEYS.iter().any(|k| fold_eq(&key, k)) {
                    out.push('=');
                    out.push_str(REDACTED);
                } else {
                    out.push_str(&param[raw_key.len()..]);
                }
            }
            None => out.push_str(param),
        }
        let sep_len = after.chars().next().map_or(0, char::len_utf8);
        out.push_str(&after[..sep_len]);
        rest = &after[sep_len..];
    }
    Some(out)
}

fn valid_userinfo_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "-._:~!$&'()*+,;=%@".contains(c)
}

/// The port after the host, when there is one, is digits only (Go's `validOptionalPort`).
pub(crate) fn valid_host(host: &str) -> bool {
    let port = if let Some(v6) = host.strip_prefix('[') {
        match v6.find(']') {
            Some(i) => &v6[i + 1..],
            None => return false,
        }
    } else {
        match host.rfind(':') {
            Some(i) => &host[i..],
            None => "",
        }
    };
    match port.strip_prefix(':') {
        Some(digits) => digits.bytes().all(|b| b.is_ascii_digit()),
        None => port.is_empty(),
    }
}

pub(crate) fn unescape(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            // from_str_radix would also take a leading "+".
            if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// Go's `escape(s, encodeUserPassword)`.
fn escape_userinfo(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        let keep = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'$' | b'&' | b'+' | b',' | b';' | b'=');
        if keep {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
