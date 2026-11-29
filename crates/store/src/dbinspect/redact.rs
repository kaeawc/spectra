//! Go's `redact.go`: the password masked in a DSN before it reaches reports or logs.

pub(crate) const REDACTED: &str = "[redacted]";

/// Go's `RedactDSN`: the password in a URL or libpq keyword DSN masked; input that cannot be
/// parsed is redacted whole rather than passed through.
pub fn redact_dsn(dsn: &str) -> String {
    if dsn.is_empty() {
        return String::new();
    }
    if dsn.contains("://") {
        return redact_url(dsn).unwrap_or_else(|| REDACTED.into());
    }
    if dsn.contains('=') {
        return redact_keywords(dsn);
    }
    REDACTED.into()
}

/// Go's `redactKeywordDSN`: `password=...` fields masked, fields rejoined with single spaces.
fn redact_keywords(dsn: &str) -> String {
    dsn.split_whitespace()
        .map(|f| match f.split_once('=') {
            Some((key, _)) if key.eq_ignore_ascii_case("password") => format!("{key}={REDACTED}"),
            _ => f.to_string(),
        })
        .collect::<Vec<_>>()
        .join(" ")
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
