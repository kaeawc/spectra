//! Go's `redact.go`: the password masked in a DSN before it reaches reports or logs.

pub(crate) const REDACTED: &str = "[redacted]";

/// Go's `RedactDSN`: the password in a URL, libpq keyword or go-sql-driver native DSN masked. It
/// does not choose one form: every redactor whose pattern appears runs, each leaves `[redacted]`
/// alone, and a secret it cannot confidently bound redacts the whole DSN.
///
/// - a `jdbc:` prefix: the rest is redacted as its own DSN, and the `;key=value` properties some
///   JDBC drivers use are masked too;
/// - a `scheme://` prefix: the URL userinfo password and the secret query keys;
/// - any `password=` or `sslpassword=` pair, whatever the first key is;
/// - the native `user:password@net(addr)/db` split.
///
/// Input that cannot be parsed is redacted whole rather than passed through. A final safety net
/// redacts the whole DSN when the result still holds a credential separator or secret-looking key
/// that no redactor masked (see `holds_credential`).
pub fn redact_dsn(dsn: &str) -> String {
    let out = redact_dsn_parts(dsn);
    if holds_credential(&out) { REDACTED.into() } else { out }
}

fn redact_dsn_parts(dsn: &str) -> String {
    if dsn.is_empty() {
        return String::new();
    }
    if let Some(rest) = cut_jdbc_prefix(dsn) {
        return format!("{}{}", &dsn[..dsn.len() - rest.len()], redact_jdbc_rest(rest));
    }
    let schemed = has_url_scheme(dsn);
    let native = schemed && native_url(dsn);
    let mut out = dsn.to_string();
    if schemed && !native {
        match redact_as_url(dsn) {
            Some(url) => out = url,
            None => return REDACTED.into(),
        }
    }
    if let Some(masked) = redact_keyword_secrets(&out) {
        out = masked;
    }
    if schemed && !native { out } else { redact_native_or_keyword(dsn, out, native) }
}

/// Go's `redactAsURL`: a `scheme://` DSN read as a URL. `None` when the credentials cannot be
/// bounded or the URL cannot be parsed.
fn redact_as_url(dsn: &str) -> Option<String> {
    if native_marker_in_url_path(dsn) {
        return None;
    }
    redact_url(&bind_userinfo(dsn)?)
}

/// Go's `redactNativeOrKeyword`: a DSN that is not read as a URL, where `out` is `dsn` with its
/// keyword secrets already masked and `native` says a `scheme://` text is really a native DSN.
fn redact_native_or_keyword(dsn: &str, mut out: String, native: bool) -> String {
    if native {
        // The URL redactor skipped this text, so its `?key=value` tail gets the secret keys masked
        // here.
        match redact_trailing_query(&out) {
            Some(masked) => out = masked,
            None => return REDACTED.into(),
        }
    }
    match mask_mysql(&out) {
        MySqlMask::FailClosed => return REDACTED.into(),
        MySqlMask::Masked(masked) => return masked,
        MySqlMask::Skip => {}
    }
    if native {
        out
    } else if dsn.contains('=') {
        redact_keywords(&out)
    } else {
        REDACTED.into()
    }
}

/// Go's `cutJDBCPrefix`: the text after a case-insensitive `jdbc:` prefix.
pub(crate) fn cut_jdbc_prefix(s: &str) -> Option<&str> {
    let (head, rest) = s.split_at_checked("jdbc:".len())?;
    head.eq_ignore_ascii_case("jdbc:").then_some(rest)
}

/// Go's `redactJDBCRest`: the text after a `jdbc:` prefix redacted as its own DSN. Some JDBC URLs
/// append `;key=value` properties to the host (`sqlserver://h:1433;databaseName=x;password=s3cret`):
/// the text before the first `;` (when no `?` query has started) is redacted as a DSN and the
/// properties get their secret keys masked. An `@` among the properties could belong to a password holding `;`, so that redacts the
/// whole text, as does a key that is not valid percent-encoding.
fn redact_jdbc_rest(rest: &str) -> String {
    // Without a `;` or inside a query, where `;` is a parameter separator that `redact_query` reads.
    let Some((head, props)) = rest.split_once(';').filter(|(head, _)| !head.contains('?')) else { return redact_dsn_parts(rest) };
    if props.contains('@') {
        return REDACTED.into();
    }
    match redact_query(props, true) {
        Some(props) => format!("{};{props}", redact_dsn_parts(head)),
        None => REDACTED.into(),
    }
}

/// Go's `redactTrailingQuery`: the secret keys of the `?key=value&...` tail of a `scheme://` text
/// that is not read as a URL masked. `None` is a key that is not valid percent-encoding.
fn redact_trailing_query(s: &str) -> Option<String> {
    let Some((head, query)) = s.split_once('?') else { return Some(s.to_string()) };
    Some(format!("{head}?{}", redact_query(query, false)?))
}

/// Go's `bindUserinfo`: the userinfo of a `scheme://` DSN read as libpq does, with `#` and `?` as
/// ordinary characters, where `url.Parse` would end the authority at either. libpq stops at the
/// first `@`; this runs to the last one before the first `/`, which masks at least as much. A password such as `2024#s3cret` or `?s3cret` is then masked instead of being read as a
/// port plus a fragment or query. `None` when the user name itself holds `#` or `?`, or there is no
/// password to mask (`mysql://a?x=b@tcp(db)/o`), or the text after that `@` is not just a host: the
/// credentials cannot be bounded.
fn bind_userinfo(dsn: &str) -> Option<String> {
    let rest = dsn.split_once("://").unwrap_or_default().1;
    let span = &rest[..rest.find('/').unwrap_or(rest.len())];
    let Some(at) = span.rfind('@').filter(|&at| span[..at].contains(['?', '#'])) else {
        return Some(dsn.to_string());
    };
    let (user, _) = span[..at].split_once(':')?;
    if user.contains(['?', '#']) {
        return None;
    }
    // Past the `@` only a host may follow. Query parameters there are a query the `@` was found
    // inside (`h:5432?application_name=a@b&password=s3cret`), which libpq reads as a query, so the
    // credentials cannot be bounded.
    if span[at + 1..].contains(['?', '#', '&', ';', '=']) {
        return None;
    }
    Some(format!("{}{user}:{REDACTED}{}", &dsn[..dsn.len() - rest.len()], &rest[at..]))
}

/// Go's `hasURLScheme`: the text starts with a URL scheme and `://`. A keyword DSN that only
/// has `://` inside a value (`application_name=svc://x`) is not a URL.
pub(crate) fn has_url_scheme(s: &str) -> bool {
    let Some((scheme, _)) = s.split_once("://") else { return false };
    let mut chars = scheme.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic()) && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// Go's `nativeMarkers`: the driver networks go-sql-driver's DSN names after the credentials.
/// Neither a URL nor a libpq DSN has `@tcp(` or `@unix(`.
const NATIVE_MARKERS: [&str; 2] = ["@tcp(", "@unix("];

/// Go's `lastNativeMarker`: the index of the `@` of the last native marker in `s`.
fn last_native_marker(s: &str) -> Option<usize> {
    NATIVE_MARKERS.iter().filter_map(|m| s.rfind(m)).max()
}

/// Go's `nativeURL`: a `scheme://` text that is really a native DSN whose user name is the scheme
/// and whose password starts with `//` (`app://s3cret@tcp(db)/o`): it names a driver network, and
/// either the scheme is no database scheme or the URL host holds a `(`, which no host does.
fn native_url(dsn: &str) -> bool {
    if last_native_marker(dsn).is_none() {
        return false;
    }
    let (scheme, rest) = dsn.split_once("://").unwrap_or_default();
    if !is_database_scheme(scheme) {
        return true;
    }
    let authority = &rest[..authority_end(rest)];
    authority[authority.rfind('@').map_or(0, |i| i + 1)..].contains('(')
}

fn is_database_scheme(scheme: &str) -> bool {
    let lower = scheme.to_ascii_lowercase();
    let base = lower.split('+').next().unwrap_or_default();
    matches!(base, "postgres" | "postgresql" | "mysql" | "sqlite" | "file" | "mongodb" | "redis" | "rediss")
}

/// Go's `authorityEnd`: where the URL authority in `rest` (the text after `://`) ends.
fn authority_end(rest: &str) -> usize {
    rest.find(['/', '?', '#']).unwrap_or(rest.len())
}

/// Go's `nativeMarkerInURLPath`: a database URL names a driver network where only a credential
/// could, past the authority and outside a query parameter that has a key
/// (`?application_name=a@tcp(b)` is a value, while `/cret@tcp(db)/o` is the tail of a native DSN
/// whose password holds a `/`). `redact_dsn` redacts such a DSN whole.
fn native_marker_in_url_path(dsn: &str) -> bool {
    if last_native_marker(dsn).is_none() {
        return false;
    }
    let rest = dsn.split_once("://").unwrap_or_default().1;
    let end = dsn.len() - rest.len() + authority_end(rest);
    let query = dsn.find('?');
    NATIVE_MARKERS.iter().flat_map(|m| dsn.match_indices(m).map(|(at, _)| at)).any(|at| {
        if at < end {
            false
        } else if query.is_none_or(|q| at < q) {
            true
        } else {
            !dsn[dsn[..at].rfind(['?', '&', ';']).map_or(0, |i| i + 1)..at].contains('=')
        }
    })
}

/// Go's `mysqlStatus`.
#[derive(Debug, PartialEq)]
enum MySqlMask {
    /// Not a native DSN, or no password in it.
    Skip,
    Masked(String),
    /// It names a driver network but the credentials cannot be bounded.
    FailClosed,
}

/// Go's `maskMySQLDSN`: the password masked in go-sql-driver's native DSN,
/// `user:password@tcp(host:3306)/db?params`, which has no URL scheme. The split is the driver's
/// `ParseDSN`: the last `/` ends the address, the last `@` before it ends the credentials, and
/// the first `:` in them starts the password, so a password may hold `@`, `:` or `/`. Without a
/// `/` the driver rejects the DSN as missing the slash, but the error still names it, so the last
/// `@` of the whole text ends the credentials. Everything else is kept as written. The driver has
/// no password parameter (an unknown one becomes a session variable), so `redact_dsn` masks the
/// params on its own.
///
/// A text that names a driver network (`@tcp(` or `@unix(`) is native whatever else it looks
/// like; the driver and the last network must then agree on where the credentials end
/// (`app:s3/cret@tcp(db)?x=1` does not: the driver would cut inside the password), or it fails
/// closed. Any other text is native when a `:` comes before the `@` that ends the credentials,
/// which covers a user name holding `=` (`a=b:s3cret@/db`) and a DSN that also has a `password=`
/// pair (`app:s3cret@/db password=x`). A libpq DSN, where every word is `key=value`, is left alone
/// when whitespace separates that `:` from the `@` (`host=db:5432 user=a@b.c`): they are in
/// different values.
fn mask_mysql(dsn: &str) -> MySqlMask {
    let marker = last_native_marker(dsn);
    let head = dsn.rfind('/').map_or(dsn, |slash| &dsn[..slash]);
    let Some(at) = head.rfind('@').filter(|&at| marker.is_none_or(|m| at >= m)) else {
        return if marker.is_some() { MySqlMask::FailClosed } else { MySqlMask::Skip };
    };
    let Some(colon) = head[..at].find(':') else { return MySqlMask::Skip };
    if marker.is_none() && head[colon..at].contains(is_keyword_space) && keyword_shaped(dsn) {
        return MySqlMask::Skip;
    }
    MySqlMask::Masked(format!("{}{REDACTED}{}", &dsn[..=colon], &dsn[at..]))
}

/// Whether Go's `isMySQLDSNWithPassword` holds: `value` is a native DSN with a password in it, or
/// one whose credentials cannot be bounded.
pub(crate) fn mysql_dsn_needs_redaction(value: &str) -> bool {
    mask_mysql(value) != MySqlMask::Skip
}

/// Go's `keywordShaped`: every word of `dsn` is `key=value` with a key that holds none of the
/// characters of a native DSN's credentials.
fn keyword_shaped(dsn: &str) -> bool {
    let words = scan_keywords(dsn);
    !words.is_empty() && words.iter().all(|w| w.value.is_some() && !w.key.contains([':', '@', '/']))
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
#[cfg(feature = "db")]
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

/// Go's `redactKeywordSecrets`: the value of every `password=` or `sslpassword=` pair masked,
/// whatever the other words are, and the rest kept as written. `None` when there is none.
fn redact_keyword_secrets(dsn: &str) -> Option<String> {
    let base = dsn.as_ptr() as usize;
    let mut out = String::with_capacity(dsn.len());
    let mut last = 0;
    let mut found = false;
    for t in scan_keywords(dsn) {
        let Some(value) = t.value else { continue };
        if !SECRET_KEYWORDS.iter().any(|k| fold_eq(t.key, k)) {
            continue;
        }
        // `value` is a slice of `dsn`, so its offset is the difference of the two addresses.
        let start = value.as_ptr() as usize - base;
        out.push_str(&dsn[last..start]);
        out.push_str(REDACTED);
        last = start + value.len();
        found = true;
    }
    found.then(|| {
        out.push_str(&dsn[last..]);
        out
    })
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
    // url.Parse unescapes the path and the fragment, and a bad escape is an error.
    let before_query = tail.split('?').next().unwrap_or_default();
    let (path, fragment) = before_query.split_once('#').unwrap_or((before_query, ""));
    unescape(path)?;
    unescape(fragment)?;
    let tail = redact_tail(tail)?;
    let tail = tail.as_str();
    let Some(userinfo) = userinfo else {
        // url.String writes "//" only before a host or a path.
        let path_empty = tail.split(['?', '#']).next().unwrap_or_default().is_empty();
        let slashes = if host.is_empty() && path_empty { "" } else { "//" };
        return Some(format!("{lower}:{slashes}{authority}{tail}"));
    };
    // An already masked password has brackets, which no userinfo may hold.
    let checked = match userinfo.split_once(':') {
        Some((user, REDACTED)) => user,
        _ => userinfo,
    };
    if !checked.chars().all(valid_userinfo_char) {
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
    Some(format!("{before}?{}", redact_query(query, false)?))
}

/// Go's `redactQuery`: the value of each secret parameter masked, every other parameter, the
/// order and the separators kept as written. In a URL query parameters end at `&` or `;` only, so a
/// secret value runs through any `#`; in JDBC `;` properties only `;` ends one and an `&` is part of
/// the value, as the SQL Server and DB2 drivers read it. Keys are percent-decoded and compared with Unicode case folding.
///
/// In a URL query (`props` false) pgx and libpq split at `&` only, so any parameter after a `;` that ends a
/// secret value may be the rest of it (`password=s3;cret=x`) and the list fails closed. In JDBC `;`
/// properties (`props` true) only a braced SQL Server value can hold `;`: a secret value that opens
/// `{` and is not closed before the `;` fails closed, as does a part after a secret's `;` with no
/// `=` of its own.
fn redact_query(query: &str, props: bool) -> Option<String> {
    let mut out = String::with_capacity(query.len());
    let mut rest = query;
    // The previous parameter was a secret and ended at `;`.
    let mut after_secret = false;
    while !rest.is_empty() {
        let end = if props { rest.find(';') } else { rest.find(['&', ';']) }.unwrap_or(rest.len());
        let (param, after) = rest.split_at(end);
        if after_secret && !param.is_empty() && (!props || !param.contains('=')) {
            return None;
        }
        after_secret = false;
        match param.split_once('=') {
            Some((raw_key, value)) => {
                let key = unescape(raw_key)?;
                out.push_str(raw_key);
                if SECRET_QUERY_KEYS.iter().any(|k| fold_eq(&key, k)) {
                    if props && value.starts_with('{') && !closed_brace(value) {
                        return None;
                    }
                    out.push('=');
                    out.push_str(REDACTED);
                    after_secret = value != REDACTED && after.starts_with(';');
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

/// Go's `closedBrace`: `v`, which opens `{`, is one SQL Server braced value, ending at its first `}`
/// that is not part of an escaped `}}`.
fn closed_brace(v: &str) -> bool {
    let b = v.as_bytes();
    let mut i = 1;
    while i < b.len() {
        if b[i] == b'}' {
            if b.get(i + 1) == Some(&b'}') {
                i += 2;
                continue;
            }
            return i == b.len() - 1;
        }
        i += 1;
    }
    false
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

/// Go's `holdsCredential`, the safety net behind `redact_dsn`. It percent-decodes the redactors'
/// output leniently, lowercases it (see `fold_char`), and fails closed on any secret word that is not
/// followed in `s` by `=[redacted]` or `:[redacted]`, or on any `@` (or fullwidth `＠`) not preceded
/// in `s` by `[redacted]`. There is no delimiter or key-shape condition: drivers split keys and
/// values in too many ways for one to be safe, so a host, user or database name holding one of
/// these words is hidden whole too.
pub(crate) fn holds_credential(s: &str) -> bool {
    let (norm, start, end) = fold_decoded(s);
    let unmasked_word = SECRET_KEY_WORDS.iter().any(|w| {
        find_all(&norm, w.as_bytes()).any(|i| {
            let after = &s[end[i + w.len() - 1]..];
            !after.strip_prefix(['=', ':']).is_some_and(|v| v.starts_with(REDACTED))
        })
    });
    unmasked_word || ["@", "\u{ff20}"].iter().any(|at| find_all(&norm, at.as_bytes()).any(|i| !s[..start[i]].ends_with(REDACTED)))
}

/// Every offset of `needle` in `hay`, overlaps included.
fn find_all<'a>(hay: &'a [u8], needle: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
    hay.windows(needle.len()).enumerate().filter(move |(_, w)| *w == needle).map(|(i, _)| i)
}

/// Go's `secretKeyWords`: text holding one of these has a value that must be masked.
const SECRET_KEY_WORDS: [&str; 5] = ["password", "passwd", "pwd", "secret", "token"];

/// Go's `foldDecoded`: `s` percent-decoded, invalid escapes left as written, and lowercased char by
/// char, as bytes because an invalid UTF-8 byte stays a lone byte as Go keeps it. `start[j]` and
/// `end[j]` are the offsets in `s` where the text behind byte `j` of the result begins and ends.
fn fold_decoded(s: &str) -> (Vec<u8>, Vec<usize>, Vec<usize>) {
    let b = s.as_bytes();
    let mut dec = Vec::with_capacity(b.len());
    let mut dec_start = Vec::with_capacity(b.len() + 1);
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() && b[i + 1].is_ascii_hexdigit() && b[i + 2].is_ascii_hexdigit() {
            dec.push(unhex(b[i + 1]) << 4 | unhex(b[i + 2]));
            dec_start.push(i);
            i += 3;
        } else {
            dec.push(b[i]);
            dec_start.push(i);
            i += 1;
        }
    }
    dec_start.push(b.len());
    let (mut norm, mut start, mut end) = (Vec::with_capacity(dec.len()), Vec::new(), Vec::new());
    let mut j = 0;
    while j < dec.len() {
        let (piece, n) = match decode_char(&dec[j..]) {
            Some((c, n)) => (fold_char(c).to_string().into_bytes(), n),
            None => (vec![dec[j]], 1),
        };
        start.extend(std::iter::repeat_n(dec_start[j], piece.len()));
        end.extend(std::iter::repeat_n(dec_start[j + n], piece.len()));
        norm.extend_from_slice(&piece);
        j += n;
    }
    (norm, start, end)
}

/// The first char of `b` and its length, or `None` for an invalid UTF-8 sequence (Go's
/// `utf8.DecodeRune` returning `RuneError` with width 1).
fn decode_char(b: &[u8]) -> Option<(char, usize)> {
    let n = match b[0] {
        0x00..=0x7f => 1,
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf7 => 4,
        _ => return None,
    };
    let c = std::str::from_utf8(b.get(..n)?).ok()?.chars().next()?;
    Some((c, n))
}

/// Go's `foldRune`: the Unicode lowercase plus the folds that reach ASCII letters: U+0130 (İ) to
/// `i`, U+212A (Kelvin) to `k` and U+017F (long s) to `s`. `char::to_lowercase` maps U+0130 to
/// `i\u{307}`, so it is pinned here to match Go.
fn fold_char(c: char) -> char {
    match c {
        '\u{130}' => 'i',
        '\u{212a}' => 'k',
        '\u{17f}' => 's',
        _ => {
            let mut lower = c.to_lowercase();
            match (lower.next(), lower.next()) {
                (Some(l), None) => l,
                _ => c,
            }
        }
    }
}

fn unhex(c: u8) -> u8 {
    match c {
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => c - b'0',
    }
}
