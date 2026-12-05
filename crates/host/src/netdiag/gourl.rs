//! The part of Go's `net/url.Parse` (and the `netip.ParseAddr` it calls for IP literals) that
//! `x509.ParseCertificate` depends on for a URI SAN: whether the URI parses, the error text when
//! it does not, and the host it yields. The input is ASCII: the parser checks IA5 first.

use crate::goerr::quote;

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Host,
    Zone,
    /// Path, fragment and userinfo: only the `%XX` escapes are checked.
    Other,
}

/// `url.Parse(raw)`: the URL's `Host` (unescaped, port included), or the `*url.Error` text.
pub(super) fn uri_host(raw: &str) -> Result<Vec<u8>, String> {
    let (u, frag) = raw.split_once('#').map_or((raw, None), |(u, f)| (u, Some(f)));
    let host = parse(u).map_err(|e| format!("parse {}: {e}", quote(u)))?;
    if let Some(frag) = frag {
        unescape(frag, Mode::Other).map_err(|e| format!("parse {}: {e}", quote(raw)))?;
    }
    Ok(host)
}

/// `URL.String()` of a URI that `url.Parse` accepted, as far as it differs from the input for
/// a certificate's URI: the scheme lowercased. The re-escaping of the other parts is not mapped.
pub(super) fn uri_string(raw: &str) -> String {
    match get_scheme(raw) {
        Ok((scheme, rest)) if !scheme.is_empty() => format!("{}:{rest}", scheme.to_ascii_lowercase()),
        _ => raw.to_string(),
    }
}

/// Whether `netip.ParseAddr(s)` succeeds.
pub(super) fn is_ip_addr(s: &str) -> bool {
    parse_addr(s.as_bytes()).is_ok()
}

/// `net.SplitHostPort(hostport)`: the host, or the `*net.AddrError` text.
pub(super) fn split_host_port(hostport: &str) -> Result<&str, String> {
    let err = |why: &str| Err(format!("address {hostport}: {why}"));
    let Some(i) = hostport.rfind(':') else { return err("missing port in address") };
    let (host, j, k) = if hostport.starts_with('[') {
        let Some(end) = hostport.find(']') else { return err("missing ']' in address") };
        if end + 1 == hostport.len() {
            return err("missing port in address");
        }
        if end + 1 != i {
            return err(if hostport.as_bytes()[end + 1] == b':' { "too many colons in address" } else { "missing port in address" });
        }
        (&hostport[1..end], 1, end + 1)
    } else {
        let host = &hostport[..i];
        if host.contains(':') {
            return err("too many colons in address");
        }
        (host, 0, 0)
    };
    if hostport[j..].contains('[') {
        return err("unexpected '[' in address");
    }
    if hostport[k..].contains(']') {
        return err("unexpected ']' in address");
    }
    Ok(host)
}

fn parse(raw: &str) -> Result<Vec<u8>, String> {
    if raw.bytes().any(|b| b < b' ' || b == 0x7f) {
        return Err("net/url: invalid control character in URL".into());
    }
    if raw == "*" {
        return Ok(Vec::new());
    }
    let (scheme, rest) = get_scheme(raw)?;
    let scheme = scheme.to_ascii_lowercase();
    let rest = rest.split_once('?').map_or(rest, |(r, _)| r);
    if !rest.starts_with('/') {
        if !scheme.is_empty() {
            // Opaque: nothing more is parsed.
            return Ok(Vec::new());
        }
        if rest.split('/').next().is_some_and(|segment| segment.contains(':')) {
            return Err("first path segment in URL cannot contain colon".into());
        }
    }
    let mut host = Vec::new();
    let mut path = rest;
    if (!scheme.is_empty() || !rest.starts_with("///")) && rest.starts_with("//") {
        let authority = &rest[2..];
        let (authority, tail) = authority.find('/').map_or((authority, ""), |i| authority.split_at(i));
        host = parse_authority(&scheme, authority)?;
        path = tail;
    }
    unescape(path, Mode::Other)?;
    Ok(host)
}

/// `getScheme`: the scheme and the rest, or no scheme when the prefix is not one.
fn get_scheme(raw: &str) -> Result<(&str, &str), String> {
    for (i, c) in raw.bytes().enumerate() {
        match c {
            b'a'..=b'z' | b'A'..=b'Z' => {}
            b'0'..=b'9' | b'+' | b'-' | b'.' if i > 0 => {}
            b':' if i == 0 => return Err("missing protocol scheme".into()),
            b':' => return Ok((&raw[..i], &raw[i + 1..])),
            _ => return Ok(("", raw)),
        }
    }
    Ok(("", raw))
}

fn parse_authority(scheme: &str, authority: &str) -> Result<Vec<u8>, String> {
    let Some(at) = authority.rfind('@') else {
        return parse_host(scheme, authority);
    };
    let host = parse_host(scheme, &authority[at + 1..])?;
    let userinfo = &authority[..at];
    if !userinfo.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._:~!$&'()*+,;=%@".contains(&b)) {
        return Err("net/url: invalid userinfo".into());
    }
    let (user, password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
    unescape(user, Mode::Other)?;
    unescape(password, Mode::Other)?;
    Ok(host)
}

fn parse_host(scheme: &str, host: &str) -> Result<Vec<u8>, String> {
    match host.rfind('[') {
        Some(0) => return parse_ip_literal(host),
        Some(_) => return Err("invalid IP-literal".into()),
        None => {}
    }
    if let Some(first) = host.find(':') {
        let last = host.rfind(':').unwrap_or(first);
        // Go 1.26 keeps the first colon for http and https (urlstrictcolons).
        let i = if scheme == "http" || scheme == "https" { first } else { last };
        check_port(&host[i..])?;
    }
    unescape(host, Mode::Host)
}

/// A host starting with `[`: an IPv6 literal with an optional zone and port.
fn parse_ip_literal(host: &str) -> Result<Vec<u8>, String> {
    let close = host.rfind(']').ok_or("missing ']' in host")?;
    let colon_port = &host[close + 1..];
    check_port(colon_port)?;
    let hostname = &host[1..close];
    let mut unescaped = match hostname.find("%25") {
        Some(zone) => {
            let mut v = unescape(&hostname[..zone], Mode::Host)?;
            v.extend(unescape(&hostname[zone..], Mode::Zone)?);
            v
        }
        None => unescape(hostname, Mode::Host)?,
    };
    if parse_addr(&unescaped).map_err(|e| format!("invalid host: {e}"))? {
        return Err("invalid IP-literal".into());
    }
    unescaped.insert(0, b'[');
    unescaped.push(b']');
    unescaped.extend_from_slice(colon_port.as_bytes());
    Ok(unescaped)
}

/// `validOptionalPort`.
fn check_port(colon_port: &str) -> Result<(), String> {
    let valid = colon_port.is_empty() || colon_port.strip_prefix(':').is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_digit()));
    if valid { Ok(()) } else { Err(format!("invalid port {} after host", quote(colon_port))) }
}

/// The ASCII bytes a host (or zone) may hold unescaped: `shouldEscape(c, encodeHost)` is false.
fn host_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!$&'()*+,;=:[]<>\"-_.~".contains(&c)
}

fn unhex(c: u8) -> u8 {
    9 * (c >> 6) + (c & 15)
}

/// `unescape`: the decoded bytes, or the EscapeError / InvalidHostError text.
fn unescape(s: &str, mode: Mode) -> Result<Vec<u8>, String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            out.push(escaped_byte(s, i, mode)?);
            i += 3;
            continue;
        }
        if matches!(mode, Mode::Host | Mode::Zone) && b[i] < 0x80 && !host_byte(b[i]) {
            return Err(format!("invalid character {} in host name", quote(&s[i..=i])));
        }
        out.push(b[i]);
        i += 1;
    }
    Ok(out)
}

/// The byte the `%XX` at `s[i..]` stands for, if `mode` allows it there.
fn escaped_byte(s: &str, i: usize, mode: Mode) -> Result<u8, String> {
    let b = s.as_bytes();
    let escape_error = |e: &str| format!("invalid URL escape {}", quote(e));
    if i + 2 >= b.len() || !b[i + 1].is_ascii_hexdigit() || !b[i + 2].is_ascii_hexdigit() {
        return Err(escape_error(&s[i..(i + 3).min(b.len())]));
    }
    let seq = &s[i..i + 3];
    let v = unhex(b[i + 1]) << 4 | unhex(b[i + 2]);
    // In a host only non-ASCII bytes may be escaped (and %25, which starts a zone).
    if mode == Mode::Host && unhex(b[i + 1]) < 8 && seq != "%25" {
        return Err(escape_error(seq));
    }
    if mode == Mode::Zone && seq != "%25" && v != b' ' && !(v < 0x80 && host_byte(v)) {
        return Err(escape_error(seq));
    }
    Ok(v)
}

/// `strconv.Quote` of bytes that may not be UTF-8: invalid bytes are written `\xNN`.
fn quote_bytes(b: &[u8]) -> String {
    let mut out = String::from("\"");
    for chunk in b.utf8_chunks() {
        let valid = quote(chunk.valid());
        out.push_str(&valid[1..valid.len() - 1]);
        for byte in chunk.invalid() {
            out.push_str(&format!("\\x{byte:02x}"));
        }
    }
    out.push('"');
    out
}

fn addr_error(input: &[u8], msg: &str, at: &[u8]) -> String {
    if at.is_empty() {
        format!("ParseAddr({}): {msg}", quote_bytes(input))
    } else {
        format!("ParseAddr({}): {msg} (at {})", quote_bytes(input), quote_bytes(at))
    }
}

/// `netip.ParseAddr`: whether the address is IPv4, or the error text.
fn parse_addr(s: &[u8]) -> Result<bool, String> {
    for &c in s {
        match c {
            b'.' => return parse_ipv4_fields(s, 0, s.len()).map(|()| true),
            b':' => return parse_ipv6(s).map(|()| false),
            b'%' => return Err(addr_error(s, "missing IPv6 address", b"")),
            _ => {}
        }
    }
    Err(addr_error(s, "unable to parse IP", b""))
}

/// `parseIPv4Fields` over `input[off..end]`.
fn parse_ipv4_fields(input: &[u8], off: usize, end: usize) -> Result<(), String> {
    let s = &input[off..end];
    let (mut val, mut pos, mut digits) = (0u32, 0, 0);
    for (i, &c) in s.iter().enumerate() {
        if c.is_ascii_digit() {
            if digits == 1 && val == 0 {
                return Err(addr_error(input, "IPv4 field has octet with leading zero", b""));
            }
            val = val * 10 + u32::from(c - b'0');
            digits += 1;
            if val > 255 {
                return Err(addr_error(input, "IPv4 field has value >255", b""));
            }
        } else if c == b'.' {
            if i == 0 || i == s.len() - 1 || s[i - 1] == b'.' {
                return Err(addr_error(input, "IPv4 field must have at least one digit", &s[i..]));
            }
            if pos == 3 {
                return Err(addr_error(input, "IPv4 address too long", b""));
            }
            (pos, val, digits) = (pos + 1, 0, 0);
        } else {
            return Err(addr_error(input, "unexpected character", &s[i..]));
        }
    }
    if pos < 3 {
        return Err(addr_error(input, "IPv4 address too short", b""));
    }
    Ok(())
}

/// The hex digits of one IPv6 group at the start of `s`: how many there are.
fn ipv6_group(input: &[u8], s: &[u8]) -> Result<usize, String> {
    let mut acc = 0u32;
    let mut off = 0;
    while let Some(d) = s.get(off).and_then(|&c| char::from(c).to_digit(16)) {
        acc = (acc << 4) + d;
        if off > 3 {
            return Err(addr_error(input, "each group must have 4 or less digits", s));
        }
        if acc > 0xffff {
            return Err(addr_error(input, "IPv6 field has value >=2^16", s));
        }
        off += 1;
    }
    if off == 0 {
        return Err(addr_error(input, "each colon-separated field must have at least one digit", s));
    }
    Ok(off)
}

/// `parseIPv6`.
fn parse_ipv6(input: &[u8]) -> Result<(), String> {
    let (mut s, zone) = match input.iter().position(|&c| c == b'%') {
        Some(i) => (&input[..i], &input[i + 1..]),
        None => (input, &b""[..]),
    };
    if s.len() < input.len() && zone.is_empty() {
        return Err(addr_error(input, "zone must be a non-empty string", b""));
    }
    let mut ellipsis = None;
    if let Some(rest) = s.strip_prefix(b"::") {
        ellipsis = Some(0);
        s = rest;
        if s.is_empty() {
            return Ok(());
        }
    }
    let mut i = 0;
    while i < 16 {
        let off = ipv6_group(input, s)?;
        if s.get(off) == Some(&b'.') {
            if ellipsis.is_none() && i != 12 {
                return Err(addr_error(input, "embedded IPv4 address must replace the final 2 fields of the address", s));
            }
            if i + 4 > 16 {
                return Err(addr_error(input, "too many hex fields to fit an embedded IPv4 at the end of the address", s));
            }
            let end = input.len() - if zone.is_empty() { 0 } else { zone.len() + 1 };
            parse_ipv4_fields(input, end - s.len(), end)?;
            s = b"";
            i += 4;
            break;
        }
        i += 2;
        s = &s[off..];
        if s.is_empty() {
            break;
        }
        (s, ellipsis) = ipv6_separator(input, s, i, ellipsis)?;
        if s.is_empty() {
            break;
        }
    }
    ipv6_finish(input, s, i, ellipsis)
}

/// The colon (or `::`) after a group; returns what follows and where the ellipsis is.
fn ipv6_separator<'a>(input: &[u8], s: &'a [u8], i: usize, ellipsis: Option<usize>) -> Result<(&'a [u8], Option<usize>), String> {
    if s[0] != b':' {
        return Err(addr_error(input, "unexpected character, want colon", s));
    }
    if s.len() == 1 {
        return Err(addr_error(input, "colon must be followed by more characters", s));
    }
    let s = &s[1..];
    if s[0] != b':' {
        return Ok((s, ellipsis));
    }
    if ellipsis.is_some() {
        return Err(addr_error(input, "multiple :: in address", s));
    }
    Ok((&s[1..], Some(i)))
}

fn ipv6_finish(input: &[u8], s: &[u8], i: usize, ellipsis: Option<usize>) -> Result<(), String> {
    if !s.is_empty() {
        return Err(addr_error(input, "trailing garbage after address", s));
    }
    if i < 16 && ellipsis.is_none() {
        return Err(addr_error(input, "address string too short", b""));
    }
    if i >= 16 && ellipsis.is_some() {
        return Err(addr_error(input, "the :: must expand to at least one field of zeros", b""));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts() {
        assert_eq!(uri_host("https://u:p@example.test:8443/a?b#c").as_deref(), Ok(&b"example.test:8443"[..]));
        assert_eq!(uri_host("urn:x:y").as_deref(), Ok(&b""[..]));
        assert_eq!(uri_host("//h/p").as_deref(), Ok(&b"h"[..]));
        assert_eq!(uri_host("ftp://a:1:2/").as_deref(), Ok(&b"a:1:2"[..]));
        assert_eq!(uri_host("http://[fe80::1%25en0]:1/").as_deref(), Ok(&b"[fe80::1%en0]:1"[..]));
    }

    #[test]
    fn split_host_port_matches_go() {
        assert_eq!(split_host_port("a:1"), Ok("a"));
        assert_eq!(split_host_port("a:"), Ok("a"));
        assert_eq!(split_host_port("[::1]:80"), Ok("::1"));
        assert_eq!(split_host_port("a:b:1"), Err("address a:b:1: too many colons in address".into()));
        assert_eq!(split_host_port("[::1]x:1"), Err("address [::1]x:1: missing port in address".into()));
        assert_eq!(split_host_port("[::1]:1:2"), Err("address [::1]:1:2: too many colons in address".into()));
        assert_eq!(split_host_port("a]:1"), Err("address a]:1: unexpected ']' in address".into()));
        assert_eq!(uri_string("HTTPS://Example.test/p"), "https://Example.test/p");
        assert_eq!(uri_string("*"), "*");
    }

    #[test]
    fn addr_errors() {
        let e = |s: &str| parse_addr(s.as_bytes()).err().unwrap_or_default();
        assert_eq!(e("1.2.3"), r#"ParseAddr("1.2.3"): IPv4 address too short"#);
        assert_eq!(e("01.2.3.4"), r#"ParseAddr("01.2.3.4"): IPv4 field has octet with leading zero"#);
        assert_eq!(e("1..2.3"), r#"ParseAddr("1..2.3"): IPv4 field must have at least one digit (at ".2.3")"#);
        assert_eq!(e("::12345"), r#"ParseAddr("::12345"): each group must have 4 or less digits (at "12345")"#);
        assert_eq!(e("1:2"), r#"ParseAddr("1:2"): address string too short"#);
        assert_eq!(e("fe80::1%"), r#"ParseAddr("fe80::1%"): zone must be a non-empty string"#);
        assert_eq!(e("1:2:3:4:5:6:7::8"), r#"ParseAddr("1:2:3:4:5:6:7::8"): the :: must expand to at least one field of zeros"#);
        assert_eq!(e("1::2.3.4.5.6"), r#"ParseAddr("1::2.3.4.5.6"): IPv4 address too long"#);
        assert_eq!(e("\u{e9}"), r#"ParseAddr("é"): unable to parse IP"#);
        assert_eq!(parse_addr(b"::ffff:1.2.3.4"), Ok(false));
        assert_eq!(parse_addr(b"1.2.3.4"), Ok(true));
        assert_eq!(quote_bytes(b"a\xc3"), r#""a\xc3""#);
    }
}
