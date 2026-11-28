//! The part of Go's `net/url` BTM file URLs go through: `url.Parse` for the scheme and the
//! unescaped path, and `URL.String()` of a `file` URL built from a path.

/// What `url.Parse` gives for the fields BTM reads; `None` where it fails.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Url {
    pub scheme: String,
    pub path: String,
}

/// Go's `url.Parse(raw)`, keeping the scheme (lowercased) and the unescaped path.
pub fn parse(raw: &str) -> Option<Url> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let raw = raw.split_once('#').map_or(raw, |(u, _)| u);
    let (scheme, rest) = scheme(raw)?;
    let rest = rest.split_once('?').map_or(rest, |(r, _)| r);
    if !rest.starts_with('/') && !scheme.is_empty() {
        // Opaque (`mailto:x`): no path.
        return Some(Url { scheme, path: String::new() });
    }
    if scheme.is_empty() && rest.split('/').next().is_some_and(|seg| seg.contains(':')) {
        return None; // "first path segment in URL cannot contain colon"
    }
    let path = match rest.strip_prefix("//").filter(|_| !scheme.is_empty() || !rest.starts_with("///")) {
        Some(after) => after.find('/').map_or("", |i| &after[i..]),
        None => rest,
    };
    Some(Url { scheme, path: unescape(path)? })
}

/// Go's `getScheme`: letters first, then letters, digits, `+`, `-` or `.`, up to a `:`.
fn scheme(raw: &str) -> Option<(String, &str)> {
    for (i, c) in raw.char_indices() {
        match c {
            'a'..='z' | 'A'..='Z' => {}
            '0'..='9' | '+' | '-' | '.' if i > 0 => {}
            ':' if i == 0 => return None, // "missing protocol scheme"
            ':' => return Some((raw[..i].to_ascii_lowercase(), &raw[i + 1..])),
            _ => return Some((String::new(), raw)),
        }
    }
    Some((String::new(), raw))
}

/// Go's `unescape(s, encodePath)`: `%XX` decoded; a bad escape fails.
fn unescape(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = |c: u8| (c as char).to_digit(16);
            let (hi, lo) = (hex(*b.get(i + 1)?)?, hex(*b.get(i + 2)?)?);
            out.push(u8::try_from(hi * 16 + lo).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// `(&url.URL{Scheme: "file", Path: path}).String()` for an absolute path.
pub fn file_url(path: &str) -> String {
    let mut out = String::from("file://");
    for &c in path.as_bytes() {
        if should_escape_path(c) {
            out.push_str(&format!("%{c:02X}"));
        } else {
            out.push(char::from(c));
        }
    }
    out
}

/// Go's `shouldEscape(c, encodePath)`.
fn should_escape_path(c: u8) -> bool {
    !(c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'~' | b'$' | b'&' | b'+' | b',' | b'/' | b':' | b';' | b'=' | b'@'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_file_urls_like_net_url() {
        let u = parse("file:///Applications/Example%20Meet.app/").expect("parse");
        assert_eq!((u.scheme.as_str(), u.path.as_str()), ("file", "/Applications/Example Meet.app/"));
        assert_eq!(parse("Contents/Library/LoginItems/A%20B.app").expect("rel").path, "Contents/Library/LoginItems/A B.app");
        assert_eq!(parse("FILE://host/x?q=1#f").expect("host").path, "/x");
        assert!(parse("bad%zz").is_none());
        assert!(parse("a:b/c").is_some_and(|u| u.scheme == "a"));
        assert!(parse("x/a:b").is_some());
        assert!(parse("ab:c").is_some_and(|u| u.path.is_empty()));
        assert!(parse(":x").is_none());
    }

    #[test]
    fn file_url_escapes_like_url_string() {
        assert_eq!(
            file_url("/Applications/Example Chat (Old)!.app/x?.plist"),
            "file:///Applications/Example%20Chat%20%28Old%29%21.app/x%3F.plist"
        );
        assert_eq!(file_url("/a/b-c_d.e~f$&+,;=@:"), "file:///a/b-c_d.e~f$&+,;=@:");
    }
}
