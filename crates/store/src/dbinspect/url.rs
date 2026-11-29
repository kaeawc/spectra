//! The parts of Go's `url.Parse` the engines read from a DSN: the user info, host, path and raw
//! query of `scheme://user:pass@host/path?query`.

use super::redact::{unescape, valid_host};

/// A parsed URL. `path` is unescaped, `raw_query` is not.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Url {
    pub scheme: String,
    /// The user name and, when given, the password, both unescaped.
    pub user: Option<(String, Option<String>)>,
    pub host: String,
    pub path: String,
    pub raw_query: String,
}

/// Go's `url.Parse` for what the engines accept; `None` is a parse error.
pub(crate) fn parse(dsn: &str) -> Option<Url> {
    if dsn.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let (rest, _fragment) = dsn.split_once('#').unwrap_or((dsn, ""));
    let mut u = Url::default();
    let rest = match rest.split_once(':') {
        Some((scheme, after)) if valid_scheme(scheme) => {
            u.scheme = scheme.to_ascii_lowercase();
            after
        }
        Some(("", _)) => return None,
        _ => rest,
    };
    let (rest, query) = rest.split_once('?').unwrap_or((rest, ""));
    u.raw_query = query.to_string();
    let Some(after) = rest.strip_prefix("//") else {
        if !u.scheme.is_empty() && !rest.starts_with('/') {
            // An opaque URL ("localhost:6379") has no path.
            return Some(u);
        }
        u.path = unescape(rest)?;
        return Some(u);
    };
    let end = after.find('/').unwrap_or(after.len());
    let (authority, path) = after.split_at(end);
    let (userinfo, host) = match authority.rfind('@') {
        Some(i) => (Some(&authority[..i]), &authority[i + 1..]),
        None => (None, authority),
    };
    if !valid_host_list(host) {
        return None;
    }
    u.host = unescape(host)?;
    if let Some(info) = userinfo {
        u.user = Some(match info.split_once(':') {
            Some((user, pass)) => (unescape(user)?, Some(unescape(pass)?)),
            None => (unescape(info)?, None),
        });
    }
    u.path = unescape(path)?;
    Some(u)
}

fn valid_scheme(s: &str) -> bool {
    let mut chars = s.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic()) && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// Go accepts a comma-separated host list only as far as its last `:port` is digits.
fn valid_host_list(host: &str) -> bool {
    valid_host(host.rsplit(',').next().unwrap_or(host))
}

// The wire clients (the `db` feature) read the host, port and query; the collectors only the path.
#[cfg_attr(not(feature = "db"), allow(dead_code))]
impl Url {
    /// The host without its port, and the port when one is given.
    pub fn host_port(host: &str) -> (String, Option<String>) {
        if let Some(v6) = host.strip_prefix('[')
            && let Some(i) = v6.find(']')
        {
            let port = v6[i + 1..].strip_prefix(':').map(str::to_string);
            return (v6[..i].to_string(), port.filter(|p| !p.is_empty()));
        }
        match host.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), (!p.is_empty()).then(|| p.to_string())),
            None => (host.to_string(), None),
        }
    }

    /// The decoded query parameters, in order (Go's `url.ParseQuery`, minus its errors).
    pub fn query_pairs(&self) -> Vec<(String, String)> {
        self.raw_query
            .split('&')
            .filter(|kv| !kv.is_empty())
            .map(|kv| {
                let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
                let dec = |s: &str| unescape(&s.replace('+', " ")).unwrap_or_else(|| s.to_string());
                (dec(k), dec(v))
            })
            .collect()
    }

    /// The first value of a query parameter.
    pub fn query(&self, key: &str) -> Option<String> {
        self.query_pairs().into_iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_parts_the_engines_read() {
        let u = parse("redis://:p%40ss@cache:6379/2?dial_timeout=1s").expect("a value");
        assert_eq!(u.scheme, "redis");
        assert_eq!(u.user, Some((String::new(), Some("p@ss".into()))));
        assert_eq!(u.host, "cache:6379");
        assert_eq!(u.path, "/2");
        assert_eq!(u.query("dial_timeout").as_deref(), Some("1s"));
        let m = parse("mongodb://a:b@h1:27017,h2:27018/app?replicaSet=rs0").expect("a value");
        assert_eq!(m.host, "h1:27017,h2:27018");
        assert_eq!(m.path, "/app");
        let opaque = parse("localhost:6379").expect("a value");
        assert_eq!((opaque.scheme.as_str(), opaque.path.as_str()), ("localhost", ""));
        assert!(parse("redis://h:port/").is_none());
        assert!(parse("redis://h/%zz").is_none());
        assert_eq!(Url::host_port("[::1]:6380"), ("::1".into(), Some("6380".into())));
        assert_eq!(Url::host_port("cache"), ("cache".into(), None));
    }
}
