//! The real probe fetch (Go's `defaultCaptiveFetcher` over `http.DefaultTransport`): one plain
//! HTTP/1.1 GET over `std::net`, redirects never followed, the body read up to 64 KiB. Like Go's
//! default transport it goes through the proxy `HTTP_PROXY` (or `http_proxy`) names unless
//! `NO_PROXY` exempts the host. Errors read as Go's `Get "<url>": ...` texts.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use spectra_base::clock::Clock;
use spectra_base::env::Env;

use super::{Fetcher, Response};

/// The body cap (Go's `captiveBodyCap`).
pub const BODY_CAP: usize = 64 * 1024;

/// The cap on the status line and headers (Go's `DefaultMaxHeaderBytes` is 1 MiB; a portal page
/// never comes close).
const HEADER_CAP: usize = 1 << 20;

/// Fetches over the network, the proxy chosen from `env`.
#[derive(Clone)]
pub struct HttpFetcher {
    pub env: Arc<dyn Env>,
}

/// A parsed `http://host[:port]/path` URL.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Url {
    host: String,
    port: u16,
    /// The path and query, `/` when empty.
    path: String,
    /// `user:password` before the host, for a proxy.
    userinfo: String,
}

fn parse_url(raw: &str) -> Result<Url, String> {
    let rest = raw.strip_prefix("http://").ok_or_else(|| format!("unsupported protocol scheme in {raw:?}"))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (u.to_string(), h),
        None => (String::new(), authority),
    };
    let (host, port) = split_host_port(hostport)?;
    if host.is_empty() {
        return Err(format!("no Host in request URL {raw:?}"));
    }
    Ok(Url { host, port, path: path.to_string(), userinfo })
}

fn split_host_port(hostport: &str) -> Result<(String, u16), String> {
    if let Some(rest) = hostport.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or_else(|| format!("invalid host {hostport:?}"))?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().map_err(|_| format!("invalid port {p:?}"))?,
            None => 80,
        };
        return Ok((host.to_string(), port));
    }
    match hostport.rsplit_once(':') {
        Some((h, p)) => Ok((h.to_string(), p.parse().map_err(|_| format!("invalid port {p:?}"))?)),
        None => Ok((hostport.to_string(), 80)),
    }
}

impl HttpFetcher {
    /// Go's `httpproxy.FromEnvironment().ProxyFunc()` for an `http://` URL: the proxy to go
    /// through, if any.
    fn proxy_for(&self, target: &Url) -> Result<Option<Url>, String> {
        let get = |a: &str, b: &str| self.env.var(a).filter(|v| !v.is_empty()).or_else(|| self.env.var(b).filter(|v| !v.is_empty()));
        // Under CGI (REQUEST_METHOD set) HTTP_PROXY can be attacker-controlled, so Go ignores it.
        if self.env.var("REQUEST_METHOD").is_some_and(|v| !v.is_empty()) {
            return Ok(None);
        }
        let Some(raw) = get("HTTP_PROXY", "http_proxy") else { return Ok(None) };
        if !use_proxy(&target.host, target.port, &get("NO_PROXY", "no_proxy").unwrap_or_default()) {
            return Ok(None);
        }
        let with_scheme = if raw.contains("://") { raw.clone() } else { format!("http://{raw}") };
        if !with_scheme.starts_with("http://") {
            let scheme = with_scheme.split("://").next().unwrap_or_default();
            return Err(format!("proxyconnect tcp: unsupported proxy scheme {scheme:?}"));
        }
        parse_url(&with_scheme).map(Some).map_err(|e| format!("invalid proxy address {raw:?}: {e}"))
    }
}

/// Go's `httpproxy.Config.useProxy`: loopback hosts and `NO_PROXY` matches go direct.
fn use_proxy(host: &str, port: u16, no_proxy: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback()) {
        return false;
    }
    let host = host.to_ascii_lowercase();
    for entry in no_proxy.split(',').map(|e| e.trim().to_ascii_lowercase()).filter(|e| !e.is_empty()) {
        if entry == "*" {
            return false;
        }
        // `host:port` or `[v6]:port`; a bare IPv6 address has more than one colon.
        let (name, entry_port) = match entry.rsplit_once(':') {
            Some((h, p)) if entry.starts_with('[') || entry.matches(':').count() == 1 => {
                (h.trim_start_matches('[').trim_end_matches(']').to_string(), p.parse::<u16>().ok())
            }
            _ => (entry.clone(), None),
        };
        if entry_port.is_some_and(|p| p != port) {
            continue;
        }
        if let Some(suffix) = name.strip_prefix("*.").or_else(|| name.strip_prefix('.')) {
            if host.ends_with(&format!(".{suffix}")) {
                return false;
            }
        } else if host == name || host.ends_with(&format!(".{name}")) {
            return false;
        }
    }
    true
}

/// Standard base64, for `Proxy-Authorization`.
fn base64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            out.push(if i <= chunk.len() { char::from(A[((n >> shift) & 63) as usize]) } else { '=' });
        }
    }
    out
}

/// Go's `percent-decoding` of URL userinfo, enough for `user:pass`.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && let Some(v) = s.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The request bytes for `target`, in absolute form when it goes through a proxy.
fn request(target: &Url, proxy: Option<&Url>) -> Vec<u8> {
    let host = if target.port == 80 { target.host.clone() } else { format!("{}:{}", target.host, target.port) };
    let line_target = if proxy.is_some() { format!("http://{host}{}", target.path) } else { target.path.clone() };
    let mut req = format!("GET {line_target} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Go-http-client/1.1\r\n");
    if let Some(p) = proxy.filter(|p| !p.userinfo.is_empty()) {
        req.push_str(&format!("Proxy-Authorization: Basic {}\r\n", base64(unescape(&p.userinfo).as_bytes())));
    }
    req.push_str("Connection: close\r\n\r\n");
    req.into_bytes()
}

/// What went wrong talking to the server, as Go's transport words it.
fn io_text(e: &std::io::Error) -> String {
    use std::io::ErrorKind;
    match e.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => "context deadline exceeded".to_string(),
        ErrorKind::UnexpectedEof => "unexpected EOF".to_string(),
        ErrorKind::ConnectionReset => "read: connection reset by peer".to_string(),
        _ => crate::goerr::errno_text(e),
    }
}

/// Go's `dial tcp <addr>: connect: <errno>`.
fn dial_text(addr: &SocketAddr, e: &std::io::Error) -> String {
    use std::io::ErrorKind;
    match e.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => "context deadline exceeded".to_string(),
        _ => format!("dial tcp {addr}: connect: {}", crate::goerr::errno_text(e)),
    }
}

/// Remaining time until `timeout` after `start` on `clock`, at least a millisecond so a socket
/// timeout is never zero (which std rejects).
fn remaining(clock: &dyn Clock, start: jiff::Timestamp, timeout: Duration) -> Option<Duration> {
    let spent = clock.now().duration_since(start);
    let spent = Duration::from_nanos(u64::try_from(spent.as_nanos()).unwrap_or(0));
    timeout.checked_sub(spent).filter(|d| !d.is_zero())
}

fn connect(server: &Url, clock: &dyn Clock, start: jiff::Timestamp, timeout: Duration) -> Result<TcpStream, String> {
    let addrs: Vec<SocketAddr> = (server.host.as_str(), server.port)
        .to_socket_addrs()
        .map_err(|_| format!("dial tcp: lookup {}: no such host", server.host))?
        .collect();
    let mut last = format!("dial tcp: lookup {}: no such host", server.host);
    for addr in addrs {
        let left = remaining(clock, start, timeout).ok_or_else(|| "context deadline exceeded".to_string())?;
        match TcpStream::connect_timeout(&addr, left) {
            Ok(s) => return Ok(s),
            Err(e) => last = dial_text(&addr, &e),
        }
    }
    Err(last)
}

/// The parsed head of a response.
#[derive(Debug)]
struct Head {
    status: i64,
    headers: Vec<(String, String)>,
}

impl Head {
    /// Go's `Header.Get`: the first value, names compared case-insensitively.
    fn get(&self, name: &str) -> String {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone()).unwrap_or_default()
    }
}

fn read_line(r: &mut impl BufRead, budget: &mut usize) -> Result<String, String> {
    let mut line = Vec::new();
    let n = r.by_ref().take(*budget as u64).read_until(b'\n', &mut line).map_err(|e| io_text(&e))?;
    if n == 0 {
        return Err("EOF".to_string());
    }
    *budget = budget.saturating_sub(n);
    while line.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
        line.pop();
    }
    Ok(String::from_utf8_lossy(&line).into_owned())
}

fn read_head(r: &mut impl BufRead) -> Result<Head, String> {
    let mut budget = HEADER_CAP;
    loop {
        let status_line = read_line(r, &mut budget)?;
        let mut parts = status_line.splitn(3, ' ');
        let (proto, code) = (parts.next().unwrap_or_default(), parts.next().unwrap_or_default());
        if !proto.starts_with("HTTP/") || code.len() != 3 {
            return Err(format!("net/http: HTTP/1.x transport connection broken: malformed HTTP response {status_line:?}"));
        }
        let status: i64 = code.parse().map_err(|_| format!("malformed HTTP status code {code:?}"))?;
        let mut headers = Vec::new();
        loop {
            let line = read_line(r, &mut budget)?;
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
        // Go's transport skips 1xx responses other than 101.
        if (100..200).contains(&status) && status != 101 {
            continue;
        }
        return Ok(Head { status, headers });
    }
}

/// The body, at most [`BODY_CAP`] bytes, as framed by the head.
fn read_body(r: &mut impl BufRead, head: &Head) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    let wrap = |e: String| format!("read probe body: {e}");
    if head.get("Transfer-Encoding").to_ascii_lowercase().contains("chunked") {
        let mut budget = HEADER_CAP;
        while body.len() < BODY_CAP {
            let size_line = read_line(r, &mut budget).map_err(|e| wrap(if e == "EOF" { "unexpected EOF".into() } else { e }))?;
            let size = usize::from_str_radix(size_line.split(';').next().unwrap_or_default().trim(), 16)
                .map_err(|_| wrap("invalid byte in chunk length".to_string()))?;
            if size == 0 {
                break;
            }
            let want = size.min(BODY_CAP - body.len());
            let mut chunk = vec![0; want];
            r.read_exact(&mut chunk).map_err(|e| wrap(io_text(&e)))?;
            body.extend_from_slice(&chunk);
            if want < size {
                break;
            }
            let _ = read_line(r, &mut budget);
        }
        return Ok(body);
    }
    let limit = match head.get("Content-Length").parse::<usize>() {
        Ok(n) => n.min(BODY_CAP),
        Err(_) => BODY_CAP,
    };
    r.take(limit as u64).read_to_end(&mut body).map_err(|e| wrap(io_text(&e)))?;
    Ok(body)
}

impl Fetcher for HttpFetcher {
    fn fetch(&self, url: &str, timeout: Duration, clock: &dyn Clock) -> Result<Response, String> {
        let get = |e: String| format!("Get {}: {e}", crate::goerr::quote(url));
        let target = parse_url(url).map_err(get)?;
        let start = clock.now();
        let proxy = self.proxy_for(&target).map_err(get)?;
        let server = proxy.as_ref().unwrap_or(&target);
        let mut stream = connect(server, clock, start, timeout).map_err(get)?;
        let left = remaining(clock, start, timeout).ok_or_else(|| get("context deadline exceeded".into()))?;
        let _ = stream.set_read_timeout(Some(left));
        let _ = stream.set_write_timeout(Some(left));
        stream.write_all(&request(&target, proxy.as_ref())).map_err(|e| get(io_text(&e)))?;
        let mut reader = BufReader::new(stream);
        let head = read_head(&mut reader).map_err(get)?;
        let body = read_body(&mut reader, &head)?;
        let elapsed = clock.now().duration_since(start);
        Ok(Response {
            status_code: head.status,
            location: head.get("Location"),
            via: head.get("Via"),
            server: head.get("Server"),
            body: String::from_utf8_lossy(&body).into_owned(),
            elapsed_ms: i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use spectra_base::env::MapEnv;

    use super::*;

    fn fetcher(env: &[(&str, &str)]) -> HttpFetcher {
        HttpFetcher { env: Arc::new(MapEnv::new(env.iter().copied())) }
    }

    #[test]
    fn parses_probe_urls() {
        let u = parse_url(super::super::PROBE_URL).expect("url");
        assert_eq!((u.host.as_str(), u.port, u.path.as_str()), ("captive.apple.com", 80, "/hotspot-detect.html"));
        let p = parse_url("http://u%40x:p@proxy.corp:3128").expect("proxy");
        assert_eq!((p.host.as_str(), p.port, p.path.as_str(), p.userinfo.as_str()), ("proxy.corp", 3128, "/", "u%40x:p"));
        assert!(parse_url("https://x/").is_err());
    }

    #[test]
    fn proxy_from_the_environment() {
        let target = parse_url(super::super::PROBE_URL).expect("url");
        assert_eq!(fetcher(&[]).proxy_for(&target), Ok(None));
        let via = fetcher(&[("http_proxy", "proxy.corp:3128")]).proxy_for(&target).expect("proxy").expect("some");
        assert_eq!((via.host.as_str(), via.port), ("proxy.corp", 3128));
        assert_eq!(fetcher(&[("HTTP_PROXY", "http://p:1"), ("NO_PROXY", "apple.com")]).proxy_for(&target), Ok(None));
        assert_eq!(fetcher(&[("HTTP_PROXY", "http://p:1"), ("no_proxy", ".apple.com")]).proxy_for(&target), Ok(None));
        assert_eq!(fetcher(&[("HTTP_PROXY", "http://p:1"), ("NO_PROXY", "*")]).proxy_for(&target), Ok(None));
        assert!(fetcher(&[("HTTP_PROXY", "http://p:1"), ("NO_PROXY", "other.com")]).proxy_for(&target).expect("ok").is_some());
        assert_eq!(fetcher(&[("HTTP_PROXY", "http://p:1"), ("REQUEST_METHOD", "GET")]).proxy_for(&target), Ok(None));
        assert!(fetcher(&[("HTTP_PROXY", "socks5://p:1")]).proxy_for(&target).is_err());
    }

    #[test]
    fn requests_are_origin_or_absolute_form() {
        let target = parse_url(super::super::PROBE_URL).expect("url");
        let direct = String::from_utf8(request(&target, None)).expect("utf8");
        assert!(direct.starts_with("GET /hotspot-detect.html HTTP/1.1\r\nHost: captive.apple.com\r\n"), "{direct}");
        let proxy = parse_url("http://a:b@p:1").expect("proxy");
        let via = String::from_utf8(request(&target, Some(&proxy))).expect("utf8");
        assert!(via.starts_with("GET http://captive.apple.com/hotspot-detect.html HTTP/1.1\r\n"), "{via}");
        assert!(via.contains("Proxy-Authorization: Basic YTpi\r\n"), "{via}");
        assert_eq!(base64(b"user:pass"), "dXNlcjpwYXNz");
        assert_eq!(base64(b"ab"), "YWI=");
    }

    #[test]
    fn reads_framed_bodies_and_skips_informational_heads() {
        let raw = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 302 Found\r\nLocation: https://portal/login\r\nVia: 1.1 squid\r\nContent-Length: 5\r\n\r\nhelloEXTRA";
        let mut r = Cursor::new(raw.as_bytes());
        let head = read_head(&mut r).expect("head");
        assert_eq!((head.status, head.get("location").as_str(), head.get("VIA").as_str()), (302, "https://portal/login", "1.1 squid"));
        assert_eq!(read_body(&mut r, &head).expect("body"), b"hello");
        let raw = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6;x=y\r\n world\r\n0\r\n\r\n";
        let mut r = Cursor::new(raw.as_bytes());
        let head = read_head(&mut r).expect("head");
        assert_eq!(read_body(&mut r, &head).expect("body"), b"hello world");
        let mut r = Cursor::new(b"garbage\r\n".as_slice());
        assert!(read_head(&mut r).expect_err("malformed").contains("malformed HTTP response"));
        assert_eq!(read_head(&mut Cursor::new(b"".as_slice())).err().as_deref(), Some("EOF"));
    }

    #[test]
    fn loopback_and_no_proxy_entries_go_direct() {
        assert!(!use_proxy("localhost", 80, ""));
        assert!(!use_proxy("127.0.0.1", 80, ""));
        assert!(!use_proxy("captive.apple.com", 80, "captive.apple.com:80"));
        assert!(use_proxy("captive.apple.com", 80, "captive.apple.com:8080"));
        assert!(use_proxy("captive.apple.com", 80, ".captive.apple.com"));
    }
}
