//! The real agent wire (Go's `http.Client{Timeout: 3 * time.Second}` over loopback TCP, or over
//! the agent's Unix socket): one HTTP/1.1 request, the answer framed by `Content-Length` or
//! chunked, errors worded as Go's transport words them.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use super::client::{Endpoint, Request, Response, Transport};

/// Go's client timeout for agent calls.
const TIMEOUT: Duration = Duration::from_secs(3);

/// The cap on the status line and headers (Go's `DefaultMaxHeaderBytes`).
const HEADER_CAP: usize = 1 << 20;

/// What Go's client reports when its timeout passes before the answer's headers arrive.
const HEADER_TIMEOUT: &str = "context deadline exceeded (Client.Timeout exceeded while awaiting headers)";

/// What Go's client reports when its timeout passes while the body is read.
const BODY_TIMEOUT: &str = "context deadline exceeded (Client.Timeout or context cancellation while reading body)";

/// Talks to the agent on this host.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostTransport;

trait Conn: Read + Write {
    fn set_timeouts(&self, d: Duration);
}

impl Conn for TcpStream {
    fn set_timeouts(&self, d: Duration) {
        let _ = self.set_read_timeout(Some(d));
        let _ = self.set_write_timeout(Some(d));
    }
}

#[cfg(unix)]
impl Conn for std::os::unix::net::UnixStream {
    fn set_timeouts(&self, d: Duration) {
        let _ = self.set_read_timeout(Some(d));
        let _ = self.set_write_timeout(Some(d));
    }
}

fn is_timeout(e: &std::io::Error) -> bool {
    matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock)
}

fn errno(e: &std::io::Error) -> String {
    spectra_host::goerr::errno_text(e)
}

fn dial(endpoint: &Endpoint) -> Result<Box<dyn Conn>, String> {
    match endpoint {
        Endpoint::Tcp(port) => {
            let Ok(p) = u16::try_from(*port) else { return Err(format!("dial tcp: address {port}: invalid port")) };
            let addr = SocketAddr::from(([127, 0, 0, 1], p));
            match TcpStream::connect_timeout(&addr, TIMEOUT) {
                Ok(s) => Ok(Box::new(s)),
                Err(e) if is_timeout(&e) => Err(HEADER_TIMEOUT.into()),
                Err(e) => Err(format!("dial tcp {addr}: connect: {}", errno(&e))),
            }
        }
        #[cfg(unix)]
        Endpoint::Unix(path) => match std::os::unix::net::UnixStream::connect(path) {
            Ok(s) => Ok(Box::new(s)),
            Err(e) => Err(format!("dial unix {path}: connect: {}", errno(&e))),
        },
        #[cfg(not(unix))]
        Endpoint::Unix(path) => Err(format!("dial unix {path}: unsupported")),
    }
}

/// Go's `httpguts.ValidHeaderFieldValue`: no control bytes but tab.
fn valid_header_value(v: &str) -> bool {
    v.bytes().all(|b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

/// The request line target and `Host` header of `url` (`http://<host><path>`).
fn split_url(url: &str) -> (&str, &str) {
    let rest = url.strip_prefix("http://").unwrap_or(url);
    match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    }
}

fn request_bytes(req: &Request) -> Vec<u8> {
    let (host, target) = split_url(&req.url);
    let mut head = format!(
        "{} {target} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Go-http-client/1.1\r\nX-Spectra-Agent-Token: {}\r\n",
        req.method, req.token
    );
    if let Some(body) = &req.body {
        head.push_str(&format!("Content-Length: {}\r\nContent-Type: application/json\r\n", body.len()));
    }
    head.push_str("Connection: close\r\n\r\n");
    let mut out = head.into_bytes();
    if let Some(body) = &req.body {
        out.extend_from_slice(body);
    }
    out
}

fn io_text(e: &std::io::Error) -> String {
    match e.kind() {
        _ if is_timeout(e) => HEADER_TIMEOUT.into(),
        std::io::ErrorKind::UnexpectedEof => "unexpected EOF".into(),
        std::io::ErrorKind::ConnectionReset => "read: connection reset by peer".into(),
        _ => errno(e),
    }
}

fn read_line(r: &mut impl BufRead, budget: &mut usize) -> Result<String, String> {
    let mut line = Vec::new();
    let n = r.by_ref().take(*budget as u64).read_until(b'\n', &mut line).map_err(|e| io_text(&e))?;
    if n == 0 {
        return Err("EOF".into());
    }
    *budget = budget.saturating_sub(n);
    while line.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
        line.pop();
    }
    Ok(String::from_utf8_lossy(&line).into_owned())
}

/// The status and the framing headers, skipping 1xx answers as Go's transport does.
fn read_head(r: &mut impl BufRead) -> Result<(u16, Vec<(String, String)>), String> {
    let mut budget = HEADER_CAP;
    loop {
        let status_line = read_line(r, &mut budget)?;
        let mut parts = status_line.splitn(3, ' ');
        let (proto, code) = (parts.next().unwrap_or_default(), parts.next().unwrap_or_default());
        let status = match code.parse::<u16>() {
            Ok(s) if proto.starts_with("HTTP/") && code.len() == 3 => s,
            _ => {
                return Err(format!(
                    "net/http: HTTP/1.x transport connection broken: malformed HTTP response {}",
                    spectra_host::goerr::quote(&status_line)
                ));
            }
        };
        let mut headers = Vec::new();
        loop {
            let line = read_line(r, &mut budget)?;
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
            }
        }
        if (100..200).contains(&status) && status != 101 {
            continue;
        }
        return Ok((status, headers));
    }
}

fn body_text(e: &std::io::Error) -> String {
    if is_timeout(e) { BODY_TIMEOUT.into() } else { io_text(e) }
}

/// The body as the head frames it; a failure part way is Go's `io.ReadAll` error.
fn read_body(r: &mut impl BufRead, headers: &[(String, String)]) -> Response {
    let get = |name: &str| headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str()).unwrap_or_default();
    let mut body = Vec::new();
    let fail = |body: Vec<u8>, e: String| Response { status: 0, body, read_error: Some(e) };
    if get("transfer-encoding").to_ascii_lowercase().contains("chunked") {
        let mut budget = HEADER_CAP;
        loop {
            let size_line = match read_line(r, &mut budget) {
                Ok(l) => l,
                Err(e) => return fail(body, if e == "EOF" { "unexpected EOF".into() } else { e }),
            };
            let Ok(size) = usize::from_str_radix(size_line.split(';').next().unwrap_or_default().trim(), 16) else {
                return fail(body, "invalid byte in chunk length".into());
            };
            if size == 0 {
                return Response { status: 0, body, read_error: None };
            }
            let mut chunk = vec![0; size];
            if let Err(e) = r.read_exact(&mut chunk) {
                return fail(body, body_text(&e));
            }
            body.extend_from_slice(&chunk);
            let _ = read_line(r, &mut budget);
        }
    }
    let result = match get("content-length").parse::<u64>() {
        Ok(n) => r
            .take(n)
            .read_to_end(&mut body)
            .and_then(|got| if (got as u64) < n { Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof)) } else { Ok(got) }),
        Err(_) => r.read_to_end(&mut body),
    };
    match result {
        Ok(_) => Response { status: 0, body, read_error: None },
        Err(e) => fail(body, body_text(&e)),
    }
}

impl Transport for HostTransport {
    fn round_trip(&self, endpoint: &Endpoint, req: &Request) -> Result<Response, String> {
        if !valid_header_value(&req.token) {
            return Err("net/http: invalid header field value for \"X-Spectra-Agent-Token\"".into());
        }
        let mut conn = dial(endpoint)?;
        conn.set_timeouts(TIMEOUT);
        conn.write_all(&request_bytes(req)).map_err(|e| io_text(&e))?;
        let mut reader = BufReader::new(conn);
        let (status, headers) = read_head(&mut reader)?;
        let mut resp = read_body(&mut reader, &headers);
        resp.status = status;
        Ok(resp)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn requests_carry_the_token_and_json_body() {
        let get = Request { method: "GET".into(), url: "http://127.0.0.1:41234/mbeans".into(), token: "t0k".into(), body: None };
        assert_eq!(
            String::from_utf8(request_bytes(&get)).expect("utf8"),
            "GET /mbeans HTTP/1.1\r\nHost: 127.0.0.1:41234\r\nUser-Agent: Go-http-client/1.1\r\nX-Spectra-Agent-Token: t0k\r\nConnection: close\r\n\r\n"
        );
        let post = Request {
            method: "POST".into(),
            url: "http://spectra-agent/mbean-operation".into(),
            token: "t".into(),
            body: Some(b"{}".to_vec()),
        };
        let text = String::from_utf8(request_bytes(&post)).expect("utf8");
        assert!(text.starts_with("POST /mbean-operation HTTP/1.1\r\nHost: spectra-agent\r\n"), "{text}");
        assert!(text.ends_with("Content-Length: 2\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{}"), "{text}");
    }

    #[test]
    fn reads_length_and_chunked_bodies() {
        let mut r = Cursor::new(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 401 OK\r\nContent-Length: 4\r\n\r\nnope".to_vec());
        let (status, headers) = read_head(&mut r).expect("head");
        assert_eq!(status, 401);
        assert_eq!(read_body(&mut r, &headers).body, b"nope");
        let mut r = Cursor::new(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n".to_vec());
        let (_, headers) = read_head(&mut r).expect("head");
        assert_eq!(read_body(&mut r, &headers).body, b"abcde");
        let mut r = Cursor::new(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc".to_vec());
        let (_, headers) = read_head(&mut r).expect("head");
        assert_eq!(read_body(&mut r, &headers).read_error.as_deref(), Some("unexpected EOF"));
        assert_eq!(read_head(&mut Cursor::new(b"".to_vec())).expect_err("eof"), "EOF");
    }

    #[test]
    fn dial_errors_read_as_go() {
        let req = Request { method: "GET".into(), url: "http://spectra-agent/mbeans".into(), token: "t".into(), body: None };
        let missing = std::env::temp_dir().join(format!("spectra-agent-missing-{}.sock", std::process::id()));
        let path = missing.to_string_lossy().into_owned();
        assert_eq!(
            HostTransport.round_trip(&Endpoint::Unix(path.clone()), &req),
            Err(format!("dial unix {path}: connect: no such file or directory"))
        );
        let bad = Request { token: "a\nb".into(), ..req };
        assert_eq!(
            HostTransport.round_trip(&Endpoint::Tcp(1), &bad),
            Err("net/http: invalid header field value for \"X-Spectra-Agent-Token\"".into())
        );
        assert_eq!(
            HostTransport.round_trip(&Endpoint::Tcp(70000), &Request::default()),
            Err("dial tcp: address 70000: invalid port".into())
        );
    }
}
