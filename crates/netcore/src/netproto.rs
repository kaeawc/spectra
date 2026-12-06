//! Small protocol parsers for network inspection (Go's `internal/netproto`): DNS messages, TLS
//! ClientHellos and HTTP/1.x header blocks. They summarize metadata only; nothing is decrypted
//! and no payload body is kept. Errors carry Go's texts.

use serde::Serialize;
use spectra_base::gojson;

const DNS_HEADER_LEN: usize = 12;

/// A compact summary of one DNS datagram.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct DnsMessage {
    pub id: u16,
    pub response: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub op_code: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub rcode: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub truncated: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub questions: Vec<DnsQuestion>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub answers: i64,
}

/// One DNS question.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct DnsQuestion {
    pub name: String,
    #[serde(rename = "type")]
    pub r#type: String,
    pub class: String,
}

fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

/// Go's `ParseDNSMessage`: the header and questions of a DNS payload (TCP DNS without its
/// two-byte length prefix).
pub fn parse_dns_message(packet: &[u8]) -> Result<DnsMessage, String> {
    if packet.len() < DNS_HEADER_LEN {
        return Err("dns message too short".into());
    }
    let flags = be16(packet, 2);
    let qd_count = be16(packet, 4);
    let mut msg = DnsMessage {
        id: be16(packet, 0),
        response: flags & 0x8000 != 0,
        op_code: i64::from((flags >> 11) & 0x0f),
        rcode: i64::from(flags & 0x0f),
        truncated: flags & 0x0200 != 0,
        answers: i64::from(be16(packet, 6)),
        questions: Vec::new(),
    };
    let mut pos = DNS_HEADER_LEN;
    for _ in 0..qd_count {
        let (name, next) = parse_dns_name(packet, pos, 0)?;
        pos = next;
        if packet.len() - pos < 4 {
            return Err("dns question exceeds buffer".into());
        }
        let (q_type, q_class) = (be16(packet, pos), be16(packet, pos + 2));
        pos += 4;
        msg.questions.push(DnsQuestion { name, r#type: dns_type(q_type), class: dns_class(q_class) });
    }
    Ok(msg)
}

fn parse_dns_name(packet: &[u8], pos: usize, depth: u32) -> Result<(String, usize), String> {
    if depth > 8 {
        return Err("dns name compression loop".into());
    }
    let mut labels: Vec<String> = Vec::new();
    let mut next = pos;
    loop {
        let Some(&l) = packet.get(next) else { return Err("dns name exceeds buffer".into()) };
        next += 1;
        if l == 0 {
            return Ok((if labels.is_empty() { ".".to_string() } else { labels.join(".") }, next));
        }
        if l & 0xc0 == 0xc0 {
            let Some(&low) = packet.get(next) else { return Err("dns compression pointer exceeds buffer".into()) };
            next += 1;
            let ptr = (usize::from(l & 0x3f) << 8) | usize::from(low);
            let (name, _) = parse_dns_name(packet, ptr, depth + 1)?;
            labels.push(name);
            return Ok((labels.join("."), next));
        }
        if l & 0xc0 != 0 {
            return Err("unsupported dns label type".into());
        }
        let len = usize::from(l);
        if packet.len() - next < len {
            return Err("dns label exceeds buffer".into());
        }
        labels.push(String::from_utf8_lossy(&packet[next..next + len]).into_owned());
        next += len;
    }
}

fn dns_type(t: u16) -> String {
    match t {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        65 => "HTTPS".into(),
        _ => format!("TYPE{t}"),
    }
}

fn dns_class(c: u16) -> String {
    if c == 1 { "IN".into() } else { format!("CLASS{c}") }
}

// --- TLS ---------------------------------------------------------------------

const TLS_RECORD_HANDSHAKE: u8 = 22;
const TLS_HANDSHAKE_CLIENT: u8 = 1;
const TLS_EXT_SERVER_NAME: u16 = 0;
const TLS_EXT_ALPN: u16 = 16;
const TLS_EXT_SUPPORTED_VERS: u16 = 43;
const TLS_EXT_ENCRYPTED_HELLO: u16 = 0xfe0d;

/// The passive metadata of a TLS ClientHello. SNI may be empty when omitted or hidden by ECH.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct TlsClientHello {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub sni: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub alpn: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub legacy_version: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub supported_versions: Vec<String>,
    #[serde(rename = "ech_present", skip_serializing_if = "gojson::is_empty")]
    pub ech_present: bool,
}

/// Go's `ParseTLSClientHello`: one TLS record holding a ClientHello.
pub fn parse_tls_client_hello(record: &[u8]) -> Result<TlsClientHello, String> {
    if record.len() < 5 {
        return Err("tls record too short".into());
    }
    if record[0] != TLS_RECORD_HANDSHAKE {
        return Err("tls record is not a handshake".into());
    }
    let record_len = usize::from(be16(record, 3));
    if record_len == 0 || record.len() - 5 < record_len {
        return Err("tls record length exceeds buffer".into());
    }
    let body = &record[5..5 + record_len];
    if body.len() < 4 || body[0] != TLS_HANDSHAKE_CLIENT {
        return Err("tls handshake is not a client hello".into());
    }
    let hello_len = (usize::from(body[1]) << 16) | (usize::from(body[2]) << 8) | usize::from(body[3]);
    if hello_len == 0 || body.len() - 4 < hello_len {
        return Err("client hello length exceeds record".into());
    }
    parse_client_hello(&body[4..4 + hello_len])
}

fn parse_client_hello(hello: &[u8]) -> Result<TlsClientHello, String> {
    if hello.len() < 34 {
        return Err("client hello too short".into());
    }
    let mut out = TlsClientHello { legacy_version: tls_version(hello[0], hello[1]), ..TlsClientHello::default() };
    let mut pos = 34;
    let session = read_u8(hello, &mut pos);
    if !session.is_some_and(|n| skip(hello, &mut pos, usize::from(n))) {
        return Err("client hello session id exceeds buffer".into());
    }
    let ciphers = read_u16(hello, &mut pos);
    if !ciphers.is_some_and(|n| n % 2 == 0 && skip(hello, &mut pos, usize::from(n))) {
        return Err("client hello cipher suites exceed buffer".into());
    }
    let compression = read_u8(hello, &mut pos);
    if !compression.is_some_and(|n| skip(hello, &mut pos, usize::from(n))) {
        return Err("client hello compression methods exceed buffer".into());
    }
    if pos == hello.len() {
        return Ok(out);
    }
    let Some(ext_len) = read_u16(hello, &mut pos).map(usize::from).filter(|&n| hello.len() - pos >= n) else {
        return Err("client hello extensions exceed buffer".into());
    };
    parse_tls_extensions(&hello[pos..pos + ext_len], &mut out);
    Ok(out)
}

fn parse_tls_extensions(exts: &[u8], hello: &mut TlsClientHello) {
    let mut pos = 0;
    while pos + 4 <= exts.len() {
        let ext_type = be16(exts, pos);
        let ext_len = usize::from(be16(exts, pos + 2));
        pos += 4;
        if exts.len() - pos < ext_len {
            return;
        }
        let data = &exts[pos..pos + ext_len];
        pos += ext_len;
        match ext_type {
            TLS_EXT_SERVER_NAME => {
                let sni = parse_server_name(data);
                if !sni.is_empty() {
                    hello.sni = sni;
                }
            }
            TLS_EXT_ALPN => hello.alpn = parse_alpn(data),
            TLS_EXT_SUPPORTED_VERS => hello.supported_versions = parse_supported_versions(data),
            TLS_EXT_ENCRYPTED_HELLO => hello.ech_present = true,
            _ => {}
        }
    }
}

fn parse_server_name(data: &[u8]) -> String {
    if data.len() < 2 {
        return String::new();
    }
    let list_len = usize::from(be16(data, 0));
    if data.len() - 2 < list_len {
        return String::new();
    }
    let mut pos = 2;
    while pos + 3 <= 2 + list_len {
        let name_type = data[pos];
        let name_len = usize::from(be16(data, pos + 1));
        pos += 3;
        if data.len() - pos < name_len {
            return String::new();
        }
        if name_type == 0 {
            return String::from_utf8_lossy(&data[pos..pos + name_len]).into_owned();
        }
        pos += name_len;
    }
    String::new()
}

fn parse_alpn(data: &[u8]) -> Vec<String> {
    if data.len() < 2 {
        return Vec::new();
    }
    let list_len = usize::from(be16(data, 0));
    if data.len() - 2 < list_len {
        return Vec::new();
    }
    let mut protocols = Vec::new();
    let mut pos = 2;
    while pos < 2 + list_len {
        let len = usize::from(data[pos]);
        pos += 1;
        if len == 0 || data.len() - pos < len {
            return protocols;
        }
        protocols.push(String::from_utf8_lossy(&data[pos..pos + len]).into_owned());
        pos += len;
    }
    protocols
}

fn parse_supported_versions(data: &[u8]) -> Vec<String> {
    let Some(&list_len) = data.first() else { return Vec::new() };
    let list_len = usize::from(list_len);
    if list_len % 2 != 0 || data.len() - 1 < list_len {
        return Vec::new();
    }
    (0..list_len / 2).map(|i| tls_version(data[1 + 2 * i], data[2 + 2 * i])).collect()
}

fn read_u8(data: &[u8], pos: &mut usize) -> Option<u8> {
    let v = *data.get(*pos)?;
    *pos += 1;
    Some(v)
}

fn read_u16(data: &[u8], pos: &mut usize) -> Option<u16> {
    if data.len() - *pos < 2 {
        return None;
    }
    let v = be16(data, *pos);
    *pos += 2;
    Some(v)
}

fn skip(data: &[u8], pos: &mut usize, n: usize) -> bool {
    if data.len() - *pos < n {
        return false;
    }
    *pos += n;
    true
}

fn tls_version(major: u8, minor: u8) -> String {
    match (major, minor) {
        (3, 0) => "SSL 3.0".into(),
        (3, 1..=4) => format!("TLS 1.{}", minor - 1),
        _ => format!("0x{major:02x}{minor:02x}"),
    }
}

// --- HTTP/1.x -------------------------------------------------------------------

const REDACTED_HEADER_VALUE: &str = "[redacted]";

const SENSITIVE_HTTP_HEADERS: &[&str] = &["authorization", "cookie", "proxy-authorization", "set-cookie", "x-api-key"];

/// A metadata-only summary of one HTTP/1.x request or response header block.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct HttpMessage {
    pub is_request: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub method: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub target: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub status_code: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub reason: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub version: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub headers: Vec<HttpHeader>,
    #[serde(rename = "websocket", skip_serializing_if = "gojson::is_empty")]
    pub web_socket: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub truncated: bool,
}

/// One parsed HTTP header.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct HttpHeader {
    pub name: String,
    pub value: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub redacted: bool,
}

/// Go's `ParseHTTP1Headers`: the start line and headers up to the first blank line; body bytes
/// are ignored.
pub fn parse_http1_headers(data: &[u8]) -> Result<HttpMessage, String> {
    let text = String::from_utf8_lossy(data);
    let (block, truncated) = split_http_header_block(&text);
    // bufio.Scanner lines: split on \n, a trailing \r dropped, no empty final token.
    let body = block.strip_suffix('\n').unwrap_or(block);
    let mut lines = (!block.is_empty()).then(|| body.split('\n')).into_iter().flatten().map(|l| l.strip_suffix('\r').unwrap_or(l));
    let Some(first) = lines.next() else { return Err("http header block is empty".into()) };
    let mut msg = parse_http_start_line(first)?;
    msg.truncated = truncated;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some(h) = parse_http_header(line) {
            msg.headers.push(h);
        }
    }
    msg.web_socket = is_web_socket_upgrade(&msg);
    Ok(msg)
}

fn split_http_header_block(data: &str) -> (&str, bool) {
    if let Some(i) = data.find("\r\n\r\n") {
        return (&data[..i + 2], false);
    }
    if let Some(i) = data.find("\n\n") {
        return (&data[..=i], false);
    }
    (data, true)
}

fn parse_http_start_line(line: &str) -> Result<HttpMessage, String> {
    let parts: Vec<&str> = line.splitn(3, ' ').collect();
    if line.starts_with("HTTP/") {
        if parts.len() < 2 {
            return Err("malformed http response line".into());
        }
        let code = spectra_base::goerr::parse_int(parts[1]).map_err(|e| format!("malformed http status code: {}", atoi_text(&e)))?;
        return Ok(HttpMessage {
            version: parts[0].to_string(),
            status_code: code,
            reason: parts.get(2).map(|s| (*s).to_string()).unwrap_or_default(),
            ..HttpMessage::default()
        });
    }
    if parts.len() != 3 || !parts[2].starts_with("HTTP/") {
        return Err("malformed http request line".into());
    }
    Ok(HttpMessage {
        is_request: true,
        method: parts[0].into(),
        target: parts[1].into(),
        version: parts[2].into(),
        ..HttpMessage::default()
    })
}

/// `strconv.Atoi`'s error text (it reports itself as `Atoi`).
fn atoi_text(e: &spectra_base::goerr::NumError<i64>) -> String {
    e.to_string().replacen("strconv.ParseInt", "strconv.Atoi", 1)
}

fn parse_http_header(line: &str) -> Option<HttpHeader> {
    let (name, value) = line.split_once(':')?;
    let mut h = HttpHeader { name: name.trim().to_string(), value: value.trim().to_string(), redacted: false };
    if SENSITIVE_HTTP_HEADERS.contains(&h.name.to_lowercase().as_str()) {
        h.value = REDACTED_HEADER_VALUE.to_string();
        h.redacted = true;
    }
    (!h.name.is_empty()).then_some(h)
}

fn is_web_socket_upgrade(msg: &HttpMessage) -> bool {
    let (mut conn_upgrade, mut upgrade_ws) = (false, false);
    for h in &msg.headers {
        let value = h.value.to_lowercase();
        match h.name.to_lowercase().as_str() {
            "connection" => conn_upgrade = conn_upgrade || value.split(',').any(|p| p.trim() == "upgrade"),
            "upgrade" => upgrade_ws = value.trim() == "websocket",
            _ => {}
        }
    }
    if msg.is_request { conn_upgrade && upgrade_ws } else { msg.status_code == 101 && conn_upgrade && upgrade_ws }
}

#[cfg(test)]
mod tests;
