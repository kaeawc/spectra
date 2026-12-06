//! Ported from `internal/netproto/{dns,http,tls}_test.go`.

use super::*;

fn write16(b: &mut Vec<u8>, n: u16) {
    b.extend_from_slice(&n.to_be_bytes());
}

fn write_dns_name(b: &mut Vec<u8>, name: &str) {
    for label in name.split('.') {
        b.push(u8::try_from(label.len()).expect("label"));
        b.extend_from_slice(label.as_bytes());
    }
    b.push(0);
}

fn dns_query(id: u16, name: &str, q_type: u16) -> Vec<u8> {
    let mut b = Vec::new();
    for n in [id, 0x0100, 1, 0, 0, 0] {
        write16(&mut b, n);
    }
    write_dns_name(&mut b, name);
    write16(&mut b, q_type);
    write16(&mut b, 1);
    b
}

#[test]
fn dns_query_header_and_question() {
    let msg = parse_dns_message(&dns_query(0x1234, "api.example.com", 1)).expect("dns");
    assert_eq!((msg.id, msg.response, msg.op_code, msg.rcode), (0x1234, false, 0, 0));
    assert_eq!(msg.questions, [DnsQuestion { name: "api.example.com".into(), r#type: "A".into(), class: "IN".into() }]);
}

#[test]
fn dns_response_with_compressed_question() {
    let mut b = Vec::new();
    for n in [0x9999, 0x8383, 2, 2, 0, 0] {
        write16(&mut b, n);
    }
    write_dns_name(&mut b, "example.com");
    write16(&mut b, 1);
    write16(&mut b, 1);
    b.push(3);
    b.extend_from_slice(b"www");
    b.extend_from_slice(&[0xc0, 12]);
    write16(&mut b, 65);
    write16(&mut b, 1);
    let msg = parse_dns_message(&b).expect("dns");
    assert!(msg.response && msg.truncated);
    assert_eq!((msg.rcode, msg.answers), (3, 2));
    let names: Vec<&str> = msg.questions.iter().map(|q| q.name.as_str()).collect();
    assert_eq!(names, ["example.com", "www.example.com"]);
    assert_eq!(msg.questions[1].r#type, "HTTPS");
}

#[test]
fn dns_rejects_malformed_packets() {
    assert_eq!(parse_dns_message(&[1, 2, 3]).expect_err("short"), "dns message too short");
    let q = dns_query(1, "example.com", 1);
    assert!(parse_dns_message(&q[..q.len() - 2]).is_err());
    let mut lp = dns_query(1, "example.com", 1);
    lp[12] = 0xc0;
    lp[13] = 12;
    assert_eq!(parse_dns_message(&lp).expect_err("loop"), "dns name compression loop");
    assert_eq!(dns_type(99), "TYPE99");
    assert_eq!(dns_class(3), "CLASS3");
}

fn headers(msg: &HttpMessage) -> std::collections::BTreeMap<&str, &HttpHeader> {
    msg.headers.iter().map(|h| (h.name.as_str(), h)).collect()
}

#[test]
fn http_request_redacts_sensitive_values() {
    let raw = b"GET /v1/search?q=spectra HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer secret\r\nCookie: sid=abc\r\nAccept: application/json\r\n\r\nbody=ignored";
    let msg = parse_http1_headers(raw).expect("http");
    assert!(msg.is_request && !msg.truncated);
    assert_eq!((msg.method.as_str(), msg.target.as_str(), msg.version.as_str()), ("GET", "/v1/search?q=spectra", "HTTP/1.1"));
    let h = headers(&msg);
    assert_eq!((h["Host"].value.as_str(), h["Host"].redacted), ("api.example.com", false));
    for name in ["Authorization", "Cookie"] {
        assert_eq!((h[name].value.as_str(), h[name].redacted), ("[redacted]", true), "{name}");
    }
}

#[test]
fn http_response_and_websocket() {
    let msg = parse_http1_headers(
        b"HTTP/1.1 101 Switching Protocols\nConnection: Upgrade\nUpgrade: websocket\nSet-Cookie: sid=secret\n\nwebsocket bytes",
    )
    .expect("http");
    assert!(!msg.is_request && msg.web_socket);
    assert_eq!((msg.version.as_str(), msg.status_code, msg.reason.as_str()), ("HTTP/1.1", 101, "Switching Protocols"));
    let h = headers(&msg);
    assert_eq!(h["Upgrade"].value, "websocket");
    assert_eq!((h["Set-Cookie"].value.as_str(), h["Set-Cookie"].redacted), ("[redacted]", true));
    let req =
        parse_http1_headers(b"GET /socket HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\r\n")
            .expect("http");
    assert!(req.web_socket);
    assert!(!parse_http1_headers(b"HTTP/1.1 200 OK\r\nUpgrade: websocket\r\n\r\n").expect("http").web_socket);
}

#[test]
fn http_truncated_and_malformed() {
    assert!(parse_http1_headers(b"POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 100").expect("http").truncated);
    assert_eq!(parse_http1_headers(b"not http\r\nHost: example.com\r\n\r\n").expect_err("bad"), "malformed http request line");
    assert_eq!(
        parse_http1_headers(b"HTTP/1.1 nope\r\n\r\n").expect_err("bad"),
        "malformed http status code: strconv.Atoi: parsing \"nope\": invalid syntax"
    );
    assert_eq!(parse_http1_headers(b"").expect_err("empty"), "http header block is empty");
}

fn extension(t: u16, data: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    write16(&mut b, t);
    write16(&mut b, u16::try_from(data.len()).expect("len"));
    b.extend_from_slice(data);
    b
}

fn server_name(host: &str) -> Vec<u8> {
    let mut names = vec![0];
    write16(&mut names, u16::try_from(host.len()).expect("len"));
    names.extend_from_slice(host.as_bytes());
    let mut data = Vec::new();
    write16(&mut data, u16::try_from(names.len()).expect("len"));
    data.extend(names);
    data
}

fn alpn(protocols: &[&str]) -> Vec<u8> {
    let mut list = Vec::new();
    for p in protocols {
        list.push(u8::try_from(p.len()).expect("len"));
        list.extend_from_slice(p.as_bytes());
    }
    let mut data = Vec::new();
    write16(&mut data, u16::try_from(list.len()).expect("len"));
    data.extend(list);
    data
}

fn client_hello(exts: &[Vec<u8>]) -> Vec<u8> {
    let mut hello = vec![0x03, 0x03];
    hello.extend([1u8; 32]);
    hello.push(0);
    write16(&mut hello, 2);
    hello.extend([0x13, 0x01]);
    hello.extend([1, 0]);
    if !exts.is_empty() {
        let all: Vec<u8> = exts.concat();
        write16(&mut hello, u16::try_from(all.len()).expect("len"));
        hello.extend(all);
    }
    let n = hello.len();
    let mut handshake = vec![TLS_HANDSHAKE_CLIENT, (n >> 16) as u8, (n >> 8) as u8, n as u8];
    handshake.extend(hello);
    let mut record = vec![TLS_RECORD_HANDSHAKE, 0x03, 0x03];
    write16(&mut record, u16::try_from(handshake.len()).expect("len"));
    record.extend(handshake);
    record
}

#[test]
fn tls_client_hello_metadata() {
    let record = client_hello(&[
        extension(0, &server_name("api.example.com")),
        extension(16, &alpn(&["h2", "http/1.1"])),
        extension(43, &[4, 0x03, 0x04, 0x03, 0x03]),
        extension(0xfe0d, &[0, 1, 2, 3]),
    ]);
    let hello = parse_tls_client_hello(&record).expect("hello");
    assert_eq!((hello.sni.as_str(), hello.legacy_version.as_str(), hello.ech_present), ("api.example.com", "TLS 1.2", true));
    assert_eq!(hello.alpn, ["h2", "http/1.1"]);
    assert_eq!(hello.supported_versions, ["TLS 1.3", "TLS 1.2"]);
}

#[test]
fn tls_client_hello_without_extensions() {
    assert_eq!(
        parse_tls_client_hello(&client_hello(&[])).expect("hello"),
        TlsClientHello { legacy_version: "TLS 1.2".into(), ..TlsClientHello::default() }
    );
}

#[test]
fn tls_rejects_invalid_records() {
    assert_eq!(parse_tls_client_hello(&[23, 3, 3, 0, 0]).expect_err("not handshake"), "tls record is not a handshake");
    let r = client_hello(&[extension(0, &server_name("example.com"))]);
    assert!(parse_tls_client_hello(&r[..r.len() - 2]).is_err());
    assert_eq!(tls_version(3, 0), "SSL 3.0");
    assert_eq!(tls_version(0x7f, 0x1c), "0x7f1c");
}
