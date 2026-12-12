//! netproto: the DNS, TLS ClientHello and HTTP/1.x parsers read back what a builder wrote,
//! reject every cut message, and never panic on damaged ones.

use spectra_netcore::netproto::{parse_dns_message, parse_http1_headers, parse_tls_client_hello};
use tear_pbt::prelude::*;

fn put16(b: &mut Vec<u8>, n: u16) {
    b.extend_from_slice(&n.to_be_bytes());
}

fn flips() -> Gen<Vec<(usize, u8)>> {
    gens::vec(gens::tuple((gens::usize_range(0..=4096), gens::u8_range(1..=255))), 1..=4)
}

fn flipped(bytes: &[u8], flips: &[(usize, u8)]) -> Vec<u8> {
    let mut b = bytes.to_vec();
    for &(at, x) in flips {
        let i = at % b.len();
        b[i] ^= x;
    }
    b
}

// --- DNS ---------------------------------------------------------------------------------

fn label() -> Gen<String> {
    gens::string_of(gens::char_range('!'..='~').filter(|c| *c != '.'), 1..=10)
}

fn name_of(labels: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    for l in labels {
        out.push(u8::try_from(l.len()).expect("short"));
        out.extend_from_slice(l.as_bytes());
    }
    out.push(0);
    out
}

fn type_text(t: u16) -> String {
    match t {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        65 => "HTTPS".into(),
        t => format!("TYPE{t}"),
    }
}

type Question = (Vec<String>, u16, u16);

fn questions() -> Gen<Vec<Question>> {
    let t = gens::frequency([(2, gens::constant_from([1u16, 2, 5, 15, 16, 28, 33, 65])), (1, gens::u16_range(0..=u16::MAX))]);
    let c = gens::frequency([(2, gens::constant(1u16)), (1, gens::u16_range(0..=u16::MAX))]);
    gens::vec(gens::tuple((gens::vec(label(), 1..=4), t, c)), 0..=3)
}

fn dns_bytes(id: u16, flags: u16, answers: u16, qs: &[Question]) -> Vec<u8> {
    let mut b = Vec::new();
    for n in [id, flags, u16::try_from(qs.len()).expect("few"), answers, 0, 0] {
        put16(&mut b, n);
    }
    for (labels, t, c) in qs {
        b.extend_from_slice(&name_of(labels));
        put16(&mut b, *t);
        put16(&mut b, *c);
    }
    b
}

#[tear_pbt::test]
fn dns_header_and_questions_round_trip() {
    property(
        (gens::u16_range(0..=u16::MAX), gens::u16_range(0..=u16::MAX), gens::u16_range(0..=u16::MAX), questions()),
        |_cx, (id, flags, answers, qs)| {
            let m = parse_dns_message(&dns_bytes(id, flags, answers, &qs)).expect("a built message parses");
            prop_assert_eq!(
                (m.id, m.response, m.op_code, m.rcode, m.truncated, m.answers),
                (id, flags & 0x8000 != 0, i64::from((flags >> 11) & 0xf), i64::from(flags & 0xf), flags & 0x200 != 0, i64::from(answers))
            );
            prop_assert_eq!(m.questions.len(), qs.len());
            for (got, (labels, t, c)) in m.questions.iter().zip(&qs) {
                prop_assert_eq!(got.name.clone(), labels.join("."));
                prop_assert_eq!(got.r#type.clone(), type_text(*t));
                prop_assert_eq!(got.class.clone(), if *c == 1 { "IN".to_owned() } else { format!("CLASS{c}") });
            }
        },
    )
    .check();
}

#[tear_pbt::test]
fn dns_message_cut_short_is_an_error() {
    property((questions().filter(|q| !q.is_empty()), gens::usize_range(0..=200)), |_cx, (qs, cut)| {
        let bytes = dns_bytes(1, 0, 0, &qs);
        let cut = cut % bytes.len();
        prop_assert!(parse_dns_message(&bytes[..cut]).is_err(), "prefix {cut} of {} parsed", bytes.len());
    })
    .check();
}

#[tear_pbt::test]
fn dns_compression_pointers_nest_at_most_eight_deep() {
    property(gens::usize_range(0..=12), |cx, hops| {
        let mut m = Vec::new();
        for n in [1, 0, u16::try_from(hops + 1).expect("few"), 0, 0, 0] {
            put16(&mut m, n);
        }
        let mut prev = m.len();
        m.extend_from_slice(&[1, b'a', 0, 0, 1, 0, 1]);
        for _ in 0..hops {
            let here = m.len();
            put16(&mut m, 0xc000 | u16::try_from(prev).expect("small"));
            m.extend_from_slice(&[0, 1, 0, 1]);
            prev = here;
        }
        cx.collect(if hops <= 8 { "within" } else { "over" });
        match parse_dns_message(&m) {
            Ok(got) => {
                prop_assert!(hops <= 8, "{hops} hops parsed");
                prop_assert!(got.questions.iter().all(|q| q.name == "a"));
            }
            Err(e) => {
                prop_assert!(hops > 8, "{hops} hops failed: {e}");
                prop_assert_eq!(e, "dns name compression loop");
            }
        }
    })
    .check();
}

#[tear_pbt::test]
fn dns_damaged_message_never_panics_and_keeps_its_counts() {
    property((questions(), flips()), |cx, (qs, flips)| {
        let bytes = flipped(&dns_bytes(7, 0x0100, 0, &qs).iter().chain(&[0u8]).copied().collect::<Vec<_>>(), &flips);
        let qd = usize::from(u16::from_be_bytes([bytes[4], bytes[5]]));
        match parse_dns_message(&bytes) {
            Ok(m) => {
                cx.collect("ok");
                prop_assert_eq!(m.questions.len(), qd);
            }
            Err(_) => cx.collect("err"),
        }
    })
    .check();
}

// --- TLS ---------------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Hello {
    version: (u8, u8),
    session: Vec<u8>,
    ciphers: usize,
    sni: Option<String>,
    alpn: Vec<String>,
    versions: Option<Vec<(u8, u8)>>,
    ech: bool,
    extensions: bool,
}

fn hello() -> Gen<Hello> {
    let proto = gens::tuple((gens::u8_range(2..=4), gens::u8_range(0..=6)));
    let head = gens::tuple((proto.clone(), gens::vec(gens::u8_range(0..=255), 0..=8), gens::usize_range(0..=6)));
    let sni = gens::option(gens::string_of(gens::char_range('a'..='z'), 1..=12));
    let ext = gens::tuple((
        sni,
        gens::vec(gens::string_of(gens::char_range('a'..='z'), 1..=6), 0..=3),
        gens::option(gens::vec(proto, 0..=3)),
        gens::bool(),
        gens::bool(),
    ));
    gens::tuple((head, ext)).map(|((version, session, ciphers), (sni, alpn, versions, ech, extensions))| Hello {
        version,
        session,
        ciphers,
        sni,
        alpn,
        versions,
        ech,
        extensions,
    })
}

fn ext(out: &mut Vec<u8>, ty: u16, data: &[u8]) {
    put16(out, ty);
    put16(out, u16::try_from(data.len()).expect("short"));
    out.extend_from_slice(data);
}

fn extensions(h: &Hello) -> Vec<u8> {
    let mut e = Vec::new();
    if let Some(name) = &h.sni {
        let mut entry = vec![0];
        put16(&mut entry, u16::try_from(name.len()).expect("short"));
        entry.extend_from_slice(name.as_bytes());
        let mut data = Vec::new();
        put16(&mut data, u16::try_from(entry.len()).expect("short"));
        data.extend_from_slice(&entry);
        ext(&mut e, 0, &data);
    }
    if !h.alpn.is_empty() {
        let list: Vec<u8> = h.alpn.iter().flat_map(|p| std::iter::once(u8::try_from(p.len()).expect("short")).chain(p.bytes())).collect();
        let mut data = Vec::new();
        put16(&mut data, u16::try_from(list.len()).expect("short"));
        data.extend_from_slice(&list);
        ext(&mut e, 16, &data);
    }
    if let Some(vs) = &h.versions {
        let mut data = vec![u8::try_from(vs.len() * 2).expect("short")];
        data.extend(vs.iter().flat_map(|v| [v.0, v.1]));
        ext(&mut e, 43, &data);
    }
    if h.ech {
        ext(&mut e, 0xfe0d, &[0, 1, 2]);
    }
    e
}

fn record(h: &Hello) -> Vec<u8> {
    let mut body = vec![h.version.0, h.version.1];
    body.extend_from_slice(&[0x11; 32]);
    body.push(u8::try_from(h.session.len()).expect("short"));
    body.extend_from_slice(&h.session);
    put16(&mut body, u16::try_from(h.ciphers * 2).expect("few"));
    body.extend((0..h.ciphers).flat_map(|i| [0x13, u8::try_from(i).expect("few")]));
    body.extend_from_slice(&[1, 0]);
    if h.extensions {
        let e = extensions(h);
        put16(&mut body, u16::try_from(e.len()).expect("short"));
        body.extend_from_slice(&e);
    }
    let mut hs = vec![1];
    hs.extend_from_slice(&u32::try_from(body.len()).expect("short").to_be_bytes()[1..]);
    hs.extend_from_slice(&body);
    let mut r = vec![0x16, 3, 1];
    put16(&mut r, u16::try_from(hs.len()).expect("short"));
    r.extend_from_slice(&hs);
    r
}

fn version_text((major, minor): (u8, u8)) -> String {
    match (major, minor) {
        (3, 0) => "SSL 3.0".into(),
        (3, 1..=4) => format!("TLS 1.{}", minor - 1),
        _ => format!("0x{major:02x}{minor:02x}"),
    }
}

#[tear_pbt::test]
fn tls_hello_fields_round_trip() {
    property(hello(), |cx, h| {
        let got = parse_tls_client_hello(&record(&h)).expect("a built hello parses");
        cx.collect(if h.extensions { "extensions" } else { "bare" });
        prop_assert_eq!(got.legacy_version, version_text(h.version));
        if h.extensions {
            prop_assert_eq!(got.sni, h.sni.clone().unwrap_or_default());
            prop_assert_eq!(got.alpn, h.alpn.clone());
            let want: Vec<String> = h.versions.iter().flatten().map(|v| version_text(*v)).collect();
            prop_assert_eq!(got.supported_versions, want);
            prop_assert_eq!(got.ech_present, h.ech);
        } else {
            prop_assert!(got.sni.is_empty() && got.alpn.is_empty() && !got.ech_present);
        }
    })
    .check();
}

#[tear_pbt::test]
fn tls_record_cut_short_is_an_error() {
    property((hello(), gens::usize_range(0..=400)), |_cx, (h, cut)| {
        let bytes = record(&h);
        let cut = cut % bytes.len();
        prop_assert!(parse_tls_client_hello(&bytes[..cut]).is_err(), "prefix {cut} of {} parsed", bytes.len());
    })
    .check();
}

#[tear_pbt::test]
fn tls_damaged_record_never_panics() {
    property((hello(), flips()), |cx, (h, flips)| {
        let bytes = flipped(&record(&h), &flips);
        cx.collect(if parse_tls_client_hello(&bytes).is_ok() { "ok" } else { "err" });
        // A bare handshake is not a record.
        prop_assert!(parse_tls_client_hello(&bytes[5..]).is_err() || bytes[5] == 0x16);
    })
    .check();
}

// --- HTTP --------------------------------------------------------------------------------

const SENSITIVE: [&str; 5] = ["authorization", "cookie", "proxy-authorization", "set-cookie", "x-api-key"];

fn header_name() -> Gen<String> {
    gens::frequency([
        (2, gens::constant_from(SENSITIVE).map(String::from)),
        (2, gens::constant_from(["Host", "Accept", "Connection", "Upgrade", "Content-Type"]).map(String::from)),
        (1, gens::string_of(gens::char_range('a'..='z'), 1..=6)),
    ])
    .flat_map(|n| {
        gens::vec(gens::bool(), n.len())
            .map(move |caps| n.chars().zip(caps).map(|(c, up)| if up { c.to_ascii_uppercase() } else { c }).collect::<String>())
    })
}

fn header_value() -> Gen<String> {
    gens::string_of(gens::constant_from(['a', 'b', ' ', ':', '1', ',', 'u', 'p']), 0..=8)
}

fn headers() -> Gen<Vec<(String, String)>> {
    gens::vec(gens::tuple((header_name(), header_value())), 0..=5)
}

fn block(start: &str, headers: &[(String, String)], eol: &str) -> String {
    let mut s = format!("{start}{eol}");
    for (n, v) in headers {
        s.push_str(&format!("{n}: {v}{eol}"));
    }
    s.push_str(eol);
    s
}

#[tear_pbt::test]
fn http_headers_are_redacted_trimmed_and_independent_of_line_endings() {
    property((headers(), gens::bool(), gens::string_of(gens::constant_from(['x', '\n', '\r', ':']), 0..=6)), |cx, (hs, crlf, body)| {
        let eol = if crlf { "\r\n" } else { "\n" };
        let text = block("GET /p?q=1 HTTP/1.1", &hs, eol);
        let m = parse_http1_headers(format!("{text}{body}").as_bytes()).expect("a built request parses");
        prop_assert!(m.is_request && !m.truncated);
        prop_assert_eq!((m.method.as_str(), m.target.as_str(), m.version.as_str()), ("GET", "/p?q=1", "HTTP/1.1"));
        prop_assert_eq!(m.headers.len(), hs.len());
        for (got, (n, v)) in m.headers.iter().zip(&hs) {
            prop_assert_eq!(&got.name, n);
            let secret = SENSITIVE.contains(&n.to_lowercase().as_str());
            cx.collect(if secret { "secret" } else { "plain" });
            prop_assert_eq!(got.redacted, secret);
            prop_assert_eq!(got.value.clone(), if secret { "[redacted]".to_owned() } else { v.trim().to_owned() });
        }
        // The same block with the other line ending, and without its body, reads the same.
        let other = block("GET /p?q=1 HTTP/1.1", &hs, if crlf { "\n" } else { "\r\n" });
        prop_assert_eq!(parse_http1_headers(other.as_bytes()), Ok(m.clone()));
        prop_assert_eq!(parse_http1_headers(text.as_bytes()), Ok(m));
    })
    .check();
}

#[tear_pbt::test]
fn http_without_a_blank_line_is_truncated() {
    property((headers(), gens::bool()), |_cx, (hs, crlf)| {
        let eol = if crlf { "\r\n" } else { "\n" };
        let full = block("HTTP/1.1 200 OK", &hs, eol);
        let open = &full[..full.len() - eol.len()];
        let done = parse_http1_headers(full.as_bytes()).expect("parses");
        let cut = parse_http1_headers(open.as_bytes()).expect("parses");
        prop_assert!(!done.truncated && cut.truncated);
        prop_assert_eq!((cut.headers, cut.status_code), (done.headers, 200));
    })
    .check();
}

#[tear_pbt::test]
fn http_websocket_upgrade_matches_a_model() {
    let connection = gens::constant_from(["", "Upgrade", "keep-alive, Upgrade", "keep-alive", "upgrade,x"]);
    let upgrade = gens::constant_from(["", "websocket", "WebSocket", "h2c", " websocket "]);
    property((gens::bool(), connection, upgrade, gens::constant_from([101u16, 200])), |cx, (req, conn, up, status)| {
        let mut hs = Vec::new();
        if !conn.is_empty() {
            hs.push(("Connection".to_owned(), conn.to_owned()));
        }
        if !up.is_empty() {
            hs.push(("upgrade".to_owned(), up.to_owned()));
        }
        let start = if req { "GET /ws HTTP/1.1".to_owned() } else { format!("HTTP/1.1 {status} Switching") };
        let m = parse_http1_headers(block(&start, &hs, "\r\n").as_bytes()).expect("parses");
        let upgrading = conn.to_lowercase().split(',').any(|p| p.trim() == "upgrade") && up.trim().eq_ignore_ascii_case("websocket");
        cx.collect(if upgrading { "upgrade" } else { "plain" });
        prop_assert_eq!(m.web_socket, upgrading && (req || status == 101));
    })
    .check();
}

#[tear_pbt::test]
fn http_status_lines_and_arbitrary_text_never_panic() {
    let junk =
        gens::string_of(gens::constant_from(['H', 'T', 'P', '/', '1', '.', ' ', '2', '0', '\r', '\n', ':', 'G', 'E', 'x', '-']), 0..=24);
    property(junk, |cx, s| match parse_http1_headers(s.as_bytes()) {
        Ok(m) => {
            cx.collect("ok");
            prop_assert!(m.headers.iter().all(|h| !h.name.is_empty() && h.name == h.name.trim()));
            prop_assert!(m.headers.iter().all(|h| !h.redacted || h.value == "[redacted]"));
        }
        Err(_) => cx.collect("err"),
    })
    .check();
}
