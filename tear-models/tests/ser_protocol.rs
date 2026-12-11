//! Protocol framing and envelope decoding: chunked reads against a line-split model, write →
//! read → decode round-trips under the limits, Go's key folding and UTF-8 handling, no panics.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Read};

use spectra_base::gojson;
use spectra_base::logger::Value as SJ;
use spectra_protocol::{FramingError, decode_request, decode_response, read_message, write_encoded, write_message};
use tear_pbt::prelude::*;

struct Chunked {
    data: Vec<u8>,
    pos: usize,
    chunk: usize,
}

impl Read for Chunked {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = self.fill_buf()?.len().min(out.len());
        out[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.consume(n);
        Ok(n)
    }
}

impl BufRead for Chunked {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        let end = (self.pos + self.chunk).min(self.data.len());
        Ok(&self.data[self.pos..end])
    }
    fn consume(&mut self, n: usize) {
        self.pos += n;
    }
}

#[derive(Debug, PartialEq)]
enum Read1 {
    Line(Vec<u8>),
    TooLarge,
}

fn model_lines(data: &[u8], limit: usize) -> Vec<Read1> {
    let mut out = Vec::new();
    let mut parts: Vec<&[u8]> = data.split(|&b| b == b'\n').collect();
    if data.last() == Some(&b'\n') || data.is_empty() {
        parts.pop();
    }
    for p in parts {
        if p.len() > limit {
            out.push(Read1::TooLarge);
            break;
        }
        out.push(Read1::Line(p.to_vec()));
    }
    out
}

#[tear_pbt::test]
fn chunked_reads_match_line_split_model() {
    let data = gen::vec(gen::constant_from([b'a', b'\n', b'x', b'\r']), 0..=20);
    property((data, gen::usize_range(1..=5), gen::usize_range(0..=8)), |cx, (data, chunk, limit)| {
        let mut r = Chunked { data: data.clone(), pos: 0, chunk };
        let mut got = Vec::new();
        loop {
            match read_message(&mut r, limit) {
                Ok(Some(l)) => got.push(Read1::Line(l)),
                Ok(None) => break,
                Err(FramingError::TooLarge) => {
                    got.push(Read1::TooLarge);
                    break;
                }
                Err(e) => return prop_assert!(false, "{e}"),
            }
        }
        if got.contains(&Read1::TooLarge) {
            cx.collect("too large");
        }
        prop_assert_eq!(got, model_lines(&data, limit));
    })
    .runs(5000)
    .check();
}

fn ident(chars: &'static [char], max: usize) -> Gen<String> {
    gen::string_of(gen::constant_from(chars.to_vec()), 1..=max)
}

fn tricky_string() -> Gen<String> {
    gen::string_of(
        gen::frequency([
            (3, gen::constant_from(['a', '<', '&', '\n', '"', '\\', '\u{2028}', '\u{1}', '\u{fffd}', '\u{1f600}', ' '])),
            (1, gen::char()),
        ]),
        0..=6,
    )
}

fn leaf() -> Gen<SJ> {
    gen::one_of([
        gen::constant(SJ::Null),
        gen::bool().map(SJ::Bool),
        gen::i64_range(-1000..=1000).map(SJ::from),
        gen::f64_range(-1e22..=1e22).map(SJ::from),
        tricky_string().map(SJ::from),
    ])
}

fn object() -> Gen<SJ> {
    let inner = gen::recursive(leaf(), |g| {
        gen::one_of([gen::vec(g.clone(), 0..=3).map(SJ::from), gen::btree_map(tricky_string(), g, 0..=3).map(|m| m.into_iter().collect::<SJ>())])
    });
    gen::btree_map(tricky_string(), inner, 0..=3).map(|m| m.into_iter().collect::<SJ>())
}

/// The value as JSON text reads back: Go writes 0.0 as `0`, which reads as an integer.
fn norm(v: &SJ) -> SJ {
    std::str::from_utf8(&gojson::to_vec(v).unwrap()).unwrap().parse().unwrap()
}

#[derive(Clone, Debug)]
struct ReqModel {
    id: String,
    op: String,
    timeout: i64,
    params: Option<SJ>,
}

fn req_model() -> Gen<ReqModel> {
    const ID: &[char] = &['a', 'Z', '0', '.', '_', ':', '-'];
    gen::tuple((
        ident(ID, 10),
        gen::tuple((gen::constant_from(['a', 'z']), gen::string_of(gen::constant_from(['a', '0', '_', '.']), 0..=6))).map(|(c, s)| format!("{c}{s}")),
        gen::frequency([(1, gen::constant(0)), (2, gen::i64_range(0..=600_000))]),
        gen::option(object()),
    ))
    .map(|(id, op, timeout, params)| ReqModel { id, op, timeout, params })
}

fn req_text(m: &ReqModel) -> Vec<u8> {
    let mut o = BTreeMap::new();
    o.insert("protocol_version".to_string(), SJ::from("v1"));
    o.insert("request_id".to_string(), SJ::from(m.id.clone()));
    o.insert("operation".to_string(), SJ::from(m.op.clone()));
    if m.timeout != 0 {
        o.insert("timeout_ms".to_string(), SJ::from(m.timeout));
    }
    if let Some(p) = &m.params {
        o.insert("params".to_string(), p.clone());
    }
    gojson::to_vec_indent(&o).expect("encode")
}

#[tear_pbt::test]
fn request_round_trips_through_frames() {
    property(req_model(), |cx, m| {
        let req = decode_request(&req_text(&m)).expect("valid request decodes");
        prop_assert_eq!(&req.request_id, &m.id);
        prop_assert_eq!(req.operation.as_str(), m.op.as_str());
        prop_assert_eq!(req.timeout_ms, m.timeout);
        let params = req.params.as_ref().map(|p| p.get().parse::<SJ>().expect("raw params parse"));
        prop_assert_eq!(&params, &m.params.as_ref().map(norm));

        // write_message (serde_json + raw compaction) and gojson both give one decodable line.
        for (label, bytes) in [("write_message", None), ("gojson", Some(gojson::to_vec(&req).expect("gojson")))] {
            let mut frame = Vec::new();
            match bytes {
                None => write_message(&mut frame, &req, 1 << 20).expect("write"),
                Some(b) => write_encoded(&mut frame, &b, 1 << 20).expect("write"),
            }
            prop_assert_eq!(frame.iter().filter(|&&b| b == b'\n').count(), 1, "{label}");
            let mut r = Chunked { data: frame.clone(), pos: 0, chunk: 3 };
            let line = read_message(&mut r, 1 << 20).expect("read").expect("line");
            let back = decode_request(&line).expect("re-decode");
            prop_assert_eq!(&back.request_id, &req.request_id);
            prop_assert_eq!(&back.operation, &req.operation);
            prop_assert_eq!(back.timeout_ms, req.timeout_ms);
            prop_assert_eq!(back.params.as_ref().map(|p| p.get().parse::<SJ>().unwrap()), params.clone(), "{label}");
            // Frames over the limit are refused before anything is written.
            let mut out = Vec::new();
            let small = line.len().saturating_sub(1);
            prop_assert!(matches!(write_message(&mut out, &req, small), Err(FramingError::TooLarge)));
            prop_assert!(out.is_empty());
        }
        cx.collect(if m.params.is_some() { "params" } else { "no params" });
    })
    .runs(1500)
    .check();
}

#[tear_pbt::test]
fn response_round_trips_through_frames() {
    let model = gen::tuple((gen::option(object()), tricky_string().filter(|s| !s.is_empty())));
    property(model, |_cx, (result, msg)| {
        let mut o = BTreeMap::new();
        o.insert("protocol_version".to_string(), SJ::from("v1"));
        o.insert("request_id".to_string(), SJ::from("r1"));
        match &result {
            Some(r) => o.insert("result".to_string(), r.clone()),
            None => o.insert("error".to_string(), [("code", SJ::from("internal")), ("message", SJ::from(msg.clone()))].into_iter().collect::<SJ>()),
        };
        let text = gojson::to_vec_indent(&o).unwrap();
        let resp = decode_response(&text).expect("valid response");
        let mut frame = Vec::new();
        write_message(&mut frame, &resp, 1 << 20).expect("write");
        let line = read_message(&mut io::BufReader::with_capacity(2, &frame[..]), 1 << 20).unwrap().unwrap();
        let back = decode_response(&line).expect("re-decode");
        prop_assert_eq!(back.result.as_ref().map(|r| r.get().parse::<SJ>().unwrap()), result.as_ref().map(norm));
        prop_assert_eq!(back.error.as_ref().map(|e| e.message.clone()), resp.error.as_ref().map(|e| e.message.clone()));
        if result.is_none() {
            prop_assert_eq!(back.error.unwrap().message, msg);
        }
    })
    .runs(1500)
    .check();
}

/// Go's `json.Unmarshal` matches keys case-insensitively, with `ſ` folding to `s`.
#[tear_pbt::test]
fn keys_fold_as_in_go() {
    let key = |k: &'static str| {
        gen::vec(gen::u8_range(0..=2), k.len()..=k.len()).map(move |flips| {
            k.chars()
                .zip(flips)
                .map(|(c, f)| match (c, f) {
                    ('s', 2) => '\u{17f}',
                    (c, 1 | 2) => c.to_ascii_uppercase(),
                    (c, _) => c,
                })
                .collect::<String>()
        })
    };
    property((key("protocol_version"), key("request_id"), key("operation")), |_cx, (pv, rid, op)| {
        let text = format!(r#"{{"{pv}":"v1","{rid}":"abc","{op}":"health"}}"#);
        let req = decode_request(text.as_bytes()).expect("folded keys decode");
        prop_assert_eq!(req.request_id, "abc");
        prop_assert_eq!(req.operation.as_str(), "health");
    })
    .runs(1000)
    .check();
}

/// Go's decoder reads each byte of an invalid UTF-8 sequence as U+FFFD.
fn go_lossy(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.utf8_chunks() {
        out.push_str(chunk.valid());
        for _ in chunk.invalid() {
            out.push('\u{fffd}');
        }
    }
    out
}

fn msg_bytes() -> Gen<Vec<u8>> {
    gen::vec(gen::constant_from([b'a', 0xe2, 0x82, 0xac, 0xf0, 0x9f, 0x98, 0x80, 0xed, 0xa0, 0xc0, 0xff]), 1..=6)
}

fn error_response(msg: &[u8]) -> Vec<u8> {
    let mut data = br#"{"protocol_version":"v1","request_id":"r","error":{"code":"internal","message":""#.to_vec();
    data.extend_from_slice(msg);
    data.extend_from_slice(br#""}}"#);
    data
}

// BUG: godecode::from_slice (crates/protocol/src/godecode.rs:68) runs String::from_utf8_lossy,
// which replaces a maximal invalid subpart with one U+FFFD; Go writes one per byte.
#[tear_pbt::test]
#[should_panic(expected = "Minimal counterexample")]
fn invalid_utf8_in_wire_strings_reads_as_go_does() {
    property(msg_bytes(), |cx, msg| {
        let data = error_response(&msg);
        let Ok(resp) = decode_response(&data) else {
            cx.collect("rejected");
            return;
        };
        prop_assert_eq!(resp.error.unwrap().message, go_lossy(&msg));
    })
    .runs(2000)
    .failure_dir("none")
    .check();
}

/// The same bytes through spectra_base::gojsondecode agree with Go (control for the bug above).
#[tear_pbt::test]
fn base_decoder_reads_the_same_bytes_as_go() {
    property(msg_bytes(), |_cx, msg| {
        let mut data = vec![b'"'];
        data.extend_from_slice(&msg);
        data.push(b'"');
        let got = spectra_base::gojsondecode::decode(&data, |v| match v {
            spectra_base::gojsondecode::Value::String(s) => Ok(s.to_string()),
            _ => Err("not a string".into()),
        })
        .unwrap();
        prop_assert_eq!(got, go_lossy(&msg));
    })
    .runs(2000)
    .check();
}

#[tear_pbt::test]
fn decoders_never_panic() {
    let tok = gen::constant_from([
        "{", "}", "[", "]", ",", ":", "\"protocol_version\"", "\"v1\"", "\"request_id\"", "\"r\"", "\"operation\"", "\"health\"", "\"params\"",
        "\"result\"", "\"error\"", "\"code\"", "\"message\"", "\"timeout_ms\"", "null", "1", "1e400", "-0", "1.5", "\"\\ud800\"", "\"\u{ff}\"",
        " ",
    ]);
    let soup = gen::vec(tok, 0..=14).map(|v| v.concat().into_bytes());
    let g = gen::frequency([(3, soup), (1, gen::bytes_len(0..=32))]);
    property(g, |_cx, data| {
        let _ = decode_request(&data);
        let _ = decode_response(&data);
        let _ = spectra_protocol::decode_spectra_capabilities(&data);
        if let Ok(resp) = decode_response(&data) {
            let _ = spectra_protocol::decode_health(&resp);
            let _ = spectra_protocol::decode_result(&resp, &spectra_protocol::Operation::INSPECT);
        }
    })
    .runs(5000)
    .check();
}

fn strip_ws_outside_strings(s: &str) -> String {
    let (mut out, mut in_str, mut esc) = (String::new(), false, false);
    for c in s.chars() {
        if in_str {
            in_str = esc || c != '"';
            esc = !esc && c == '\\';
        } else if c.is_ascii_whitespace() {
            continue;
        } else {
            in_str = c == '"';
        }
        out.push(c);
    }
    out
}

/// A raw `params` value written by gojson under MarshalIndent is re-indented with the rest: the
/// result still decodes, and differs from the compact form only in whitespace.
#[tear_pbt::test]
fn raw_params_reindent_under_gojson_indent() {
    property(req_model(), |_cx, m| {
        let req = decode_request(&req_text(&m)).expect("valid");
        let compact = String::from_utf8(gojson::to_vec(&req).unwrap()).unwrap();
        let indent = String::from_utf8(gojson::to_vec_indent(&req).unwrap()).unwrap();
        prop_assert_eq!(strip_ws_outside_strings(&indent), compact.clone());
        prop_assert!(indent.lines().all(|l| !l.ends_with(' ')), "{indent}");
        let back = decode_request(indent.as_bytes()).expect("indented decodes");
        prop_assert_eq!(back.params.map(|p| p.get().parse::<SJ>().unwrap()), req.params.map(|p| p.get().parse::<SJ>().unwrap()));
        // Indent of the compact text must equal what MarshalIndent writes for an equivalent
        // value parsed by serde_json (raw re-indent matches the formatter's own layout).
        let as_value: SJ = compact.parse().unwrap();
        let via_value = String::from_utf8(gojson::to_vec_indent(&as_value).unwrap()).unwrap();
        let key_sorted = |s: &str| s.parse::<SJ>().unwrap();
        prop_assert_eq!(key_sorted(&indent), key_sorted(&via_value));
        // Byte-exact: params is the last field, so its text is what follows `"params": `.
        if let Some(p) = &m.params {
            let tail = indent.split_once("\"params\": ").map(|(_, t)| t.strip_suffix("\n}").unwrap_or(t).to_string());
            let want = String::from_utf8(gojson::to_vec_indent(p).unwrap()).unwrap().replace('\n', "\n  ");
            prop_assert_eq!(tail, Some(want));
        }
    })
    .runs(1500)
    .check();
}
