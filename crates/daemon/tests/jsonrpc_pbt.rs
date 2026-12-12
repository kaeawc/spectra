//! jsonrpc framing and envelopes; profile and status parameters.

use std::io::{self, BufRead, Cursor, Read};

use serde_json::value::RawValue;
use spectra_daemon::jsonrpc::{self, Error};
use spectra_daemon::protocol::{StatusResult, parse_profile_params};
use tear_pbt::prelude::*;

/// A reader that hands out at most `chunk` bytes per fill, so lines straddle buffer refills.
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

fn stream() -> Gen<Vec<u8>> {
    let tok = gens::constant_from(["{\"a\":1}", "x", " ", "\r", "\n", "\r\n", "\n\n", "{}", "\t", "\u{e9}"]);
    gens::vec(tok, 0..=10).map(|v| v.concat().into_bytes())
}

/// The model: split on `\n`, strip trailing `\r`/`\n` bytes, drop empty lines.
fn model(data: &[u8]) -> Vec<Vec<u8>> {
    data.split(|b| *b == b'\n')
        .map(|l| {
            let mut end = l.len();
            while end > 0 && l[end - 1] == b'\r' {
                end -= 1;
            }
            l[..end].to_vec()
        })
        .filter(|l| !l.is_empty())
        .collect()
}

#[tear_pbt::test]
fn read_message_matches_the_line_model_at_every_chunk_size() {
    property(gens::tuple((stream(), gens::usize_range(1..=8))), |cx, (data, chunk)| {
        let want = model(&data);
        cx.collect(if want.is_empty() { "no messages" } else { "messages" });
        let mut r = Chunked { data, pos: 0, chunk };
        let mut got = Vec::new();
        while let Some(m) = jsonrpc::read_message(&mut r).expect("in-memory read") {
            got.push(m);
        }
        prop_assert_eq!(got, want);
        // At the end the stream stays ended.
        prop_assert_eq!(jsonrpc::read_message(&mut r).expect("read"), None);
    })
    .check();
}

#[tear_pbt::test]
fn trim_line_strips_only_trailing_line_endings() {
    let line = gens::string_of(gens::constant_from(['a', ' ', '\r', '\n']), 0..=8);
    property(line, |_cx, s| {
        let want = s.trim_end_matches(['\r', '\n']);
        match jsonrpc::trim_line(s.as_bytes()) {
            Some(t) => prop_assert_eq!(t, want.as_bytes()),
            None => prop_assert!(want.is_empty()),
        }
        let mut c = Cursor::new(s.as_bytes().to_vec());
        let first = jsonrpc::read_message(&mut c).expect("read");
        prop_assert_eq!(first.is_some(), s.chars().any(|c| c != '\r' && c != '\n'));
    })
    .check();
}

fn raw_json() -> Gen<Box<RawValue>> {
    let leaf = gens::one_of(vec![
        gens::i64_range(i64::MIN..=i64::MAX).map(|n| n.to_string()),
        gens::string_of(gens::constant_from(['a', '"', '\\', '\n', '<', '&', '\u{2028}', '\u{e9}']), 0..=5)
            .map(|s| serde_json::to_string(&s).expect("string")),
        gens::constant_from(["null", "true", "[]", "{}", "{\"k\":[1,2]}"]).map(String::from),
    ]);
    leaf.map(|s| RawValue::from_string(s).expect("valid json"))
}

#[tear_pbt::test]
fn response_lines_are_one_valid_json_line_carrying_id_and_payload() {
    property(
        gens::tuple((gens::option(raw_json()), raw_json(), gens::i64_range(-40_000..=0), gens::string().max_len(12))),
        |cx, (id, result, code, msg)| {
            let ok = jsonrpc::success_line(id.as_deref(), &result);
            let err = jsonrpc::error_line(id.as_deref(), &Error { code, message: msg.clone(), data: Some(result.clone()) });
            cx.collect(if id.is_some() { "id" } else { "no id" });
            for line in [&ok, &err] {
                prop_assert!(line.ends_with(b"\n") && !line[..line.len() - 1].contains(&b'\n'), "not one line");
                let v: serde_json::Value =
                    serde_json::from_slice(line).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(line)));
                prop_assert_eq!(&v["jsonrpc"], "2.0");
                let want_id: serde_json::Value =
                    id.as_deref().map_or(serde_json::Value::Null, |i| serde_json::from_str(i.get()).expect("id json"));
                prop_assert_eq!(&v["id"], &want_id);
            }
            let v: serde_json::Value = serde_json::from_slice(&ok).expect("json");
            prop_assert_eq!(&v["result"], &serde_json::from_str::<serde_json::Value>(result.get()).expect("json"));
            let v: serde_json::Value = serde_json::from_slice(&err).expect("json");
            prop_assert_eq!(v["error"]["code"].as_i64(), Some(code));
            prop_assert_eq!(v["error"]["message"].as_str(), Some(msg.as_str()));
            // Encoded lines read back as exactly one message.
            prop_assert_eq!(jsonrpc::read_message(&mut Cursor::new(ok.clone())).expect("read"), Some(ok[..ok.len() - 1].to_vec()));
        },
    )
    .check();
}

#[tear_pbt::test]
fn notifications_omit_params_when_absent() {
    property(
        gens::tuple((gens::string_of(gens::constant_from(['a', '.', '/', '"']), 0..=6), gens::option(raw_json()))),
        |_cx, (method, params)| {
            let line = jsonrpc::notification_line(&method, params.as_deref());
            let v: serde_json::Value = serde_json::from_slice(&line).unwrap_or_else(|e| panic!("{e}"));
            prop_assert_eq!(v["method"].as_str(), Some(method.as_str()));
            prop_assert_eq!(v.get("params").is_some(), params.is_some());
            prop_assert!(v.get("id").is_none());
        },
    )
    .check();
}

#[tear_pbt::test]
fn to_raw_matches_go_marshal_of_the_value() {
    let s = gens::string_of(gens::constant_from(['a', '<', '>', '&', '\u{2028}', '\u{7f}', '\u{1}', '"']), 0..=6);
    property(s, |_cx, s| {
        let raw = jsonrpc::to_raw(&s).expect("raw");
        let back: String = serde_json::from_str(raw.get()).expect("string");
        prop_assert_eq!(&back, &s);
        // Go escapes <, > and & as \u00XX even in a RawMessage.
        prop_assert!(!raw.get().contains(['<', '>', '&']), "{}", raw.get());
    })
    .check();
}

#[tear_pbt::test]
fn profile_params_follow_the_kind_and_seconds_rules() {
    let kind = gens::constant_from(["heap", "allocs", "goroutine", "cpu", "bogus", ""]);
    property(gens::tuple((kind, gens::option(gens::i64_range(-2..=125)))), |cx, (kind, seconds)| {
        let doc = match seconds {
            Some(s) => format!("{{\"kind\":\"{kind}\",\"seconds\":{s}}}"),
            None => format!("{{\"kind\":\"{kind}\"}}"),
        };
        let got = parse_profile_params(Some(doc.as_bytes()));
        let secs = seconds.unwrap_or(0);
        let want_ok = match kind {
            "heap" | "allocs" | "goroutine" => secs == 0,
            "cpu" => secs == 0 || (1..=120).contains(&secs),
            _ => false,
        };
        cx.collect(want_ok.to_string());
        prop_assert_eq!(got.is_ok(), want_ok, "{doc}: {got:?}");
        if let Ok(p) = got {
            prop_assert_eq!(p.kind.as_str(), kind);
            prop_assert_eq!(p.seconds, if kind == "cpu" && secs == 0 { 10 } else { secs });
        }
    })
    .check();
    property(gens::bytes().max_len(24), |_cx, b| {
        let _ = parse_profile_params(Some(&b));
    })
    .check();
}

#[tear_pbt::test]
fn status_results_survive_a_round_trip() {
    let word = gens::string().max_len(8);
    property(
        gens::tuple((word.clone(), word.clone(), gens::i64_range(0..=i64::MAX), gens::vec(word, 0..=3))),
        |_cx, (version, socket, pid, methods)| {
            let doc = serde_json::json!({
                "protocol": "spectra-daemon/1", "version": version, "pid": pid, "started_at": "2026-11-28T10:00:00.5-06:00",
                "uptime_seconds": 1.25, "socket": socket, "methods": methods,
            });
            let st: StatusResult = serde_json::from_value(doc).expect("decodes");
            let bytes = spectra_base::gojson::to_vec(&st).expect("encodes");
            let again: StatusResult = serde_json::from_slice(&bytes).expect("decodes again");
            prop_assert_eq!(spectra_base::gojson::to_vec(&again).expect("encodes"), bytes);
            prop_assert_eq!(&again.methods, &methods);
        },
    )
    .check();
}
