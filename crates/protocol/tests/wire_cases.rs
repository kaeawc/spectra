//! Replays `contract/cases/protocol-wire`, recorded from the Go module spectra-protocol by
//! `internal/protocolvectors/wire_test.go`: how the wire structs decode under Go's
//! `encoding/json` rules (folded and duplicate keys, objects only, lone surrogates), and
//! `json.MarshalIndent` of a request holding raw params.

use serde::{Deserialize, Serialize};
use spectra_base::gojson;
use spectra_contract::Layer;
use spectra_protocol::{
    Operation, ProtocolError, Request, Response, decode_request, decode_response, decode_result, decode_spectra_capabilities,
    request_error_code,
};

#[derive(Deserialize)]
struct Input {
    kind: String,
    input: String,
    #[serde(default)]
    operation: String,
}

/// What a case prints (the recorder's `wireOutcome`).
#[derive(Default, Serialize)]
struct Outcome {
    #[serde(skip_serializing_if = "String::is_empty")]
    decoded: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    error: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    code: String,
}

fn encode<T: Serialize>(v: &T) -> String {
    String::from_utf8(gojson::to_vec(v).expect("encode")).expect("utf8")
}

fn decoded<T: Serialize + for<'de> Deserialize<'de>>(line: &[u8]) -> String {
    serde_json::from_slice::<T>(line).map(|v| encode(&v)).unwrap_or_default()
}

fn failed(out: &mut Outcome, err: &ProtocolError) {
    out.error = err.to_string();
    if out.code.is_empty() {
        out.code = err.code.as_ref().map(|c| c.0.to_string()).unwrap_or_default();
    }
}

/// The case's stdout and exit code.
fn run(input: &Input) -> (Vec<u8>, i32) {
    let line = input.input.as_bytes();
    if input.kind == "marshal_indent" {
        let req = decode_request(line).expect("request");
        let mut out = gojson::to_vec_indent(&req).expect("encode");
        out.push(b'\n');
        return (out, 0);
    }
    let mut out = Outcome::default();
    let result = match input.kind.as_str() {
        "request" => {
            out.decoded = decoded::<Request>(line);
            let got = decode_request(line).map(drop);
            if let Some(code) = request_error_code(got.as_ref().err()) {
                out.code = code.0.to_string();
            }
            got
        }
        "response" => {
            out.decoded = decoded::<Response>(line);
            decode_response(line).map(drop)
        }
        "result" => {
            let resp: Response = serde_json::from_slice(line).expect("response");
            decode_result(&resp, &Operation(input.operation.clone().into())).map(|r| out.decoded = encode(&r))
        }
        "capabilities" => decode_spectra_capabilities(line).map(|c| out.decoded = encode(&c)),
        other => panic!("unknown kind {other}"),
    };
    if let Err(e) = &result {
        failed(&mut out, e);
    }
    let mut stdout = gojson::to_vec_indent(&out).expect("encode");
    stdout.push(b'\n');
    (stdout, i32::from(result.is_err()))
}

#[test]
fn protocol_wire_cases_match_go() {
    let cases = spectra_contract::cases("protocol-wire");
    assert_eq!(cases.len(), 24, "protocol-wire case count");
    let mut failures = Vec::new();
    for case in &cases {
        let (stdout, exit) = run(&case.input());
        for (layer, got) in [(Layer::Stdout, stdout), (Layer::Exit, exit.to_string().into_bytes())] {
            if let Err(e) = case.check(layer, &got) {
                failures.push(e);
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
