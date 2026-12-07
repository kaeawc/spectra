//! Fuzz targets for the wire contract's decoders, written once with bolero: a property test
//! under `cargo test`, a libFuzzer target under `cargo bolero test` on nightly (see
//! `docs/development/testing.md`). Inputs are capped at [`MAX_INPUT`] bytes.

use std::io::{BufReader, Cursor};

use bolero::{TypeGenerator, check};
use serde_json::value::RawValue;
use spectra_protocol::{
    FramingError, Operation, decode_request, decode_response, decode_result, decode_spectra_capabilities, read_message, write_encoded,
    write_message,
};

const MAX_INPUT: usize = 64 * 1024;

/// NDJSON framing over any byte stream: the first byte picks the line limit and the second the
/// reader's buffer size, so lines straddle buffer refills. Every line read stays within the
/// limit, holds no newline, and the lines never add up to more than the input.
fn frames(data: &[u8]) {
    let data = &data[..data.len().min(MAX_INPUT)];
    let [limit, capacity, stream @ ..] = data else { return };
    let limit = usize::from(*limit) * 16;
    let mut r = BufReader::with_capacity(usize::from(*capacity % 32) + 1, Cursor::new(stream));
    let mut read = 0;
    // Each successful read consumes at least one byte, so this ends.
    while let Ok(Some(line)) = read_message(&mut r, limit) {
        assert!(line.len() <= limit);
        assert!(!line.contains(&b'\n'));
        read += line.len() + 1;
        assert!(read <= stream.len() + 1);
    }
}

/// Request and response decoding with Go's rules, the result and capability decoders. A line
/// that decodes re-encodes to a frame that decodes to the same envelope, and encoding again
/// gives the same bytes.
fn envelopes(data: &[u8]) {
    let data = &data[..data.len().min(MAX_INPUT)];
    if let Ok(req) = decode_request(data) {
        let line = reframe(&req);
        let again = decode_request(&line).expect("a re-encoded request decodes");
        assert_eq!(
            (&again.protocol_version, &again.request_id, &again.operation),
            (&req.protocol_version, &req.request_id, &req.operation)
        );
        assert_eq!(again.timeout_ms, req.timeout_ms);
        assert_eq!(reframe(&again), line);
    }
    if let Ok(resp) = decode_response(data) {
        let line = reframe(&resp);
        let again = decode_response(&line).expect("a re-encoded response decodes");
        assert_eq!((&again.protocol_version, &again.request_id, &again.error), (&resp.protocol_version, &resp.request_id, &resp.error));
        assert_eq!(reframe(&again), line);
        for op in [Operation::HEALTH, Operation::INSPECT, Operation::SNAPSHOT_CREATE] {
            let _ = decode_result(&resp, &op);
        }
    }
    let _ = decode_spectra_capabilities(data);
}

/// `value` written as one frame and read back, without its newline.
fn reframe<T: serde::Serialize>(value: &T) -> Vec<u8> {
    let mut out = Vec::new();
    write_message(&mut out, value, usize::MAX).expect("encode");
    read_message(&mut BufReader::new(&out[..]), usize::MAX).expect("read").expect("a line")
}

#[test]
fn fuzz_frames() {
    check!().with_max_len(MAX_INPUT).for_each(frames);
}

#[test]
fn fuzz_envelopes() {
    check!().with_max_len(MAX_INPUT).for_each(envelopes);
}

#[derive(Debug, TypeGenerator)]
struct FrameCase {
    lines: Vec<Vec<u8>>,
    limit: u16,
}

/// Lines written with `write_encoded` read back with `read_message` in order, and a line over
/// the limit is refused on both sides.
fn frames_roundtrip(c: &FrameCase) {
    let limit = usize::from(c.limit);
    let lines: Vec<Vec<u8>> = c.lines.iter().map(|l| l.iter().copied().filter(|&b| b != b'\n').collect()).collect();
    let mut stream = Vec::new();
    let mut written = Vec::new();
    for line in &lines {
        match write_encoded(&mut stream, line, limit) {
            Ok(()) => written.push(line.clone()),
            Err(FramingError::TooLarge) => assert!(line.len() > limit),
            Err(e) => panic!("write: {e}"),
        }
    }
    let mut r = BufReader::with_capacity(7, &stream[..]);
    for line in &written {
        assert_eq!(read_message(&mut r, limit).expect("read").as_ref(), Some(line));
    }
    assert!(read_message(&mut r, limit).expect("end").is_none());
}

#[test]
fn fuzz_frames_roundtrip() {
    check!().with_type::<FrameCase>().for_each(frames_roundtrip);
}

// ---------------------------------------------------------------------------------------------
// Seeds: the conformance cases' envelopes, one per line
// ---------------------------------------------------------------------------------------------

const CONFORMANCE: [&str; 5] = [
    include_str!("../testdata/conformance/requests.json"),
    include_str!("../testdata/conformance/responses.json"),
    include_str!("../testdata/conformance/manifests.json"),
    include_str!("../testdata/conformance/results.json"),
    include_str!("../testdata/conformance/spectra_capabilities.json"),
];

#[derive(serde::Deserialize)]
struct Case {
    input: Box<RawValue>,
    #[serde(default)]
    request: Option<Box<RawValue>>,
}

/// Every conformance input (and the request a response case pairs with), compacted to one
/// line, then the whole set as one newline-separated stream.
fn seeds() -> Vec<Vec<u8>> {
    let mut lines: Vec<Vec<u8>> = Vec::new();
    for file in CONFORMANCE {
        let cases: Vec<Case> = serde_json::from_str(file).expect("conformance file");
        for case in cases {
            for raw in std::iter::once(case.input).chain(case.request) {
                let value: serde_json::Value = serde_json::from_str(raw.get()).expect("json");
                lines.push(serde_json::to_vec(&value).expect("encode"));
            }
        }
    }
    let mut stream = vec![255, 7];
    stream.extend(lines.iter().flat_map(|l| l.iter().copied().chain(*b"\n")));
    lines.push(stream);
    lines
}

#[test]
fn seeds_pass_every_target() {
    let seeds = seeds();
    assert!(seeds.len() > 20, "{} seeds", seeds.len());
    assert!(seeds.iter().any(|s| decode_request(s).is_ok()) && seeds.iter().any(|s| decode_response(s).is_ok()));
    for seed in &seeds {
        frames(seed);
        envelopes(seed);
    }
}

/// Writes the seeds into each byte target's libFuzzer corpus (`tests/__fuzz__/<target>/corpus`,
/// git-ignored) before a fuzzing run; the nightly fuzz workflow calls it.
#[test]
#[ignore = "writes tests/__fuzz__/; run before fuzzing"]
#[allow(clippy::disallowed_methods)] // A test-only writer of the crate's own fuzz corpus.
fn write_seed_corpus() {
    let seeds = seeds();
    for name in ["frames", "envelopes"] {
        let dir = format!("{}/tests/__fuzz__/{name}/corpus", env!("CARGO_MANIFEST_DIR"));
        std::fs::create_dir_all(&dir).expect("create corpus dir");
        for (i, seed) in seeds.iter().enumerate() {
            std::fs::write(format!("{dir}/seed-{i:03}"), seed).expect("write seed");
        }
    }
}
