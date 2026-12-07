//! Wire-contract properties not covered by `fuzz.rs` (which owns decoders-never-panic, frame
//! round trips and envelope decode, re-encode stability): the exact size limit, truncated input,
//! and typed request round trips. Bolero property tests under `cargo test`.

use std::borrow::Cow;
use std::io::BufReader;

use bolero::{TypeGenerator, check};
use serde_json::value::RawValue;
use spectra_protocol::{
    FramingError, MAX_REQUEST_ID_LEN, MAX_TIMEOUT_MS, Operation, Request, VERSION, decode_request, read_message, write_encoded,
    write_message,
};

#[derive(Debug, TypeGenerator)]
struct Boundary {
    limit: u8,
    /// `delta % 5` places the line length from limit-2 to limit+2.
    delta: u8,
    buffer: u8,
    newline: bool,
}

/// A line of `limit` bytes is accepted and one of `limit + 1` is refused, on write and on read,
/// whatever the reader's buffer size, with or without the final newline. The newline does not
/// count toward the limit.
#[test]
fn limit_is_exact() {
    check!().with_type::<Boundary>().for_each(|c| {
        let limit = usize::from(c.limit);
        let len = (limit + usize::from(c.delta % 5)).saturating_sub(2);
        let line = vec![b'x'; len];
        assert_eq!(write_encoded(&mut Vec::new(), &line, limit).is_ok(), len <= limit);
        let mut frame = line.clone();
        frame.extend(c.newline.then_some(b'\n'));
        let mut r = BufReader::with_capacity(usize::from(c.buffer % 16) + 1, &frame[..]);
        match read_message(&mut r, limit) {
            Ok(Some(got)) => assert!(len <= limit && got == line),
            Ok(None) => assert_eq!(len, 0),
            Err(FramingError::TooLarge) => assert!(len > limit),
            Err(e) => panic!("{e}"),
        }
    });
}

#[derive(Debug, TypeGenerator)]
struct Req {
    id: Vec<u8>,
    op_tail: Vec<u8>,
    timeout: u32,
    params: Option<Vec<(u8, i32)>>,
}

impl Req {
    fn build(&self) -> Request {
        const ID: &[u8] = b"abcXYZ019._:-";
        let id: String = self.id.iter().take(MAX_REQUEST_ID_LEN).map(|&b| char::from(ID[usize::from(b) % ID.len()])).collect();
        let id = if id.is_empty() { "r".to_string() } else { id };
        const OP: &[u8] = b"abcxyz019_.";
        let tail: String = self.op_tail.iter().take(40).map(|&b| char::from(OP[usize::from(b) % OP.len()])).collect();
        let params = self.params.as_ref().map(|members| {
            let body: Vec<String> = members.iter().map(|(k, v)| format!("\"k{k}\": {v}")).collect();
            let text = if body.is_empty() { "{ }".to_string() } else { format!("{{ {} }}", body.join(", ")) };
            RawValue::from_string(text).expect("raw")
        });
        Request {
            protocol_version: VERSION.to_string(),
            request_id: id,
            operation: Operation(Cow::Owned(format!("a{tail}"))),
            timeout_ms: i64::from(self.timeout) % (MAX_TIMEOUT_MS + 1),
            params,
        }
    }
}

fn frame(req: &Request) -> Vec<u8> {
    let mut out = Vec::new();
    write_message(&mut out, req, usize::MAX).expect("encode");
    out
}

/// A valid request encodes to one line that decodes to an equal request (raw params compare as
/// compacted text, since the encoder drops whitespace in them).
#[test]
fn request_round_trips() {
    check!().with_type::<Req>().for_each(|c| {
        let req = c.build();
        let out = frame(&req);
        assert_eq!(out.iter().filter(|&&b| b == b'\n').count(), 1);
        let line = read_message(&mut BufReader::new(&out[..]), usize::MAX).expect("read").expect("line");
        let got = decode_request(&line).expect("a valid request decodes");
        assert_eq!(
            (&got.protocol_version, &got.request_id, &got.operation, got.timeout_ms),
            (&req.protocol_version, &req.request_id, &req.operation, req.timeout_ms)
        );
        let compact = |r: &Request| r.params.as_ref().map(|p| p.get().split_whitespace().collect::<String>());
        assert_eq!(compact(&got), compact(&req));
    });
}

/// Cutting a request frame anywhere short of its end never panics; a cut inside the object is an
/// error, and the reader returns the cut line (no newline) as a message, to be refused by the
/// decoder.
#[test]
fn truncated_requests_are_errors() {
    check!().with_type::<Req>().for_each(|c| {
        let mut out = frame(&c.build());
        out.pop();
        for cut in 0..out.len() {
            let head = &out[..cut];
            assert!(decode_request(head).is_err(), "{:?} decoded", String::from_utf8_lossy(head));
            let mut r = BufReader::new(head);
            let _ = read_message(&mut r, usize::MAX);
        }
        decode_request(&out).expect("the whole line decodes");
    });
}
