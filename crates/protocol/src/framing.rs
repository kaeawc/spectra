//! NDJSON framing: one JSON object per line, with per-direction size limits.

use std::fmt;
use std::io::{self, BufRead, Write};

use serde::Serialize;
use serde_json::ser::Formatter;

use crate::errors::ProtocolError;
use crate::godecode;
use crate::message::{Request, Response};

/// Why a frame could not be read or written.
#[derive(Debug)]
pub enum FramingError {
    /// The line exceeded the limit. The stream position is then undefined: send at most one
    /// `message_too_large` error and close the connection.
    TooLarge,
    Io(io::Error),
    Encode(serde_json::Error),
}

impl fmt::Display for FramingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FramingError::TooLarge => f.write_str("message too large"),
            FramingError::Io(e) => write!(f, "read message: {e}"),
            FramingError::Encode(e) => write!(f, "marshal message: {e}"),
        }
    }
}

impl std::error::Error for FramingError {}

/// Reads one line of at most `limit` bytes (excluding the newline). Returns `Ok(None)` at a
/// clean end of stream; a final line without a newline is returned as a message.
pub fn read_message<R: BufRead>(r: &mut R, limit: usize) -> Result<Option<Vec<u8>>, FramingError> {
    let mut line = Vec::with_capacity(limit.saturating_add(1).min(4096));
    loop {
        let buf = r.fill_buf().map_err(FramingError::Io)?;
        if buf.is_empty() {
            return Ok(if line.is_empty() { None } else { Some(line) });
        }
        let (content, newline) = match buf.iter().position(|&b| b == b'\n') {
            Some(i) => (&buf[..i], true),
            None => (buf, false),
        };
        if content.len() > limit - line.len() {
            return Err(FramingError::TooLarge);
        }
        line.extend_from_slice(content);
        let used = content.len() + usize::from(newline);
        r.consume(used);
        if newline {
            return Ok(Some(line));
        }
    }
}

/// Decodes and validates a request line.
pub fn decode_request(line: &[u8]) -> Result<Request, ProtocolError> {
    let req: Request = godecode::from_slice(line).map_err(|e| ProtocolError::plain(format!("decode request: {e}")))?;
    req.validate().map_err(|e| e.context("validate request"))?;
    Ok(req)
}

/// Decodes and validates a response line.
pub fn decode_response(line: &[u8]) -> Result<Response, ProtocolError> {
    let resp: Response = godecode::from_slice(line).map_err(|e| ProtocolError::plain(format!("decode response: {e}")))?;
    resp.validate().map_err(|e| e.context("validate response"))?;
    Ok(resp)
}

/// Writes `value` as one line, refusing it when the encoding exceeds `limit`. Uses
/// `serde_json`'s encoding, with raw values compacted as Go's `json.Marshal` compacts a
/// `json.RawMessage`; Spectra itself encodes with `spectra_base::gojson` and calls
/// [`write_encoded`] so its frames match the Go build's bytes.
pub fn write_message<W: Write, T: Serialize + ?Sized>(w: &mut W, value: &T, limit: usize) -> Result<(), FramingError> {
    let mut encoded = Vec::with_capacity(128);
    value.serialize(&mut serde_json::Serializer::with_formatter(&mut encoded, RawCompact)).map_err(FramingError::Encode)?;
    write_encoded(w, &encoded, limit)
}

/// `serde_json`'s compact layout, except that a raw value loses the whitespace between its
/// tokens: a `RawValue` keeps its input bytes, and a newline there would split the frame.
struct RawCompact;

impl Formatter for RawCompact {
    fn write_raw_fragment<W: ?Sized + Write>(&mut self, writer: &mut W, fragment: &str) -> io::Result<()> {
        let mut out = Vec::with_capacity(fragment.len());
        let (mut in_string, mut escaped) = (false, false);
        for &b in fragment.as_bytes() {
            if in_string {
                in_string = escaped || b != b'"';
                escaped = !escaped && b == b'\\';
            } else if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                continue;
            } else {
                in_string = b == b'"';
            }
            out.push(b);
        }
        writer.write_all(&out)
    }
}

/// Writes already-encoded JSON as one line, refusing it when it exceeds `limit`.
pub fn write_encoded<W: Write>(w: &mut W, encoded: &[u8], limit: usize) -> Result<(), FramingError> {
    if encoded.len() > limit {
        return Err(FramingError::TooLarge);
    }
    let mut frame = Vec::with_capacity(encoded.len() + 1);
    frame.extend_from_slice(encoded);
    frame.push(b'\n');
    w.write_all(&frame).map_err(FramingError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_lines_and_a_final_line_without_newline() {
        let mut r = io::BufReader::with_capacity(4, &b"{\"a\":1}\n{}"[..]);
        assert_eq!(read_message(&mut r, 64).expect("line"), Some(b"{\"a\":1}".to_vec()));
        assert_eq!(read_message(&mut r, 64).expect("line"), Some(b"{}".to_vec()));
        assert_eq!(read_message(&mut r, 64).expect("eof"), None);
    }

    #[test]
    fn limit_excludes_the_newline() {
        let mut r = io::BufReader::new(&b"abcd\nabcde\n"[..]);
        assert_eq!(read_message(&mut r, 4).expect("fits"), Some(b"abcd".to_vec()));
        assert!(matches!(read_message(&mut r, 4), Err(FramingError::TooLarge)));
    }

    // Go's decoder reads each byte of invalid UTF-8 as U+FFFD, in a string and in a raw value.
    #[test]
    fn invalid_utf8_decodes_one_replacement_per_byte() {
        let bad: &[u8] = b"\xf0\xac|\x80|\xed\xa0\x80";
        let want = "\u{fffd}\u{fffd}|\u{fffd}|\u{fffd}\u{fffd}\u{fffd}";
        let line =
            [br#"{"protocol_version":"v1","request_id":"r","error":{"code":"internal","message":""#.as_slice(), bad, br#""}}"#].concat();
        let resp = decode_response(&line).expect("response");
        assert_eq!(resp.error.expect("error").message, want);
        let line =
            [br#"{"protocol_version":"v1","request_id":"r","operation":"health","params":{"s":""#.as_slice(), bad, br#""}}"#].concat();
        let req = decode_request(&line).expect("request");
        let params: std::collections::BTreeMap<String, String> = serde_json::from_str(req.params.expect("params").get()).expect("params");
        assert_eq!(params["s"], want);
    }

    #[test]
    fn raw_values_are_compacted_into_one_line() {
        let raw = serde_json::value::RawValue::from_string("{\n \"ok\" : true,\t\"s\": \"a \\\" b\\\\\" \r\n}".into()).expect("raw");
        let resp = Response { protocol_version: "v1".into(), request_id: "r".into(), result: Some(raw), error: None };
        let mut out = Vec::new();
        write_message(&mut out, &resp, 1024).expect("write");
        assert_eq!(out, b"{\"protocol_version\":\"v1\",\"request_id\":\"r\",\"result\":{\"ok\":true,\"s\":\"a \\\" b\\\\\"}}\n");
        let line = read_message(&mut io::BufReader::new(&out[..]), 1024).expect("read").expect("line");
        assert!(decode_response(&line).is_ok());
    }

    #[test]
    fn write_refuses_oversized_frames() {
        let mut out = Vec::new();
        write_encoded(&mut out, b"{}", 2).expect("fits");
        assert_eq!(out, b"{}\n");
        assert!(matches!(write_encoded(&mut out, b"{\"a\":1}", 2), Err(FramingError::TooLarge)));
    }
}

/// Kani proofs (`scripts/kani.sh kae-spectra-protocol`); compiled only under `cargo kani`.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// Longest input the proof considers: small enough to finish quickly, long enough that a
    /// line is split across several `fill_buf` calls.
    const MAX_INPUT: usize = 4;

    /// Hands its bytes over at most two at a time, so a line spans several `fill_buf` calls.
    /// Cheaper to model than `BufReader`, which copies through a heap buffer.
    struct Chunked<'a>(&'a [u8]);

    impl io::Read for Chunked<'_> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let n = self.fill_buf()?.len().min(out.len());
            out[..n].copy_from_slice(&self.0[..n]);
            self.consume(n);
            Ok(n)
        }
    }

    impl BufRead for Chunked<'_> {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            Ok(&self.0[..self.0.len().min(2)])
        }

        fn consume(&mut self, n: usize) {
            self.0 = &self.0[n..];
        }
    }

    /// For every input of up to `MAX_INPUT` bytes, every limit up to one past it, and a reader
    /// that hands the bytes over two at a time (`Chunked`), `read_message` returns exactly the first line
    /// when its length (newline excluded) is at most `limit`, `TooLarge` when it is longer, and
    /// `None` on empty input; and it never panics (no underflow in `limit - line.len()`).
    #[kani::proof]
    #[kani::unwind(6)]
    fn read_message_accepts_exactly_the_lines_within_the_limit() {
        let bytes: [u8; MAX_INPUT] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= MAX_INPUT);
        let limit: usize = kani::any();
        kani::assume(limit <= MAX_INPUT + 1);
        let input = &bytes[..len];

        let first_line = match input.iter().position(|&b| b == b'\n') {
            Some(i) => &input[..i],
            None => input,
        };
        let mut r = Chunked(input);
        match read_message(&mut r, limit) {
            Ok(None) => {
                assert!(input.is_empty());
            }
            Ok(Some(line)) => {
                assert!(!input.is_empty());
                assert!(line.len() <= limit);
                assert!(line.as_slice() == first_line);
            }
            Err(FramingError::TooLarge) => {
                assert!(first_line.len() > limit);
            }
            Err(_) => panic!("reading a byte slice cannot fail with I/O or encode errors"),
        }
    }

    /// For every `encoded` of up to 4 bytes and every limit up to 5, writing into a `Vec<u8>`,
    /// `write_encoded` writes `encoded` and a newline and returns `Ok` when it fits the limit,
    /// and returns `TooLarge` having written nothing when it does not.
    #[kani::proof]
    #[kani::unwind(6)]
    fn write_encoded_writes_exactly_the_frames_within_the_limit() {
        let bytes: [u8; MAX_INPUT] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= MAX_INPUT);
        let limit: usize = kani::any();
        kani::assume(limit <= MAX_INPUT + 1);
        let encoded = &bytes[..len];

        let mut out: Vec<u8> = Vec::new();
        let result = write_encoded(&mut out, encoded, limit);
        if encoded.len() <= limit {
            assert!(result.is_ok());
            assert!(out.len() == encoded.len() + 1);
            assert!(&out[..encoded.len()] == encoded);
            assert!(out[encoded.len()] == b'\n');
        } else {
            assert!(matches!(result, Err(FramingError::TooLarge)));
            assert!(out.is_empty());
        }
    }
}
