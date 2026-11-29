//! The stdio frame reader: the SDK's `ioConn` read loop.
//!
//! Go decodes the input as a stream of JSON values (`json.Decoder`), so whitespace between
//! values, blank lines included, is skipped and a value may span lines. After each value the next
//! buffered byte must be `\n` or `\r`; anything else ends the session with "invalid trailing data
//! at the end of stream". A frame larger than the SDK's 16 MiB line limit ends it too.

use std::io::BufRead;

use serde_json::value::RawValue;

/// The SDK's `DefaultMaxLineLength`.
pub const MAX_FRAME: usize = 16 * 1024 * 1024;

pub struct FrameReader<R> {
    src: R,
    buf: Vec<u8>,
    pos: usize,
    eof: bool,
    max: usize,
}

impl<R: BufRead> FrameReader<R> {
    pub fn new(src: R) -> FrameReader<R> {
        FrameReader { src, buf: Vec::new(), pos: 0, eof: false, max: MAX_FRAME }
    }

    #[cfg(test)]
    pub fn with_max(src: R, max: usize) -> FrameReader<R> {
        FrameReader { max, ..FrameReader::new(src) }
    }

    /// Reads one more line into the buffer; false at the end of input.
    fn fill(&mut self) -> Result<bool, String> {
        if self.eof {
            return Ok(false);
        }
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        let n = self.src.read_until(b'\n', &mut self.buf).map_err(|e| e.to_string())?;
        if n == 0 {
            self.eof = true;
            return Ok(false);
        }
        Ok(true)
    }

    fn skip_space(&mut self) {
        while self.pos < self.buf.len() && matches!(self.buf[self.pos], b' ' | b'\t' | b'\n' | b'\r') {
            self.pos += 1;
        }
    }

    /// The next value, `None` at a clean end of input, or the error that ends the session.
    pub fn next_value(&mut self) -> Result<Option<Box<RawValue>>, String> {
        loop {
            self.skip_space();
            if self.pos < self.buf.len() {
                break;
            }
            if !self.fill()? {
                return Ok(None);
            }
        }
        loop {
            let rest = &self.buf[self.pos..];
            let mut stream = serde_json::Deserializer::from_slice(rest).into_iter::<Box<RawValue>>();
            match stream.next() {
                Some(Ok(v)) => {
                    let end = self.pos + stream.byte_offset();
                    if let Some(&b) = self.buf.get(end)
                        && b != b'\n'
                        && b != b'\r'
                    {
                        return Err("invalid trailing data at the end of stream".to_string());
                    }
                    self.pos = end;
                    return Ok(Some(v));
                }
                Some(Err(e)) if e.is_eof() => {
                    if self.buf.len() - self.pos > self.max {
                        return Err("inbound JSON-RPC frame exceeded the configured maximum line length".to_string());
                    }
                    if !self.fill()? {
                        return Err("unexpected EOF".to_string());
                    }
                }
                Some(Err(e)) => return Err(e.to_string()),
                None => return Ok(None),
            }
        }
    }
}
