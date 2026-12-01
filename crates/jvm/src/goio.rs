//! Go's file-reading semantics over [`Fs`], for the parsers that read a user's file: `os.Open`
//! and its errors ([`open`]), `bufio.Scanner` line splitting with a token cap ([`Scanner`]), and
//! the `bufio.Reader` + `io.ReadFull` / `io.CopyN` reads the HPROF parser makes, with Go's `EOF`
//! versus `unexpected EOF` distinction ([`Reader`]). A file is read in windows through
//! [`Fs::read_at`], so a multi-GiB heap dump is never loaded whole.

use std::fmt;
use std::io::{self, Read};
use std::path::Path;

use spectra_base::fs::{FileType, Fs};
use spectra_host::goerr;

/// `EISDIR`, the same number on macOS and Linux.
const EISDIR: i32 = 21;

/// An open file (Go's `*os.File` from `os.Open`): reads go through [`Fs::read_at`] and fail with
/// Go's `os.PathError` text.
pub struct File<'a> {
    fs: &'a dyn Fs,
    path: String,
    file_type: FileType,
    len: u64,
    offset: u64,
}

/// Go's `os.Open(path)`: it fails with `open <path>: <errno>` when the path cannot be found. A
/// directory opens, as in Go, and its reads fail with `read <path>: is a directory`.
pub fn open<'a>(fs: &'a dyn Fs, path: &str) -> Result<File<'a>, String> {
    let info = fs.metadata(Path::new(path)).map_err(|e| goerr::path_error("open", path, &e))?;
    Ok(File { fs, path: path.to_string(), file_type: info.file_type, len: info.len, offset: 0 })
}

impl File<'_> {
    /// What the path was when it was opened (`Stat().Mode()`).
    pub fn file_type(&self) -> FileType {
        self.file_type
    }

    /// The size when it was opened (`Stat().Size()`).
    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// `Seek(offset, io.SeekStart)`.
    pub fn seek_to(&mut self, offset: u64) {
        self.offset = offset;
    }

    /// Go's `os.ReadFile`'s result: every byte, or the first read error's text.
    pub fn read_all(&mut self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        self.read_to_end(&mut out).map_err(|e| e.to_string())?;
        Ok(out)
    }

    fn error(&self, e: &io::Error) -> io::Error {
        // The first read stands in for the open Go already made: a file that cannot be opened
        // fails there with Go's `open` text.
        let op = if self.offset == 0 && e.raw_os_error().is_some_and(|c| c != EISDIR) { "open" } else { "read" };
        io::Error::other(goerr::path_error(op, &self.path, e))
    }
}

impl Read for File<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.file_type == FileType::Dir {
            return Err(io::Error::other(format!("read {}: is a directory", self.path)));
        }
        let n = self.fs.read_at(Path::new(&self.path), self.offset, buf).map_err(|e| self.error(&e))?;
        self.offset += n as u64;
        Ok(n)
    }
}

/// Bytes as Go's `string(b)` reads once it reaches JSON: each byte of invalid UTF-8 becomes
/// U+FFFD (Go's `encoding/json` replaces them one by one).
pub fn go_string(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len());
    for chunk in b.utf8_chunks() {
        out.push_str(chunk.valid());
        for _ in chunk.invalid() {
            out.push('\u{fffd}');
        }
    }
    out
}

/// `serialize_with` for a Go slice that is nil until something is appended: an empty one writes
/// `null`, as Go's nil slice does.
pub fn null_if_empty<S: serde::Serializer, T: serde::Serialize>(v: &[T], s: S) -> Result<S::Ok, S::Error> {
    if v.is_empty() { s.serialize_none() } else { serde::Serialize::serialize(v, s) }
}

/// `bufio.Scanner` with `ScanLines` and `Buffer(make([]byte, 0, 64*1024), max)`: lines without
/// their `\n` (and one trailing `\r`); a final line without a newline counts. A line of `max`
/// bytes or more stops the scan there (Go's `ErrTooLong`), and so does a read error, after the
/// bytes already read.
pub struct Scanner<R> {
    r: R,
    max: usize,
    buf: Vec<u8>,
    start: usize,
    eof: bool,
    done: bool,
}

/// The read size; Go's buffer starts at 64 KiB and doubles up to the cap.
const CHUNK: usize = 64 * 1024;

impl<R: Read> Scanner<R> {
    pub fn new(r: R, max: usize) -> Scanner<R> {
        Scanner { r, max, buf: Vec::new(), start: 0, eof: false, done: false }
    }

    /// The next line, or `None` at the end (or after `ErrTooLong` or a read error).
    pub fn next_line(&mut self) -> Option<Vec<u8>> {
        loop {
            if self.done {
                return None;
            }
            if let Some(i) = self.buf[self.start..].iter().position(|&b| b == b'\n') {
                let line = drop_cr(&self.buf[self.start..self.start + i]).to_vec();
                self.start += i + 1;
                return Some(line);
            }
            if self.eof {
                self.done = true;
                let rest = &self.buf[self.start..];
                return (!rest.is_empty()).then(|| drop_cr(rest).to_vec());
            }
            if self.buf.len() - self.start >= self.max {
                self.done = true;
                return None;
            }
            self.fill();
        }
    }

    fn fill(&mut self) {
        if self.start > 0 {
            self.buf.drain(..self.start);
            self.start = 0;
        }
        let want = CHUNK.min(self.max - self.buf.len());
        let old = self.buf.len();
        self.buf.resize(old + want, 0);
        match self.r.read(&mut self.buf[old..]) {
            Ok(0) | Err(_) => {
                self.buf.truncate(old);
                self.eof = true;
            }
            Ok(n) => self.buf.truncate(old + n),
        }
    }
}

fn drop_cr(b: &[u8]) -> &[u8] {
    b.strip_suffix(b"\r").unwrap_or(b)
}

/// A read error as Go reports it: `io.EOF`, `io.ErrUnexpectedEOF`, or the underlying error's
/// text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadError {
    Eof,
    UnexpectedEof,
    Other(String),
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReadError::Eof => f.write_str("EOF"),
            ReadError::UnexpectedEof => f.write_str("unexpected EOF"),
            ReadError::Other(s) => f.write_str(s),
        }
    }
}

/// Big-endian reads with Go's error semantics: a read that gets no byte is `EOF`, one that gets
/// some but not all is `unexpected EOF` (`io.ReadFull`), and a short skip is `EOF`
/// (`io.CopyN`).
pub trait BinRead {
    /// Up to `buf.len()` bytes; 0 only at the end. An error carries the underlying text.
    fn read_some(&mut self, buf: &mut [u8]) -> Result<usize, ReadError>;

    /// `bufio.Reader.ReadByte`.
    fn u1(&mut self) -> Result<u8, ReadError> {
        let mut b = [0u8; 1];
        match self.read_some(&mut b)? {
            0 => Err(ReadError::Eof),
            _ => Ok(b[0]),
        }
    }

    /// `io.ReadFull`.
    fn read_full(&mut self, buf: &mut [u8]) -> Result<(), ReadError> {
        let mut n = 0;
        while n < buf.len() {
            match self.read_some(&mut buf[n..]) {
                Ok(0) if n == 0 => return Err(ReadError::Eof),
                Ok(0) => return Err(ReadError::UnexpectedEof),
                Ok(k) => n += k,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn u2(&mut self) -> Result<u16, ReadError> {
        let mut b = [0u8; 2];
        self.read_full(&mut b)?;
        Ok(u16::from_be_bytes(b))
    }

    fn u4(&mut self) -> Result<u32, ReadError> {
        let mut b = [0u8; 4];
        self.read_full(&mut b)?;
        Ok(u32::from_be_bytes(b))
    }

    fn u8(&mut self) -> Result<u64, ReadError> {
        let mut b = [0u8; 8];
        self.read_full(&mut b)?;
        Ok(u64::from_be_bytes(b))
    }

    /// An HPROF identifier of `size` (4 or 8) bytes.
    fn id(&mut self, size: usize) -> Result<u64, ReadError> {
        if size == 4 { self.u4().map(u64::from) } else { self.u8() }
    }

    /// `io.CopyN(io.Discard, r, n)`: `EOF` when the stream ends first; nothing for `n <= 0`.
    fn skip(&mut self, n: i64) -> Result<(), ReadError> {
        let mut left = u64::try_from(n).unwrap_or(0);
        let mut scratch = [0u8; 8192];
        while left > 0 {
            let want = usize::try_from(left).unwrap_or(usize::MAX).min(scratch.len());
            match self.read_some(&mut scratch[..want])? {
                0 => return Err(ReadError::Eof),
                k => left -= k as u64,
            }
        }
        Ok(())
    }
}

/// `bufio.NewReaderSize(r, size)`: buffered reads over any [`Read`].
pub struct Reader<R> {
    r: R,
    buf: Vec<u8>,
    pos: usize,
    end: usize,
}

impl<R: Read> Reader<R> {
    pub fn new(r: R, size: usize) -> Reader<R> {
        Reader { r, buf: vec![0; size.max(16)], pos: 0, end: 0 }
    }
}

impl<R: Read> BinRead for Reader<R> {
    fn read_some(&mut self, out: &mut [u8]) -> Result<usize, ReadError> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.pos == self.end {
            // A large read bypasses the buffer, as bufio's does.
            if out.len() >= self.buf.len() {
                return self.r.read(out).map_err(|e| ReadError::Other(e.to_string()));
            }
            self.pos = 0;
            self.end = self.r.read(&mut self.buf).map_err(|e| ReadError::Other(e.to_string()))?;
            if self.end == 0 {
                return Ok(0);
            }
        }
        let n = out.len().min(self.end - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// `io.LimitedReader` (with a fresh `bufio.Reader` over it): at most `left` more bytes from the
/// parent. [`Limited::left`] is what Go's parser calls the segment's remaining bytes.
pub struct Limited<'p, P: ?Sized> {
    parent: &'p mut P,
    left: u64,
}

impl<'p, P: BinRead + ?Sized> Limited<'p, P> {
    pub fn new(parent: &'p mut P, n: u64) -> Limited<'p, P> {
        Limited { parent, left: n }
    }

    /// The declared bytes not yet consumed.
    pub fn left(&self) -> u64 {
        self.left
    }
}

impl<P: BinRead + ?Sized> BinRead for Limited<'_, P> {
    fn read_some(&mut self, out: &mut [u8]) -> Result<usize, ReadError> {
        if self.left == 0 || out.is_empty() {
            return Ok(0);
        }
        let want = usize::try_from(self.left).unwrap_or(usize::MAX).min(out.len());
        let n = self.parent.read_some(&mut out[..want])?;
        self.left -= n as u64;
        Ok(n)
    }
}

impl BinRead for &[u8] {
    fn read_some(&mut self, out: &mut [u8]) -> Result<usize, ReadError> {
        let n = out.len().min(self.len());
        out[..n].copy_from_slice(&self[..n]);
        *self = &self[n..];
        Ok(n)
    }
}

#[cfg(test)]
mod tests;
