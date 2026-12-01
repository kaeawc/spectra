use super::*;
use crate::testfs::MapFs;

fn lines(data: &[u8], max: usize) -> Vec<String> {
    let mut sc = Scanner::new(data, max);
    std::iter::from_fn(|| sc.next_line()).map(|l| String::from_utf8_lossy(&l).into_owned()).collect()
}

#[test]
fn scanner_splits_like_bufio_scan_lines() {
    assert_eq!(lines(b"a\r\nb\n\nc", 100), ["a", "b", "", "c"]);
    assert_eq!(lines(b"a\n", 100), ["a"]);
    assert!(lines(b"", 100).is_empty());
    // A token as long as the cap stops the scan; one byte shorter fits.
    assert_eq!(lines(b"ok\n12345\nlater\n", 5), ["ok"]);
    assert_eq!(lines(b"ok\n1234\nlate\n", 5), ["ok", "1234", "late"]);
}

/// A reader that fails after its data.
struct Failing(&'static [u8]);

impl Read for Failing {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.0.is_empty() {
            return Err(io::Error::other("boom"));
        }
        let n = buf.len().min(self.0.len());
        buf[..n].copy_from_slice(&self.0[..n]);
        self.0 = &self.0[n..];
        Ok(n)
    }
}

#[test]
fn scanner_keeps_what_it_read_before_an_error() {
    let mut sc = Scanner::new(Failing(b"x\npartial"), 100);
    assert_eq!(sc.next_line().as_deref(), Some(&b"x"[..]));
    assert_eq!(sc.next_line().as_deref(), Some(&b"partial"[..]));
    assert_eq!(sc.next_line(), None);
}

#[test]
fn reads_distinguish_eof_from_unexpected_eof() {
    let mut r: &[u8] = &[1, 2, 3];
    assert_eq!(r.u2(), Ok(0x0102));
    assert_eq!(r.u4(), Err(ReadError::UnexpectedEof));
    let mut empty: &[u8] = &[];
    assert_eq!(empty.u4(), Err(ReadError::Eof));
    assert_eq!(empty.u1(), Err(ReadError::Eof));
    let mut short: &[u8] = &[0; 3];
    assert_eq!(short.skip(4), Err(ReadError::Eof));
    let mut neg: &[u8] = &[];
    assert_eq!(neg.skip(-1), Ok(()));
    let mut ids: &[u8] = &[0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 9];
    assert_eq!((ids.id(4), ids.id(8)), (Ok(7), Ok(9)));
}

#[test]
fn limited_stops_at_its_length() {
    let data = [1u8, 2, 3, 4, 5];
    let mut parent = Reader::new(&data[..], 16);
    let mut lim = Limited::new(&mut parent, 3);
    assert_eq!(lim.u2(), Ok(0x0102));
    assert_eq!(lim.left(), 1);
    assert_eq!(lim.u2(), Err(ReadError::UnexpectedEof));
    assert_eq!(parent.u2(), Ok(0x0405));
}

#[test]
fn open_and_read_errors_read_as_go() {
    let fs = MapFs::new([("/d/f", &b"abc"[..])]);
    assert_eq!(open(&fs, "/nope").err().as_deref(), Some("open /nope: no such file or directory"));
    let mut dir = open(&fs, "/d").expect("a directory opens");
    assert_eq!(dir.read_all().expect_err("dir"), "read /d: is a directory");
    let mut f = open(&fs, "/d/f").expect("file");
    assert_eq!((f.len(), f.file_type()), (3, FileType::File));
    assert_eq!(f.read_all().expect("read"), b"abc");
    let mut r = Reader::new(open(&fs, "/d").expect("dir"), 64);
    assert_eq!(r.u1(), Err(ReadError::Other("read /d: is a directory".into())));
}

#[test]
fn go_string_replaces_each_invalid_byte() {
    assert_eq!(go_string(b"a\xe2\x82Ab"), "a\u{fffd}\u{fffd}Ab");
    assert_eq!(go_string("é".as_bytes()), "é");
}
