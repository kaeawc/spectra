//! Go's `bufio.Scanner` with `ScanLines` and the default 64 KiB buffer, over bytes in memory.

/// Go's `bufio.MaxScanTokenSize`.
pub const MAX_SCAN_TOKEN_SIZE: usize = 64 * 1024;

/// The lines `bufio.Scanner` yields for `data`: split at `\n`, a trailing `\r` dropped, the
/// last line kept without a newline. Like Go, it stops before a line too long for the buffer
/// (65 536 bytes or more), and every line after it is lost; Go's callers that never check
/// `Scanner.Err` read that as the end of the input.
pub fn lines(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = Some(data).filter(|d| !d.is_empty());
    std::iter::from_fn(move || {
        let d = rest?;
        let (line, next) = match d.iter().position(|&b| b == b'\n') {
            Some(i) => (&d[..i], Some(&d[i + 1..]).filter(|n| !n.is_empty())),
            None => (d, None),
        };
        if line.len() >= MAX_SCAN_TOKEN_SIZE {
            rest = None;
            return None;
        }
        rest = next;
        Some(line.strip_suffix(b"\r").unwrap_or(line))
    })
}

#[cfg(test)]
mod tests {
    use super::lines;

    #[test]
    fn splits_like_scan_lines() {
        let got: Vec<&[u8]> = lines(b"a\r\n\nb").collect();
        assert_eq!(got, [&b"a"[..], b"", b"b"]);
        assert_eq!(lines(b"").count(), 0);
        assert_eq!(lines(b"a\n").count(), 1);
    }

    #[test]
    fn stops_at_a_line_over_the_buffer() {
        let mut data = b"one\n".to_vec();
        data.extend(vec![b'x'; 65_535]);
        data.extend(b"\ntwo\n");
        assert_eq!(lines(&data).count(), 3, "a 65 535-byte line still fits with its newline");
        let mut data = b"one\n".to_vec();
        data.extend(vec![b'x'; 65_536]);
        data.extend(b"\ntwo\n");
        assert_eq!(lines(&data).collect::<Vec<_>>(), [&b"one"[..]]);
    }
}
