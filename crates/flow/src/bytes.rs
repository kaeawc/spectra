//! Bounds-checked big-endian reads. Every parser in the crate reads through these, so no input
//! can index out of bounds.

pub(crate) fn u8_at(b: &[u8], off: usize) -> Option<u8> {
    b.get(off).copied()
}

pub(crate) fn be16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

pub(crate) fn be32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

pub(crate) fn slice(b: &[u8], off: usize, len: usize) -> Option<&[u8]> {
    b.get(off..off.checked_add(len)?)
}

pub(crate) fn array<const N: usize>(b: &[u8], off: usize) -> Option<[u8; N]> {
    slice(b, off, N)?.try_into().ok()
}

/// A forward-only reader over a byte slice.
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub(crate) fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Bytes read so far.
    pub(crate) fn position(&self) -> usize {
        self.pos
    }

    pub(crate) fn u8(&mut self) -> Option<u8> {
        let v = u8_at(self.buf, self.pos)?;
        self.pos += 1;
        Some(v)
    }

    pub(crate) fn u16(&mut self) -> Option<u16> {
        let v = be16(self.buf, self.pos)?;
        self.pos += 2;
        Some(v)
    }

    pub(crate) fn u32(&mut self) -> Option<u32> {
        let v = be32(self.buf, self.pos)?;
        self.pos += 4;
        Some(v)
    }

    /// A QUIC variable-length integer (RFC 9000 16): the top two bits of the first byte give
    /// its length, 1, 2, 4 or 8 bytes.
    pub(crate) fn varint(&mut self) -> Option<u64> {
        let first = u8_at(self.buf, self.pos)?;
        let len = 1usize << (first >> 6);
        let s = self.take(len)?;
        Some(s.iter().skip(1).fold(u64::from(first & 0x3f), |acc, &b| acc << 8 | u64::from(b)))
    }

    pub(crate) fn u24(&mut self) -> Option<usize> {
        let s = self.take(3)?;
        Some((usize::from(s[0]) << 16) | (usize::from(s[1]) << 8) | usize::from(s[2]))
    }

    pub(crate) fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let s = slice(self.buf, self.pos, len)?;
        self.pos += len;
        Some(s)
    }

    /// A one-byte length then that many bytes.
    pub(crate) fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()?;
        self.take(usize::from(n))
    }

    /// A two-byte length then that many bytes.
    pub(crate) fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()?;
        self.take(usize::from(n))
    }
}

/// The big-endian u16 values of `b`, ignoring a trailing odd byte.
pub(crate) fn u16_list(b: &[u8]) -> Vec<u16> {
    b.as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes(*c)).collect()
}

/// Kani proofs (`scripts/kani.sh kae-spectra-flow`); compiled only under `cargo kani`.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// `Reader::varint` never panics on any input of up to 9 bytes. When it returns `Some(v)`
    /// the bytes consumed are 1, 2, 4 or 8 per the two prefix bits of the first byte, and `v`
    /// is the RFC 9000 section 16 value: the remaining bits of those bytes read big-endian with
    /// the prefix bits masked off. The reference is written out inline. No stubs. Unwind 10
    /// covers the fold over at most 8 bytes.
    #[kani::proof]
    #[kani::unwind(10)]
    fn varint_matches_rfc_9000_16() {
        const N: usize = 9;
        let bytes: [u8; N] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= N);
        let input = &bytes[..len];
        let mut r = Reader::new(input);
        if let Some(v) = r.varint() {
            let expected_len = match input[0] >> 6 {
                0 => 1,
                1 => 2,
                2 => 4,
                _ => 8,
            };
            assert!(r.position() == expected_len);
            let mut reference = u64::from(input[0] & 0x3f);
            let mut i = 1;
            while i < expected_len {
                reference = (reference << 8) | u64::from(input[i]);
                i += 1;
            }
            assert!(v == reference);
        }
    }
}
