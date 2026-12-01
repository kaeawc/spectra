//! The DER subset X.509 certificates use: single-byte tags and definite lengths.

/// One element: its tag, its contents, and its whole encoding.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Tlv<'a> {
    pub tag: u8,
    pub value: &'a [u8],
    pub raw: &'a [u8],
}

/// Reads consecutive elements.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Reader<'a> {
    data: &'a [u8],
}

pub(crate) const BOOLEAN: u8 = 0x01;
pub(crate) const INTEGER: u8 = 0x02;
pub(crate) const BIT_STRING: u8 = 0x03;
pub(crate) const OCTET_STRING: u8 = 0x04;
pub(crate) const OID: u8 = 0x06;
pub(crate) const UTC_TIME: u8 = 0x17;
pub(crate) const GENERALIZED_TIME: u8 = 0x18;
pub(crate) const SEQUENCE: u8 = 0x30;
pub(crate) const SET: u8 = 0x31;

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Reader { data }
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn peek_tag(&self) -> Option<u8> {
        self.data.first().copied()
    }

    /// The next element; `None` when it is truncated or uses a form DER forbids.
    pub fn read(&mut self) -> Option<Tlv<'a>> {
        let (&tag, rest) = self.data.split_first()?;
        if tag & 0x1f == 0x1f {
            return None;
        }
        let (&first, mut rest) = rest.split_first()?;
        let len = if first < 0x80 {
            usize::from(first)
        } else {
            let n = usize::from(first & 0x7f);
            if n == 0 || n > 4 || rest.len() < n {
                return None;
            }
            let (bytes, tail) = rest.split_at(n);
            rest = tail;
            if bytes[0] == 0 {
                return None;
            }
            let len = bytes.iter().fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
            if len < 0x80 {
                return None;
            }
            len
        };
        if rest.len() < len {
            return None;
        }
        let header = self.data.len() - rest.len();
        let raw = &self.data[..header + len];
        let value = &rest[..len];
        self.data = &rest[len..];
        Some(Tlv { tag, value, raw })
    }

    /// The next element when it has `tag`.
    pub fn expect(&mut self, tag: u8) -> Option<Tlv<'a>> {
        if self.peek_tag()? != tag {
            return None;
        }
        self.read()
    }

    /// The next element when it has `tag`; nothing (and nothing consumed) otherwise.
    pub fn optional(&mut self, tag: u8) -> Option<Tlv<'a>> {
        if self.peek_tag() == Some(tag) { self.read() } else { None }
    }
}

/// The arcs of an OBJECT IDENTIFIER's contents, as `cryptobyte`'s `ReadASN1ObjectIdentifier`
/// reads them: sub-identifiers in the fewest octets, at most five octets and 2^31 each.
pub(crate) fn oid_arcs(value: &[u8]) -> Option<Vec<u64>> {
    /// `readBase128Int`.
    fn base128(rest: &mut &[u8]) -> Option<u64> {
        let mut ret: u64 = 0;
        for i in 0.. {
            let (&b, tail) = rest.split_first()?;
            if i == 5 || ret >= 1 << 24 {
                return None;
            }
            *rest = tail;
            ret <<= 7;
            if i == 0 && b == 0x80 {
                return None;
            }
            ret |= u64::from(b & 0x7f);
            if b & 0x80 == 0 {
                return Some(ret);
            }
        }
        None
    }
    if value.is_empty() {
        return None;
    }
    let mut rest = value;
    let first = base128(&mut rest)?;
    let mut arcs = if first < 80 { vec![first / 40, first % 40] } else { vec![2, first - 80] };
    while !rest.is_empty() {
        arcs.push(base128(&mut rest)?);
    }
    Some(arcs)
}

/// `cryptobyte`'s `checkASN1Integer`: at least one octet, minimally encoded.
pub(crate) fn integer_is_minimal(v: &[u8]) -> bool {
    match v {
        [] => false,
        [_] => true,
        [0, b, ..] if b & 0x80 == 0 => false,
        [0xff, b, ..] if b & 0x80 != 0 => false,
        _ => true,
    }
}

/// An INTEGER's contents as a signed 64-bit value (`readASN1Int64`).
pub(crate) fn integer_i64(v: &[u8]) -> Option<i64> {
    if !integer_is_minimal(v) || v.len() > 8 {
        return None;
    }
    let mut out: i64 = 0;
    for &b in v {
        out = (out << 8) | i64::from(b);
    }
    let shift = 64 - 8 * v.len() as u32;
    Some((out << shift) >> shift)
}

/// A BIT STRING's contents as `ReadASN1BitString` reads them: the bytes with their unused bits
/// and the number of bits. `None` for a padding count over 7 or unused bits that are set.
pub(crate) fn bit_string(v: &[u8]) -> Option<(&[u8], usize)> {
    let (&padding, bytes) = v.split_first()?;
    if padding > 7 || (bytes.is_empty() && padding != 0) || bytes.last().is_some_and(|&last| last & ((1u8 << padding) - 1) != 0) {
        return None;
    }
    Some((bytes, bytes.len() * 8 - usize::from(padding)))
}

/// `asn1.BitString.RightAlign`: the bits shifted right so they end on a byte boundary.
pub(crate) fn right_align(bytes: &[u8], bit_len: usize) -> Vec<u8> {
    let shift = (8 - bit_len % 8) % 8;
    if shift == 0 {
        return bytes.to_vec();
    }
    let mut out = vec![0u8; bytes.len()];
    let mut carry = 0u8;
    for (i, &b) in bytes.iter().enumerate() {
        out[i] = (b >> shift) | carry;
        carry = b << (8 - shift);
    }
    out
}

/// An OID in dotted form (Go's `asn1.ObjectIdentifier.String`).
pub(crate) fn oid_string(arcs: &[u64]) -> String {
    arcs.iter().map(u64::to_string).collect::<Vec<_>>().join(".")
}

/// A DER length prefix for `len` content bytes.
pub(crate) fn encode_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
        return;
    }
    let bytes: Vec<u8> = len.to_be_bytes().into_iter().skip_while(|&b| b == 0).collect();
    out.push(0x80 | bytes.len() as u8);
    out.extend(bytes);
}
