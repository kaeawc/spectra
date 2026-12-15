//! BSON encoding and decoding for the MongoDB client, into [`Doc`] and [`Bson`] (the shapes Go's
//! driver decodes into `bson.M`).

use crate::dbinspect::{Bson, Doc};

/// Encodes a document.
pub fn encode(doc: &Doc) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    put_doc(&mut out, doc);
    out
}

fn put_doc(out: &mut Vec<u8>, doc: &Doc) {
    let start = out.len();
    out.extend_from_slice(&[0; 4]);
    for (k, v) in &doc.0 {
        put_elem(out, k, v);
    }
    out.push(0);
    let len = (out.len() - start) as i32;
    out[start..start + 4].copy_from_slice(&len.to_le_bytes());
}

fn cstr(out: &mut Vec<u8>, s: &str) {
    out.extend(s.bytes().filter(|b| *b != 0));
    out.push(0);
}

fn string(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&((s.len() + 1) as i32).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    out.push(0);
}

fn put_elem(out: &mut Vec<u8>, key: &str, v: &Bson) {
    let tag_at = out.len();
    out.push(0);
    cstr(out, key);
    let tag = match v {
        Bson::Double(f) => {
            out.extend_from_slice(&f.to_le_bytes());
            0x01
        }
        Bson::String(s) => {
            string(out, s);
            0x02
        }
        Bson::Doc(d) => {
            put_doc(out, d);
            0x03
        }
        Bson::Array(list) => {
            let d = Doc(list.iter().enumerate().map(|(i, v)| (i.to_string(), v.clone())).collect());
            put_doc(out, &d);
            0x04
        }
        Bson::Binary { subtype, data } => {
            // The old binary subtype repeats its length inside the data; decode strips it.
            let inner = usize::from(*subtype == 0x02) * 4;
            out.extend_from_slice(&((data.len() + inner) as i32).to_le_bytes());
            out.push(*subtype);
            if *subtype == 0x02 {
                out.extend_from_slice(&(data.len() as i32).to_le_bytes());
            }
            out.extend_from_slice(data);
            0x05
        }
        Bson::ObjectId(id) => {
            out.extend_from_slice(id);
            0x07
        }
        Bson::Bool(b) => {
            out.push(u8::from(*b));
            0x08
        }
        Bson::DateTime(ms) => {
            out.extend_from_slice(&ms.to_le_bytes());
            0x09
        }
        Bson::Null => 0x0a,
        Bson::Int32(n) => {
            out.extend_from_slice(&n.to_le_bytes());
            0x10
        }
        Bson::Int64(n) => {
            out.extend_from_slice(&n.to_le_bytes());
            0x12
        }
        // The client sends only the types above; anything else goes as null.
        _ => 0x0a,
    };
    out[tag_at] = tag;
}

/// Why a document did not decode.
fn bad(what: &str) -> String {
    format!("bson: malformed document: {what}")
}

/// Decodes one document that fills `b` exactly.
pub fn decode(b: &[u8]) -> Result<Doc, String> {
    let mut r = Reader(b);
    let doc = r.doc(0)?;
    if !r.0.is_empty() {
        return Err(bad("trailing bytes"));
    }
    Ok(doc)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.0.len() < n {
            return Err(bad("truncated"));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }

    fn i32(&mut self) -> Result<i32, String> {
        let b = self.take(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u32(&mut self) -> Result<u32, String> {
        Ok(self.i32()? as u32)
    }

    fn i64(&mut self) -> Result<i64, String> {
        let b = self.take(8)?;
        Ok(i64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }

    fn cstr(&mut self) -> Result<String, String> {
        let i = self.0.iter().position(|b| *b == 0).ok_or_else(|| bad("unterminated key"))?;
        let s = String::from_utf8_lossy(&self.0[..i]).into_owned();
        self.0 = &self.0[i + 1..];
        Ok(s)
    }

    fn string(&mut self) -> Result<String, String> {
        let n = usize::try_from(self.i32()?).map_err(|_| bad("string length"))?;
        if n == 0 {
            return Err(bad("string length"));
        }
        let b = self.take(n)?;
        Ok(String::from_utf8_lossy(&b[..n - 1]).into_owned())
    }

    fn oid(&mut self) -> Result<[u8; 12], String> {
        let mut id = [0u8; 12];
        id.copy_from_slice(self.take(12)?);
        Ok(id)
    }

    fn doc(&mut self, depth: usize) -> Result<Doc, String> {
        if depth > 100 {
            return Err(bad("nested too deeply"));
        }
        let len = usize::try_from(self.i32()?).map_err(|_| bad("document length"))?;
        if len < 5 {
            return Err(bad("document length"));
        }
        let body = self.take(len - 4)?;
        let (last, body) = body.split_last().ok_or_else(|| bad("document length"))?;
        if *last != 0 {
            return Err(bad("document not terminated"));
        }
        let mut r = Reader(body);
        let mut fields = Vec::new();
        while !r.0.is_empty() {
            let tag = r.take(1)?[0];
            let key = r.cstr()?;
            fields.push((key, r.value(tag, depth)?));
        }
        Ok(Doc(fields))
    }

    fn value(&mut self, tag: u8, depth: usize) -> Result<Bson, String> {
        Ok(match tag {
            0x01 => Bson::Double(f64::from_bits(self.i64()? as u64)),
            0x02 => Bson::String(self.string()?),
            0x03 => Bson::Doc(self.doc(depth + 1)?),
            0x04 => Bson::Array(self.doc(depth + 1)?.0.into_iter().map(|(_, v)| v).collect()),
            0x05 => {
                let n = usize::try_from(self.i32()?).map_err(|_| bad("binary length"))?;
                let subtype = self.take(1)?[0];
                let mut data = self.take(n)?;
                // The old binary subtype repeats its length inside the data.
                if subtype == 0x02 && data.len() >= 4 {
                    data = &data[4..];
                }
                Bson::Binary { subtype, data: data.to_vec() }
            }
            0x06 | 0x7f | 0xff => Bson::Empty,
            0x07 => Bson::ObjectId(self.oid()?),
            0x08 => Bson::Bool(self.take(1)?[0] != 0),
            0x09 => Bson::DateTime(self.i64()?),
            0x0a => Bson::Null,
            0x0b => Bson::Regex { pattern: self.cstr()?, options: self.cstr()? },
            0x0c => Bson::DbPointer { db: self.string()?, id: self.oid()? },
            0x0d => Bson::JavaScript(self.string()?),
            0x0e => Bson::Symbol(self.string()?),
            0x0f => {
                let _total = self.i32()?;
                Bson::CodeWithScope { code: self.string()?, scope: self.doc(depth + 1)? }
            }
            0x10 => Bson::Int32(self.i32()?),
            0x11 => {
                let i = self.u32()?;
                Bson::Timestamp { t: self.u32()?, i }
            }
            0x12 => Bson::Int64(self.i64()?),
            0x13 => {
                let l = self.i64()? as u64;
                let h = self.i64()? as u64;
                Bson::Decimal128(decimal128_string(h, l))
            }
            other => return Err(bad(&format!("unknown element type 0x{other:02x}"))),
        })
    }
}

/// The canonical string of an IEEE 754-2008 decimal128 (the BSON spec's algorithm, which Go's
/// `Decimal128.String` implements).
pub fn decimal128_string(h: u64, l: u64) -> String {
    let negative = h >> 63 == 1;
    let sign = if negative { "-" } else { "" };
    match (h >> 58) & 0x1f {
        0x1f => return "NaN".into(),
        0x1e => return format!("{sign}Infinity"),
        _ => {}
    }
    let (exp, coefficient) = if (h >> 61) & 3 == 3 {
        (((h >> 47) & 0x3fff) as i64, 0u128)
    } else {
        (((h >> 49) & 0x3fff) as i64, (u128::from(h & ((1 << 49) - 1)) << 64) | u128::from(l))
    };
    let exp = exp - 6176;
    // Coefficients past 34 digits are non-canonical and read as zero.
    let coefficient = if coefficient > 9_999_999_999_999_999_999_999_999_999_999_999 { 0 } else { coefficient };
    let digits = coefficient.to_string();
    let adjusted = exp + digits.len() as i64 - 1;
    if exp > 0 || adjusted < -6 {
        let (first, rest) = digits.split_at(1);
        let dot = if rest.is_empty() { String::new() } else { format!(".{rest}") };
        let esign = if adjusted >= 0 { "+" } else { "" };
        return format!("{sign}{first}{dot}E{esign}{adjusted}");
    }
    if exp == 0 {
        return format!("{sign}{digits}");
    }
    let point = digits.len() as i64 + exp;
    if point > 0 {
        let (int, frac) = digits.split_at(point as usize);
        format!("{sign}{int}.{frac}")
    } else {
        format!("{sign}0.{}{digits}", "0".repeat(point.unsigned_abs() as usize))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_the_command_types() {
        let doc = Doc(vec![
            ("find".into(), Bson::String("orders".into())),
            ("filter".into(), Bson::Doc(Doc::default())),
            ("limit".into(), Bson::Int64(10)),
            ("n".into(), Bson::Int32(-3)),
            ("ratio".into(), Bson::Double(0.5)),
            ("ok".into(), Bson::Bool(true)),
            ("none".into(), Bson::Null),
            ("list".into(), Bson::Array(vec![Bson::Int32(1), Bson::String("a".into())])),
            ("bin".into(), Bson::Binary { subtype: 0, data: vec![1, 2, 3] }),
            ("id".into(), Bson::ObjectId([7; 12])),
            ("at".into(), Bson::DateTime(1_700_000_000_123)),
        ]);
        assert_eq!(decode(&encode(&doc)), Ok(doc));
    }

    #[test]
    fn decodes_the_other_types() {
        // {re: /a/i, ts: Timestamp(5, 6), js: Code("x"), sym: Symbol("s"), min: MinKey}
        let mut b = Vec::new();
        b.extend_from_slice(&[0; 4]);
        b.extend_from_slice(b"\x0bre\0a\0i\0");
        b.extend_from_slice(b"\x11ts\0");
        b.extend_from_slice(&6u32.to_le_bytes());
        b.extend_from_slice(&5u32.to_le_bytes());
        b.extend_from_slice(b"\x0djs\0\x02\0\0\0x\0");
        b.extend_from_slice(b"\x0esym\0\x02\0\0\0s\0");
        b.extend_from_slice(b"\xffmin\0");
        b.push(0);
        let n = b.len() as i32;
        b[..4].copy_from_slice(&n.to_le_bytes());
        let d = decode(&b).expect("a value");
        assert_eq!(d.get("re"), Some(&Bson::Regex { pattern: "a".into(), options: "i".into() }));
        assert_eq!(d.get("ts"), Some(&Bson::Timestamp { t: 5, i: 6 }));
        assert_eq!(d.get("js"), Some(&Bson::JavaScript("x".into())));
        assert_eq!(d.get("sym"), Some(&Bson::Symbol("s".into())));
        assert_eq!(d.get("min"), Some(&Bson::Empty));
        assert!(decode(&b[..b.len() - 1]).is_err());
        assert!(decode(b"\x05\0\0\0\x01").is_err());
    }

    #[test]
    fn decimal128_strings_match_the_spec() {
        let pos = |_coef: u64, exp: i64| ((exp + 6176) as u64) << 49;
        assert_eq!(decimal128_string(pos(0, 0), 1), "1");
        assert_eq!(decimal128_string(pos(0, -1), 1250), "125.0");
        assert_eq!(decimal128_string(pos(0, -3), 5), "0.005");
        assert_eq!(decimal128_string(pos(0, -10), 5), "5E-10");
        assert_eq!(decimal128_string(pos(0, 3), 105), "1.05E+5");
        assert_eq!(decimal128_string(pos(0, 0) | 1 << 63, 0), "-0");
        assert_eq!(decimal128_string(pos(0, -2), 0), "0.00");
        assert_eq!(decimal128_string(0x7c00_0000_0000_0000, 0), "NaN");
        assert_eq!(decimal128_string(0xf800_0000_0000_0000, 0), "-Infinity");
        let _ = pos(1, 0);
    }
}
