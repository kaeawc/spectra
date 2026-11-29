//! RSA-OAEP (SHA-1) encryption with a server's public key: how `caching_sha2_password` and
//! `sha256_password` send a password over a connection without TLS (go-sql-driver's
//! `encryptPassword`). ring only verifies RSA signatures, so the arithmetic is here: one
//! modular exponentiation with a public exponent, on little-endian 32-bit limbs.

use sha1::{Digest, Sha1};

/// The largest server modulus accepted (real MySQL keys are 2048 or 4096 bits).
const MAX_MODULUS_BITS: usize = 8192;

/// A public key: modulus and exponent, big-endian bytes without leading zeros.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct PublicKey {
    n: Vec<u8>,
    e: Vec<u8>,
}

/// Parses a PEM `PUBLIC KEY` (SubjectPublicKeyInfo) or `RSA PUBLIC KEY` (PKCS #1) block.
pub(crate) fn parse_pem(pem: &[u8]) -> Result<PublicKey, String> {
    use base64::Engine as _;
    let text = String::from_utf8_lossy(pem);
    let body: String = text.lines().filter(|l| !l.starts_with("-----")).map(str::trim).collect();
    let der = base64::engine::general_purpose::STANDARD.decode(body.as_bytes()).map_err(|_| "x509: malformed public key".to_string())?;
    let bad = || "x509: malformed public key".to_string();
    let mut outer = Der::new(&der).seq().ok_or_else(bad)?;
    // SPKI starts with the AlgorithmIdentifier sequence; PKCS #1 with the modulus.
    if outer.peek() == Some(0x30) {
        outer.seq().ok_or_else(bad)?;
        let bits = outer.take(0x03).ok_or_else(bad)?;
        let key = bits.split_first().filter(|(unused, _)| **unused == 0).map(|(_, k)| k).ok_or_else(bad)?;
        outer = Der::new(key).seq().ok_or_else(bad)?;
    }
    let n = strip(outer.take(0x02).ok_or_else(bad)?);
    let e = strip(outer.take(0x02).ok_or_else(bad)?);
    if n.is_empty() || e.is_empty() {
        return Err(bad());
    }
    // Go's crypto/rsa bounds: the exponent in [2, 2^31-1], and a modulus no larger than any real
    // server key, so a hostile key can't pin the CPU.
    let exp = e.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
    if e.len() > 4 || !(2..=0x7fff_ffff).contains(&exp) {
        return Err("crypto/rsa: public exponent out of range".into());
    }
    if n.len() * 8 > MAX_MODULUS_BITS {
        return Err("crypto/rsa: modulus too large".into());
    }
    Ok(PublicKey { n, e })
}

fn strip(b: &[u8]) -> Vec<u8> {
    let i = b.iter().position(|x| *x != 0).unwrap_or(b.len());
    b[i..].to_vec()
}

/// A minimal DER reader: definite lengths, one TLV at a time.
struct Der<'a>(&'a [u8]);

impl<'a> Der<'a> {
    fn new(b: &'a [u8]) -> Self {
        Der(b)
    }

    fn peek(&self) -> Option<u8> {
        self.0.first().copied()
    }

    fn take(&mut self, tag: u8) -> Option<&'a [u8]> {
        let (&t, rest) = self.0.split_first()?;
        if t != tag {
            return None;
        }
        let (&l, mut rest) = rest.split_first()?;
        let len = if l < 0x80 {
            usize::from(l)
        } else {
            let n = usize::from(l & 0x7f);
            if n == 0 || n > 4 || rest.len() < n {
                return None;
            }
            let len = rest[..n].iter().fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
            rest = &rest[n..];
            len
        };
        if rest.len() < len {
            return None;
        }
        let (v, after) = rest.split_at(len);
        self.0 = after;
        Some(v)
    }

    fn seq(&mut self) -> Option<Der<'a>> {
        self.take(0x30).map(Der)
    }
}

/// go-sql-driver's `encryptPassword`: the NUL-terminated password XORed with the scramble,
/// then RSA-OAEP with SHA-1.
pub(crate) fn encrypt_password(password: &str, seed: &[u8], key: &PublicKey, random: &[u8; 20]) -> Result<Vec<u8>, String> {
    let mut plain: Vec<u8> = password.bytes().chain(std::iter::once(0)).collect();
    if !seed.is_empty() {
        for (i, b) in plain.iter_mut().enumerate() {
            *b ^= seed[i % seed.len()];
        }
    }
    oaep_encrypt(key, &plain, random)
}

fn mgf1(seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 20);
    let mut counter = 0u32;
    while out.len() < len {
        let mut h = Sha1::new();
        h.update(seed);
        h.update(counter.to_be_bytes());
        out.extend_from_slice(&h.finalize());
        counter += 1;
    }
    out.truncate(len);
    out
}

/// RSAES-OAEP-ENCRYPT (RFC 8017 7.1.1) with SHA-1 and an empty label.
fn oaep_encrypt(key: &PublicKey, msg: &[u8], seed: &[u8; 20]) -> Result<Vec<u8>, String> {
    const H: usize = 20;
    let k = key.n.len();
    if k < 2 * H + 2 || msg.len() > k - 2 * H - 2 {
        return Err("crypto/rsa: message too long for RSA key size".into());
    }
    let mut db = Vec::with_capacity(k - H - 1);
    db.extend_from_slice(&Sha1::digest(b""));
    db.resize(k - H - 1 - msg.len() - 1, 0);
    db.push(1);
    db.extend_from_slice(msg);
    for (b, m) in db.iter_mut().zip(mgf1(seed, k - H - 1)) {
        *b ^= m;
    }
    let mut masked_seed = *seed;
    for (b, m) in masked_seed.iter_mut().zip(mgf1(&db, H)) {
        *b ^= m;
    }
    let mut em = Vec::with_capacity(k);
    em.push(0);
    em.extend_from_slice(&masked_seed);
    em.extend_from_slice(&db);
    let c = modpow(&Big::from_be(&em), &key.e, &Big::from_be(&key.n));
    Ok(c.to_be(k))
}

/// An unsigned integer on little-endian 32-bit limbs.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Big(Vec<u32>);

impl Big {
    fn from_be(b: &[u8]) -> Big {
        let mut limbs = vec![0u32; b.len().div_ceil(4)];
        for (i, byte) in b.iter().rev().enumerate() {
            limbs[i / 4] |= u32::from(*byte) << (8 * (i % 4));
        }
        Big(limbs)
    }

    fn to_be(&self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        for i in 0..len.min(self.0.len() * 4) {
            out[len - 1 - i] = (self.0[i / 4] >> (8 * (i % 4))) as u8;
        }
        out
    }

    fn bit(&self, i: usize) -> bool {
        self.0.get(i / 32).is_some_and(|l| (l >> (i % 32)) & 1 == 1)
    }

    fn bits(&self) -> usize {
        self.0.iter().rposition(|l| *l != 0).map_or(0, |i| i * 32 + 32 - self.0[i].leading_zeros() as usize)
    }

    /// `self >= other`, both `len` limbs.
    fn ge(&self, other: &Big) -> bool {
        for i in (0..self.0.len()).rev() {
            if self.0[i] != other.0[i] {
                return self.0[i] > other.0[i];
            }
        }
        true
    }

    /// `self -= other` (no underflow by construction).
    fn sub(&mut self, other: &Big) {
        let mut borrow = 0i64;
        for i in 0..self.0.len() {
            let d = i64::from(self.0[i]) - i64::from(other.0[i]) - borrow;
            borrow = i64::from(d < 0);
            self.0[i] = d.rem_euclid(1 << 32) as u32;
        }
    }

    /// `self = (self + other) mod n`, with `self, other < n`, carrying one extra limb.
    fn add_mod(&mut self, other: &Big, n: &Big) {
        let mut carry = 0u64;
        for i in 0..self.0.len() {
            let s = u64::from(self.0[i]) + u64::from(other.0[i]) + carry;
            self.0[i] = s as u32;
            carry = s >> 32;
        }
        if carry > 0 || self.ge(n) {
            self.sub(n);
        }
    }
}

/// `base^exp mod n` by square-and-multiply, each product by double-and-add.
fn modpow(base: &Big, exp: &[u8], n: &Big) -> Big {
    let len = n.0.len() + 1;
    let pad = |b: &Big| {
        let mut v = b.0.clone();
        v.resize(len, 0);
        Big(v)
    };
    let n = pad(n);
    let mut b = pad(base);
    while b.ge(&n) {
        b.sub(&n);
    }
    let mulmod = |a: &Big, b: &Big| {
        let mut r = Big(vec![0; len]);
        for i in (0..a.bits()).rev() {
            let r2 = r.clone();
            r.add_mod(&r2, &n);
            if a.bit(i) {
                r.add_mod(b, &n);
            }
        }
        r
    };
    let mut result = pad(&Big::from_be(&[1]));
    let e = Big::from_be(exp);
    for i in (0..e.bits()).rev() {
        result = mulmod(&result, &result);
        if e.bit(i) {
            result = mulmod(&result, &b);
        }
    }
    result
}

/// RSAES-OAEP-DECRYPT with a private exponent, for fake servers in tests.
#[cfg(test)]
pub(crate) fn oaep_decrypt_for_test(n: &[u8], d: &[u8], c: &[u8]) -> Vec<u8> {
    let k = n.len();
    let em = modpow(&Big::from_be(c), d, &Big::from_be(n)).to_be(k);
    let (masked_seed, masked_db) = em[1..].split_at(20);
    let seed: Vec<u8> = masked_seed.iter().zip(mgf1(masked_db, 20)).map(|(a, b)| a ^ b).collect();
    let db: Vec<u8> = masked_db.iter().zip(mgf1(&seed, masked_db.len())).map(|(a, b)| a ^ b).collect();
    let one = db[20..].iter().position(|b| *b == 1).map_or(db.len(), |i| i + 21);
    db[one..].to_vec()
}

/// The 512-bit key of the round-trip test: modulus and private exponent.
#[cfg(test)]
pub(crate) const TEST_N: &str =
    "9562fed07f585e5dd01f78d59e4376eda99f3cdbfe34cf544cf297ef029212a402d5a0a51ed032c5bbde1d388d86c72801b829513a800dda52a4200d6fcf70bf";
#[cfg(test)]
pub(crate) const TEST_D: &str =
    "7bacbe8afcb2bb456d9570a361e836a0a1ea4c275178852124a73ef3c82c08b36823e2c0f9f0f6aec43448a8078b9966391f94f8f09823cbe48cedb871260251";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modpow_matches_small_numbers() {
        // 4^13 mod 497 = 445
        let r = modpow(&Big::from_be(&[4]), &[13], &Big::from_be(&[0x01, 0xf1]));
        assert_eq!(r.to_be(2), vec![0x01, 0xbd]);
    }

    #[test]
    fn oaep_round_trips_with_a_test_key() {
        // A 512-bit key generated for this test only (n and the private exponent d; e = 65537).
        let n = hex(
            "9562fed07f585e5dd01f78d59e4376eda99f3cdbfe34cf544cf297ef029212a402d5a0a51ed032c5bbde1d388d86c72801b829513a800dda52a4200d6fcf70bf",
        );
        let d = hex(
            "7bacbe8afcb2bb456d9570a361e836a0a1ea4c275178852124a73ef3c82c08b36823e2c0f9f0f6aec43448a8078b9966391f94f8f09823cbe48cedb871260251",
        );
        let key = PublicKey { n: n.clone(), e: vec![0x01, 0x00, 0x01] };
        let seed = b"scramble-of-20-bytes";
        let c = encrypt_password("pw", seed, &key, &[7; 20]).expect("a value");
        assert_eq!(c.len(), 64);
        let em = modpow(&Big::from_be(&c), &d, &Big::from_be(&n)).to_be(64);
        assert_eq!(em[0], 0);
        let (masked_seed, masked_db) = em[1..].split_at(20);
        let seed_mask = mgf1(masked_db, 20);
        let oaep_seed: Vec<u8> = masked_seed.iter().zip(seed_mask).map(|(a, b)| a ^ b).collect();
        assert_eq!(oaep_seed, vec![7; 20]);
        let db: Vec<u8> = masked_db.iter().zip(mgf1(&oaep_seed, masked_db.len())).map(|(a, b)| a ^ b).collect();
        assert_eq!(&db[..20], Sha1::digest(b"").as_slice());
        let one = db[20..].iter().position(|b| *b == 1).expect("a value") + 20;
        let plain: Vec<u8> = db[one + 1..].iter().enumerate().map(|(i, b)| b ^ seed[i % seed.len()]).collect();
        assert_eq!(plain, b"pw\0");
        let toy = PublicKey { n: vec![0x0c, 0xa1], e: vec![17] };
        assert!(oaep_encrypt(&toy, b"x", &[0; 20]).is_err(), "a toy key is too short for OAEP");
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap_or(0)).collect()
    }

    #[test]
    fn parses_spki_and_pkcs1_pem() {
        // SPKI for n = 0x00c5 (toy), e = 3 built by hand: SEQ{SEQ{OID rsaEncryption, NULL}, BITSTRING{SEQ{INT n, INT e}}}.
        let inner = [0x30, 0x07, 0x02, 0x02, 0x00, 0xc5, 0x02, 0x01, 0x03];
        let mut bits = vec![0x03, (inner.len() + 1) as u8, 0x00];
        bits.extend_from_slice(&inner);
        let alg = [0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00];
        let mut spki = vec![0x30, (alg.len() + bits.len()) as u8];
        spki.extend_from_slice(&alg);
        spki.extend_from_slice(&bits);
        use base64::Engine as _;
        let pem =
            format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n", base64::engine::general_purpose::STANDARD.encode(&spki));
        assert_eq!(parse_pem(pem.as_bytes()), Ok(PublicKey { n: vec![0xc5], e: vec![3] }));
        let pem1 = format!(
            "-----BEGIN RSA PUBLIC KEY-----\n{}\n-----END RSA PUBLIC KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(inner)
        );
        assert_eq!(parse_pem(pem1.as_bytes()), Ok(PublicKey { n: vec![0xc5], e: vec![3] }));
        assert!(parse_pem(b"-----BEGIN PUBLIC KEY-----\nnot base64!\n-----END PUBLIC KEY-----").is_err());
    }

    /// A hostile server key must not pin the CPU: Go's exponent and size bounds.
    #[test]
    fn rejects_hostile_keys() {
        use base64::Engine as _;
        let pem = |n: &[u8], e: &[u8]| {
            let int = |v: &[u8]| {
                let mut out = vec![0x02];
                out.extend(der_len(v.len()));
                out.extend_from_slice(v);
                out
            };
            let body: Vec<u8> = int(n).into_iter().chain(int(e)).collect();
            let mut seq = vec![0x30];
            seq.extend(der_len(body.len()));
            seq.extend(body);
            format!(
                "-----BEGIN RSA PUBLIC KEY-----\n{}\n-----END RSA PUBLIC KEY-----\n",
                base64::engine::general_purpose::STANDARD.encode(seq)
            )
        };
        let n = vec![0xc5; 64];
        assert!(parse_pem(pem(&n, &[1, 0, 1]).as_bytes()).is_ok());
        let huge_e = vec![0xff; 100_000];
        assert_eq!(parse_pem(pem(&n, &huge_e).as_bytes()), Err("crypto/rsa: public exponent out of range".into()));
        assert_eq!(parse_pem(pem(&n, &[1]).as_bytes()), Err("crypto/rsa: public exponent out of range".into()));
        assert_eq!(parse_pem(pem(&n, &[0x80, 0, 0, 0]).as_bytes()), Err("crypto/rsa: public exponent out of range".into()));
        assert_eq!(parse_pem(pem(&vec![0xc5; 1025], &[1, 0, 1]).as_bytes()), Err("crypto/rsa: modulus too large".into()));
    }

    fn der_len(len: usize) -> Vec<u8> {
        match len {
            0..=127 => vec![len as u8],
            128..=255 => vec![0x81, len as u8],
            256..=65535 => vec![0x82, (len >> 8) as u8, len as u8],
            _ => vec![0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8],
        }
    }
}
