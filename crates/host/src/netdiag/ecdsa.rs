//! ECDSA over the NIST prime curves Go's `crypto/x509` accepts (P-224, P-256, P-384, P-521): the
//! public-key check done when a certificate is parsed (`ecdsa.ParseUncompressedPublicKey`) and
//! signature verification (`ecdsa.VerifyASN1`) for any curve and hash pair.
//!
//! ring verifies only P-256 and P-384 with their own digests, so a self-signed P-521 certificate,
//! a P-224 one or an ECDSA-SHA512 one could never be told apart from a forged name match. This
//! module checks public data only (certificate keys, signatures and hashes), so it is plain
//! variable-time arithmetic: Montgomery multiplication over little-endian `u64` limbs and
//! Jacobian points.

use ring::digest;

/// A supported curve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    P224,
    P256,
    P384,
    P521,
}

/// The domain parameters, big-endian hex (`a` is -3 for all four).
struct Params {
    p: &'static str,
    n: &'static str,
    b: &'static str,
    gx: &'static str,
    gy: &'static str,
}

impl Curve {
    /// The curve for a `namedCurve` OID's arcs.
    pub fn from_oid(oid: &[u64]) -> Option<Curve> {
        match oid {
            [1, 3, 132, 0, 33] => Some(Curve::P224),
            [1, 2, 840, 10045, 3, 1, 7] => Some(Curve::P256),
            [1, 3, 132, 0, 34] => Some(Curve::P384),
            [1, 3, 132, 0, 35] => Some(Curve::P521),
            _ => None,
        }
    }

    /// The size of the field in bits (Go's `Params().BitSize`).
    pub fn bits(self) -> i64 {
        match self {
            Curve::P224 => 224,
            Curve::P256 => 256,
            Curve::P384 => 384,
            Curve::P521 => 521,
        }
    }

    /// The length of a coordinate in bytes.
    fn size(self) -> usize {
        (self.bits() as usize).div_ceil(8)
    }

    /// The name Go's errors use (`P256 point not on curve`).
    fn name(self) -> &'static str {
        match self {
            Curve::P224 => "P224",
            Curve::P256 => "P256",
            Curve::P384 => "P384",
            Curve::P521 => "P521",
        }
    }

    fn params(self) -> Params {
        match self {
            Curve::P224 => Params {
                p: "ffffffffffffffffffffffffffffffff000000000000000000000001",
                n: "ffffffffffffffffffffffffffff16a2e0b8f03e13dd29455c5c2a3d",
                b: "b4050a850c04b3abf54132565044b0b7d7bfd8ba270b39432355ffb4",
                gx: "b70e0cbd6bb4bf7f321390b94a03c1d356c21122343280d6115c1d21",
                gy: "bd376388b5f723fb4c22dfe6cd4375a05a07476444d5819985007e34",
            },
            Curve::P256 => Params {
                p: "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
                n: "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
                b: "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
                gx: "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
                gy: "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
            },
            Curve::P384 => Params {
                p: "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
                n: "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
                b: "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
                gx: "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
                gy: "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
            },
            Curve::P521 => Params {
                p: "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                n: "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
                b: "51953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00",
                gx: "c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66",
                gy: "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650",
            },
        }
    }
}

/// Limbs for `L` 64-bit words.
fn limbs(curve: Curve) -> usize {
    (curve.bits() as usize).div_ceil(64)
}

/// A big-endian hex number as `l` little-endian limbs.
fn from_hex(hex: &str, l: usize) -> Vec<u64> {
    let bytes: Vec<u8> = (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap_or(0)).collect();
    from_be(&bytes, l).unwrap_or_else(|| vec![0; l])
}

/// Big-endian bytes as `l` little-endian limbs; `None` when the number needs more.
fn from_be(bytes: &[u8], l: usize) -> Option<Vec<u64>> {
    let first = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    let bytes = &bytes[first..];
    if bytes.len() > l * 8 {
        return None;
    }
    let mut out = vec![0u64; l];
    for (i, &b) in bytes.iter().rev().enumerate() {
        out[i / 8] |= u64::from(b) << (8 * (i % 8));
    }
    Some(out)
}

fn is_zero(a: &[u64]) -> bool {
    a.iter().all(|&x| x == 0)
}

/// Compares two numbers of the same length.
fn cmp(a: &[u64], b: &[u64]) -> std::cmp::Ordering {
    for i in (0..a.len()).rev() {
        match a[i].cmp(&b[i]) {
            std::cmp::Ordering::Equal => {}
            other => return other,
        }
    }
    std::cmp::Ordering::Equal
}

/// `a + b`, with the carry out.
fn add_raw(a: &[u64], b: &[u64]) -> (Vec<u64>, bool) {
    let mut out = vec![0u64; a.len()];
    let mut carry = false;
    for i in 0..a.len() {
        let (s1, c1) = a[i].overflowing_add(b[i]);
        let (s2, c2) = s1.overflowing_add(u64::from(carry));
        out[i] = s2;
        carry = c1 || c2;
    }
    (out, carry)
}

/// `a - b`, with the borrow out.
fn sub_raw(a: &[u64], b: &[u64]) -> (Vec<u64>, bool) {
    let mut out = vec![0u64; a.len()];
    let mut borrow = false;
    for i in 0..a.len() {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(u64::from(borrow));
        out[i] = d2;
        borrow = b1 || b2;
    }
    (out, borrow)
}

/// Arithmetic modulo an odd modulus, in Montgomery form.
struct Mont {
    m: Vec<u64>,
    n0: u64,
    /// R mod m: one.
    one: Vec<u64>,
    /// R² mod m.
    r2: Vec<u64>,
}

impl Mont {
    fn new(m: Vec<u64>) -> Mont {
        let l = m.len();
        let mut inv = m[0];
        for _ in 0..6 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(m[0].wrapping_mul(inv)));
        }
        let mut mont = Mont { n0: inv.wrapping_neg(), one: vec![0; l], r2: vec![0; l], m };
        // R mod m and R² mod m by doubling 1 mod m.
        let mut x = vec![0u64; l];
        x[0] = 1;
        for step in 0..128 * l {
            x = mont.add(&x, &x);
            if step + 1 == 64 * l {
                mont.one = x.clone();
            }
        }
        mont.r2 = x;
        mont
    }

    fn add(&self, a: &[u64], b: &[u64]) -> Vec<u64> {
        let (s, carry) = add_raw(a, b);
        if carry || cmp(&s, &self.m) != std::cmp::Ordering::Less { sub_raw(&s, &self.m).0 } else { s }
    }

    fn sub(&self, a: &[u64], b: &[u64]) -> Vec<u64> {
        let (d, borrow) = sub_raw(a, b);
        if borrow { add_raw(&d, &self.m).0 } else { d }
    }

    /// Montgomery product `a * b / R`.
    fn mul(&self, a: &[u64], b: &[u64]) -> Vec<u64> {
        let l = self.m.len();
        let mut t = vec![0u64; l + 2];
        for &ai in a.iter().take(l) {
            let mut carry = 0u128;
            for j in 0..l {
                let v = u128::from(t[j]) + u128::from(ai) * u128::from(b[j]) + carry;
                t[j] = v as u64;
                carry = v >> 64;
            }
            let v = u128::from(t[l]) + carry;
            t[l] = v as u64;
            t[l + 1] = (v >> 64) as u64;
            let q = t[0].wrapping_mul(self.n0);
            let v = u128::from(t[0]) + u128::from(q) * u128::from(self.m[0]);
            let mut carry = v >> 64;
            for j in 1..l {
                let v = u128::from(t[j]) + u128::from(q) * u128::from(self.m[j]) + carry;
                t[j - 1] = v as u64;
                carry = v >> 64;
            }
            let v = u128::from(t[l]) + carry;
            t[l - 1] = v as u64;
            t[l] = t[l + 1] + (v >> 64) as u64;
            t[l + 1] = 0;
        }
        let out = t[..l].to_vec();
        if t[l] != 0 || cmp(&out, &self.m) != std::cmp::Ordering::Less { sub_raw(&out, &self.m).0 } else { out }
    }

    fn enter_mont(&self, a: &[u64]) -> Vec<u64> {
        self.mul(a, &self.r2)
    }

    fn leave_mont(&self, a: &[u64]) -> Vec<u64> {
        let mut one = vec![0u64; self.m.len()];
        one[0] = 1;
        self.mul(a, &one)
    }

    /// `base^exp` for a Montgomery `base` and a plain exponent.
    fn pow(&self, base: &[u64], exp: &[u64]) -> Vec<u64> {
        let mut acc = self.one.clone();
        for i in (0..exp.len() * 64).rev() {
            acc = self.mul(&acc, &acc);
            if exp[i / 64] >> (i % 64) & 1 == 1 {
                acc = self.mul(&acc, base);
            }
        }
        acc
    }

    /// The inverse of a nonzero Montgomery `a` (the modulus is prime).
    fn inv(&self, a: &[u64]) -> Vec<u64> {
        let mut two = vec![0u64; self.m.len()];
        two[0] = 2;
        self.pow(a, &sub_raw(&self.m, &two).0)
    }
}

/// A Jacobian point over the curve's field, in Montgomery form; `z == 0` is the identity.
#[derive(Clone)]
struct Point {
    x: Vec<u64>,
    y: Vec<u64>,
    z: Vec<u64>,
}

struct Group {
    f: Mont,
    b: Vec<u64>,
}

impl Group {
    fn identity(&self) -> Point {
        let zero = vec![0u64; self.f.m.len()];
        Point { x: self.f.one.clone(), y: self.f.one.clone(), z: zero }
    }

    fn affine(&self, x: &[u64], y: &[u64]) -> Point {
        Point { x: self.f.enter_mont(x), y: self.f.enter_mont(y), z: self.f.one.clone() }
    }

    fn double(&self, p: &Point) -> Point {
        if is_zero(&p.z) {
            return p.clone();
        }
        let f = &self.f;
        let delta = f.mul(&p.z, &p.z);
        let gamma = f.mul(&p.y, &p.y);
        let beta = f.mul(&p.x, &gamma);
        let t = f.mul(&f.sub(&p.x, &delta), &f.add(&p.x, &delta));
        let alpha = f.add(&f.add(&t, &t), &t);
        let beta4 = f.add(&f.add(&beta, &beta), &f.add(&beta, &beta));
        let beta8 = f.add(&beta4, &beta4);
        let x3 = f.sub(&f.mul(&alpha, &alpha), &beta8);
        let yz = f.add(&p.y, &p.z);
        let z3 = f.sub(&f.sub(&f.mul(&yz, &yz), &gamma), &delta);
        let gamma2 = f.mul(&gamma, &gamma);
        let g2x2 = f.add(&gamma2, &gamma2);
        let g2x4 = f.add(&g2x2, &g2x2);
        let g2x8 = f.add(&g2x4, &g2x4);
        let y3 = f.sub(&f.mul(&alpha, &f.sub(&beta4, &x3)), &g2x8);
        Point { x: x3, y: y3, z: z3 }
    }

    fn add(&self, p: &Point, q: &Point) -> Point {
        if is_zero(&p.z) {
            return q.clone();
        }
        if is_zero(&q.z) {
            return p.clone();
        }
        let f = &self.f;
        let z1z1 = f.mul(&p.z, &p.z);
        let z2z2 = f.mul(&q.z, &q.z);
        let u1 = f.mul(&p.x, &z2z2);
        let u2 = f.mul(&q.x, &z1z1);
        let s1 = f.mul(&f.mul(&p.y, &q.z), &z2z2);
        let s2 = f.mul(&f.mul(&q.y, &p.z), &z1z1);
        let h = f.sub(&u2, &u1);
        let r = f.sub(&s2, &s1);
        if is_zero(&h) {
            return if is_zero(&r) { self.double(p) } else { self.identity() };
        }
        let hh = f.mul(&h, &h);
        let hhh = f.mul(&h, &hh);
        let v = f.mul(&u1, &hh);
        let x3 = f.sub(&f.sub(&f.mul(&r, &r), &hhh), &f.add(&v, &v));
        let y3 = f.sub(&f.mul(&r, &f.sub(&v, &x3)), &f.mul(&s1, &hhh));
        let z3 = f.mul(&f.mul(&p.z, &q.z), &h);
        Point { x: x3, y: y3, z: z3 }
    }

    /// `k * p` for a plain scalar.
    fn mul(&self, k: &[u64], p: &Point) -> Point {
        let mut acc = self.identity();
        for i in (0..k.len() * 64).rev() {
            acc = self.double(&acc);
            if k[i / 64] >> (i % 64) & 1 == 1 {
                acc = self.add(&acc, p);
            }
        }
        acc
    }

    /// Whether the affine plain `(x, y)` satisfies `y² = x³ - 3x + b`.
    fn on_curve(&self, x: &[u64], y: &[u64]) -> bool {
        let f = &self.f;
        let (xm, ym) = (f.enter_mont(x), f.enter_mont(y));
        let x2 = f.mul(&xm, &xm);
        let x3 = f.mul(&x2, &xm);
        let three_x = f.add(&f.add(&xm, &xm), &xm);
        let rhs = f.add(&f.sub(&x3, &three_x), &self.b);
        f.mul(&ym, &ym) == rhs
    }

    /// The plain affine x of `p`, or `None` for the identity.
    fn affine_x(&self, p: &Point) -> Option<Vec<u64>> {
        if is_zero(&p.z) {
            return None;
        }
        let zinv = self.f.inv(&p.z);
        let zinv2 = self.f.mul(&zinv, &zinv);
        Some(self.f.leave_mont(&self.f.mul(&p.x, &zinv2)))
    }
}

fn group(curve: Curve, prm: &Params) -> Group {
    let l = limbs(curve);
    let f = Mont::new(from_hex(prm.p, l));
    let b = f.enter_mont(&from_hex(prm.b, l));
    Group { f, b }
}

/// The public point of `data` for `curve` as Go's `ecdsa.ParseUncompressedPublicKey` checks it, or
/// Go's error text.
pub fn parse_uncompressed(curve: Curve, data: &[u8]) -> Result<(), String> {
    if data.first() != Some(&4) {
        return Err("ecdsa: invalid uncompressed public key".into());
    }
    let size = curve.size();
    let name = curve.name();
    if data.len() != 1 + 2 * size {
        return Err(format!("invalid {name} point encoding"));
    }
    let prm = curve.params();
    let l = limbs(curve);
    let p = from_hex(prm.p, l);
    // Go's P-256 has assembly on amd64 and arm64 (the builds that ship), whose texts differ.
    let element =
        if curve == Curve::P256 { "invalid P256 element encoding".to_string() } else { format!("invalid {name}Element encoding") };
    let coord = |bytes: &[u8]| -> Result<Vec<u64>, String> {
        let v = from_be(bytes, l).ok_or_else(|| element.clone())?;
        if cmp(&v, &p) != std::cmp::Ordering::Less { Err(element.clone()) } else { Ok(v) }
    };
    let x = coord(&data[1..1 + size])?;
    let y = coord(&data[1 + size..])?;
    if group(curve, &prm).on_curve(&x, &y) { Ok(()) } else { Err(format!("{name} point not on curve")) }
}

/// The hash of an ECDSA signature scheme.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hash {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        let alg = match self {
            Hash::Sha1 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
            Hash::Sha256 => &digest::SHA256,
            Hash::Sha384 => &digest::SHA384,
            Hash::Sha512 => &digest::SHA512,
        };
        digest::digest(alg, data).as_ref().to_vec()
    }
}

/// Go's `ecdsa.VerifyASN1(pub, hash, sig)` for the uncompressed point `point` (already checked by
/// [`parse_uncompressed`]).
pub fn verify_asn1(curve: Curve, point: &[u8], hash: &[u8], sig: &[u8]) -> bool {
    let prm = curve.params();
    let l = limbs(curve);
    let size = curve.size();
    if point.len() != 1 + 2 * size || point[0] != 4 {
        return false;
    }
    let Some((r, s)) = parse_signature(sig) else { return false };
    let n = from_hex(prm.n, l);
    let (Some(r), Some(s)) = (from_be(r, l), from_be(s, l)) else { return false };
    let lt_n = |v: &[u64]| cmp(v, &n) == std::cmp::Ordering::Less;
    if is_zero(&r) || is_zero(&s) || !lt_n(&r) || !lt_n(&s) {
        return false;
    }
    let (Some(qx), Some(qy)) = (from_be(&point[1..1 + size], l), from_be(&point[1 + size..], l)) else { return false };

    let g = group(curve, &prm);
    if !g.on_curve(&qx, &qy) {
        return false;
    }
    let order = Mont::new(n.clone());
    // e: the leftmost bits of the hash, as an integer reduced mod n.
    let order_bits = bit_len(&n);
    let take = &hash[..hash.len().min(order_bits.div_ceil(8))];
    let Some(mut e) = from_be(take, l) else { return false };
    let excess = take.len() * 8;
    if excess > order_bits {
        e = shift_right(&e, excess - order_bits);
    }
    while !lt_n(&e) {
        e = sub_raw(&e, &n).0;
    }
    let w = order.inv(&order.enter_mont(&s));
    let u1 = order.leave_mont(&order.mul(&order.enter_mont(&e), &w));
    let u2 = order.leave_mont(&order.mul(&order.enter_mont(&r), &w));
    let base = g.affine(&from_hex(prm.gx, l), &from_hex(prm.gy, l));
    let public = g.affine(&qx, &qy);
    let sum = g.add(&g.mul(&u1, &base), &g.mul(&u2, &public));
    let Some(mut x) = g.affine_x(&sum) else { return false };
    while !lt_n(&x) {
        x = sub_raw(&x, &n).0;
    }
    x == r
}

fn bit_len(a: &[u64]) -> usize {
    for i in (0..a.len()).rev() {
        if a[i] != 0 {
            return i * 64 + 64 - a[i].leading_zeros() as usize;
        }
    }
    0
}

fn shift_right(a: &[u64], bits: usize) -> Vec<u64> {
    let mut out = vec![0u64; a.len()];
    for (i, o) in out.iter_mut().enumerate() {
        let (word, off) = (i + bits / 64, bits % 64);
        let lo = a.get(word).copied().unwrap_or(0) >> off;
        let hi = if off == 0 { 0 } else { a.get(word + 1).copied().unwrap_or(0) << (64 - off) };
        *o = lo | hi;
    }
    out
}

/// Go's `parseSignature`: a SEQUENCE of two positive INTEGERs and nothing else, as big-endian
/// bytes.
fn parse_signature(sig: &[u8]) -> Option<(&[u8], &[u8])> {
    use super::der::{self, Reader};
    let mut input = Reader::new(sig);
    let seq = input.expect(der::SEQUENCE)?;
    if !input.is_empty() {
        return None;
    }
    let mut inner = Reader::new(seq.value);
    let r = positive_integer(inner.expect(der::INTEGER)?.value)?;
    let s = positive_integer(inner.expect(der::INTEGER)?.value)?;
    inner.is_empty().then_some((r, s))
}

/// An INTEGER's contents as a minimal non-negative magnitude (`cryptobyte`'s `[]byte` read).
fn positive_integer(v: &[u8]) -> Option<&[u8]> {
    if !super::der::integer_is_minimal(v) || v[0] & 0x80 != 0 {
        return None;
    }
    let first = v.iter().position(|&b| b != 0).unwrap_or(v.len() - 1);
    Some(&v[first..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mont_round_trips_and_inverts() {
        let p = from_hex(Curve::P256.params().p, 4);
        let f = Mont::new(p);
        let a = from_hex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", 4);
        let am = f.enter_mont(&a);
        assert_eq!(f.leave_mont(&am), a);
        assert_eq!(f.mul(&am, &f.inv(&am)), f.one);
    }

    #[test]
    fn the_generator_is_on_each_curve_and_has_the_group_order() {
        for curve in [Curve::P224, Curve::P256, Curve::P384, Curve::P521] {
            let prm = curve.params();
            let l = limbs(curve);
            let g = group(curve, &prm);
            let (gx, gy) = (from_hex(prm.gx, l), from_hex(prm.gy, l));
            assert!(g.on_curve(&gx, &gy), "{curve:?}");
            let base = g.affine(&gx, &gy);
            // n*G is the identity, (n-1)*G has G's x.
            assert!(is_zero(&g.mul(&from_hex(prm.n, l), &base).z), "{curve:?}");
            let mut one = vec![0u64; l];
            one[0] = 1;
            let minus_one = sub_raw(&from_hex(prm.n, l), &one).0;
            assert_eq!(g.affine_x(&g.mul(&minus_one, &base)), Some(gx), "{curve:?}");
        }
    }

    #[test]
    fn points_off_the_curve_and_non_canonical_coordinates_are_refused() {
        let prm = Curve::P256.params();
        let mut point = vec![4u8];
        point.extend(hex_bytes(prm.gx));
        point.extend(hex_bytes(prm.gy));
        assert_eq!(parse_uncompressed(Curve::P256, &point), Ok(()));
        let last = point.len() - 1;
        point[last] ^= 1;
        assert_eq!(parse_uncompressed(Curve::P256, &point), Err("P256 point not on curve".into()));
        let mut big = vec![4u8];
        big.extend([0xff; 64]);
        assert_eq!(parse_uncompressed(Curve::P256, &big), Err("invalid P256 element encoding".into()));
        assert_eq!(parse_uncompressed(Curve::P256, &[4, 1]), Err("invalid P256 point encoding".into()));
        let mut big384 = vec![4u8];
        big384.extend([0xff; 96]);
        assert_eq!(parse_uncompressed(Curve::P384, &big384), Err("invalid P384Element encoding".into()));
        assert_eq!(parse_uncompressed(Curve::P256, &[2, 1]), Err("ecdsa: invalid uncompressed public key".into()));
    }

    fn hex_bytes(h: &str) -> Vec<u8> {
        (0..h.len() / 2).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).expect("hex")).collect()
    }
}
