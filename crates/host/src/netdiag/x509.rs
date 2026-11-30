//! The certificate fields the diagnosis reads, decoded from DER the way Go's `crypto/x509`
//! parser does, and Go's `pkix.Name.String` and `SignatureAlgorithm.String` texts.

use std::net::IpAddr;

use jiff::Timestamp;

use super::der::{self, Reader, Tlv};

/// A parsed certificate.
#[derive(Clone, Debug)]
pub struct Certificate {
    /// The whole DER encoding.
    pub raw: Vec<u8>,
    pub raw_tbs: Vec<u8>,
    /// The DER SubjectPublicKeyInfo.
    pub raw_spki: Vec<u8>,
    pub raw_subject: Vec<u8>,
    pub raw_issuer: Vec<u8>,
    pub signature_algorithm: SignatureAlgorithm,
    pub signature: Vec<u8>,
    pub subject: Name,
    pub issuer: Name,
    pub not_before: Timestamp,
    pub not_after: Timestamp,
    /// basicConstraints cA.
    pub is_ca: bool,
    pub dns_names: Vec<String>,
    pub ip_addresses: Vec<IpAddr>,
    /// A subjectAltName extension is present.
    pub has_san: bool,
    /// A critical extension Go's parser does not handle.
    pub unhandled_critical: bool,
    pub public_key: PublicKey,
}

/// The subject public key, as far as the diagnosis needs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicKey {
    /// The DER RSAPublicKey and the modulus size.
    Rsa {
        der: Vec<u8>,
        bits: i64,
    },
    /// The curve size and the uncompressed point.
    Ecdsa {
        bits: i64,
        point: Vec<u8>,
    },
    Ed25519(Vec<u8>),
    /// An algorithm Go keeps no typed key for (DSA, X25519, unknown).
    Other,
}

/// Go's `x509.SignatureAlgorithm`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    Unknown,
    Md2Rsa,
    Md5Rsa,
    Sha1Rsa,
    Sha256Rsa,
    Sha384Rsa,
    Sha512Rsa,
    DsaSha1,
    DsaSha256,
    EcdsaSha1,
    EcdsaSha256,
    EcdsaSha384,
    EcdsaSha512,
    Sha256RsaPss,
    Sha384RsaPss,
    Sha512RsaPss,
    Ed25519,
}

impl SignatureAlgorithm {
    /// Go's `SignatureAlgorithm.String`.
    pub fn go_string(self) -> &'static str {
        match self {
            Self::Unknown => "0",
            Self::Md2Rsa => "MD2-RSA",
            Self::Md5Rsa => "MD5-RSA",
            Self::Sha1Rsa => "SHA1-RSA",
            Self::Sha256Rsa => "SHA256-RSA",
            Self::Sha384Rsa => "SHA384-RSA",
            Self::Sha512Rsa => "SHA512-RSA",
            Self::DsaSha1 => "DSA-SHA1",
            Self::DsaSha256 => "DSA-SHA256",
            Self::EcdsaSha1 => "ECDSA-SHA1",
            Self::EcdsaSha256 => "ECDSA-SHA256",
            Self::EcdsaSha384 => "ECDSA-SHA384",
            Self::EcdsaSha512 => "ECDSA-SHA512",
            Self::Sha256RsaPss => "SHA256-RSAPSS",
            Self::Sha384RsaPss => "SHA384-RSAPSS",
            Self::Sha512RsaPss => "SHA512-RSAPSS",
            Self::Ed25519 => "Ed25519",
        }
    }
}

/// One attribute of a distinguished name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Atv {
    pub oid: Vec<u64>,
    pub value: String,
}

/// Go's `pkix.Name` as `x509.ParseCertificate` fills it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Name {
    pub country: Vec<String>,
    pub organization: Vec<String>,
    pub organizational_unit: Vec<String>,
    pub locality: Vec<String>,
    pub province: Vec<String>,
    pub street_address: Vec<String>,
    pub postal_code: Vec<String>,
    pub serial_number: String,
    pub common_name: String,
    /// Every attribute, in encoding order.
    pub names: Vec<Atv>,
}

/// The `2.5.4.n` attribute number of `oid`.
fn x520(oid: &[u64]) -> Option<u64> {
    match oid {
        [2, 5, 4, n] => Some(*n),
        _ => None,
    }
}

impl Name {
    fn fill(rdns: &[Vec<Atv>]) -> Name {
        let mut n = Name::default();
        for atv in rdns.iter().flatten() {
            n.names.push(atv.clone());
            let v = atv.value.clone();
            match x520(&atv.oid) {
                Some(3) => n.common_name = v,
                Some(5) => n.serial_number = v,
                Some(6) => n.country.push(v),
                Some(7) => n.locality.push(v),
                Some(8) => n.province.push(v),
                Some(9) => n.street_address.push(v),
                Some(10) => n.organization.push(v),
                Some(11) => n.organizational_unit.push(v),
                Some(17) => n.postal_code.push(v),
                _ => {}
            }
        }
        n
    }

    /// Go's `pkix.Name.String`: the attributes without a named field first (so they print
    /// last), then the named fields, as an RFC 2253 string in reverse order.
    pub fn go_string(&self) -> String {
        let mut rdns: Vec<Vec<Atv>> = self
            .names
            .iter()
            .filter(|a| !matches!(x520(&a.oid), Some(3 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 17)))
            .map(|a| vec![a.clone()])
            .collect();
        let mut push = |values: &[String], n: u64| {
            if !values.is_empty() {
                rdns.push(values.iter().map(|v| Atv { oid: vec![2, 5, 4, n], value: v.clone() }).collect());
            }
        };
        push(&self.country, 6);
        push(&self.province, 8);
        push(&self.locality, 7);
        push(&self.street_address, 9);
        push(&self.postal_code, 17);
        push(&self.organization, 10);
        push(&self.organizational_unit, 11);
        if !self.common_name.is_empty() {
            push(std::slice::from_ref(&self.common_name), 3);
        }
        if !self.serial_number.is_empty() {
            push(std::slice::from_ref(&self.serial_number), 5);
        }
        rdn_sequence_string(&rdns)
    }
}

/// Go's `pkix.RDNSequence.String`.
fn rdn_sequence_string(rdns: &[Vec<Atv>]) -> String {
    let mut s = String::new();
    for (i, rdn) in rdns.iter().rev().enumerate() {
        if i > 0 {
            s.push(',');
        }
        for (j, atv) in rdn.iter().enumerate() {
            if j > 0 {
                s.push('+');
            }
            let Some(type_name) = attribute_type_name(&atv.oid) else {
                s.push_str(&der::oid_string(&atv.oid));
                s.push_str("=#");
                s.push_str(&hex(&marshal_string(&atv.value)));
                continue;
            };
            s.push_str(type_name);
            s.push('=');
            s.push_str(&escape_value(&atv.value));
        }
    }
    s
}

fn attribute_type_name(oid: &[u64]) -> Option<&'static str> {
    Some(match x520(oid)? {
        3 => "CN",
        5 => "SERIALNUMBER",
        6 => "C",
        7 => "L",
        8 => "ST",
        9 => "STREET",
        10 => "O",
        11 => "OU",
        17 => "POSTALCODE",
        _ => return None,
    })
}

fn escape_value(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for (k, c) in v.char_indices() {
        let escape = match c {
            ',' | '+' | '"' | '\\' | '<' | '>' | ';' => true,
            ' ' => k == 0 || k == v.len() - 1,
            '#' => k == 0,
            _ => false,
        };
        if escape {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Go's `asn1.Marshal` of a string: PrintableString when every byte allows it, else UTF8String.
fn marshal_string(v: &str) -> Vec<u8> {
    let printable = v.bytes().all(|b| b < 0x80 && is_printable(b, false));
    let mut out = vec![if printable { 0x13 } else { 0x0c }];
    der::encode_len(v.len(), &mut out);
    out.extend_from_slice(v.as_bytes());
    out
}

/// Go's PrintableString alphabet; the parser also lets `*` and `&` through.
fn is_printable(b: u8, lenient: bool) -> bool {
    b.is_ascii_alphanumeric()
        || (b'\''..=b')').contains(&b)
        || (b'+'..=b'/').contains(&b)
        || matches!(b, b' ' | b':' | b'=' | b'?')
        || (lenient && matches!(b, b'*' | b'&'))
}

pub(crate) fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// Go's `parseASN1String`.
fn parse_string(tlv: Tlv<'_>) -> Option<String> {
    let v = tlv.value;
    match tlv.tag {
        0x14 => Some(v.iter().map(|&b| char::from(b)).collect()),
        0x13 => v.iter().all(|&b| is_printable(b, true)).then(|| String::from_utf8_lossy(v).into_owned()),
        0x0c => std::str::from_utf8(v).ok().map(str::to_string),
        0x1e => parse_bmp(v),
        0x16 => v.is_ascii().then(|| String::from_utf8_lossy(v).into_owned()),
        0x12 => v.iter().all(|&b| b.is_ascii_digit() || b == b' ').then(|| String::from_utf8_lossy(v).into_owned()),
        _ => None,
    }
}

fn parse_bmp(mut v: &[u8]) -> Option<String> {
    if !v.len().is_multiple_of(2) {
        return None;
    }
    if v.len() >= 2 && v[v.len() - 1] == 0 && v[v.len() - 2] == 0 {
        v = &v[..v.len() - 2];
    }
    let mut units = Vec::with_capacity(v.len() / 2);
    for pair in v.chunks(2) {
        let p = u16::from_be_bytes([pair[0], pair[1]]);
        if p == 0xfffe || p == 0xffff || (0xfdd0..=0xfdef).contains(&p) || (0xd800..=0xdfff).contains(&p) {
            return None;
        }
        units.push(p);
    }
    Some(String::from_utf16_lossy(&units))
}

fn parse_name(tlv: Tlv<'_>) -> Option<Name> {
    if tlv.tag != der::SEQUENCE {
        return None;
    }
    let mut rdns = Vec::new();
    let mut seq = Reader::new(tlv.value);
    while !seq.is_empty() {
        let mut set = Reader::new(seq.expect(der::SET)?.value);
        let mut rdn = Vec::new();
        while !set.is_empty() {
            let mut atv = Reader::new(set.expect(der::SEQUENCE)?.value);
            let oid = der::oid_arcs(atv.expect(der::OID)?.value)?;
            let value = parse_string(atv.read()?)?;
            rdn.push(Atv { oid, value });
        }
        rdns.push(rdn);
    }
    Some(Name::fill(&rdns))
}

fn parse_time(tlv: Tlv<'_>) -> Option<Timestamp> {
    let s = std::str::from_utf8(tlv.value).ok()?;
    let digits = s.strip_suffix('Z')?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (year, rest) = match (tlv.tag, digits.len()) {
        (der::UTC_TIME, 12) => {
            let yy: i16 = digits[..2].parse().ok()?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &digits[2..])
        }
        (der::GENERALIZED_TIME, 14) => (digits[..4].parse().ok()?, &digits[4..]),
        _ => return None,
    };
    let field = |i: usize| rest[i..i + 2].parse::<i8>().ok();
    let dt = jiff::civil::DateTime::new(year, field(0)?, field(2)?, field(4)?, field(6)?, field(8)?, 0).ok()?;
    jiff::tz::Offset::UTC.to_timestamp(dt).ok()
}

const OID_SHA256: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 2, 1];
const OID_SHA384: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 2, 2];
const OID_SHA512: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 2, 3];

/// Go's `getSignatureAlgorithmFromAI`.
fn signature_algorithm(tlv: Tlv<'_>) -> SignatureAlgorithm {
    let mut r = Reader::new(tlv.value);
    let Some(oid) = r.expect(der::OID).and_then(|t| der::oid_arcs(t.value)) else {
        return SignatureAlgorithm::Unknown;
    };
    use SignatureAlgorithm as A;
    match oid.as_slice() {
        [1, 2, 840, 113549, 1, 1, 2] => A::Md2Rsa,
        [1, 2, 840, 113549, 1, 1, 4] => A::Md5Rsa,
        [1, 2, 840, 113549, 1, 1, 5] | [1, 3, 14, 3, 2, 29] => A::Sha1Rsa,
        [1, 2, 840, 113549, 1, 1, 11] => A::Sha256Rsa,
        [1, 2, 840, 113549, 1, 1, 12] => A::Sha384Rsa,
        [1, 2, 840, 113549, 1, 1, 13] => A::Sha512Rsa,
        [1, 2, 840, 10040, 4, 3] => A::DsaSha1,
        [2, 16, 840, 1, 101, 3, 4, 3, 2] => A::DsaSha256,
        [1, 2, 840, 10045, 4, 1] => A::EcdsaSha1,
        [1, 2, 840, 10045, 4, 3, 2] => A::EcdsaSha256,
        [1, 2, 840, 10045, 4, 3, 3] => A::EcdsaSha384,
        [1, 2, 840, 10045, 4, 3, 4] => A::EcdsaSha512,
        [1, 3, 101, 112] => A::Ed25519,
        [1, 2, 840, 113549, 1, 1, 10] => pss_algorithm(r.read()),
        _ => A::Unknown,
    }
}

/// The RSASSA-PSS variant Go recognises: the hash, MGF1 with the same hash, and a salt as long
/// as the hash.
fn pss_algorithm(params: Option<Tlv<'_>>) -> SignatureAlgorithm {
    let parse = || -> Option<SignatureAlgorithm> {
        let mut r = Reader::new(params?.value);
        let hash = r.expect(0xa0)?;
        let hash_oid = der::oid_arcs(Reader::new(Reader::new(hash.value).expect(der::SEQUENCE)?.value).expect(der::OID)?.value)?;
        let _mgf = r.expect(0xa1)?;
        let salt = r.expect(0xa2)?;
        let salt_len = Reader::new(salt.value).expect(der::INTEGER)?.value.iter().fold(0u64, |a, &b| (a << 8) | u64::from(b));
        match (hash_oid.as_slice(), salt_len) {
            (OID_SHA256, 32) => Some(SignatureAlgorithm::Sha256RsaPss),
            (OID_SHA384, 48) => Some(SignatureAlgorithm::Sha384RsaPss),
            (OID_SHA512, 64) => Some(SignatureAlgorithm::Sha512RsaPss),
            _ => None,
        }
    };
    parse().unwrap_or(SignatureAlgorithm::Unknown)
}

fn bit_string(tlv: Tlv<'_>) -> Option<&[u8]> {
    if tlv.tag != der::BIT_STRING {
        return None;
    }
    let (&unused, bits) = tlv.value.split_first()?;
    (unused == 0).then_some(bits)
}

fn parse_public_key(spki: Tlv<'_>) -> Option<PublicKey> {
    let mut r = Reader::new(spki.value);
    let alg = r.expect(der::SEQUENCE)?;
    let key = bit_string(r.read()?)?;
    let mut a = Reader::new(alg.value);
    let oid = der::oid_arcs(a.expect(der::OID)?.value)?;
    Some(match oid.as_slice() {
        [1, 2, 840, 113549, 1, 1, 1] => {
            let mut k = Reader::new(Reader::new(key).expect(der::SEQUENCE)?.value);
            let modulus = k.expect(der::INTEGER)?.value;
            let m: &[u8] = &modulus[modulus.iter().take_while(|&&b| b == 0).count()..];
            let bits = m.first().map_or(0, |&b| (m.len() as i64 - 1) * 8 + i64::from(8 - b.leading_zeros() as u8));
            PublicKey::Rsa { der: key.to_vec(), bits }
        }
        [1, 2, 840, 10045, 2, 1] => {
            let curve = der::oid_arcs(a.expect(der::OID)?.value)?;
            let bits = match curve.as_slice() {
                [1, 3, 132, 0, 33] => 224,
                [1, 2, 840, 10045, 3, 1, 7] => 256,
                [1, 3, 132, 0, 34] => 384,
                [1, 3, 132, 0, 35] => 521,
                // Go rejects the certificate ("x509: unsupported elliptic curve").
                _ => return None,
            };
            PublicKey::Ecdsa { bits, point: key.to_vec() }
        }
        [1, 3, 101, 112] => {
            if key.len() != 32 {
                return None;
            }
            PublicKey::Ed25519(key.to_vec())
        }
        _ => PublicKey::Other,
    })
}

/// What the extensions set on a certificate.
#[derive(Default)]
struct Extensions {
    is_ca: bool,
    dns_names: Vec<String>,
    ip_addresses: Vec<IpAddr>,
    has_san: bool,
    unhandled_critical: bool,
}

/// The extensions Go's parser understands; any other critical one is "unhandled".
fn handled_extension(oid: &[u64]) -> bool {
    matches!(oid, [2, 5, 29, 14 | 15 | 17 | 19 | 30 | 31 | 32 | 35 | 37] | [1, 3, 6, 1, 5, 5, 7, 1, 1])
}

fn parse_extensions(tlv: Tlv<'_>, out: &mut Extensions) -> Option<()> {
    let mut list = Reader::new(Reader::new(tlv.value).expect(der::SEQUENCE)?.value);
    while !list.is_empty() {
        let mut ext = Reader::new(list.expect(der::SEQUENCE)?.value);
        let oid = der::oid_arcs(ext.expect(der::OID)?.value)?;
        let critical = ext.optional(der::BOOLEAN).is_some_and(|b| b.value.first().is_some_and(|&v| v != 0));
        let value = ext.expect(der::OCTET_STRING)?.value;
        match oid.as_slice() {
            [2, 5, 29, 19] => {
                let mut bc = Reader::new(Reader::new(value).expect(der::SEQUENCE)?.value);
                out.is_ca = bc.optional(der::BOOLEAN).is_some_and(|b| b.value.first().is_some_and(|&v| v != 0));
            }
            [2, 5, 29, 17] => {
                out.has_san = true;
                parse_san(value, out)?;
            }
            _ => {}
        }
        if critical && !handled_extension(&oid) {
            out.unhandled_critical = true;
        }
    }
    Some(())
}

fn parse_san(value: &[u8], out: &mut Extensions) -> Option<()> {
    let mut names = Reader::new(Reader::new(value).expect(der::SEQUENCE)?.value);
    while !names.is_empty() {
        let gn = names.read()?;
        match gn.tag {
            0x82 => out.dns_names.push(std::str::from_utf8(gn.value).ok().filter(|s| s.is_ascii())?.to_string()),
            0x87 => out.ip_addresses.push(match gn.value.len() {
                4 => IpAddr::from(<[u8; 4]>::try_from(gn.value).ok()?),
                16 => IpAddr::from(<[u8; 16]>::try_from(gn.value).ok()?),
                _ => return None,
            }),
            _ => {}
        }
    }
    Some(())
}

impl Certificate {
    /// Go's `x509.ParseCertificate` for the fields this package reads; `None` when Go would
    /// reject the encoding.
    pub fn parse(raw: &[u8]) -> Option<Certificate> {
        let mut outer = Reader::new(raw);
        let cert = outer.expect(der::SEQUENCE)?;
        if !outer.is_empty() {
            return None;
        }
        let mut c = Reader::new(cert.value);
        let tbs = c.expect(der::SEQUENCE)?;
        let sig_alg = c.expect(der::SEQUENCE)?;
        let signature = bit_string(c.read()?)?;
        let mut t = Reader::new(tbs.value);
        t.optional(0xa0);
        t.expect(der::INTEGER)?;
        t.expect(der::SEQUENCE)?;
        let issuer_tlv = t.read()?;
        let mut validity = Reader::new(t.expect(der::SEQUENCE)?.value);
        let not_before = parse_time(validity.read()?)?;
        let not_after = parse_time(validity.read()?)?;
        let subject_tlv = t.read()?;
        let spki = t.expect(der::SEQUENCE)?;
        t.optional(0x81);
        t.optional(0x82);
        let mut ext = Extensions::default();
        if let Some(e) = t.optional(0xa3) {
            parse_extensions(e, &mut ext)?;
        }
        Some(Certificate {
            raw: raw.to_vec(),
            raw_tbs: tbs.raw.to_vec(),
            raw_spki: spki.raw.to_vec(),
            raw_subject: subject_tlv.raw.to_vec(),
            raw_issuer: issuer_tlv.raw.to_vec(),
            signature_algorithm: signature_algorithm(sig_alg),
            signature: signature.to_vec(),
            subject: parse_name(subject_tlv)?,
            issuer: parse_name(issuer_tlv)?,
            not_before,
            not_after,
            is_ca: ext.is_ca,
            dns_names: ext.dns_names,
            ip_addresses: ext.ip_addresses,
            has_san: ext.has_san,
            unhandled_critical: ext.unhandled_critical,
            public_key: parse_public_key(spki)?,
        })
    }

    /// Go's `CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature)`: the
    /// certificate's own key verifies its signature.
    pub fn is_self_signed(&self) -> bool {
        use SignatureAlgorithm as A;
        use ring::signature as sig;
        let (alg, key): (&dyn sig::VerificationAlgorithm, &[u8]) = match (&self.public_key, self.signature_algorithm) {
            (PublicKey::Rsa { der, .. }, a) => (
                match a {
                    A::Sha1Rsa => &sig::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
                    A::Sha256Rsa => &sig::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
                    A::Sha384Rsa => &sig::RSA_PKCS1_2048_8192_SHA384,
                    A::Sha512Rsa => &sig::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
                    A::Sha256RsaPss => &sig::RSA_PSS_2048_8192_SHA256,
                    A::Sha384RsaPss => &sig::RSA_PSS_2048_8192_SHA384,
                    A::Sha512RsaPss => &sig::RSA_PSS_2048_8192_SHA512,
                    _ => return false,
                },
                der,
            ),
            (PublicKey::Ecdsa { bits, point }, a) => (
                match (bits, a) {
                    (256, A::EcdsaSha256) => &sig::ECDSA_P256_SHA256_ASN1,
                    (256, A::EcdsaSha384) => &sig::ECDSA_P256_SHA384_ASN1,
                    (384, A::EcdsaSha256) => &sig::ECDSA_P384_SHA256_ASN1,
                    (384, A::EcdsaSha384) => &sig::ECDSA_P384_SHA384_ASN1,
                    _ => return false,
                },
                point,
            ),
            (PublicKey::Ed25519(k), A::Ed25519) => (&sig::ED25519, k),
            _ => return false,
        };
        sig::UnparsedPublicKey::new(alg, key).verify(&self.raw_tbs, &self.signature).is_ok()
    }

    /// Go's `keyDetail`: the key type and size.
    pub fn key_detail(&self) -> (&'static str, i64) {
        match &self.public_key {
            PublicKey::Rsa { bits, .. } => ("RSA", *bits),
            PublicKey::Ecdsa { bits, .. } => ("ECDSA", *bits),
            PublicKey::Ed25519(k) => ("Ed25519", k.len() as i64 * 8),
            PublicKey::Other => ("", 0),
        }
    }
}

/// Go's `net.IP.String`: IPv4-mapped addresses print as IPv4.
pub(crate) fn ip_string(ip: &IpAddr) -> String {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or_else(|| v6.to_string(), |v4| v4.to_string()),
        IpAddr::V4(v4) => v4.to_string(),
    }
}

/// The DER of every `CERTIFICATE` block in PEM `data` (Go's `pem.Decode` loop): blocks of other
/// types and blocks whose body is not base64 are skipped.
pub fn pem_certificates(data: &[u8]) -> Vec<Vec<u8>> {
    pem_blocks(data).into_iter().filter(|(t, _)| t == "CERTIFICATE").map(|(_, der)| der).collect()
}

fn pem_blocks(data: &[u8]) -> Vec<(String, Vec<u8>)> {
    use base64::Engine as _;
    let text = String::from_utf8_lossy(data);
    let mut out = Vec::new();
    let mut rest: &str = &text;
    while let Some(start) = rest.find("-----BEGIN ") {
        let after = &rest[start + 11..];
        let Some(type_end) = after.find("-----") else { break };
        let kind = after[..type_end].to_string();
        let body_start = &after[type_end + 5..];
        let end_marker = format!("-----END {kind}-----");
        let Some(end) = body_start.find(&end_marker) else { break };
        let body: String =
            body_start[..end].lines().filter(|l| !l.contains(':')).flat_map(|l| l.chars()).filter(|c| !c.is_whitespace()).collect();
        rest = &body_start[end + end_marker.len()..];
        // Go's `pem.Decode` skips a block whose body is not base64 and goes on with the next.
        if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(body.as_bytes()) {
            out.push((kind, der));
        }
    }
    out
}
