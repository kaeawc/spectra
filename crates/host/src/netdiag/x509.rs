//! The certificate fields the diagnosis reads, decoded from DER the way Go's `crypto/x509`
//! parser does (`parseCertificate`: the same checks in the same order, with its error texts),
//! and Go's `pkix.Name.String` and `SignatureAlgorithm.String` texts.

use std::net::IpAddr;

use jiff::Timestamp;
use jiff::tz::Offset;

use super::der::{self, Reader, Tlv};
use super::ecdsa::{self, Curve, Hash};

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
    /// 1, 2 or 3 (Go counts from one).
    pub version: i64,
    /// The serial number in decimal.
    pub serial: String,
    pub signature_algorithm: SignatureAlgorithm,
    pub signature: Vec<u8>,
    pub subject: Name,
    pub issuer: Name,
    pub not_before: Timestamp,
    pub not_after: Timestamp,
    /// The validity times as written: the civil time and its UTC offset in seconds. Go keeps both
    /// in the parsed `time.Time`, so its texts show the zone, and it holds years past what
    /// [`Timestamp`] does (`9999-12-31T23:59:59Z`, "no expiry"), where `not_after` saturates.
    pub not_before_written: Written,
    pub not_after_written: Written,
    /// A basicConstraints extension is present.
    pub basic_constraints_valid: bool,
    /// basicConstraints cA.
    pub is_ca: bool,
    /// basicConstraints pathLenConstraint, -1 when absent.
    pub max_path_len: i64,
    /// keyUsage bits (`x509.KeyUsage`), 0 when absent.
    pub key_usage: u16,
    pub ext_key_usage: Vec<ExtKeyUsage>,
    /// extKeyUsage OIDs Go has no name for.
    pub unknown_ext_key_usage: usize,
    pub subject_key_id: Vec<u8>,
    pub authority_key_id: Vec<u8>,
    pub dns_names: Vec<String>,
    pub ip_addresses: Vec<IpAddr>,
    /// A subjectAltName extension is present.
    pub has_san: bool,
    /// The subjectAltName extension's value.
    pub san_value: Vec<u8>,
    /// A nameConstraints extension is present.
    pub has_name_constraints: bool,
    pub permitted_dns_domains: Vec<String>,
    pub excluded_dns_domains: Vec<String>,
    pub permitted_ip_ranges: Vec<IpNet>,
    pub excluded_ip_ranges: Vec<IpNet>,
    pub permitted_email_addresses: Vec<String>,
    pub excluded_email_addresses: Vec<String>,
    pub permitted_uri_domains: Vec<String>,
    pub excluded_uri_domains: Vec<String>,
    /// The rfc822Name SANs, as written (Go checks only that they are IA5 when parsing).
    pub email_addresses: Vec<String>,
    /// The URI SANs, as written (each one parsed when the certificate was).
    pub uris: Vec<String>,
    /// A critical extension Go's parser does not handle.
    pub unhandled_critical: bool,
    /// certificatePolicies policy identifiers, as OID content octets.
    pub policies: Vec<Vec<u8>>,
    pub policy_mappings: Vec<PolicyMapping>,
    /// policyConstraints requireExplicitPolicy, and whether it was present and zero (Go's
    /// `RequireExplicitPolicyZero`); likewise inhibitPolicyMapping and inhibitAnyPolicy.
    pub require_explicit_policy: i64,
    pub require_explicit_policy_zero: bool,
    pub inhibit_policy_mapping: i64,
    pub inhibit_policy_mapping_zero: bool,
    pub inhibit_any_policy: i64,
    pub inhibit_any_policy_zero: bool,
    pub public_key: PublicKey,
}

/// A policyMappings entry, as OID content octets (Go keeps them unvalidated).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyMapping {
    pub issuer_domain_policy: Vec<u8>,
    pub subject_domain_policy: Vec<u8>,
}

/// A parsed certificate time as it was written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Written {
    pub civil: jiff::civil::DateTime,
    pub offset: i32,
}

impl Written {
    /// Go's `time.Format(time.RFC3339)` in the zone it was written in.
    pub fn rfc3339(&self) -> String {
        let c = self.civil;
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{}",
            c.year(),
            c.month(),
            c.day(),
            c.hour(),
            c.minute(),
            c.second(),
            zone_text(self.offset)
        )
    }

    /// `Format(RFC3339)` of `t.UTC()`; the written text when the instant is out of range.
    pub fn utc_rfc3339(&self) -> String {
        match Offset::from_seconds(self.offset).ok().and_then(|o| o.to_timestamp(self.civil).ok()) {
            Some(ts) => {
                let c = Offset::UTC.to_datetime(ts);
                format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", c.year(), c.month(), c.day(), c.hour(), c.minute(), c.second())
            }
            None => self.rfc3339(),
        }
    }
}

/// `Z`, or `+hh:mm`.
fn zone_text(offset: i32) -> String {
    if offset == 0 {
        return "Z".into();
    }
    let a = offset.abs();
    format!("{}{:02}:{:02}", if offset < 0 { '-' } else { '+' }, a / 3600, a % 3600 / 60)
}

/// A name constraint's address range (Go's `net.IPNet`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpNet {
    pub ip: Vec<u8>,
    pub mask: Vec<u8>,
}

impl IpNet {
    /// `net.IPNet.String`: `ip/ones`.
    pub fn go_string(&self) -> String {
        let ip = ip_from_bytes(&self.ip).map(|ip| ip_string(&ip)).unwrap_or_default();
        let ones: u32 = self.mask.iter().map(|b| b.count_ones()).sum();
        format!("{ip}/{ones}")
    }

    /// `IPNet.Contains` for an address of the same length.
    pub fn contains(&self, ip: &[u8]) -> bool {
        ip.len() == self.ip.len() && self.ip.iter().zip(&self.mask).zip(ip).all(|((n, m), i)| n & m == i & m)
    }
}

/// An address from its 4 or 16 bytes.
pub(crate) fn ip_from_bytes(b: &[u8]) -> Option<IpAddr> {
    match b.len() {
        4 => Some(IpAddr::from(<[u8; 4]>::try_from(b).ok()?)),
        16 => Some(IpAddr::from(<[u8; 16]>::try_from(b).ok()?)),
        _ => None,
    }
}

/// Go's `x509.ExtKeyUsage`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtKeyUsage {
    Any,
    ServerAuth,
    ClientAuth,
    CodeSigning,
    EmailProtection,
    IpsecEndSystem,
    IpsecTunnel,
    IpsecUser,
    TimeStamping,
    OcspSigning,
    MicrosoftServerGatedCrypto,
    NetscapeServerGatedCrypto,
    MicrosoftCommercialCodeSigning,
    MicrosoftKernelCodeSigning,
}

impl ExtKeyUsage {
    /// Go's `extKeyUsageFromOID`.
    fn from_oid(oid: &[u64]) -> Option<ExtKeyUsage> {
        Some(match oid {
            [2, 5, 29, 37, 0] => ExtKeyUsage::Any,
            [1, 3, 6, 1, 5, 5, 7, 3, 1] => ExtKeyUsage::ServerAuth,
            [1, 3, 6, 1, 5, 5, 7, 3, 2] => ExtKeyUsage::ClientAuth,
            [1, 3, 6, 1, 5, 5, 7, 3, 3] => ExtKeyUsage::CodeSigning,
            [1, 3, 6, 1, 5, 5, 7, 3, 4] => ExtKeyUsage::EmailProtection,
            [1, 3, 6, 1, 5, 5, 7, 3, 5] => ExtKeyUsage::IpsecEndSystem,
            [1, 3, 6, 1, 5, 5, 7, 3, 6] => ExtKeyUsage::IpsecTunnel,
            [1, 3, 6, 1, 5, 5, 7, 3, 7] => ExtKeyUsage::IpsecUser,
            [1, 3, 6, 1, 5, 5, 7, 3, 8] => ExtKeyUsage::TimeStamping,
            [1, 3, 6, 1, 5, 5, 7, 3, 9] => ExtKeyUsage::OcspSigning,
            [1, 3, 6, 1, 4, 1, 311, 10, 3, 3] => ExtKeyUsage::MicrosoftServerGatedCrypto,
            [2, 16, 840, 1, 113730, 4, 1] => ExtKeyUsage::NetscapeServerGatedCrypto,
            [1, 3, 6, 1, 4, 1, 311, 2, 1, 22] => ExtKeyUsage::MicrosoftCommercialCodeSigning,
            [1, 3, 6, 1, 4, 1, 311, 61, 1, 1] => ExtKeyUsage::MicrosoftKernelCodeSigning,
            _ => return None,
        })
    }
}

/// `x509.KeyUsageCertSign`.
pub const KEY_USAGE_CERT_SIGN: u16 = 1 << 5;

/// The subject public key, as far as the diagnosis needs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicKey {
    /// The DER RSAPublicKey and the modulus size.
    Rsa {
        der: Vec<u8>,
        bits: i64,
    },
    /// The curve and the uncompressed point (checked to be on the curve).
    Ecdsa {
        curve: Curve,
        point: Vec<u8>,
    },
    Ed25519(Vec<u8>),
    /// DSA: Go parses the key but cannot verify with it.
    Dsa,
    /// An algorithm Go keeps no key for (`PublicKey` is nil there).
    Unknown,
}

/// Go's `x509.PublicKeyAlgorithm`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyAlgorithm {
    Rsa,
    Dsa,
    Ecdsa,
    Ed25519,
}

impl KeyAlgorithm {
    fn go_string(self) -> &'static str {
        match self {
            KeyAlgorithm::Rsa => "RSA",
            KeyAlgorithm::Dsa => "DSA",
            KeyAlgorithm::Ecdsa => "ECDSA",
            KeyAlgorithm::Ed25519 => "Ed25519",
        }
    }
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

    /// Go's `signatureAlgorithmDetails` row: the hash and the key algorithm; `None` for an
    /// algorithm Go has no row for (it treats the hash and key algorithm as unset).
    fn details(self) -> Option<(Option<Digest>, KeyAlgorithm)> {
        use SignatureAlgorithm as A;
        Some(match self {
            A::Md5Rsa => (Some(Digest::Md5), KeyAlgorithm::Rsa),
            A::Sha1Rsa => (Some(Digest::Sha(Hash::Sha1)), KeyAlgorithm::Rsa),
            A::Sha256Rsa | A::Sha256RsaPss => (Some(Digest::Sha(Hash::Sha256)), KeyAlgorithm::Rsa),
            A::Sha384Rsa | A::Sha384RsaPss => (Some(Digest::Sha(Hash::Sha384)), KeyAlgorithm::Rsa),
            A::Sha512Rsa | A::Sha512RsaPss => (Some(Digest::Sha(Hash::Sha512)), KeyAlgorithm::Rsa),
            A::DsaSha1 => (Some(Digest::Sha(Hash::Sha1)), KeyAlgorithm::Dsa),
            A::DsaSha256 => (Some(Digest::Sha(Hash::Sha256)), KeyAlgorithm::Dsa),
            A::EcdsaSha1 => (Some(Digest::Sha(Hash::Sha1)), KeyAlgorithm::Ecdsa),
            A::EcdsaSha256 => (Some(Digest::Sha(Hash::Sha256)), KeyAlgorithm::Ecdsa),
            A::EcdsaSha384 => (Some(Digest::Sha(Hash::Sha384)), KeyAlgorithm::Ecdsa),
            A::EcdsaSha512 => (Some(Digest::Sha(Hash::Sha512)), KeyAlgorithm::Ecdsa),
            A::Ed25519 => (None, KeyAlgorithm::Ed25519),
            A::Unknown | A::Md2Rsa => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Digest {
    Md5,
    Sha(Hash),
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
fn parse_string(tlv: Tlv<'_>) -> Result<String, String> {
    let v = tlv.value;
    match tlv.tag {
        0x14 => Ok(v.iter().map(|&b| char::from(b)).collect()),
        0x13 => {
            if v.iter().all(|&b| is_printable(b, true)) {
                Ok(String::from_utf8_lossy(v).into_owned())
            } else {
                Err("invalid PrintableString".into())
            }
        }
        0x0c => std::str::from_utf8(v).map(str::to_string).map_err(|_| "invalid UTF-8 string".to_string()),
        0x1e => parse_bmp(v).ok_or_else(|| "invalid BMPString".to_string()),
        0x16 => {
            if v.is_ascii() {
                Ok(String::from_utf8_lossy(v).into_owned())
            } else {
                Err("invalid IA5String".into())
            }
        }
        0x12 => {
            if v.iter().all(|&b| b.is_ascii_digit() || b == b' ') {
                Ok(String::from_utf8_lossy(v).into_owned())
            } else {
                Err("invalid NumericString".into())
            }
        }
        tag => Err(format!("unsupported string type: {tag}")),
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

fn parse_name(tlv: Tlv<'_>) -> Result<Name, String> {
    if tlv.tag != der::SEQUENCE {
        return Err("x509: invalid RDNSequence".into());
    }
    let mut rdns = Vec::new();
    let mut seq = Reader::new(tlv.value);
    while !seq.is_empty() {
        let mut set = Reader::new(seq.expect(der::SET).ok_or("x509: invalid RDNSequence")?.value);
        let mut rdn = Vec::new();
        while !set.is_empty() {
            let mut atv = Reader::new(set.expect(der::SEQUENCE).ok_or("x509: invalid RDNSequence: invalid attribute")?.value);
            let oid =
                atv.expect(der::OID).and_then(|t| der::oid_arcs(t.value)).ok_or("x509: invalid RDNSequence: invalid attribute type")?;
            let value = atv.read().ok_or("x509: invalid RDNSequence: invalid attribute value")?;
            let value = parse_string(value).map_err(|e| format!("x509: invalid RDNSequence: invalid attribute value: {e}"))?;
            rdn.push(Atv { oid, value });
        }
        rdns.push(rdn);
    }
    Ok(Name::fill(&rdns))
}

/// A parsed time: the instant (saturated to what [`Timestamp`] holds) and how it was written.
type Stamp = (Timestamp, Written);

fn parse_time(r: &mut Reader<'_>) -> Result<Stamp, String> {
    match r.peek_tag() {
        Some(der::UTC_TIME) => r.read().and_then(|t| parse_utc_time(t.value)).ok_or_else(|| "x509: malformed UTCTime".to_string()),
        Some(der::GENERALIZED_TIME) => {
            r.read().and_then(|t| parse_generalized_time(t.value)).ok_or_else(|| "x509: malformed GeneralizedTime".to_string())
        }
        _ => Err("x509: unsupported time format".into()),
    }
}

/// `ReadASN1GeneralizedTime`: `20060102150405Z0700`, written back exactly as read.
fn parse_generalized_time(v: &[u8]) -> Option<Stamp> {
    go_time(v, 4, true).map(|(stamp, _)| stamp)
}

/// `ReadASN1UTCTime`: `060102150405Z0700`, else without the seconds; two-digit years from 50 are
/// 19xx.
fn parse_utc_time(v: &[u8]) -> Option<Stamp> {
    let (stamp, year) = go_time(v, 2, true).or_else(|| go_time(v, 2, false))?;
    // `time.Parse` makes 06 a year from 1969 to 2068; x509 moves 2050 and later back a century.
    if year < 2050 {
        return Some(stamp);
    }
    let back = stamp.1.civil.with().year(year - 100).build().ok()?;
    Some((instant(back, stamp.1.offset), Written { civil: back, offset: stamp.1.offset }))
}

/// The instant of a civil time at `offset`, saturated to [`Timestamp`]'s range.
fn instant(civil: jiff::civil::DateTime, offset: i32) -> Timestamp {
    match Offset::from_seconds(offset).ok().and_then(|o| o.to_timestamp(civil).ok()) {
        Some(ts) => ts,
        None if civil.year() > 0 => Timestamp::MAX,
        None => Timestamp::MIN,
    }
}

/// `time.Parse` of `yy[yy]MMDDhhmm[ss]Z0700` followed by the round trip `Format` check.
fn go_time(v: &[u8], year_digits: usize, seconds: bool) -> Option<(Stamp, i16)> {
    let s = std::str::from_utf8(v).ok().filter(|s| s.is_ascii())?;
    let num = |from: usize, len: usize| -> Option<i32> {
        let part = s.get(from..from + len)?;
        part.bytes().all(|b| b.is_ascii_digit()).then(|| part.parse().ok()).flatten()
    };
    let mut at = 0;
    let mut field = |len: usize| {
        let n = num(at, len);
        at += len;
        n
    };
    let raw_year = field(year_digits)?;
    let year = if year_digits == 2 { if raw_year >= 69 { 1900 + raw_year } else { 2000 + raw_year } } else { raw_year };
    let (month, day, hour, min) = (field(2)?, field(2)?, field(2)?, field(2)?);
    let sec = if seconds { field(2)? } else { 0 };
    if !(1..=12).contains(&month) || hour >= 24 || min >= 60 || sec >= 60 {
        return None;
    }
    let days_in = |m: i32| match m {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if day < 1 || day > days_in(month) {
        return None;
    }
    let zone = &s[at..];
    let offset = if zone == "Z" {
        0
    } else {
        // `+hhmm`: written back as `Z` at offset zero and with the minutes carried otherwise,
        // so only the canonical forms read back as they were written.
        let zb = zone.as_bytes();
        if zb.len() != 5 || !matches!(zb[0], b'+' | b'-') || !zb[1..].iter().all(u8::is_ascii_digit) {
            return None;
        }
        let (hh, mm): (i32, i32) = (zone[1..3].parse().ok()?, zone[3..5].parse().ok()?);
        if hh > 24 || mm >= 60 || (hh == 0 && mm == 0) {
            return None;
        }
        let secs = (hh * 60 + mm) * 60;
        if zb[0] == b'-' { -secs } else { secs }
    };
    let year = i16::try_from(year).ok()?;
    let dt = jiff::civil::DateTime::new(year, month as i8, day as i8, hour as i8, min as i8, sec as i8, 0).ok()?;
    Some(((instant(dt, offset), Written { civil: dt, offset }), year))
}

/// `x509.parseAI`: the algorithm and the whole parameters element (empty when absent).
struct AlgorithmId {
    oid: Vec<u64>,
    params: Vec<u8>,
}

fn parse_ai(content: &[u8]) -> Result<AlgorithmId, String> {
    let mut r = Reader::new(content);
    let oid = r.expect(der::OID).and_then(|t| der::oid_arcs(t.value)).ok_or("x509: malformed OID")?;
    if r.is_empty() {
        return Ok(AlgorithmId { oid, params: Vec::new() });
    }
    let params = r.read().ok_or("x509: malformed parameters")?;
    Ok(AlgorithmId { oid, params: params.raw.to_vec() })
}

const OID_SHA256: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 2, 1];
const OID_SHA384: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 2, 2];
const OID_SHA512: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 2, 3];

/// Go's `getSignatureAlgorithmFromAI`.
fn signature_algorithm(ai: &AlgorithmId) -> SignatureAlgorithm {
    use SignatureAlgorithm as A;
    if ai.oid == [1, 3, 101, 112] && !ai.params.is_empty() {
        return A::Unknown;
    }
    match ai.oid.as_slice() {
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
        [1, 2, 840, 113549, 1, 1, 10] => pss_algorithm(&ai.params),
        _ => A::Unknown,
    }
}

/// The RSASSA-PSS variant Go recognises: the hash, MGF1 with the same hash, and a salt as long
/// as the hash.
fn pss_algorithm(params: &[u8]) -> SignatureAlgorithm {
    let parse = || -> Option<SignatureAlgorithm> {
        let mut outer = Reader::new(params);
        let mut r = Reader::new(outer.expect(der::SEQUENCE)?.value);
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

/// A BIT STRING element's bits, right-aligned (`BitString.RightAlign`), and its bit count.
fn read_bit_string(tlv: Tlv<'_>) -> Option<(Vec<u8>, usize)> {
    if tlv.tag != der::BIT_STRING {
        return None;
    }
    let (bytes, bits) = der::bit_string(tlv.value)?;
    Some((der::right_align(bytes, bits), bits))
}

/// Go's `parsePublicKey`; `Ok(Unknown)` for an algorithm Go keeps no key for.
fn parse_public_key(ai: &AlgorithmId, data: &[u8]) -> Result<PublicKey, String> {
    match ai.oid.as_slice() {
        [1, 2, 840, 113549, 1, 1, 1] => {
            if ai.params != [0x05, 0x00] {
                return Err("x509: RSA key missing NULL parameters".into());
            }
            let mut r = Reader::new(data);
            let seq = r.expect(der::SEQUENCE).ok_or("x509: invalid RSA public key")?;
            let mut k = Reader::new(seq.value);
            let modulus = k.expect(der::INTEGER).filter(|t| der::integer_is_minimal(t.value)).ok_or("x509: invalid RSA modulus")?.value;
            let exponent = k.expect(der::INTEGER).and_then(|t| der::integer_i64(t.value)).ok_or("x509: invalid RSA public exponent")?;
            if modulus[0] & 0x80 != 0 || modulus.iter().all(|&b| b == 0) {
                return Err("x509: RSA modulus is not a positive number".into());
            }
            if exponent <= 0 {
                return Err("x509: RSA public exponent is not a positive number".into());
            }
            let m: &[u8] = &modulus[modulus.iter().take_while(|&&b| b == 0).count()..];
            let bits = (m.len() as i64 - 1) * 8 + i64::from(8 - m[0].leading_zeros() as u8);
            Ok(PublicKey::Rsa { der: data.to_vec(), bits })
        }
        [1, 2, 840, 10045, 2, 1] => {
            let mut p = Reader::new(&ai.params);
            let curve_oid = p.expect(der::OID).and_then(|t| der::oid_arcs(t.value)).ok_or("x509: invalid ECDSA parameters")?;
            let curve = Curve::from_oid(&curve_oid).ok_or("x509: unsupported elliptic curve")?;
            ecdsa::parse_uncompressed(curve, data)?;
            Ok(PublicKey::Ecdsa { curve, point: data.to_vec() })
        }
        [1, 3, 101, 112] => {
            if !ai.params.is_empty() {
                return Err("x509: Ed25519 key encoded with illegal parameters".into());
            }
            if data.len() != 32 {
                return Err("x509: wrong Ed25519 public key size".into());
            }
            Ok(PublicKey::Ed25519(data.to_vec()))
        }
        [1, 2, 840, 10040, 4, 1] => {
            let mut y = Reader::new(data);
            let y = y.expect(der::INTEGER).filter(|t| der::integer_is_minimal(t.value)).ok_or("x509: invalid DSA public key")?;
            let mut p = Reader::new(&ai.params);
            let seq = p.expect(der::SEQUENCE).ok_or("x509: invalid DSA parameters")?;
            let mut parts = Reader::new(seq.value);
            let mut ints = vec![y.value];
            for _ in 0..3 {
                ints.push(
                    parts.expect(der::INTEGER).filter(|t| der::integer_is_minimal(t.value)).ok_or("x509: invalid DSA parameters")?.value,
                );
            }
            if ints.iter().any(|v| v[0] & 0x80 != 0 || v.iter().all(|&b| b == 0)) {
                return Err("x509: zero or negative DSA parameter".into());
            }
            Ok(PublicKey::Dsa)
        }
        _ => Ok(PublicKey::Unknown),
    }
}

/// An extension as `parseExtension` reads it.
struct Extension<'a> {
    oid: Vec<u64>,
    critical: bool,
    value: &'a [u8],
}

fn parse_extension(content: &[u8]) -> Result<Extension<'_>, String> {
    let mut r = Reader::new(content);
    let oid = r.expect(der::OID).and_then(|t| der::oid_arcs(t.value)).ok_or("x509: malformed extension OID field")?;
    let mut critical = false;
    if r.peek_tag() == Some(der::BOOLEAN) {
        critical = r
            .read()
            .and_then(|t| match t.value {
                [0] => Some(false),
                [0xff] => Some(true),
                _ => None,
            })
            .ok_or("x509: malformed extension critical field")?;
    }
    let value = r.expect(der::OCTET_STRING).ok_or("x509: malformed extension value field")?.value;
    Ok(Extension { oid, critical, value })
}

/// What `processExtensions` fills in.
#[derive(Default)]
struct Extensions {
    key_usage: u16,
    basic_constraints_valid: bool,
    is_ca: bool,
    max_path_len: i64,
    dns_names: Vec<String>,
    ip_addresses: Vec<IpAddr>,
    email_addresses: Vec<String>,
    uris: Vec<String>,
    has_san: bool,
    san_value: Vec<u8>,
    has_name_constraints: bool,
    permitted: Subtrees,
    excluded: Subtrees,
    ext_key_usage: Vec<ExtKeyUsage>,
    unknown_ext_key_usage: usize,
    subject_key_id: Vec<u8>,
    authority_key_id: Vec<u8>,
    unhandled_critical: bool,
    policies: Vec<Vec<u8>>,
    policy_mappings: Vec<PolicyMapping>,
    require_explicit_policy: Option<i64>,
    inhibit_policy_mapping: Option<i64>,
    inhibit_any_policy: Option<i64>,
}

/// One side (permitted or excluded) of a nameConstraints extension.
#[derive(Default)]
struct Subtrees {
    dns: Vec<String>,
    ips: Vec<IpNet>,
    emails: Vec<String>,
    uri_domains: Vec<String>,
}

/// Go's `isIA5String`: ASCII only.
fn is_ia5(b: &[u8]) -> bool {
    b.is_ascii()
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn q(b: &[u8]) -> String {
    crate::goerr::quote(&lossy(b))
}

fn ia5_error(b: &[u8]) -> String {
    format!("x509: {} cannot be encoded as an IA5String", q(b))
}

/// Go's `domainNameValid`: the checks it still makes (the stricter ones are disabled upstream).
pub(crate) fn domain_name_valid(s: &str, constraint: bool) -> bool {
    if s.is_empty() {
        return true;
    }
    if s.ends_with('.') {
        return false;
    }
    let s = if constraint && s.starts_with('.') { &s[1..] } else { s };
    if s.bytes().any(|b| !(33..=126).contains(&b)) {
        return false;
    }
    s.split('.').all(|label| !label.is_empty())
}

/// The checks `parseSANExtension` makes on an IA5 URI: `url.Parse`, then the host's domain.
fn check_uri_san(v: &[u8]) -> Result<(), String> {
    let host = super::gourl::uri_host(&lossy(v)).map_err(|e| format!("x509: cannot parse URI {}: {e}", q(v)))?;
    if !host.is_empty() && !domain_name_valid(&lossy(&host), false) {
        return Err(format!("x509: cannot parse URI {}: invalid domain", q(v)));
    }
    Ok(())
}

/// An rfc822Name constraint: an exact mailbox when it holds `@`, otherwise a domain.
fn email_constraint_valid(v: &[u8]) -> bool {
    if v.contains(&b'@') { rfc2821_mailbox_valid(v) } else { domain_name_valid(&lossy(v), true) }
}

/// Whether Go's `parseRFC2821Mailbox` accepts `s`.
fn rfc2821_mailbox_valid(s: &[u8]) -> bool {
    parse_rfc2821_mailbox(s).is_some()
}

/// Go's `parseRFC2821Mailbox`: the local part (unquoted and unescaped) and the domain as written.
pub(crate) fn parse_rfc2821_mailbox(s: &[u8]) -> Option<(String, String)> {
    let (local, rest) = match s.split_first() {
        None => return None,
        Some((b'"', quoted)) => quoted_local_part(quoted)?,
        Some(_) => atom_local_part(s)?,
    };
    match rest {
        [b'@', domain @ ..] if reverse_labels_valid(domain) => Some((lossy(&local), lossy(domain))),
        _ => None,
    }
}

/// A quoted-string local part after its opening quote: its content, and what follows the
/// closing quote.
fn quoted_local_part(mut s: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    let mut local = Vec::new();
    loop {
        let (&c, rest) = s.split_first()?;
        s = rest;
        match c {
            b'"' => return Some((local, s)),
            b'\\' => {
                let (&n, rest) = s.split_first()?;
                if !matches!(n, 1..=9 | 11 | 12 | 14..=127) {
                    return None;
                }
                local.push(n);
                s = rest;
            }
            1..=8 | 11 | 12 | 14..=31 | 32 | 33 | 35..=91 | 93..=127 => local.push(c),
            _ => return None,
        }
    }
}

/// A dot-atom local part (a backslash escapes the next byte): its bytes, and what follows it.
fn atom_local_part(mut s: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    let mut local = Vec::new();
    while let Some(&c) = s.first() {
        if c == b'\\' {
            s = &s[1..];
            local.push(*s.first()?);
        } else if c.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~.".contains(&c) {
            local.push(c);
        } else {
            break;
        }
        s = &s[1..];
    }
    let dots = local.first() == Some(&b'.') || local.last() == Some(&b'.') || local.windows(2).any(|w| w == b"..");
    (!local.is_empty() && !dots).then_some((local, s))
}

/// Go's `domainToReverseLabels` succeeding: no empty label and no byte outside 33..=126.
fn reverse_labels_valid(domain: &[u8]) -> bool {
    domain.is_empty() || domain.split(|&b| b == b'.').all(|label| !label.is_empty() && label.iter().all(|b| (33..=126).contains(b)))
}

fn parse_key_usage(v: &[u8]) -> Result<u16, String> {
    let (bytes, bits) = Reader::new(v)
        .read()
        .filter(|t| t.tag == der::BIT_STRING)
        .and_then(|t| der::bit_string(t.value))
        .ok_or("x509: invalid key usage")?;
    let mut usage = 0u16;
    for i in 0..9 {
        // BitString.At: bits beyond the length read as zero.
        if i < bits && (bytes[i / 8] >> (7 - i % 8)) & 1 == 1 {
            usage |= 1 << i;
        }
    }
    Ok(usage)
}

fn parse_basic_constraints(v: &[u8]) -> Result<(bool, i64), String> {
    const INVALID: &str = "x509: invalid basic constraints";
    let mut inner = Reader::new(Reader::new(v).expect(der::SEQUENCE).ok_or(INVALID)?.value);
    let mut is_ca = false;
    if inner.peek_tag() == Some(der::BOOLEAN) {
        is_ca = inner
            .read()
            .and_then(|t| match t.value {
                [0] => Some(false),
                [0xff] => Some(true),
                _ => None,
            })
            .ok_or(INVALID)?;
    }
    let mut max_path_len = -1;
    if inner.peek_tag() == Some(der::INTEGER) {
        let t = inner.read().ok_or(INVALID)?;
        let n = der::integer_i64(t.value).filter(|&n| n >= 0).ok_or(INVALID)?;
        max_path_len = n;
    }
    Ok((is_ca, max_path_len))
}

fn parse_san(v: &[u8], out: &mut Extensions) -> Result<(), String> {
    let mut names = Reader::new(Reader::new(v).expect(der::SEQUENCE).ok_or("x509: invalid subject alternative names")?.value);
    while !names.is_empty() {
        let gn = names.read().ok_or("x509: invalid subject alternative name")?;
        match gn.tag ^ 0x80 {
            1 => {
                if !is_ia5(gn.value) {
                    return Err("x509: SAN rfc822Name is malformed".into());
                }
                out.email_addresses.push(lossy(gn.value));
            }
            2 => {
                if !is_ia5(gn.value) {
                    return Err("x509: SAN dNSName is malformed".into());
                }
                out.dns_names.push(lossy(gn.value));
            }
            6 => {
                if !is_ia5(gn.value) {
                    return Err("x509: SAN uniformResourceIdentifier is malformed".into());
                }
                check_uri_san(gn.value)?;
                out.uris.push(lossy(gn.value));
            }
            7 => match ip_from_bytes(gn.value) {
                Some(ip) => out.ip_addresses.push(ip),
                None => return Err(format!("x509: cannot parse IP address of length {}", gn.value.len())),
            },
            _ => {}
        }
    }
    Ok(())
}

/// Go's `isValidIPMask`: ones, then zeros.
fn is_valid_ip_mask(mask: &[u8]) -> bool {
    let mut seen_zero = false;
    for &b in mask {
        if seen_zero {
            if b != 0 {
                return false;
            }
            continue;
        }
        match b {
            0x00 | 0x80 | 0xc0 | 0xe0 | 0xf0 | 0xf8 | 0xfc | 0xfe => seen_zero = true,
            0xff => {}
            _ => return false,
        }
    }
    true
}

/// `parseNameConstraintsExtension`; the result says whether a constraint of an unhandled type
/// was seen.
fn parse_name_constraints(v: &[u8], out: &mut Extensions) -> Result<bool, String> {
    const INVALID: &str = "x509: invalid NameConstraints extension";
    let mut outer = Reader::new(v);
    let toplevel = outer.expect(der::SEQUENCE).ok_or(INVALID)?;
    if !outer.is_empty() {
        return Err(INVALID.into());
    }
    let mut top = Reader::new(toplevel.value);
    let permitted = top.optional(0xa0);
    let excluded = top.optional(0xa1);
    if !top.is_empty() {
        return Err(INVALID.into());
    }
    if permitted.is_none() && excluded.is_none()
        || permitted.is_none_or(|t| t.value.is_empty()) && excluded.is_none_or(|t| t.value.is_empty())
    {
        return Err("x509: empty name constraints extension".into());
    }
    let mut unhandled = false;
    let mut values = |subtrees: Option<Tlv<'_>>| -> Result<Subtrees, String> {
        let mut out = Subtrees::default();
        let mut r = Reader::new(subtrees.map_or(&[][..], |t| t.value));
        while !r.is_empty() {
            let mut seq = Reader::new(r.expect(der::SEQUENCE).ok_or(INVALID)?.value);
            let value = seq.read().ok_or(INVALID)?;
            match value.tag {
                0x82 => {
                    if !is_ia5(value.value) {
                        return Err(format!("x509: invalid constraint value: {}", ia5_error(value.value)));
                    }
                    let domain = lossy(value.value);
                    if !domain_name_valid(&domain, true) {
                        return Err(format!("x509: failed to parse dnsName constraint {}", q(value.value)));
                    }
                    out.dns.push(domain);
                }
                0x87 => {
                    let v = value.value;
                    let (ip, mask) = match v.len() {
                        8 => (&v[..4], &v[4..]),
                        32 => (&v[..16], &v[16..]),
                        n => return Err(format!("x509: IP constraint contained value of length {n}")),
                    };
                    if !is_valid_ip_mask(mask) {
                        return Err(format!("x509: IP constraint contained invalid mask {}", hex(mask)));
                    }
                    out.ips.push(IpNet { ip: ip.to_vec(), mask: mask.to_vec() });
                }
                0x81 => {
                    if !is_ia5(value.value) {
                        return Err(format!("x509: invalid constraint value: {}", ia5_error(value.value)));
                    }
                    if !email_constraint_valid(value.value) {
                        return Err(format!("x509: failed to parse rfc822Name constraint {}", q(value.value)));
                    }
                    out.emails.push(lossy(value.value));
                }
                0x86 => {
                    if !is_ia5(value.value) {
                        return Err(format!("x509: invalid constraint value: {}", ia5_error(value.value)));
                    }
                    let domain = lossy(value.value);
                    if domain.parse::<IpAddr>().is_ok() {
                        return Err(format!("x509: failed to parse URI constraint {}: cannot be IP address", q(value.value)));
                    }
                    if !domain_name_valid(&domain, true) {
                        return Err(format!("x509: failed to parse URI constraint {}", q(value.value)));
                    }
                    out.uri_domains.push(domain);
                }
                _ => unhandled = true,
            }
        }
        Ok(out)
    };
    out.permitted = values(permitted)?;
    out.excluded = values(excluded)?;
    Ok(unhandled)
}

/// The extensions Go's `processExtensions` reads, parsed for the same errors; returns whether an
/// unhandled critical one was seen.
fn process_extensions(exts: &[Extension<'_>], out: &mut Extensions) -> Result<(), String> {
    for e in exts {
        let mut unhandled = false;
        match e.oid.as_slice() {
            [2, 5, 29, 15] => out.key_usage = parse_key_usage(e.value)?,
            [2, 5, 29, 19] => {
                (out.is_ca, out.max_path_len) = parse_basic_constraints(e.value)?;
                out.basic_constraints_valid = true;
            }
            [2, 5, 29, 17] => {
                out.has_san = true;
                out.san_value = e.value.to_vec();
                parse_san(e.value, out)?;
                // A subjectAltName with no name Go records goes through the critical check.
                unhandled = !san_has_name(e.value);
            }
            [2, 5, 29, 30] => {
                out.has_name_constraints = true;
                unhandled = parse_name_constraints(e.value, out)?;
            }
            [2, 5, 29, 31] => check_crl_distribution_points(e.value)?,
            [2, 5, 29, 35] => {
                if e.critical {
                    return Err("x509: authority key identifier incorrectly marked critical".into());
                }
                let mut akid =
                    Reader::new(Reader::new(e.value).expect(der::SEQUENCE).ok_or("x509: invalid authority key identifier")?.value);
                if akid.peek_tag() == Some(0x80) {
                    out.authority_key_id = akid.read().ok_or("x509: invalid authority key identifier")?.value.to_vec();
                }
            }
            [2, 5, 29, 36] => (out.require_explicit_policy, out.inhibit_policy_mapping) = parse_policy_constraints(e.value)?,
            [2, 5, 29, 37] => {
                let mut r = Reader::new(Reader::new(e.value).expect(der::SEQUENCE).ok_or("x509: invalid extended key usages")?.value);
                while !r.is_empty() {
                    let oid = r.expect(der::OID).and_then(|t| der::oid_arcs(t.value)).ok_or("x509: invalid extended key usages")?;
                    match ExtKeyUsage::from_oid(&oid) {
                        Some(u) => out.ext_key_usage.push(u),
                        None => out.unknown_ext_key_usage += 1,
                    }
                }
            }
            [2, 5, 29, 14] => {
                if e.critical {
                    return Err("x509: subject key identifier incorrectly marked critical".into());
                }
                out.subject_key_id =
                    Reader::new(e.value).expect(der::OCTET_STRING).ok_or("x509: invalid subject key identifier")?.value.to_vec();
            }
            [2, 5, 29, 32] => out.policies = parse_certificate_policies(e.value)?,
            [2, 5, 29, 33] => out.policy_mappings.extend(parse_policy_mappings(e.value)?),
            [2, 5, 29, 54] => {
                let t = Reader::new(e.value).read().filter(|t| t.tag == der::INTEGER);
                out.inhibit_any_policy =
                    Some(t.and_then(|t| der::integer_i64(t.value)).ok_or("x509: invalid inhibit any policy extension")?);
            }
            [1, 3, 6, 1, 5, 5, 7, 1, 1] => check_authority_info_access(e)?,
            _ => unhandled = true,
        }
        if e.critical && unhandled {
            out.unhandled_critical = true;
        }
    }
    Ok(())
}

/// Whether a subjectAltName holds a name of a kind Go records: email, DNS, URI or IP.
fn san_has_name(v: &[u8]) -> bool {
    let Some(seq) = Reader::new(v).expect(der::SEQUENCE) else { return false };
    let mut r = Reader::new(seq.value);
    while let Some(gn) = r.read() {
        if matches!(gn.tag ^ 0x80, 1 | 2 | 6 | 7) {
            return true;
        }
    }
    false
}

fn check_crl_distribution_points(v: &[u8]) -> Result<(), String> {
    let mut val = Reader::new(Reader::new(v).expect(der::SEQUENCE).ok_or("x509: invalid CRL distribution points")?.value);
    while !val.is_empty() {
        let mut dp = Reader::new(val.expect(der::SEQUENCE).ok_or("x509: invalid CRL distribution point")?.value);
        if dp.peek_tag() != Some(0xa0) {
            continue;
        }
        let name = dp.read().ok_or("x509: invalid CRL distribution point")?;
        let mut name = Reader::new(Reader::new(name.value).expect(0xa0).ok_or("x509: invalid CRL distribution point")?.value);
        while name.peek_tag() == Some(0x86) {
            name.read().ok_or("x509: invalid CRL distribution point")?;
        }
    }
    Ok(())
}

/// policyConstraints: requireExplicitPolicy and inhibitPolicyMapping, each when present.
fn parse_policy_constraints(v: &[u8]) -> Result<(Option<i64>, Option<i64>), String> {
    const INVALID: &str = "x509: invalid policy constraints extension";
    let mut val = Reader::new(Reader::new(v).expect(der::SEQUENCE).ok_or(INVALID)?.value);
    let mut out = [None, None];
    for (slot, tag) in out.iter_mut().zip([0x80, 0x81]) {
        if val.peek_tag() == Some(tag) {
            *slot = Some(der::integer_i64(val.read().ok_or(INVALID)?.value).ok_or(INVALID)?);
        }
    }
    Ok((out[0], out[1]))
}

/// certificatePolicies: the policy identifiers, each once.
fn parse_certificate_policies(v: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    const INVALID: &str = "x509: invalid certificate policies";
    let mut r = Reader::new(Reader::new(v).expect(der::SEQUENCE).ok_or(INVALID)?.value);
    let mut seen: Vec<Vec<u8>> = Vec::new();
    while !r.is_empty() {
        let mut cp = Reader::new(r.expect(der::SEQUENCE).ok_or(INVALID)?.value);
        let oid = cp.expect(der::OID).ok_or(INVALID)?.value;
        if seen.iter().any(|s| s == oid) || der::oid_arcs(oid).is_none() {
            return Err(INVALID.into());
        }
        seen.push(oid.to_vec());
    }
    Ok(seen)
}

/// policyMappings: issuer and subject domain policies, read but not validated as OIDs.
fn parse_policy_mappings(v: &[u8]) -> Result<Vec<PolicyMapping>, String> {
    const INVALID: &str = "x509: invalid policy mappings extension";
    let mut r = Reader::new(Reader::new(v).expect(der::SEQUENCE).ok_or(INVALID)?.value);
    let mut out = Vec::new();
    while !r.is_empty() {
        let mut s = Reader::new(r.expect(der::SEQUENCE).ok_or(INVALID)?.value);
        let issuer = s.expect(der::OID).ok_or(INVALID)?.value.to_vec();
        let subject = s.expect(der::OID).ok_or(INVALID)?.value.to_vec();
        out.push(PolicyMapping { issuer_domain_policy: issuer, subject_domain_policy: subject });
    }
    Ok(out)
}

fn check_authority_info_access(e: &Extension<'_>) -> Result<(), String> {
    const INVALID: &str = "x509: invalid authority info access";
    if e.critical {
        return Err("x509: authority info access incorrectly marked critical".into());
    }
    let mut val = Reader::new(Reader::new(e.value).expect(der::SEQUENCE).ok_or(INVALID)?.value);
    while !val.is_empty() {
        let mut aia = Reader::new(val.expect(der::SEQUENCE).ok_or(INVALID)?.value);
        aia.expect(der::OID).and_then(|t| der::oid_arcs(t.value)).ok_or(INVALID)?;
        if aia.peek_tag() == Some(0x86) {
            aia.read().ok_or(INVALID)?;
        }
    }
    Ok(())
}

/// Longest serial number accepted, in octets. RFC 5280 allows 20; the decimal conversion is
/// quadratic, so a hostile server's multi-kilobyte serial would otherwise cost seconds of CPU.
const MAX_SERIAL_LEN: usize = 256;

/// A non-negative INTEGER's magnitude in decimal.
fn decimal(magnitude: &[u8]) -> String {
    let mut digits: Vec<u64> = vec![0];
    for &b in magnitude {
        let mut carry = u64::from(b);
        for d in digits.iter_mut() {
            let v = *d * 256 + carry;
            *d = v % 1_000_000_000;
            carry = v / 1_000_000_000;
        }
        while carry > 0 {
            digits.push(carry % 1_000_000_000);
            carry /= 1_000_000_000;
        }
    }
    let mut out = digits.last().map_or_else(String::new, |d| d.to_string());
    for d in digits.iter().rev().skip(1) {
        out.push_str(&format!("{d:09}"));
    }
    out
}

impl Certificate {
    /// Go's `x509.ParseCertificate`: the same checks in the same order; `Err` is Go's text.
    pub fn parse(der_bytes: &[u8]) -> Result<Certificate, String> {
        let mut input = Reader::new(der_bytes);
        let cert = input.expect(der::SEQUENCE).ok_or("x509: malformed certificate")?;
        let mut c = Reader::new(cert.value);
        let tbs = c.expect(der::SEQUENCE).ok_or("x509: malformed tbs certificate")?;
        let mut t = Reader::new(tbs.value);

        // Go counts the version from one.
        let mut version = 1;
        if t.peek_tag() == Some(0xa0) {
            let wrapped = t.read().ok_or("x509: malformed version")?;
            let mut w = Reader::new(wrapped.value);
            let v =
                w.expect(der::INTEGER).and_then(|i| der::integer_i64(i.value)).filter(|_| w.is_empty()).ok_or("x509: malformed version")?;
            if v < 0 {
                return Err("x509: malformed version".into());
            }
            version = v + 1;
        }
        if version > 3 {
            return Err("x509: invalid version".into());
        }

        let serial = t.expect(der::INTEGER).filter(|i| der::integer_is_minimal(i.value)).ok_or("x509: malformed serial number")?.value;
        if serial[0] & 0x80 != 0 {
            return Err("x509: negative serial number".into());
        }
        if serial.len() > MAX_SERIAL_LEN {
            return Err("x509: serial number too long".into());
        }
        let serial = decimal(serial);

        let sig_ai = t.expect(der::SEQUENCE).ok_or("x509: malformed signature algorithm identifier")?;
        let outer_ai = c.expect(der::SEQUENCE).ok_or("x509: malformed algorithm identifier")?;
        if outer_ai.value != sig_ai.value {
            return Err("x509: inner and outer signature algorithm identifiers don't match".into());
        }
        let signature_algorithm = signature_algorithm(&parse_ai(sig_ai.value)?);

        let issuer_tlv = t.expect(der::SEQUENCE).ok_or("x509: malformed issuer")?;
        let issuer = parse_name(issuer_tlv)?;

        let mut validity = Reader::new(t.expect(der::SEQUENCE).ok_or("x509: malformed validity")?.value);
        let (not_before, not_before_written) = parse_time(&mut validity)?;
        let (not_after, not_after_written) = parse_time(&mut validity)?;

        let subject_tlv = t.expect(der::SEQUENCE).ok_or("x509: malformed issuer")?;
        let subject = parse_name(subject_tlv)?;

        let spki = t.expect(der::SEQUENCE).ok_or("x509: malformed spki")?;
        let mut s = Reader::new(spki.value);
        let pk_ai = s.expect(der::SEQUENCE).ok_or("x509: malformed public key algorithm identifier")?;
        let pk_ai = parse_ai(pk_ai.value)?;
        let (spk, _) = s.read().and_then(read_bit_string).ok_or("x509: malformed subjectPublicKey")?;
        let public_key = parse_public_key(&pk_ai, &spk)?;

        let mut ext = Extensions { max_path_len: 0, ..Extensions::default() };
        if version > 1 {
            if t.peek_tag() == Some(0x81) {
                t.read().ok_or("x509: malformed issuerUniqueID")?;
            }
            if t.peek_tag() == Some(0x82) {
                t.read().ok_or("x509: malformed subjectUniqueID")?;
            }
            if version == 3 && t.peek_tag() == Some(0xa3) {
                let wrapped = t.read().ok_or("x509: malformed extensions")?;
                let list = Reader::new(wrapped.value).expect(der::SEQUENCE).ok_or("x509: malformed extensions")?;
                let mut r = Reader::new(list.value);
                let mut exts = Vec::new();
                while !r.is_empty() {
                    let e = r.expect(der::SEQUENCE).ok_or("x509: malformed extension")?;
                    let e = parse_extension(e.value)?;
                    if exts.iter().any(|x: &Extension<'_>| x.oid == e.oid) {
                        return Err(format!("x509: certificate contains duplicate extension with OID {:?}", der::oid_string(&e.oid)));
                    }
                    exts.push(e);
                }
                process_extensions(&exts, &mut ext)?;
            }
        }

        let (signature, _) = c.read().and_then(read_bit_string).ok_or("x509: malformed signature")?;
        if der_bytes.len() != cert.raw.len() {
            return Err("x509: trailing data".into());
        }
        Ok(Certificate {
            raw: cert.raw.to_vec(),
            raw_tbs: tbs.raw.to_vec(),
            raw_spki: spki.raw.to_vec(),
            raw_subject: subject_tlv.raw.to_vec(),
            raw_issuer: issuer_tlv.raw.to_vec(),
            version,
            serial,
            signature_algorithm,
            signature,
            subject,
            issuer,
            not_before,
            not_after,
            not_before_written,
            not_after_written,
            basic_constraints_valid: ext.basic_constraints_valid,
            is_ca: ext.is_ca,
            max_path_len: ext.max_path_len,
            key_usage: ext.key_usage,
            ext_key_usage: ext.ext_key_usage,
            unknown_ext_key_usage: ext.unknown_ext_key_usage,
            subject_key_id: ext.subject_key_id,
            authority_key_id: ext.authority_key_id,
            dns_names: ext.dns_names,
            ip_addresses: ext.ip_addresses,
            has_san: ext.has_san,
            san_value: ext.san_value,
            has_name_constraints: ext.has_name_constraints,
            permitted_dns_domains: ext.permitted.dns,
            excluded_dns_domains: ext.excluded.dns,
            permitted_ip_ranges: ext.permitted.ips,
            excluded_ip_ranges: ext.excluded.ips,
            permitted_email_addresses: ext.permitted.emails,
            excluded_email_addresses: ext.excluded.emails,
            permitted_uri_domains: ext.permitted.uri_domains,
            excluded_uri_domains: ext.excluded.uri_domains,
            email_addresses: ext.email_addresses,
            uris: ext.uris,
            unhandled_critical: ext.unhandled_critical,
            policies: ext.policies,
            policy_mappings: ext.policy_mappings,
            require_explicit_policy: ext.require_explicit_policy.unwrap_or(0),
            require_explicit_policy_zero: ext.require_explicit_policy == Some(0),
            inhibit_policy_mapping: ext.inhibit_policy_mapping.unwrap_or(0),
            inhibit_policy_mapping_zero: ext.inhibit_policy_mapping == Some(0),
            inhibit_any_policy: ext.inhibit_any_policy.unwrap_or(0),
            inhibit_any_policy_zero: ext.inhibit_any_policy == Some(0),
            public_key,
        })
    }

    /// Go's `CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature)`: the
    /// certificate's own key verifies its signature (SHA-1 allowed, as `isSelfSigned` does).
    pub fn is_self_signed(&self) -> bool {
        check_signature(self.signature_algorithm, &self.raw_tbs, &self.signature, &self.public_key, true).is_ok()
    }

    /// Go's `CheckSignatureFrom(parent)`.
    pub fn check_signature_from(&self, parent: &Certificate) -> Result<(), String> {
        if (parent.version == 3 && !parent.basic_constraints_valid) || (parent.basic_constraints_valid && !parent.is_ca) {
            return Err(CONSTRAINT_VIOLATION.into());
        }
        if parent.key_usage != 0 && parent.key_usage & KEY_USAGE_CERT_SIGN == 0 {
            return Err(CONSTRAINT_VIOLATION.into());
        }
        if parent.public_key == PublicKey::Unknown {
            return Err(UNSUPPORTED_ALGORITHM.into());
        }
        check_signature(self.signature_algorithm, &self.raw_tbs, &self.signature, &parent.public_key, false)
    }

    /// Go's `keyDetail`: the key type and size.
    pub fn key_detail(&self) -> (&'static str, i64) {
        match &self.public_key {
            PublicKey::Rsa { bits, .. } => ("RSA", *bits),
            PublicKey::Ecdsa { curve, .. } => ("ECDSA", curve.bits()),
            PublicKey::Ed25519(k) => ("Ed25519", k.len() as i64 * 8),
            PublicKey::Dsa | PublicKey::Unknown => ("", 0),
        }
    }
}

const CONSTRAINT_VIOLATION: &str = "x509: invalid signature: parent certificate cannot sign this kind of certificate";
const UNSUPPORTED_ALGORITHM: &str = "x509: cannot verify signature: algorithm unimplemented";

/// Go's `checkSignature`: `signature` over `signed` by `key`, as `algo` says it was made.
pub fn check_signature(algo: SignatureAlgorithm, signed: &[u8], signature: &[u8], key: &PublicKey, allow_sha1: bool) -> Result<(), String> {
    use SignatureAlgorithm as A;
    let Some((digest, key_algo)) = algo.details() else { return Err(UNSUPPORTED_ALGORITHM.into()) };
    let hash = match digest {
        Some(Digest::Md5) => return Err(insecure(algo)),
        Some(Digest::Sha(Hash::Sha1)) if !allow_sha1 => return Err(insecure(algo)),
        Some(Digest::Sha(h)) => Some(h),
        None => None,
    };
    let mismatch =
        |ty: &str| format!("x509: signature algorithm specifies an {} public key, but have public key of type {ty}", key_algo.go_string());
    match key {
        PublicKey::Rsa { der, .. } => {
            if key_algo != KeyAlgorithm::Rsa {
                return Err(mismatch("*rsa.PublicKey"));
            }
            use ring::signature as sig;
            let alg: &dyn sig::VerificationAlgorithm = match algo {
                A::Sha1Rsa => &sig::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
                A::Sha256Rsa => &sig::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
                A::Sha384Rsa => &sig::RSA_PKCS1_2048_8192_SHA384,
                A::Sha512Rsa => &sig::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
                A::Sha256RsaPss => &sig::RSA_PSS_2048_8192_SHA256,
                A::Sha384RsaPss => &sig::RSA_PSS_2048_8192_SHA384,
                A::Sha512RsaPss => &sig::RSA_PSS_2048_8192_SHA512,
                _ => return Err(UNSUPPORTED_ALGORITHM.into()),
            };
            sig::UnparsedPublicKey::new(alg, der).verify(signed, signature).map_err(|_| "crypto/rsa: verification error".to_string())
        }
        PublicKey::Ecdsa { curve, point } => {
            if key_algo != KeyAlgorithm::Ecdsa {
                return Err(mismatch("*ecdsa.PublicKey"));
            }
            let hash = hash.ok_or(UNSUPPORTED_ALGORITHM)?;
            if ecdsa::verify_asn1(*curve, point, &hash.digest(signed), signature) {
                Ok(())
            } else {
                Err("x509: ECDSA verification failure".into())
            }
        }
        PublicKey::Ed25519(k) => {
            if key_algo != KeyAlgorithm::Ed25519 {
                return Err(mismatch("ed25519.PublicKey"));
            }
            ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, k)
                .verify(signed, signature)
                .map_err(|_| "x509: Ed25519 verification failure".to_string())
        }
        PublicKey::Dsa | PublicKey::Unknown => Err(UNSUPPORTED_ALGORITHM.into()),
    }
}

fn insecure(algo: SignatureAlgorithm) -> String {
    format!("x509: cannot verify signature: insecure algorithm {}", algo.go_string())
}

/// Go's `net.IP.String`: IPv4-mapped addresses print as IPv4.
pub fn ip_string(ip: &IpAddr) -> String {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or_else(|| v6.to_string(), |v4| v4.to_string()),
        IpAddr::V4(v4) => v4.to_string(),
    }
}

/// The DER of every `CERTIFICATE` block in PEM `data` (Go's `pem.Decode` loop): blocks of other
/// types and blocks whose body is not base64 are skipped.
pub fn pem_certificates(data: &[u8]) -> Vec<Vec<u8>> {
    pem_blocks(data).into_iter().filter(|b| b.kind == "CERTIFICATE").map(|b| b.der).collect()
}

/// The `CERTIFICATE` blocks Go's `CertPool.AppendCertsFromPEM` takes: as [`pem_certificates`],
/// minus blocks that carry headers (`Proc-Type: ...`), which Go skips.
pub fn pem_pool_certificates(data: &[u8]) -> Vec<Vec<u8>> {
    pem_blocks(data).into_iter().filter(|b| b.kind == "CERTIFICATE" && !b.headers).map(|b| b.der).collect()
}

struct PemBlock {
    kind: String,
    headers: bool,
    der: Vec<u8>,
}

fn pem_blocks(data: &[u8]) -> Vec<PemBlock> {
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
        let headers = body_start[..end].lines().any(|l| l.contains(':'));
        let body: String =
            body_start[..end].lines().filter(|l| !l.contains(':')).flat_map(|l| l.chars()).filter(|c| !c.is_whitespace()).collect();
        rest = &body_start[end + end_marker.len()..];
        // Go's `pem.Decode` skips a block whose body is not base64 and goes on with the next.
        if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(body.as_bytes()) {
            out.push(PemBlock { kind, headers, der });
        }
    }
    out
}
