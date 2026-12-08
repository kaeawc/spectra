//! The certificate fields the diagnosis reads, decoded with RustCrypto's `x509-cert`: names as
//! RFC 4514 strings, the subject key, validity, the extensions the output shows, and the raw
//! DER parts signature checks and pins need. [`check_signature`] verifies with ring (and
//! [`ecdsa`] for the curve and hash pairs ring lacks); [`pem_certificates`] splits PEM bundles.

use std::fmt;
use std::net::IpAddr;

use jiff::Timestamp;
use jiff::tz::Offset;
use x509_cert::der::asn1::{Any, AnyRef, Uint};
use x509_cert::der::oid::ObjectIdentifier;
use x509_cert::der::oid::db::{rfc5280, rfc5912};
use x509_cert::der::{self, Decode, Reader, SliceReader, Tag, Tagged};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAltName, SubjectKeyIdentifier};
use x509_cert::spki::AlgorithmIdentifierOwned;
use x509_cert::time::Time;

use crate::ecdsa::{self, Curve, Hash};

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
    /// 1, 2 or 3.
    pub version: i64,
    /// The serial number's DER content octets, in lowercase hex.
    pub serial: String,
    pub signature_algorithm: SignatureAlgorithm,
    pub signature: Vec<u8>,
    pub subject: Name,
    pub issuer: Name,
    /// The validity bounds; `not_after` saturates at [`Timestamp::MAX`] for the
    /// `99991231235959Z` "no expiry" time, which the `_written` texts keep.
    pub not_before: Timestamp,
    pub not_after: Timestamp,
    pub not_before_written: Written,
    pub not_after_written: Written,
    /// A basicConstraints extension is present.
    pub basic_constraints_valid: bool,
    /// basicConstraints cA.
    pub is_ca: bool,
    /// basicConstraints pathLenConstraint, -1 when absent.
    pub max_path_len: i64,
    /// keyUsage bits (bit n of the BIT STRING is `1 << n`), 0 when absent.
    pub key_usage: u16,
    pub ext_key_usage: Vec<ExtKeyUsage>,
    /// extKeyUsage OIDs without an [`ExtKeyUsage`] name.
    pub unknown_ext_key_usage: usize,
    pub subject_key_id: Vec<u8>,
    pub authority_key_id: Vec<u8>,
    pub dns_names: Vec<String>,
    pub ip_addresses: Vec<IpAddr>,
    pub email_addresses: Vec<String>,
    pub uris: Vec<String>,
    /// A subjectAltName extension is present.
    pub has_san: bool,
    /// A critical extension this parser does not decode (chain verification decides on it).
    pub unhandled_critical: bool,
    pub public_key: PublicKey,
}

/// A certificate time, in UTC (DER times always are).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Written {
    pub civil: jiff::civil::DateTime,
}

impl Written {
    /// RFC 3339 with a `Z` zone.
    pub fn rfc3339(&self) -> String {
        let c = self.civil;
        format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", c.year(), c.month(), c.day(), c.hour(), c.minute(), c.second())
    }
}

/// An extended key usage purpose.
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
    fn from_oid(oid: &ObjectIdentifier) -> Option<ExtKeyUsage> {
        const TABLE: [(&str, ExtKeyUsage); 14] = [
            ("2.5.29.37.0", ExtKeyUsage::Any),
            ("1.3.6.1.5.5.7.3.1", ExtKeyUsage::ServerAuth),
            ("1.3.6.1.5.5.7.3.2", ExtKeyUsage::ClientAuth),
            ("1.3.6.1.5.5.7.3.3", ExtKeyUsage::CodeSigning),
            ("1.3.6.1.5.5.7.3.4", ExtKeyUsage::EmailProtection),
            ("1.3.6.1.5.5.7.3.5", ExtKeyUsage::IpsecEndSystem),
            ("1.3.6.1.5.5.7.3.6", ExtKeyUsage::IpsecTunnel),
            ("1.3.6.1.5.5.7.3.7", ExtKeyUsage::IpsecUser),
            ("1.3.6.1.5.5.7.3.8", ExtKeyUsage::TimeStamping),
            ("1.3.6.1.5.5.7.3.9", ExtKeyUsage::OcspSigning),
            ("1.3.6.1.4.1.311.10.3.3", ExtKeyUsage::MicrosoftServerGatedCrypto),
            ("2.16.840.1.113730.4.1", ExtKeyUsage::NetscapeServerGatedCrypto),
            ("1.3.6.1.4.1.311.2.1.22", ExtKeyUsage::MicrosoftCommercialCodeSigning),
            ("1.3.6.1.4.1.311.61.1.1", ExtKeyUsage::MicrosoftKernelCodeSigning),
        ];
        let text = oid.to_string();
        TABLE.iter().find(|(o, _)| *o == text).map(|(_, u)| *u)
    }
}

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
    /// DSA: recognised, but nothing verifies with it.
    Dsa,
    /// Any other key algorithm.
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyAlgorithm {
    Rsa,
    Dsa,
    Ecdsa,
    Ed25519,
}

impl KeyAlgorithm {
    fn name(self) -> &'static str {
        match self {
            KeyAlgorithm::Rsa => "RSA",
            KeyAlgorithm::Dsa => "DSA",
            KeyAlgorithm::Ecdsa => "ECDSA",
            KeyAlgorithm::Ed25519 => "Ed25519",
        }
    }
}

/// A certificate signature algorithm.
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
    /// The name the output prints (Go's `SignatureAlgorithm.String` texts).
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

    /// The hash and the key algorithm; `None` for an algorithm nothing verifies.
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

/// A distinguished name: its RFC 4514 text (`x509-cert`'s `Display`) and the last common name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Name {
    pub text: String,
    pub common_name: String,
    /// Every decodable common name and organization value, space-joined. The RFC 4514 text renders
    /// BMPString and similar values as `#hex`, so name matching searches this as well.
    pub decoded: String,
}

impl Name {
    pub(crate) fn new(n: &x509_cert::name::Name) -> Name {
        // The last CN decides; one that cannot be decoded leaves the name empty rather than
        // falling back to an earlier CN.
        let common_name = n.iter().filter(|a| a.oid == oid("2.5.4.3")).last().and_then(|a| attribute_text(&a.value));
        let decoded = n
            .iter()
            .filter(|a| a.oid == oid("2.5.4.3") || a.oid == oid("2.5.4.10"))
            .filter_map(|a| attribute_text(&a.value))
            .collect::<Vec<_>>()
            .join(" ");
        Name { text: n.to_string(), common_name: common_name.unwrap_or_default(), decoded }
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// A directory string attribute's text.
fn attribute_text(v: &Any) -> Option<String> {
    let b = v.value();
    match v.tag() {
        Tag::Utf8String | Tag::PrintableString | Tag::Ia5String => String::from_utf8(b.to_vec()).ok(),
        Tag::TeletexString => Some(b.iter().map(|&c| char::from(c)).collect()),
        Tag::BmpString if b.len().is_multiple_of(2) => {
            char::decode_utf16(b.chunks(2).map(|p| u16::from_be_bytes([p[0], p[1]]))).collect::<Result<_, _>>().ok()
        }
        _ => None,
    }
}

pub(crate) fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// The one place `der` errors become texts: short, without byte offsets.
fn decode_error(e: der::Error) -> String {
    use der::ErrorKind as K;
    let what = match e.kind() {
        K::Incomplete { .. } => "truncated DER".to_string(),
        K::TrailingData { .. } => "trailing data".to_string(),
        K::TagUnexpected { expected: Some(want), actual } => format!("unexpected {actual}, want {want}"),
        K::TagUnexpected { actual, .. } => format!("unexpected {actual}"),
        K::TagUnknown { byte } => format!("unknown tag 0x{byte:02x}"),
        K::Noncanonical { tag } => format!("{tag} is not DER-encoded"),
        K::Length { tag } | K::Value { tag } => format!("malformed {tag}"),
        K::DateTime => "malformed time".to_string(),
        K::OidMalformed => "malformed OID".to_string(),
        K::IndefiniteLength => "indefinite length".to_string(),
        K::Overflow | K::Overlength => "length out of range".to_string(),
        K::SetOrdering => "SET OF is not in DER order".to_string(),
        K::Utf8(_) => "invalid UTF-8".to_string(),
        _ => "malformed certificate".to_string(),
    };
    format!("x509: {what}")
}

/// An extension that failed to decode.
fn extension_error(name: &str) -> String {
    format!("x509: malformed {name} extension")
}

/// The raw DER of the parts signatures and pins cover, sliced from the input (re-encoding the
/// decoded form need not reproduce it: `x509-cert` normalises times on output).
struct RawParts<'a> {
    tbs: &'a [u8],
    issuer: &'a [u8],
    subject: &'a [u8],
    spki: &'a [u8],
}

fn raw_parts(input: &[u8]) -> der::Result<RawParts<'_>> {
    let mut c = SliceReader::new(AnyRef::from_der(input)?.value())?;
    let tbs = c.tlv_bytes()?;
    let mut t = SliceReader::new(AnyRef::from_der(tbs)?.value())?;
    if t.peek_byte() == Some(0xa0) {
        t.tlv_bytes()?;
    }
    t.tlv_bytes()?; // serialNumber
    t.tlv_bytes()?; // signature
    let issuer = t.tlv_bytes()?;
    t.tlv_bytes()?; // validity
    let subject = t.tlv_bytes()?;
    let spki = t.tlv_bytes()?;
    Ok(RawParts { tbs, issuer, subject, spki })
}

fn oid(s: &str) -> ObjectIdentifier {
    ObjectIdentifier::new_unwrap(s)
}

/// The signature algorithm an AlgorithmIdentifier names.
fn signature_algorithm(ai: &AlgorithmIdentifierOwned) -> SignatureAlgorithm {
    use SignatureAlgorithm as A;
    let name = ai.oid.to_string();
    match name.as_str() {
        "1.3.101.112" if ai.parameters.is_some() => A::Unknown,
        "1.2.840.113549.1.1.2" => A::Md2Rsa,
        "1.2.840.113549.1.1.4" => A::Md5Rsa,
        "1.2.840.113549.1.1.5" | "1.3.14.3.2.29" => A::Sha1Rsa,
        "1.2.840.113549.1.1.11" => A::Sha256Rsa,
        "1.2.840.113549.1.1.12" => A::Sha384Rsa,
        "1.2.840.113549.1.1.13" => A::Sha512Rsa,
        "1.2.840.10040.4.3" => A::DsaSha1,
        "2.16.840.1.101.3.4.3.2" => A::DsaSha256,
        "1.2.840.10045.4.1" => A::EcdsaSha1,
        "1.2.840.10045.4.3.2" => A::EcdsaSha256,
        "1.2.840.10045.4.3.3" => A::EcdsaSha384,
        "1.2.840.10045.4.3.4" => A::EcdsaSha512,
        "1.3.101.112" => A::Ed25519,
        "1.2.840.113549.1.1.10" => ai.parameters.as_ref().and_then(pss_algorithm).unwrap_or(A::Unknown),
        _ => A::Unknown,
    }
}

/// RSASSA-PSS with SHA-256/384/512 and a salt as long as the hash (the variants ring verifies).
fn pss_algorithm(params: &Any) -> Option<SignatureAlgorithm> {
    if params.tag() != Tag::Sequence {
        return None;
    }
    let fields: Vec<Any> = Vec::from_der(&der::Encode::to_der(params).ok()?).ok()?;
    let field = |n: u8| fields.iter().find(|f| f.tag() == Tag::ContextSpecific { constructed: true, number: der::TagNumber(n.into()) });
    let hash = AlgorithmIdentifierOwned::from_der(field(0)?.value()).ok()?.oid;
    let salt = u64::from_der(field(2)?.value()).ok()?;
    match (hash, salt) {
        (h, 32) if h == rfc5912::ID_SHA_256 => Some(SignatureAlgorithm::Sha256RsaPss),
        (h, 48) if h == rfc5912::ID_SHA_384 => Some(SignatureAlgorithm::Sha384RsaPss),
        (h, 64) if h == rfc5912::ID_SHA_512 => Some(SignatureAlgorithm::Sha512RsaPss),
        _ => None,
    }
}

fn curve(named: &ObjectIdentifier) -> Option<Curve> {
    [("1.3.132.0.33", Curve::P224), ("1.2.840.10045.3.1.7", Curve::P256), ("1.3.132.0.34", Curve::P384), ("1.3.132.0.35", Curve::P521)]
        .into_iter()
        .find(|(o, _)| oid(o) == *named)
        .map(|(_, c)| c)
}

/// The subject public key; `Ok(Unknown)` for algorithms the diagnosis has no use for.
fn parse_public_key(spki: &x509_cert::spki::SubjectPublicKeyInfoOwned) -> Result<PublicKey, String> {
    let ai = &spki.algorithm;
    let data = spki.subject_public_key.as_bytes().ok_or("x509: malformed subject public key")?;
    match ai.oid.to_string().as_str() {
        "1.2.840.113549.1.1.1" => {
            if ai.parameters.as_ref().is_none_or(|p| p.tag() != Tag::Null) {
                return Err("x509: RSA key missing NULL parameters".into());
            }
            let ints = Vec::<Uint>::from_der(data).map_err(|_| "x509: invalid RSA public key")?;
            let [modulus, exponent] = ints.as_slice() else { return Err("x509: invalid RSA public key".into()) };
            let m = modulus.as_bytes();
            if m.iter().all(|&b| b == 0) || exponent.as_bytes().iter().all(|&b| b == 0) {
                return Err("x509: invalid RSA public key".into());
            }
            let bits = (m.len() as i64 - 1) * 8 + i64::from(8 - m[0].leading_zeros());
            Ok(PublicKey::Rsa { der: data.to_vec(), bits })
        }
        "1.2.840.10045.2.1" => {
            let named =
                ai.parameters.as_ref().and_then(|p| p.decode_as::<ObjectIdentifier>().ok()).ok_or("x509: invalid ECDSA parameters")?;
            let curve = curve(&named).ok_or("x509: unsupported elliptic curve")?;
            ecdsa::parse_uncompressed(curve, data)?;
            Ok(PublicKey::Ecdsa { curve, point: data.to_vec() })
        }
        "1.3.101.112" => {
            if ai.parameters.is_some() || data.len() != 32 {
                return Err("x509: invalid Ed25519 public key".into());
            }
            Ok(PublicKey::Ed25519(data.to_vec()))
        }
        "1.2.840.10040.4.1" => Ok(PublicKey::Dsa),
        _ => Ok(PublicKey::Unknown),
    }
}

/// What the decoded extensions contribute.
#[derive(Default)]
struct Extensions {
    basic_constraints_valid: bool,
    is_ca: bool,
    max_path_len: Option<u8>,
    key_usage: u16,
    ext_key_usage: Vec<ExtKeyUsage>,
    unknown_ext_key_usage: usize,
    subject_key_id: Vec<u8>,
    authority_key_id: Vec<u8>,
    dns_names: Vec<String>,
    ip_addresses: Vec<IpAddr>,
    email_addresses: Vec<String>,
    uris: Vec<String>,
    has_san: bool,
    unhandled_critical: bool,
}

fn process_extensions(list: &[x509_cert::ext::Extension]) -> Result<Extensions, String> {
    let mut out = Extensions::default();
    for (i, e) in list.iter().enumerate() {
        if list[..i].iter().any(|p| p.extn_id == e.extn_id) {
            return Err(format!("x509: duplicate extension {}", e.extn_id));
        }
        let v = e.extn_value.as_bytes();
        match e.extn_id {
            rfc5280::ID_CE_BASIC_CONSTRAINTS => {
                let bc = BasicConstraints::from_der(v).map_err(|_| extension_error("basic constraints"))?;
                (out.basic_constraints_valid, out.is_ca, out.max_path_len) = (true, bc.ca, bc.path_len_constraint);
            }
            rfc5280::ID_CE_KEY_USAGE => out.key_usage = KeyUsage::from_der(v).map_err(|_| extension_error("key usage"))?.0.bits(),
            rfc5280::ID_CE_EXT_KEY_USAGE => {
                for o in ExtendedKeyUsage::from_der(v).map_err(|_| extension_error("extended key usage"))?.0 {
                    match ExtKeyUsage::from_oid(&o) {
                        Some(u) => out.ext_key_usage.push(u),
                        None => out.unknown_ext_key_usage += 1,
                    }
                }
            }
            rfc5280::ID_CE_SUBJECT_KEY_IDENTIFIER => {
                out.subject_key_id =
                    SubjectKeyIdentifier::from_der(v).map_err(|_| extension_error("subject key identifier"))?.0.into_bytes().into_vec();
            }
            rfc5280::ID_CE_AUTHORITY_KEY_IDENTIFIER => {
                let aki = AuthorityKeyIdentifier::from_der(v).map_err(|_| extension_error("authority key identifier"))?;
                out.authority_key_id = aki.key_identifier.map(|k| k.into_bytes().into_vec()).unwrap_or_default();
            }
            rfc5280::ID_CE_SUBJECT_ALT_NAME => {
                out.has_san = true;
                subject_alt_names(&SubjectAltName::from_der(v).map_err(|_| extension_error("subject alternative name"))?, &mut out)?;
            }
            _ => out.unhandled_critical |= e.critical,
        }
    }
    Ok(out)
}

fn subject_alt_names(san: &SubjectAltName, out: &mut Extensions) -> Result<(), String> {
    for name in &san.0 {
        match name {
            GeneralName::DnsName(s) => out.dns_names.push(s.to_string()),
            GeneralName::Rfc822Name(s) => out.email_addresses.push(s.to_string()),
            GeneralName::UniformResourceIdentifier(s) => out.uris.push(s.to_string()),
            GeneralName::IpAddress(ip) => {
                let ip = ip_from_bytes(ip.as_bytes()).ok_or_else(|| format!("x509: IP address SAN of length {}", ip.as_bytes().len()))?;
                out.ip_addresses.push(ip);
            }
            _ => {}
        }
    }
    Ok(())
}

/// An address from its 4 or 16 bytes.
fn ip_from_bytes(b: &[u8]) -> Option<IpAddr> {
    match b.len() {
        4 => Some(IpAddr::from(<[u8; 4]>::try_from(b).ok()?)),
        16 => Some(IpAddr::from(<[u8; 16]>::try_from(b).ok()?)),
        _ => None,
    }
}

/// A validity time; the instant saturates where [`Timestamp`] ends (`9999-12-30`).
fn validity_time(t: &Time) -> Result<(Timestamp, Written), String> {
    let d = t.to_date_time();
    let civil = jiff::civil::DateTime::new(
        i16::try_from(d.year()).map_err(|_| "x509: malformed time")?,
        d.month() as i8,
        d.day() as i8,
        d.hour() as i8,
        d.minutes() as i8,
        d.seconds() as i8,
        0,
    )
    .map_err(|_| "x509: malformed time")?;
    let instant = Offset::UTC.to_timestamp(civil).unwrap_or(Timestamp::MAX);
    Ok((instant, Written { civil }))
}

impl Certificate {
    /// Decode a DER certificate; `Err` is a short reason.
    pub fn parse(der_bytes: &[u8]) -> Result<Certificate, String> {
        let cert = x509_cert::Certificate::from_der(der_bytes).map_err(decode_error)?;
        let raw = raw_parts(der_bytes).map_err(decode_error)?;
        let tbs = cert.tbs_certificate();
        if tbs.signature() != cert.signature_algorithm() {
            return Err("x509: inner and outer signature algorithms differ".into());
        }
        let signature = cert.signature().as_bytes().ok_or("x509: malformed signature")?.to_vec();
        let (not_before, not_before_written) = validity_time(&tbs.validity().not_before)?;
        let (not_after, not_after_written) = validity_time(&tbs.validity().not_after)?;
        let public_key = parse_public_key(tbs.subject_public_key_info())?;
        let ext = process_extensions(tbs.extensions().map_or(&[][..], |e| e.as_slice()))?;
        Ok(Certificate {
            raw: der_bytes.to_vec(),
            raw_tbs: raw.tbs.to_vec(),
            raw_spki: raw.spki.to_vec(),
            raw_subject: raw.subject.to_vec(),
            raw_issuer: raw.issuer.to_vec(),
            version: tbs.version() as i64 + 1,
            serial: hex(tbs.serial_number().as_bytes()),
            signature_algorithm: signature_algorithm(cert.signature_algorithm()),
            signature,
            subject: Name::new(tbs.subject()),
            issuer: Name::new(tbs.issuer()),
            not_before,
            not_after,
            not_before_written,
            not_after_written,
            basic_constraints_valid: ext.basic_constraints_valid,
            is_ca: ext.is_ca,
            max_path_len: ext.max_path_len.map_or(-1, i64::from),
            key_usage: ext.key_usage,
            ext_key_usage: ext.ext_key_usage,
            unknown_ext_key_usage: ext.unknown_ext_key_usage,
            subject_key_id: ext.subject_key_id,
            authority_key_id: ext.authority_key_id,
            dns_names: ext.dns_names,
            ip_addresses: ext.ip_addresses,
            email_addresses: ext.email_addresses,
            uris: ext.uris,
            has_san: ext.has_san,
            unhandled_critical: ext.unhandled_critical,
            public_key,
        })
    }

    /// The certificate's own key verifies its signature (SHA-1 allowed).
    pub fn is_self_signed(&self) -> bool {
        check_signature(self.signature_algorithm, &self.raw_tbs, &self.signature, &self.public_key, true).is_ok()
    }

    /// The key type and size.
    pub fn key_detail(&self) -> (&'static str, i64) {
        match &self.public_key {
            PublicKey::Rsa { bits, .. } => ("RSA", *bits),
            PublicKey::Ecdsa { curve, .. } => ("ECDSA", curve.bits()),
            PublicKey::Ed25519(k) => ("Ed25519", k.len() as i64 * 8),
            PublicKey::Dsa | PublicKey::Unknown => ("", 0),
        }
    }
}

const UNSUPPORTED_ALGORITHM: &str = "x509: cannot verify signature: algorithm unimplemented";

/// `signature` over `signed` by `key`, as `algo` says it was made (Go's `checkSignature` texts).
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
        |ty: &str| format!("x509: signature algorithm specifies an {} public key, but have public key of type {ty}", key_algo.name());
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

/// An address as text; IPv4-mapped IPv6 addresses print as IPv4.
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
