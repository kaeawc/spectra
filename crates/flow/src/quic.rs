//! QUIC client Initial packets, v1 (RFC 9000, RFC 9001) and v2 (RFC 9369): header protection
//! removed and the payload decrypted with the keys every observer can derive from the
//! Destination Connection ID, then the CRYPTO frames gathered into the TLS ClientHello they
//! carry, for [`crate::tls::parse_client_hello`].
//!
//! Only Initial packets are read. Other long-header packets (0-RTT, Handshake, Retry), Version
//! Negotiation, unknown versions and short-header packets are typed errors, never guesses.

use std::fmt;

use ring::aead::quic::{AES_128, HeaderProtectionKey};
use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf::{self, HKDF_SHA256, KeyType, Prk, Salt};

use crate::bytes::Reader;

pub const VERSION_1: u32 = 0x0000_0001;
pub const VERSION_2: u32 = 0x6b33_43cf;

/// RFC 9001 5.2.
const SALT_V1: [u8; 20] =
    [0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a];
/// RFC 9369 3.3.1.
const SALT_V2: [u8; 20] =
    [0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9];
/// The longest connection ID v1 and v2 allow.
const MAX_CID: usize = 20;
const SAMPLE_LEN: usize = 16;
const TAG_LEN: usize = 16;
/// Frame types an Initial packet may carry (RFC 9000 12.4).
const FRAME_PADDING: u64 = 0x00;
const FRAME_PING: u64 = 0x01;
const FRAME_ACK: u64 = 0x02;
const FRAME_ACK_ECN: u64 = 0x03;
const FRAME_CRYPTO: u64 = 0x06;
const FRAME_CLOSE: u64 = 0x1c;
/// Separate pieces a CRYPTO stream may be in before reassembly gives up.
const MAX_RANGES: usize = 32;

/// Why bytes are not a decryptable client Initial packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicError {
    /// A short-header packet, or nothing at all.
    NotLongHeader,
    /// A version with no known Initial keys; Version Negotiation is version 0.
    UnsupportedVersion(u32),
    /// A long-header packet of a supported version other than Initial.
    NotInitial,
    /// The input ends before the named part does.
    Truncated(&'static str),
    /// A field out of range: a connection ID past 20 bytes, a length past the datagram.
    Malformed(&'static str),
    /// Header protection or the AEAD tag did not check out.
    Decrypt,
    /// A frame an Initial packet may not carry, or a malformed one.
    Frame,
}

impl fmt::Display for QuicError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotLongHeader => f.write_str("not a QUIC long-header packet"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported QUIC version {v:#010x}"),
            Self::NotInitial => f.write_str("not a QUIC Initial packet"),
            Self::Truncated(what) => write!(f, "truncated QUIC {what}"),
            Self::Malformed(what) => write!(f, "malformed QUIC {what}"),
            Self::Decrypt => f.write_str("QUIC Initial packet does not decrypt"),
            Self::Frame => f.write_str("malformed or unexpected frame in a QUIC Initial packet"),
        }
    }
}

impl std::error::Error for QuicError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Version {
    V1,
    V2,
}

impl Version {
    fn from_wire(v: u32) -> Option<Self> {
        match v {
            VERSION_1 => Some(Self::V1),
            VERSION_2 => Some(Self::V2),
            _ => None,
        }
    }

    fn salt(self) -> &'static [u8] {
        match self {
            Self::V1 => &SALT_V1,
            Self::V2 => &SALT_V2,
        }
    }

    /// The key, IV and header-protection labels.
    fn labels(self) -> [&'static [u8]; 3] {
        match self {
            Self::V1 => [b"quic key", b"quic iv", b"quic hp"],
            Self::V2 => [b"quicv2 key", b"quicv2 iv", b"quicv2 hp"],
        }
    }

    /// The long-header packet type bits of an Initial packet.
    fn initial_type(self) -> u8 {
        match self {
            Self::V1 => 0b00,
            Self::V2 => 0b01,
        }
    }
}

/// The keys protecting a client's Initial packets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialKeys {
    pub key: [u8; 16],
    pub iv: [u8; 12],
    pub hp: [u8; 16],
}

impl InitialKeys {
    /// The client's Initial keys for `version`, from the Destination Connection ID of its
    /// first Initial packet.
    pub fn client(version: u32, dcid: &[u8]) -> Result<Self, QuicError> {
        let v = Version::from_wire(version).ok_or(QuicError::UnsupportedVersion(version))?;
        Self::derive(v, dcid)
    }

    fn derive(v: Version, dcid: &[u8]) -> Result<Self, QuicError> {
        let secret = Prk::new_less_safe(HKDF_SHA256, &client_initial_secret(v, dcid)?);
        let [key_label, iv_label, hp_label] = v.labels();
        let mut keys = Self { key: [0; 16], iv: [0; 12], hp: [0; 16] };
        expand_label(&secret, key_label, &mut keys.key)?;
        expand_label(&secret, iv_label, &mut keys.iv)?;
        expand_label(&secret, hp_label, &mut keys.hp)?;
        Ok(keys)
    }

    /// The AEAD nonce for packet number `pn` (RFC 9001 5.3).
    fn nonce(&self, pn: u64) -> Nonce {
        let mut nonce = self.iv;
        for (n, p) in nonce.iter_mut().rev().zip(pn.to_le_bytes()) {
            *n ^= p;
        }
        Nonce::assume_unique_for_key(nonce)
    }
}

/// [`InitialKeys`] made ready for use: the header-protection and AEAD keys expanded once.
struct Opener {
    nonce_iv: InitialKeys,
    hp: HeaderProtectionKey,
    aead: LessSafeKey,
}

impl Opener {
    fn new(keys: InitialKeys) -> Result<Self, QuicError> {
        let hp = HeaderProtectionKey::new(&AES_128, &keys.hp).map_err(|_| QuicError::Decrypt)?;
        let aead = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &keys.key).map_err(|_| QuicError::Decrypt)?);
        Ok(Self { nonce_iv: keys, hp, aead })
    }
}

/// The keys of the last (version, connection ID) a datagram walk used. Coalesced Initials share
/// both, so a datagram of many tiny packets derives its keys once, not once per packet.
#[derive(Default)]
struct KeyCache {
    last: Option<(Version, Vec<u8>, Opener)>,
    /// Key derivations, for the tests.
    #[cfg(test)]
    derived: usize,
}

impl KeyCache {
    fn get(&mut self, version: Version, dcid: &[u8]) -> Result<&Opener, QuicError> {
        let hit = matches!(&self.last, Some((v, d, _)) if *v == version && d == dcid);
        if !hit {
            self.last = None;
            let opener = Opener::new(InitialKeys::derive(version, dcid)?)?;
            #[cfg(test)]
            {
                self.derived += 1;
            }
            self.last = Some((version, dcid.to_vec(), opener));
        }
        self.last.as_ref().map(|(_, _, o)| o).ok_or(QuicError::Decrypt)
    }
}

/// `client_initial_secret` (RFC 9001 5.2).
fn client_initial_secret(version: Version, dcid: &[u8]) -> Result<[u8; 32], QuicError> {
    let initial = Salt::new(HKDF_SHA256, version.salt()).extract(dcid);
    let mut secret = [0; 32];
    expand_label(&initial, b"client in", &mut secret)?;
    Ok(secret)
}

struct OutLen(usize);

impl KeyType for OutLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// TLS 1.3's HKDF-Expand-Label with an empty context (RFC 8446 7.1).
fn expand_label(prk: &Prk, label: &[u8], out: &mut [u8]) -> Result<(), QuicError> {
    let out_len = u16::try_from(out.len()).map_err(|_| QuicError::Decrypt)?;
    let label_len = u8::try_from(6 + label.len()).map_err(|_| QuicError::Decrypt)?;
    let mut info = Vec::with_capacity(4 + usize::from(label_len));
    info.extend_from_slice(&out_len.to_be_bytes());
    info.push(label_len);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0);
    let info = [info.as_slice()];
    let okm: hkdf::Okm<'_, OutLen> = prk.expand(&info, OutLen(out.len())).map_err(|_| QuicError::Decrypt)?;
    okm.fill(out).map_err(|_| QuicError::Decrypt)
}

/// One CRYPTO frame: `data` belongs at `offset` in the Initial-level crypto stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoFrame {
    pub offset: u64,
    pub data: Vec<u8>,
}

/// A decrypted client Initial packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Initial {
    pub version: u32,
    /// The packet's Destination Connection ID.
    pub dcid: Vec<u8>,
    /// The packet number, reconstructed from its truncated encoding (RFC 9000 A.3).
    pub packet_number: u64,
    pub crypto: Vec<CryptoFrame>,
    /// Bytes of the datagram this packet took; coalesced packets follow.
    pub len: usize,
}

/// A long header's fields up to the packet number.
struct LongHeader<'a> {
    version: Version,
    dcid: &'a [u8],
    pn_offset: usize,
    /// The end of this packet in the datagram.
    end: usize,
}

fn long_header(packet: &[u8]) -> Result<LongHeader<'_>, QuicError> {
    let mut r = Reader::new(packet);
    let first = r.u8().ok_or(QuicError::NotLongHeader)?;
    if first & 0x80 == 0 {
        return Err(QuicError::NotLongHeader);
    }
    let wire = r.u32().ok_or(QuicError::Truncated("version"))?;
    let version = Version::from_wire(wire).ok_or(QuicError::UnsupportedVersion(wire))?;
    if (first >> 4) & 0b11 != version.initial_type() {
        return Err(QuicError::NotInitial);
    }
    let dcid = r.vec8().ok_or(QuicError::Truncated("connection ID"))?;
    let scid = r.vec8().ok_or(QuicError::Truncated("connection ID"))?;
    if dcid.len() > MAX_CID || scid.len() > MAX_CID {
        return Err(QuicError::Malformed("connection ID"));
    }
    let token = r.varint().ok_or(QuicError::Truncated("token"))?;
    r.take(usize::try_from(token).map_err(|_| QuicError::Truncated("token"))?).ok_or(QuicError::Truncated("token"))?;
    let length = r.varint().ok_or(QuicError::Truncated("length"))?;
    let pn_offset = r.position();
    let end = usize::try_from(length).ok().and_then(|l| pn_offset.checked_add(l)).filter(|&e| e <= packet.len());
    let end = end.ok_or(QuicError::Malformed("length"))?;
    Ok(LongHeader { version, dcid, pn_offset, end })
}

/// Decrypts the client Initial packet at the start of `datagram`. Its keys come from
/// `key_dcid`, the Destination Connection ID of the client's first Initial, or from the
/// packet's own when `None`. It is taken to be the connection's first Initial, so its packet
/// number is read as close to zero.
pub fn decrypt_initial(datagram: &[u8], key_dcid: Option<&[u8]>) -> Result<Initial, QuicError> {
    decrypt_cached(datagram, key_dcid, None, &mut KeyCache::default())
}

/// [`decrypt_initial`] for a packet whose truncated packet number is expanded next to
/// `largest`, the largest Initial packet number authenticated so far (`None` before any), with
/// keys from `cache`, derived only when its version or connection ID differs from the last
/// packet's.
fn decrypt_cached(datagram: &[u8], key_dcid: Option<&[u8]>, largest: Option<u64>, cache: &mut KeyCache) -> Result<Initial, QuicError> {
    let h = long_header(datagram)?;
    let wire = match h.version {
        Version::V1 => VERSION_1,
        Version::V2 => VERSION_2,
    };
    let keys = cache.get(h.version, key_dcid.unwrap_or(h.dcid))?;
    let mut packet = datagram.get(..h.end).ok_or(QuicError::Malformed("length"))?.to_vec();
    let (pn_len, truncated) = unprotect_header(&mut packet, h.pn_offset, &keys.hp)?;
    let packet_number = decode_packet_number(largest, truncated, pn_len);
    let payload = open(&mut packet, h.pn_offset + pn_len, keys, packet_number)?;
    let crypto = crypto_frames(payload)?;
    Ok(Initial { version: wire, dcid: h.dcid.to_vec(), packet_number, crypto, len: h.end })
}

/// Every client Initial packet coalesced at the start of `datagram`. The first must decrypt;
/// the walk stops at the first packet after it that is not a decryptable Initial.
pub fn decrypt_initials(datagram: &[u8], key_dcid: Option<&[u8]>) -> Result<Vec<Initial>, QuicError> {
    decrypt_initials_after(datagram, key_dcid, None)
}

/// [`decrypt_initials`] after `largest`, the largest Initial packet number authenticated so
/// far; each packet that decrypts raises it for the next.
fn decrypt_initials_after(datagram: &[u8], key_dcid: Option<&[u8]>, largest: Option<u64>) -> Result<Vec<Initial>, QuicError> {
    decrypt_all_cached(datagram, key_dcid, largest, &mut KeyCache::default())
}

/// [`decrypt_initials_after`] with keys from `cache`.
fn decrypt_all_cached(
    datagram: &[u8],
    key_dcid: Option<&[u8]>,
    largest: Option<u64>,
    cache: &mut KeyCache,
) -> Result<Vec<Initial>, QuicError> {
    let first = decrypt_cached(datagram, key_dcid, largest, cache)?;
    let key_dcid = key_dcid.map_or_else(|| first.dcid.clone(), <[u8]>::to_vec);
    let mut largest = raise(largest, first.packet_number);
    let mut at = first.len;
    let mut out = vec![first];
    while let Some(next) = datagram.get(at..).and_then(|rest| decrypt_cached(rest, Some(&key_dcid), largest, cache).ok()) {
        largest = raise(largest, next.packet_number);
        at += next.len;
        out.push(next);
    }
    Ok(out)
}

fn raise(largest: Option<u64>, pn: u64) -> Option<u64> {
    Some(largest.map_or(pn, |l| l.max(pn)))
}

/// The full packet number of a `pn_len`-byte `truncated` one, the closest to one past
/// `largest` (RFC 9000 A.3).
fn decode_packet_number(largest: Option<u64>, truncated: u64, pn_len: usize) -> u64 {
    const MAX_PN: u64 = 1 << 62;
    let expected = largest.map_or(0, |l| l.saturating_add(1));
    let win = 1u64 << (8 * pn_len.clamp(1, 4));
    let hwin = win / 2;
    let candidate = (expected & !(win - 1)) | truncated;
    if expected >= hwin && candidate <= expected - hwin && candidate < MAX_PN - win {
        candidate + win
    } else if candidate > expected.saturating_add(hwin) && candidate >= win {
        candidate - win
    } else {
        candidate
    }
}

/// Removes header protection in place (RFC 9001 5.4); returns the packet number's length and
/// value.
fn unprotect_header(packet: &mut [u8], pn_offset: usize, hp: &HeaderProtectionKey) -> Result<(usize, u64), QuicError> {
    let sample_at = pn_offset + 4;
    let sample = packet.get(sample_at..sample_at + SAMPLE_LEN).ok_or(QuicError::Truncated("header protection sample"))?;
    let mask = hp.new_mask(sample).map_err(|_| QuicError::Decrypt)?;
    let first = packet.first_mut().ok_or(QuicError::NotLongHeader)?;
    *first ^= mask[0] & 0x0f;
    let pn_len = usize::from(*first & 0b11) + 1;
    let pn_bytes = packet.get_mut(pn_offset..pn_offset + pn_len).ok_or(QuicError::Truncated("packet number"))?;
    let mut pn = 0;
    for (b, m) in pn_bytes.iter_mut().zip(&mask[1..]) {
        *b ^= m;
        pn = pn << 8 | u64::from(*b);
    }
    Ok((pn_len, pn))
}

/// Decrypts the payload after a `header_len`-byte unprotected header, in place.
fn open<'p>(packet: &'p mut [u8], header_len: usize, keys: &Opener, pn: u64) -> Result<&'p [u8], QuicError> {
    if packet.len() < header_len + TAG_LEN {
        return Err(QuicError::Truncated("payload"));
    }
    let (header, body) = packet.split_at_mut(header_len);
    let plain = keys.aead.open_in_place(keys.nonce_iv.nonce(pn), Aad::from(&*header), body).map_err(|_| QuicError::Decrypt)?;
    Ok(plain)
}

/// The CRYPTO frames of a decrypted Initial payload, skipping PADDING, PING and ACK frames. A
/// CONNECTION_CLOSE ends the packet.
pub fn crypto_frames(payload: &[u8]) -> Result<Vec<CryptoFrame>, QuicError> {
    let mut r = Reader::new(payload);
    let mut out = Vec::new();
    while r.remaining() > 0 {
        match r.varint().ok_or(QuicError::Frame)? {
            FRAME_PADDING | FRAME_PING => {}
            FRAME_ACK => skip_ack(&mut r, false).ok_or(QuicError::Frame)?,
            FRAME_ACK_ECN => skip_ack(&mut r, true).ok_or(QuicError::Frame)?,
            FRAME_CRYPTO => out.push(crypto_frame(&mut r).ok_or(QuicError::Frame)?),
            FRAME_CLOSE => break,
            _ => return Err(QuicError::Frame),
        }
    }
    Ok(out)
}

fn skip_ack(r: &mut Reader<'_>, ecn: bool) -> Option<()> {
    let _largest = r.varint()?;
    let _delay = r.varint()?;
    let ranges = r.varint()?;
    let _first = r.varint()?;
    for _ in 0..ranges {
        if r.remaining() == 0 {
            return None;
        }
        r.varint()?;
        r.varint()?;
    }
    if ecn {
        for _ in 0..3 {
            r.varint()?;
        }
    }
    Some(())
}

fn crypto_frame(r: &mut Reader<'_>) -> Option<CryptoFrame> {
    let offset = r.varint()?;
    let len = usize::try_from(r.varint()?).ok()?;
    Some(CryptoFrame { offset, data: r.take(len)?.to_vec() })
}

/// The Initial-level crypto stream, gathered from CRYPTO frames in any order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CryptoStream {
    bytes: Vec<u8>,
    /// Byte ranges held, sorted and merged.
    ranges: Vec<(usize, usize)>,
}

impl CryptoStream {
    /// Adds a frame; `None` when it reaches past `max` bytes or leaves the stream in too many
    /// pieces.
    pub(crate) fn add(&mut self, frame: &CryptoFrame, max: usize) -> Option<()> {
        let start = usize::try_from(frame.offset).ok()?;
        let end = start.checked_add(frame.data.len()).filter(|&e| e <= max)?;
        if frame.data.is_empty() {
            return Some(());
        }
        if self.bytes.len() < end {
            self.bytes.resize(end, 0);
        }
        self.bytes.get_mut(start..end)?.copy_from_slice(&frame.data);
        self.ranges.push((start, end));
        self.ranges.sort_unstable();
        self.ranges = merge(&self.ranges);
        (self.ranges.len() <= MAX_RANGES).then_some(())
    }

    /// The handshake message once all of it is in from offset 0; `Err` when its declared
    /// length is past `max`.
    pub(crate) fn handshake(&self, max: usize) -> Result<Option<&[u8]>, ()> {
        let held = match self.ranges.first() {
            Some(&(0, end)) => self.bytes.get(..end).unwrap_or_default(),
            _ => return Ok(None),
        };
        let Some(len) = held.get(1..4).map(|l| usize::from(l[0]) << 16 | usize::from(l[1]) << 8 | usize::from(l[2])) else {
            return Ok(None);
        };
        if 4 + len > max {
            return Err(());
        }
        Ok(held.get(..4 + len))
    }
}

fn merge(sorted: &[(usize, usize)]) -> Vec<(usize, usize)> {
    let mut out: Vec<(usize, usize)> = Vec::with_capacity(sorted.len());
    for &(start, end) in sorted {
        match out.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => out.push((start, end)),
        }
    }
    out
}

/// Datagrams a ClientHello reassembly tolerates without progress before giving up.
const MAX_MISSES: u8 = 8;

/// A flow's ClientHello reassembly over the client's Initial packets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Assembly {
    /// No Initial yet; counts the long-header datagrams that were not one (an unknown version
    /// before Version Negotiation, say, or one too short to hold a version).
    Waiting(u8),
    /// The stream so far, the connection ID the Initial keys come from, and the largest
    /// Initial packet number authenticated.
    Buffering {
        stream: CryptoStream,
        key_dcid: Vec<u8>,
        largest_pn: Option<u64>,
        misses: u8,
    },
    Done,
}

/// What one datagram did to an [`Assembly`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Nothing to report yet, or not QUIC.
    Pending,
    /// The whole ClientHello handshake message.
    Hello(Vec<u8>),
    /// A QUIC Initial that would not decrypt or reassemble: give up without a name.
    Failed,
}

impl Default for Assembly {
    fn default() -> Self {
        Self::Waiting(0)
    }
}

impl Assembly {
    /// Feeds one datagram from the client.
    pub(crate) fn step(&mut self, datagram: &[u8], max: usize) -> Outcome {
        let (next, outcome) = match std::mem::take(self) {
            Self::Waiting(misses) => first(datagram, misses, max),
            Self::Buffering { stream, key_dcid, largest_pn, misses } => {
                more(Progress { stream, key_dcid, largest_pn, misses }, datagram, max)
            }
            Self::Done => (Self::Done, Outcome::Pending),
        };
        *self = next;
        outcome
    }
}

/// What [`Assembly::Buffering`] holds.
struct Progress {
    stream: CryptoStream,
    key_dcid: Vec<u8>,
    largest_pn: Option<u64>,
    misses: u8,
}

impl Progress {
    fn buffering(self) -> Assembly {
        let Self { stream, key_dcid, largest_pn, misses } = self;
        Assembly::Buffering { stream, key_dcid, largest_pn, misses }
    }
}

/// Errors that leave a datagram as possibly some other long-header packet rather than a client
/// Initial that failed: a version with no Initial keys, another packet type, or a datagram too
/// short to hold the version at all.
fn not_an_initial(e: QuicError) -> bool {
    matches!(e, QuicError::UnsupportedVersion(_) | QuicError::NotInitial | QuicError::Truncated("version"))
}

fn first(datagram: &[u8], misses: u8, max: usize) -> (Assembly, Outcome) {
    match decrypt_initials(datagram, None) {
        Ok(initials) => {
            let key_dcid = initials.first().map(|i| i.dcid.clone()).unwrap_or_default();
            gather(Progress { stream: CryptoStream::default(), key_dcid, largest_pn: None, misses }, &initials, max)
        }
        // Not QUIC, or a capture that starts after the handshake.
        Err(QuicError::NotLongHeader) => (Assembly::Done, Outcome::Pending),
        Err(e) if not_an_initial(e) && misses < MAX_MISSES => (Assembly::Waiting(misses + 1), Outcome::Pending),
        Err(e) if not_an_initial(e) => (Assembly::Done, Outcome::Pending),
        Err(_) => (Assembly::Done, Outcome::Failed),
    }
}

/// A later datagram: Initial keys stay those of the first Initial's connection ID, except after
/// a Retry, when the client derives them from the new one; that one then keys the rest.
fn more(mut p: Progress, datagram: &[u8], max: usize) -> (Assembly, Outcome) {
    let initials = match decrypt_initials_after(datagram, Some(&p.key_dcid), p.largest_pn) {
        Ok(initials) => Ok(initials),
        Err(_) => decrypt_initials_after(datagram, None, p.largest_pn).inspect(|initials| {
            if let Some(i) = initials.first() {
                p.key_dcid.clone_from(&i.dcid);
            }
        }),
    };
    match initials {
        Ok(initials) => gather(p, &initials, max),
        Err(_) if p.misses < MAX_MISSES => {
            p.misses += 1;
            (p.buffering(), Outcome::Pending)
        }
        Err(_) => (Assembly::Done, Outcome::Failed),
    }
}

fn gather(mut p: Progress, initials: &[Initial], max: usize) -> (Assembly, Outcome) {
    for initial in initials {
        p.largest_pn = raise(p.largest_pn, initial.packet_number);
        for frame in &initial.crypto {
            if p.stream.add(frame, max).is_none() {
                return (Assembly::Done, Outcome::Failed);
            }
        }
    }
    match p.stream.handshake(max) {
        Ok(Some(hello)) => (Assembly::Done, Outcome::Hello(hello.to_vec())),
        Ok(None) => (p.buffering(), Outcome::Pending),
        Err(()) => (Assembly::Done, Outcome::Failed),
    }
}

#[cfg(test)]
mod tests;

/// Kani proofs (`scripts/kani.sh kae-spectra-flow`); compiled only under `cargo kani`.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// RFC 9000 A.3's pseudocode in signed arithmetic, the specification `decode_packet_number`
    /// is checked against.
    fn reference(largest: Option<u64>, truncated: u64, pn_len: usize) -> u64 {
        let expected: i128 = largest.map_or(0, |l| i128::from(l) + 1);
        let win: i128 = 1 << (8 * pn_len);
        let hwin = win / 2;
        let mask = win - 1;
        let candidate = (expected & !mask) | i128::from(truncated);
        let pn = if candidate <= expected - hwin && candidate < (1i128 << 62) - win {
            candidate + win
        } else if candidate > expected + hwin && candidate >= win {
            candidate - win
        } else {
            candidate
        };
        u64::try_from(pn).expect("in range")
    }

    /// For every packet-number length of 1 to 4 bytes, every truncated value that fits it, and
    /// every largest packet number below 2^62 - 1 (or none), `decode_packet_number` equals RFC
    /// 9000 A.3. No loops.
    #[kani::proof]
    fn decode_packet_number_matches_rfc_9000_a3() {
        let pn_len: usize = kani::any();
        kani::assume((1..=4).contains(&pn_len));
        let truncated: u64 = kani::any();
        kani::assume(truncated < 1u64 << (8 * pn_len));
        let largest: Option<u64> = kani::any();
        if let Some(l) = largest {
            kani::assume(l < (1u64 << 62) - 1);
        }
        assert!(decode_packet_number(largest, truncated, pn_len) == reference(largest, truncated, pn_len));
    }

    /// `long_header` never panics on any input of up to N = 24 bytes. The only loop folds a
    /// varint's at most 7 continuation bytes.
    #[kani::proof]
    #[kani::unwind(9)]
    fn long_header_never_panics() {
        const N: usize = 24;
        let bytes: [u8; N] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= N);
        let _ = long_header(&bytes[..len]);
    }
}
