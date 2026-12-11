//! Fuzz targets for every parser that reads untrusted bytes, written once with bolero: under
//! `cargo test` each runs as a property test (the corpus under `tests/__fuzz__/<target>/`, if
//! any, then random inputs), under `cargo bolero test` on nightly it is a libFuzzer target, and
//! the same harnesses are meant to become Kani proofs. Inputs are capped at [`MAX_INPUT`] bytes.
//!
//! The byte targets assert that a parser never panics and that what it returns stays inside its
//! input. The `*_roundtrip` targets build a packet, record or message with the synthetic builder
//! in `tests/support` and assert that parsing gives back what was built.
//!
//! See `docs/development/testing.md` for running them under libFuzzer.

mod support;

use std::net::IpAddr;

use bolero::{TypeGenerator, check};
use spectra_flow::{
    CryptoFrame, FlowConfig, FlowTable, Ja4Transport, LinkType, NameCache, PcapReader, TableStats, Transport, crypto_frames, decode_ip,
    decrypt_initial, decrypt_initials, ip_payload, ja4, parse_client_hello, parse_client_hello_record, parse_dns, parse_dns_tcp, parse_tcp,
    parse_udp,
};

/// The largest input any target reads: larger than an IP packet, a TLS record or a QUIC
/// datagram, and small enough to keep each run fast.
const MAX_INPUT: usize = 64 * 1024;

/// The fixed Destination Connection ID the QUIC target also derives keys from (RFC 9001
/// Appendix A's), so mutations of the sample Initials can still decrypt.
const SAMPLE_DCID: [u8; 8] = support::QUIC_DCID;
/// The connection ID a `quic_stream` packet is keyed to instead, as after a Retry.
const RETRY_DCID: [u8; 8] = [0x5c; 8];

// ---------------------------------------------------------------------------------------------
// Byte targets: never panic, and what comes back stays inside the input
// ---------------------------------------------------------------------------------------------

/// IPv4/IPv6 decoding, extension headers included.
fn ip(data: &[u8]) {
    let data = &data[..data.len().min(MAX_INPUT)];
    if let Ok(p) = decode_ip(data) {
        assert!(p.ip_len <= data.len());
    }
}

/// TCP and UDP header decoding.
fn transport(data: &[u8]) {
    let data = &data[..data.len().min(MAX_INPUT)];
    if let Ok(t) = parse_tcp(data) {
        assert!(t.payload.len() + 20 <= data.len());
    }
    if let Ok(u) = parse_udp(data) {
        assert!(u.payload.len() + 8 <= data.len());
    }
}

/// DNS messages over UDP and TCP, name compression included, and the name cache they fill.
fn dns(data: &[u8]) {
    let data = &data[..data.len().min(MAX_INPUT)];
    if let Ok(m) = parse_dns(data) {
        let mut names = NameCache::new(4);
        names.record(&m);
        assert!(names.len() <= 4);
    }
    let _ = parse_dns_tcp(data);
}

/// TLS ClientHello parsing (as a record and as a bare handshake message, ECH included) and JA4.
fn tls(data: &[u8]) {
    let data = &data[..data.len().min(MAX_INPUT)];
    for hello in [parse_client_hello_record(data), parse_client_hello(data)].into_iter().flatten() {
        let fp = ja4(&hello, Ja4Transport::Tcp);
        assert_eq!(fp.len(), 36, "{fp}");
    }
}

/// QUIC client Initial packets: the long header, header protection, decryption under keys from
/// the packet's own connection ID and a fixed one, and the frame walk over raw plaintext.
fn quic(data: &[u8]) {
    let data = &data[..data.len().min(MAX_INPUT)];
    for key_dcid in [None, Some(&SAMPLE_DCID[..])] {
        if let Ok(initials) = decrypt_initials(data, key_dcid) {
            assert!(initials.iter().map(|i| i.len).sum::<usize>() <= data.len());
        }
    }
    let _ = crypto_frames(data);
}

/// The ClientHello bound of the `quic_stream` table: past it, a CRYPTO frame fails the flow.
const STREAM_HELLO_MAX: usize = 1024;
/// Packets one `quic_stream` input builds; each is a 1200-byte encryption.
const STREAM_MAX_PACKETS: usize = 128;
/// Packets coalesced into one datagram at most, so it stays inside an IPv4 packet.
const STREAM_MAX_COALESCED: usize = 48;

/// One `quic_stream` step: `[control, offset_hi, offset_lo, len, data[len]..]`.
const STREAM_RAW: u8 = 0x80;
const STREAM_END_DATAGRAM: u8 = 0x40;
const STREAM_RETRY_KEYS: u8 = 0x20;
const STREAM_V2: u8 = 0x10;

/// QUIC client Initials built from the input and sent as one client's UDP datagrams through a
/// flow table, so CRYPTO frames at any offset, in any order and overlap, reach the crypto
/// stream's reassembly, the ClientHello bound and the assembly's state machine past
/// decryption. Each step builds one protected Initial: control bit [`STREAM_RAW`] sends `data` as
/// the whole plaintext instead of one CRYPTO frame at `offset`, [`STREAM_END_DATAGRAM`] ends the
/// datagram after it, [`STREAM_RETRY_KEYS`] keys it to [`RETRY_DCID`], [`STREAM_V2`] makes it
/// QUIC v2, and the low four bits advance the packet number.
fn quic_stream(data: &[u8]) {
    quic_stream_stats(data);
}

fn quic_stream_stats(data: &[u8]) -> TableStats {
    let mut table = FlowTable::new(FlowConfig { max_flows: 4, max_names: 4, max_hello_bytes: STREAM_HELLO_MAX });
    let keys: Vec<(u32, [u8; 8], support::QuicKeys)> = [support::QUIC_V1, support::QUIC_V2]
        .into_iter()
        .flat_map(|v| [SAMPLE_DCID, RETRY_DCID].map(|d| (v, d)))
        .map(|(v, d)| {
            let k = spectra_flow::InitialKeys::client(v, &d).expect("keys");
            (v, d, support::QuicKeys { key: k.key, iv: k.iv, hp: k.hp })
        })
        .collect();
    let mut rest = &data[..data.len().min(MAX_INPUT)];
    let (mut datagram, mut coalesced, mut pn, mut now) = (Vec::new(), 0, 0u32, 0u64);
    for _ in 0..STREAM_MAX_PACKETS {
        let [control, hi, lo, len, tail @ ..] = rest else { break };
        let (body, next) = tail.split_at(usize::from(*len).min(tail.len()));
        rest = next;
        let plaintext =
            if control & STREAM_RAW != 0 { body.to_vec() } else { support::crypto_frame(u64::from(u16::from_be_bytes([*hi, *lo])), body) };
        let (version, dcid, k) = &keys[usize::from(control & STREAM_V2 != 0) * 2 + usize::from(control & STREAM_RETRY_KEYS != 0)];
        pn = pn.wrapping_add(u32::from(control & 0x0f));
        datagram.extend(support::quic_initial(*version, dcid, pn, &plaintext, k));
        coalesced += 1;
        if control & STREAM_END_DATAGRAM != 0 || coalesced == STREAM_MAX_COALESCED || rest.len() < 4 {
            now += 1;
            let _ = table.ingest(&support::udp4((support::CLIENT, 50_000), (support::TLS_SERVER, 443), &datagram), now);
            (datagram, coalesced) = (Vec::new(), 0);
        }
    }
    let stats = table.stats();
    // One flow, which reports its ClientHello or its failure once at most.
    assert!(stats.quic_client_hellos + stats.quic_errors <= 1, "{stats:?}");
    let flows = table.drain();
    assert!(flows.len() <= 1);
    assert_eq!(flows.iter().filter(|f| f.tls.is_some()).count() as u64, stats.quic_client_hellos);
    stats
}

/// `quic_stream` steps carrying `hello` as CRYPTO frames split at `cuts`, last piece first,
/// each in its own datagram.
fn stream_steps(hello: &[u8], cuts: &[usize]) -> Vec<u8> {
    let mut bounds = vec![0];
    bounds.extend_from_slice(cuts);
    bounds.push(hello.len());
    let mut out = Vec::new();
    for w in bounds.windows(2).rev() {
        let piece = &hello[w[0]..w[1]];
        out.push(STREAM_END_DATAGRAM | 1);
        out.extend_from_slice(&u16::try_from(w[0]).expect("offset").to_be_bytes());
        out.push(u8::try_from(piece.len()).expect("piece"));
        out.extend_from_slice(piece);
    }
    out
}

/// The pcap reader and link-layer stripping, feeding each packet to the IP decoder.
fn pcap(data: &[u8]) {
    let data = &data[..data.len().min(MAX_INPUT)];
    let Ok(reader) = PcapReader::new(data) else { return };
    let link = reader.link_type();
    for record in reader.flatten() {
        assert!(record.data.len() <= data.len());
        if let Ok(packet) = ip_payload(link, record.data) {
            ip(packet);
        }
    }
}

/// The whole flow table: a stream of length-prefixed packets with advancing timestamps, a small
/// table so eviction runs, and periodic expiry.
fn flow_table(data: &[u8]) {
    let mut table = FlowTable::new(FlowConfig { max_flows: 8, max_names: 8, max_hello_bytes: 2048 });
    let mut rest = &data[..data.len().min(MAX_INPUT)];
    let mut now = 0u64;
    while let [hi, lo, tail @ ..] = rest {
        let len = usize::from(u16::from_be_bytes([*hi, *lo]) % 2048).min(tail.len());
        let (packet, next) = tail.split_at(len);
        now += u64::from(*lo);
        let _ = table.ingest(packet, now);
        if *hi & 0x80 != 0 {
            table.expire(now, 100);
        }
        assert!(table.len() <= 8);
        rest = next;
    }
    let _ = table.drain();
}

#[test]
fn fuzz_ip() {
    check!().with_max_len(MAX_INPUT).for_each(ip);
}

#[test]
fn fuzz_transport() {
    check!().with_max_len(MAX_INPUT).for_each(transport);
}

#[test]
fn fuzz_dns() {
    check!().with_max_len(MAX_INPUT).for_each(dns);
}

#[test]
fn fuzz_tls() {
    check!().with_max_len(MAX_INPUT).for_each(tls);
}

#[test]
fn fuzz_quic() {
    check!().with_max_len(MAX_INPUT).for_each(quic);
}

#[test]
fn fuzz_quic_stream() {
    check!().with_max_len(MAX_INPUT).for_each(quic_stream);
}

#[test]
fn fuzz_pcap() {
    check!().with_max_len(MAX_INPUT).for_each(pcap);
}

#[test]
fn fuzz_flow_table() {
    check!().with_max_len(MAX_INPUT).for_each(flow_table);
}

// ---------------------------------------------------------------------------------------------
// Round trips: parse(build(x)) == x
// ---------------------------------------------------------------------------------------------

/// Lowercase hostname labels from generated bytes: 1 to 63 of `[a-z0-9-]` each, the whole
/// name at most 253 octets, `example` when nothing is left.
fn hostname(labels: &[Vec<u8>]) -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-";
    let mut name = String::new();
    for label in labels {
        let label: String = label.iter().take(63).map(|b| char::from(CHARS[usize::from(*b) % CHARS.len()])).collect();
        if label.is_empty() || name.len() + 1 + label.len() > 253 {
            continue;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&label);
    }
    if name.is_empty() { "example".to_owned() } else { name }
}

#[derive(Debug, TypeGenerator)]
struct IpCase {
    v6: bool,
    src: [u8; 16],
    dst: [u8; 16],
    tcp: bool,
    ports: (u16, u16),
    seq: u32,
    flags: u8,
    payload: Vec<u8>,
}

fn ip_roundtrip(c: &IpCase) {
    let (src, dst): (IpAddr, IpAddr) = if c.v6 {
        (c.src.into(), c.dst.into())
    } else {
        let v4 = |a: &[u8; 16]| IpAddr::from([a[0], a[1], a[2], a[3]]);
        (v4(&c.src), v4(&c.dst))
    };
    let (proto, segment) = if c.tcp {
        (6, support::tcp(src, dst, c.ports, c.seq, 0, c.flags, &c.payload))
    } else {
        (17, support::udp(src, dst, c.ports, &c.payload))
    };
    let packet = match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => support::ipv4(s, d, proto, 0, 0x4000, &segment),
        (IpAddr::V6(s), IpAddr::V6(d)) => support::ipv6(s, d, proto, &segment),
        _ => unreachable!("one address family"),
    };
    let p = decode_ip(&packet).expect("a built packet decodes");
    assert_eq!((p.src, p.dst, p.ip_len), (src, dst, packet.len()));
    match p.transport {
        Transport::Tcp(t) if c.tcp => {
            assert_eq!((t.src_port, t.dst_port, t.seq, t.flags.0), (c.ports.0, c.ports.1, c.seq, c.flags));
            assert_eq!(t.payload, &c.payload[..]);
        }
        Transport::Udp(u) if !c.tcp => {
            assert_eq!((u.src_port, u.dst_port, u.payload), (c.ports.0, c.ports.1, &c.payload[..]));
        }
        other => panic!("wrong transport: {other:?}"),
    }
}

#[test]
fn fuzz_ip_roundtrip() {
    check!().with_type::<IpCase>().for_each(ip_roundtrip);
}

fn dns_roundtrip(&(id, ref labels): &(u16, Vec<Vec<u8>>)) {
    let name = hostname(labels);
    let m = parse_dns(&support::dns_query(id, &name)).expect("a built query parses");
    assert_eq!((m.id, m.is_response, m.questions.len()), (id, false, 1));
    assert_eq!((m.questions[0].name.as_str(), m.questions[0].qtype), (name.as_str(), 1));
}

#[test]
fn fuzz_dns_roundtrip() {
    check!().with_type::<(u16, Vec<Vec<u8>>)>().for_each(dns_roundtrip);
}

#[derive(Debug, TypeGenerator)]
struct HelloCase {
    sni: Vec<Vec<u8>>,
    alpn: Vec<Vec<u8>>,
    ech: bool,
}

impl HelloCase {
    /// The SNI and up to 8 ALPN protocols of 1 to 32 printable ASCII bytes.
    fn fields(&self) -> (String, Vec<String>) {
        let alpn = self
            .alpn
            .iter()
            .take(8)
            .filter(|p| !p.is_empty())
            .map(|p| p.iter().take(32).map(|b| char::from(b'!' + b % 94)).collect())
            .collect();
        (hostname(&self.sni), alpn)
    }
}

/// A Chrome-shaped ClientHello (ECH included when asked) gives back its SNI, ALPN and lists.
fn tls_roundtrip(c: &HelloCase) {
    let (sni, alpn) = c.fields();
    let alpn_refs: Vec<&str> = alpn.iter().map(String::as_str).collect();
    let record = support::chrome_hello(&sni, &alpn_refs, c.ech);
    let hello = parse_client_hello_record(&record).expect("a built ClientHello parses");
    assert_eq!(hello.sni.as_deref(), Some(sni.as_str()));
    assert_eq!(hello.alpn, alpn.iter().map(|p| p.as_bytes().to_vec()).collect::<Vec<_>>());
    assert_eq!(hello.ech, c.ech);
    assert_eq!(hello.cipher_suites, support::CHROME_CIPHERS);
    assert_eq!(hello.signature_algorithms, support::CHROME_SIG_ALGS);
    assert_eq!(parse_client_hello(&record[5..]), Ok(hello));
}

#[test]
fn fuzz_tls_roundtrip() {
    check!().with_type::<HelloCase>().for_each(tls_roundtrip);
}

#[derive(Debug, TypeGenerator)]
struct InitialCase {
    v2: bool,
    dcid: Vec<u8>,
    pn: u16,
    hello: HelloCase,
}

/// A protected client Initial carrying a ClientHello decrypts back to its header fields and the
/// CRYPTO frame it was built with.
fn quic_roundtrip(c: &InitialCase) {
    let version = if c.v2 { support::QUIC_V2 } else { support::QUIC_V1 };
    let dcid: Vec<u8> = if c.dcid.is_empty() { SAMPLE_DCID.to_vec() } else { c.dcid.iter().take(20).copied().collect() };
    let (sni, alpn) = c.hello.fields();
    let alpn_refs: Vec<&str> = alpn.iter().map(String::as_str).collect();
    let handshake = support::chrome_hello(&sni, &alpn_refs, c.hello.ech)[5..].to_vec();
    let k = spectra_flow::InitialKeys::client(version, &dcid).expect("keys");
    let keys = support::QuicKeys { key: k.key, iv: k.iv, hp: k.hp };
    let datagram = support::quic_initial(version, &dcid, u32::from(c.pn), &support::crypto_frame(0, &handshake), &keys);
    let initial = decrypt_initial(&datagram, None).expect("a built Initial decrypts");
    assert_eq!((initial.version, &initial.dcid, initial.packet_number, initial.len), (version, &dcid, u64::from(c.pn), datagram.len()));
    assert_eq!(initial.crypto, [CryptoFrame { offset: 0, data: handshake.clone() }]);
    assert_eq!(parse_client_hello(&handshake).expect("hello").sni.as_deref(), Some(sni.as_str()));
}

#[test]
fn fuzz_quic_roundtrip() {
    check!().with_type::<InitialCase>().for_each(quic_roundtrip);
}

#[derive(Debug, TypeGenerator)]
struct PcapCase {
    big_endian: bool,
    nanos: bool,
    link: u8,
    records: Vec<(u64, Vec<u8>)>,
}

/// A written capture reads back with its link type and every record's timestamp and bytes.
fn pcap_roundtrip(c: &PcapCase) {
    // Whole seconds fit the header's 32 bits.
    let max_ts = u64::from(u32::MAX) * 1_000_000;
    let link = [0, 1, 101, 108, 228, 229, 147][usize::from(c.link) % 7];
    let records: Vec<(u64, &[u8])> = c.records.iter().map(|(ts, frame)| (ts % max_ts, frame.as_slice())).collect();
    let mut file = support::Pcap::new(c.big_endian, c.nanos, link);
    for (ts, frame) in &records {
        file.record(*ts, frame);
    }
    let bytes = file.finish();
    let reader = PcapReader::new(&bytes).expect("a written header parses");
    assert_eq!(reader.link_type(), LinkType::from_code(link));
    let read: Vec<(u64, &[u8])> = reader.map(|r| r.expect("a written record parses")).map(|r| (r.ts_micros, r.data)).collect();
    assert_eq!(read, records);
}

#[test]
fn fuzz_pcap_roundtrip() {
    check!().with_type::<PcapCase>().for_each(pcap_roundtrip);
}

// ---------------------------------------------------------------------------------------------
// Seeds: the committed fixtures, through every byte target
// ---------------------------------------------------------------------------------------------

const CAPTURES: [&[u8]; 4] = [
    include_bytes!("../testdata/tls_tcp_le.pcap"),
    include_bytes!("../testdata/dns_ethernet_be.pcap"),
    include_bytes!("../testdata/ipv6_ext_null_le.pcap"),
    include_bytes!("../testdata/ech_loop_be.pcap"),
];

const QUIC_SAMPLES: [&str; 2] =
    [include_str!("../testdata/quic_v1_client_initial.hex"), include_str!("../testdata/quic_v2_client_initial.hex")];

fn unhex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.lines().filter(|l| !l.starts_with('#')).flat_map(|l| l.bytes()).filter(u8::is_ascii_hexdigit).collect();
    digits.chunks(2).map(|pair| u8::from_str_radix(std::str::from_utf8(pair).expect("ascii"), 16).expect("hex digit")).collect()
}

/// Every seed input: the captures, each IP packet in them, each transport payload (DNS
/// messages, TLS records), the TCP and UDP segments, the sample QUIC Initials, and
/// [`stream_seeds`].
fn seeds() -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = CAPTURES.iter().map(|c| c.to_vec()).collect();
    for capture in CAPTURES {
        let reader = PcapReader::new(capture).expect("fixture header");
        let link = reader.link_type();
        for record in reader {
            let Ok(packet) = ip_payload(link, record.expect("fixture record").data) else { continue };
            out.push(packet.to_vec());
            match decode_ip(packet).map(|p| p.transport) {
                Ok(Transport::Tcp(t)) => out.push(t.payload.to_vec()),
                Ok(Transport::Udp(u)) => out.push(u.payload.to_vec()),
                Ok(Transport::Other { payload, .. }) => out.push(payload.to_vec()),
                _ => {}
            }
        }
    }
    out.extend(QUIC_SAMPLES.iter().map(|hex| unhex(hex)));
    out.extend(stream_seeds().into_iter().map(|(seed, _)| seed));
    out.retain(|s| !s.is_empty());
    out
}

/// `quic_stream` inputs from the sample Initials' ClientHello, with the ClientHellos and errors
/// each gives: the hello out of order across three datagrams, then the same with a frame past
/// [`STREAM_HELLO_MAX`] first.
fn stream_seeds() -> Vec<(Vec<u8>, (u64, u64))> {
    let initial = decrypt_initial(&unhex(QUIC_SAMPLES[0]), None).expect("sample decrypts");
    let hello = &initial.crypto[0].data;
    let split = stream_steps(hello, &[60, 150]);
    let mut past = stream_steps(&[0; 8], &[]);
    past[1..3].copy_from_slice(&u16::try_from(STREAM_HELLO_MAX - 4).expect("offset").to_be_bytes());
    past.extend_from_slice(&split);
    vec![(split, (1, 0)), (past, (0, 1))]
}

/// A byte target: never panics on any input.
type Target = fn(&[u8]);

/// The byte targets, by corpus directory: bolero names it after the test, less its `fuzz_` prefix.
const TARGETS: [(&str, Target); 8] = [
    ("ip", ip),
    ("transport", transport),
    ("dns", dns),
    ("tls", tls),
    ("quic", quic),
    ("quic_stream", quic_stream),
    ("pcap", pcap),
    ("flow_table", flow_table),
];

#[test]
fn seeds_pass_every_target() {
    let seeds = seeds();
    assert!(seeds.len() > 20, "{} seeds", seeds.len());
    for (_, target) in TARGETS {
        for seed in &seeds {
            target(seed);
        }
    }
    // The sample Initials are real client Initials: the QUIC target reaches decryption.
    for hex in QUIC_SAMPLES {
        assert!(decrypt_initial(&unhex(hex), None).is_ok());
    }
    // The stream seeds reach past decryption: one reassembles its ClientHello, one hits the bound.
    for (seed, expected) in stream_seeds() {
        let stats = quic_stream_stats(&seed);
        assert_eq!((stats.quic_client_hellos, stats.quic_errors), expected);
    }
}

/// Writes the seeds into each byte target's libFuzzer corpus (`tests/__fuzz__/<target>/corpus`,
/// git-ignored) before a fuzzing run; the nightly fuzz workflow calls it.
#[test]
#[ignore = "writes tests/__fuzz__/; run before fuzzing"]
#[allow(clippy::disallowed_methods)] // A test-only writer of the crate's own fuzz corpus.
fn write_seed_corpus() {
    let seeds = seeds();
    for (name, _) in TARGETS {
        let dir = format!("{}/tests/__fuzz__/{name}/corpus", env!("CARGO_MANIFEST_DIR"));
        std::fs::create_dir_all(&dir).expect("create corpus dir");
        for (i, seed) in seeds.iter().enumerate() {
            std::fs::write(format!("{dir}/seed-{i:03}"), seed).expect("write seed");
        }
    }
}
