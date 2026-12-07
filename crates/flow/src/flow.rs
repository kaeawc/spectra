//! Flow tracking: packets grouped by direction-independent 5-tuple, with counters, TCP hints
//! and the best name known for the far end.

use std::collections::HashMap;
use std::net::IpAddr;

use crate::dns::{parse_dns, parse_dns_tcp};
use crate::names::NameCache;
use crate::packet::{DecodeError, PROTO_TCP, PROTO_UDP, Packet, TcpFlags, Transport, decode_ip};
use crate::quic::{Assembly, Outcome};
use crate::tls::{ClientHello, Ja4Transport, Records, handshake_from_records, ja4, parse_client_hello};

const DNS_PORT: u16 = 53;
/// Out-of-order segments a ClientHello reassembly tolerates before giving up.
const MAX_REASSEMBLY_MISSES: u8 = 8;

/// One side of a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Endpoint {
    pub addr: IpAddr,
    /// Zero for protocols without ports.
    pub port: u16,
}

/// A direction-independent 5-tuple: `lo` is the lesser endpoint, so both directions of a
/// conversation share one key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FlowKey {
    pub protocol: u8,
    pub lo: Endpoint,
    pub hi: Endpoint,
}

impl FlowKey {
    pub fn new(protocol: u8, a: Endpoint, b: Endpoint) -> Self {
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        Self { protocol, lo, hi }
    }
}

/// Packets and IP bytes in one direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Counters {
    pub packets: u64,
    pub bytes: u64,
}

/// TCP control flags seen on the flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpHints {
    /// A SYN without ACK (the opening of a handshake).
    pub syn: bool,
    pub syn_ack: bool,
    pub fin: bool,
    pub rst: bool,
}

/// What the client's TLS ClientHello said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsInfo {
    /// The SNI, when it names the server: `None` under Encrypted Client Hello.
    pub sni: Option<String>,
    /// Under Encrypted Client Hello, the outer SNI (the client-facing server's public name).
    pub outer_sni: Option<String>,
    /// ALPN protocols offered, in order (lossy UTF-8).
    pub alpn: Vec<String>,
    pub ja4: String,
    /// The ClientHello carried the Encrypted Client Hello extension.
    pub ech: bool,
}

impl TlsInfo {
    pub fn from_hello(hello: &ClientHello, transport: Ja4Transport) -> Self {
        let (sni, outer_sni) = if hello.ech { (None, hello.sni.clone()) } else { (hello.sni.clone(), None) };
        Self {
            sni,
            outer_sni,
            alpn: hello.alpn.iter().map(|p| String::from_utf8_lossy(p).into_owned()).collect(),
            ja4: ja4(hello, transport),
            ech: hello.ech,
        }
    }
}

/// The best name for a flow's responder. [`Flow::display_name`] is the text to show for it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum FlowName {
    /// No name seen: the flow is known by address only.
    #[default]
    Unknown,
    /// The name the client resolved to this address.
    Dns(String),
    /// The TLS SNI.
    Sni(String),
    /// Encrypted Client Hello hides the real name: IP-only, whatever the outer SNI says. The
    /// DNS name and outer SNI stay on the flow, and [`Flow::display_name`] shows one of them.
    EchIpOnly,
}

/// A flow's plain-data record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flow {
    pub key: FlowKey,
    /// The first packet's source, or the sender of the TCP SYN.
    pub initiator: Endpoint,
    pub responder: Endpoint,
    /// Caller-supplied timestamps (the unit is the caller's; microseconds by convention).
    pub first_seen: u64,
    pub last_seen: u64,
    pub from_initiator: Counters,
    pub from_responder: Counters,
    pub tcp: TcpHints,
    /// The name DNS answered for the responder's address, if seen.
    pub dns_name: Option<String>,
    pub tls: Option<TlsInfo>,
    pub name: FlowName,
}

impl Flow {
    fn new(key: FlowKey, initiator: Endpoint, responder: Endpoint, now: u64) -> Self {
        Self {
            key,
            initiator,
            responder,
            first_seen: now,
            last_seen: now,
            from_initiator: Counters::default(),
            from_responder: Counters::default(),
            tcp: TcpHints::default(),
            dns_name: None,
            tls: None,
            name: FlowName::Unknown,
        }
    }

    /// The text to show for the responder: the name, or under Encrypted Client Hello the DNS
    /// name when one was seen, else the outer SNI. `None` for an address-only flow.
    pub fn display_name(&self) -> Option<&str> {
        match &self.name {
            FlowName::Dns(n) | FlowName::Sni(n) => Some(n),
            FlowName::EchIpOnly => self.dns_name.as_deref().or_else(|| self.tls.as_ref()?.outer_sni.as_deref()),
            FlowName::Unknown => None,
        }
    }

    fn refresh_name(&mut self) {
        self.name = match (&self.tls, &self.dns_name) {
            (Some(t), _) if t.ech => FlowName::EchIpOnly,
            (Some(TlsInfo { sni: Some(s), .. }), _) => FlowName::Sni(s.clone()),
            (_, Some(d)) => FlowName::Dns(d.clone()),
            _ => FlowName::Unknown,
        };
    }

    /// Makes the other endpoint the initiator. The responder's DNS name belonged to the old
    /// responder, so it is dropped for the next lookup to fill.
    fn swap_direction(&mut self) {
        std::mem::swap(&mut self.initiator, &mut self.responder);
        std::mem::swap(&mut self.from_initiator, &mut self.from_responder);
        self.dns_name = None;
    }
}

/// Limits that bound a [`FlowTable`]'s memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowConfig {
    /// Flows held at once; a new flow past this evicts the one idle longest.
    pub max_flows: usize,
    /// Addresses held in the DNS name cache.
    pub max_names: usize,
    /// Bytes buffered per flow to reassemble a ClientHello split across TCP segments or QUIC
    /// Initial packets.
    pub max_hello_bytes: usize,
}

impl Default for FlowConfig {
    fn default() -> Self {
        Self { max_flows: 4096, max_names: 4096, max_hello_bytes: 8192 }
    }
}

/// Totals since the table was created.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TableStats {
    pub packets: u64,
    pub decode_errors: u64,
    /// Non-first fragments: counted, not attributed to a flow.
    pub fragments: u64,
    pub flows_created: u64,
    pub flows_evicted: u64,
    pub flows_expired: u64,
    pub dns_responses: u64,
    pub dns_errors: u64,
    pub tls_client_hellos: u64,
    pub tls_errors: u64,
    /// ClientHellos recovered from QUIC Initial packets.
    pub quic_client_hellos: u64,
    /// QUIC v1 or v2 Initial packets that did not decrypt, or a ClientHello that did not
    /// reassemble or parse. Other UDP (short headers, unknown versions, long headers too short
    /// to hold a version) is not counted.
    pub quic_errors: u64,
}

/// What one packet did to the table.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ingested {
    /// The flow the packet belongs to (`None` for a non-first fragment).
    pub key: Option<FlowKey>,
    /// A flow evicted to make room for this packet's new flow.
    pub evicted: Option<Flow>,
}

/// ClientHello reassembly from the initiator's first payload-bearing segments.
#[derive(Debug, Clone, Default)]
enum Hello {
    #[default]
    Waiting,
    /// The initiator's stream so far (at most `max_hello_bytes`), and the sequence number of
    /// the byte after it.
    Buffering {
        buf: Vec<u8>,
        next_seq: u32,
        misses: u8,
    },
    Done,
}

#[derive(Debug, Clone)]
struct Entry {
    flow: Flow,
    hello: Hello,
    quic: Assembly,
}

/// The per-packet facts flow tracking needs, from any transport.
struct View<'a> {
    protocol: u8,
    src: Endpoint,
    dst: Endpoint,
    tcp: Option<(TcpFlags, u32)>,
    payload: &'a [u8],
}

/// Flows keyed by 5-tuple, the DNS name cache, and totals. The caller drives time: it passes
/// each packet's timestamp and calls [`FlowTable::expire`] with "now".
#[derive(Debug, Clone)]
pub struct FlowTable {
    flows: HashMap<FlowKey, Entry>,
    names: NameCache,
    config: FlowConfig,
    stats: TableStats,
}

impl Default for FlowTable {
    fn default() -> Self {
        Self::new(FlowConfig::default())
    }
}

impl FlowTable {
    pub fn new(config: FlowConfig) -> Self {
        Self { flows: HashMap::new(), names: NameCache::new(config.max_names), config, stats: TableStats::default() }
    }

    /// Decodes a raw IP packet seen at `now` and accounts it to its flow.
    pub fn ingest(&mut self, packet: &[u8], now: u64) -> Result<Ingested, DecodeError> {
        self.stats.packets += 1;
        match decode_ip(packet) {
            Ok(p) => Ok(self.account(&p, now)),
            Err(e) => {
                self.stats.decode_errors += 1;
                Err(e)
            }
        }
    }

    /// Accounts an already decoded packet seen at `now`.
    pub fn process(&mut self, packet: &Packet<'_>, now: u64) -> Ingested {
        self.stats.packets += 1;
        self.account(packet, now)
    }

    fn account(&mut self, packet: &Packet<'_>, now: u64) -> Ingested {
        let Some(view) = view(packet) else {
            self.stats.fragments += 1;
            return Ingested::default();
        };
        self.observe_dns(&view);
        let key = FlowKey::new(view.protocol, view.src, view.dst);
        let evicted = if self.flows.contains_key(&key) { None } else { self.create(key, &view, now) };
        let max_hello = self.config.max_hello_bytes;
        let mut tls = None;
        if let Some(entry) = self.flows.get_mut(&key) {
            if update(&mut entry.flow, &view, packet.ip_len, now) {
                // The ClientHello state followed the old initiator.
                entry.hello = Hello::Waiting;
            }
            tls = match view.protocol {
                PROTO_UDP => quic_step(entry, &view, max_hello),
                _ => hello_step(entry, &view, max_hello),
            };
            let dns_name = entry.flow.dns_name.is_none().then(|| self.names.get(&entry.flow.responder.addr)).flatten();
            if let Some(name) = dns_name {
                entry.flow.dns_name = Some(name.to_string());
            }
            if let Some(Ok(info)) = &tls {
                entry.flow.tls = Some(info.clone());
            }
            entry.flow.refresh_name();
        }
        self.count_hello(view.protocol, tls);
        Ingested { key: Some(key), evicted }
    }

    fn count_hello(&mut self, protocol: u8, tls: Option<Result<TlsInfo, ()>>) {
        let s = &mut self.stats;
        let (ok, err) = if protocol == PROTO_UDP {
            (&mut s.quic_client_hellos, &mut s.quic_errors)
        } else {
            (&mut s.tls_client_hellos, &mut s.tls_errors)
        };
        match tls {
            Some(Ok(_)) => *ok += 1,
            Some(Err(())) => *err += 1,
            None => {}
        }
    }

    /// Inserts a new flow, evicting the longest-idle one when full.
    fn create(&mut self, key: FlowKey, view: &View<'_>, now: u64) -> Option<Flow> {
        let evicted = if self.flows.len() >= self.config.max_flows { self.evict_idlest() } else { None };
        if self.config.max_flows == 0 {
            return evicted;
        }
        // A SYN-ACK first means the capture started mid-handshake: its receiver initiated.
        let reply = view.tcp.is_some_and(|(f, _)| f.syn() && f.ack());
        let (initiator, responder) = if reply { (view.dst, view.src) } else { (view.src, view.dst) };
        self.flows
            .insert(key, Entry { flow: Flow::new(key, initiator, responder, now), hello: Hello::default(), quic: Assembly::default() });
        self.stats.flows_created += 1;
        evicted
    }

    fn evict_idlest(&mut self) -> Option<Flow> {
        let key = self.flows.values().min_by_key(|e| (e.flow.last_seen, e.flow.first_seen, e.flow.key)).map(|e| e.flow.key)?;
        self.stats.flows_evicted += 1;
        self.flows.remove(&key).map(|e| e.flow)
    }

    /// Feeds DNS responses on port 53 into the name cache.
    fn observe_dns(&mut self, view: &View<'_>) {
        if view.src.port != DNS_PORT || view.payload.is_empty() {
            return;
        }
        let parsed = match view.protocol {
            PROTO_UDP => parse_dns(view.payload),
            PROTO_TCP => parse_dns_tcp(view.payload),
            _ => return,
        };
        match parsed {
            Ok(msg) if msg.is_response => {
                self.stats.dns_responses += 1;
                self.names.record(&msg);
            }
            Ok(_) => {}
            Err(_) => self.stats.dns_errors += 1,
        }
    }

    /// Removes and returns the flows idle for at least `idle_timeout` at `now`.
    pub fn expire(&mut self, now: u64, idle_timeout: u64) -> Vec<Flow> {
        let stale: Vec<FlowKey> =
            self.flows.values().filter(|e| now.saturating_sub(e.flow.last_seen) >= idle_timeout).map(|e| e.flow.key).collect();
        let mut out: Vec<Flow> = stale.iter().filter_map(|k| self.flows.remove(k)).map(|e| e.flow).collect();
        self.stats.flows_expired += out.len() as u64;
        out.sort_by_key(|f| (f.first_seen, f.key));
        out
    }

    /// Removes and returns every flow, oldest first (end of a capture).
    pub fn drain(&mut self) -> Vec<Flow> {
        let mut out: Vec<Flow> = self.flows.drain().map(|(_, e)| e.flow).collect();
        out.sort_by_key(|f| (f.first_seen, f.key));
        out
    }

    pub fn get(&self, key: &FlowKey) -> Option<&Flow> {
        self.flows.get(key).map(|e| &e.flow)
    }

    /// The flows held, in no particular order.
    pub fn flows(&self) -> impl Iterator<Item = &Flow> {
        self.flows.values().map(|e| &e.flow)
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    /// The DNS name cache.
    pub fn names(&self) -> &NameCache {
        &self.names
    }

    pub fn stats(&self) -> TableStats {
        self.stats
    }
}

fn view<'a>(packet: &Packet<'a>) -> Option<View<'a>> {
    let ep = |addr, port| Endpoint { addr, port };
    let (protocol, sport, dport, tcp, payload) = match packet.transport {
        Transport::Tcp(t) => (PROTO_TCP, t.src_port, t.dst_port, Some((t.flags, t.seq)), t.payload),
        Transport::Udp(u) => (PROTO_UDP, u.src_port, u.dst_port, None, u.payload),
        Transport::Other { protocol, payload } => (protocol, 0, 0, None, payload),
        Transport::Fragment { .. } => return None,
    };
    Some(View { protocol, src: ep(packet.src, sport), dst: ep(packet.dst, dport), tcp, payload })
}

/// Accounts a packet to its flow; returns whether a SYN reversed the flow's direction.
fn update(flow: &mut Flow, view: &View<'_>, ip_len: usize, now: u64) -> bool {
    let swapped = view.tcp.is_some_and(|(flags, _)| tcp_hints(flow, view.src, flags));
    let counters = if view.src == flow.initiator { &mut flow.from_initiator } else { &mut flow.from_responder };
    counters.packets += 1;
    counters.bytes += ip_len as u64;
    flow.last_seen = flow.last_seen.max(now);
    swapped
}

/// Records the TCP flags; returns whether a SYN from the responder reversed the direction.
fn tcp_hints(flow: &mut Flow, src: Endpoint, flags: TcpFlags) -> bool {
    let pure_syn = flags.syn() && !flags.ack();
    let swap = pure_syn && !flow.tcp.syn && src != flow.initiator;
    if swap {
        flow.swap_direction();
    }
    flow.tcp.syn |= pure_syn;
    flow.tcp.syn_ack |= flags.syn() && flags.ack();
    flow.tcp.fin |= flags.fin();
    flow.tcp.rst |= flags.rst();
    swap
}

/// Advances ClientHello reassembly with a TCP segment from the initiator. Returns the parse
/// outcome once a whole handshake message is in hand.
fn hello_step(entry: &mut Entry, view: &View<'_>, max: usize) -> Option<Result<TlsInfo, ()>> {
    let (flags, seq) = view.tcp?;
    if view.src != entry.flow.initiator || view.payload.is_empty() {
        return None;
    }
    // A SYN takes one sequence number before its payload.
    let seq = if flags.syn() { seq.wrapping_add(1) } else { seq };
    let (next, outcome) = match std::mem::take(&mut entry.hello) {
        Hello::Waiting => hello_check(view.payload.to_vec(), seq, 0, max, true),
        Hello::Buffering { buf, next_seq, misses } => hello_more(buf, next_seq, misses, view.payload, seq, max),
        Hello::Done => (Hello::Done, None),
    };
    entry.hello = next;
    outcome
}

fn hello_more(mut buf: Vec<u8>, next_seq: u32, misses: u8, payload: &[u8], seq: u32, max: usize) -> (Hello, Option<Result<TlsInfo, ()>>) {
    if seq != next_seq {
        if misses >= MAX_REASSEMBLY_MISSES {
            return (Hello::Done, Some(Err(())));
        }
        return (Hello::Buffering { buf, next_seq, misses: misses + 1 }, None);
    }
    let start = next_seq.wrapping_sub(buf.len() as u32);
    buf.extend_from_slice(payload);
    hello_check(buf, start, misses, max, false)
}

/// Decides on the stream `buf`, which starts at sequence number `start`: parse a whole
/// ClientHello, keep buffering while it fits `max`, or give up. A ClientHello whole in the
/// `first` segment is parsed whatever its size; reassembled ones must fit `max`.
fn hello_check(buf: Vec<u8>, start: u32, misses: u8, max: usize, first: bool) -> (Hello, Option<Result<TlsInfo, ()>>) {
    match handshake_from_records(&buf) {
        Records::Complete(handshake, used) if first || used <= max => (Hello::Done, Some(parse_hello(&handshake))),
        Records::Complete(..) => (Hello::Done, Some(Err(()))),
        Records::NotHandshake => (Hello::Done, None),
        Records::Partial(need) if need > max || buf.len() > max => (Hello::Done, Some(Err(()))),
        Records::Partial(_) => {
            let next_seq = start.wrapping_add(buf.len() as u32);
            (Hello::Buffering { buf, next_seq, misses }, None)
        }
    }
}

fn parse_hello(handshake: &[u8]) -> Result<TlsInfo, ()> {
    parse_client_hello(handshake).map(|h| TlsInfo::from_hello(&h, Ja4Transport::Tcp)).map_err(|_| ())
}

/// Advances ClientHello reassembly with a UDP datagram from the initiator, read as QUIC
/// Initial packets.
fn quic_step(entry: &mut Entry, view: &View<'_>, max: usize) -> Option<Result<TlsInfo, ()>> {
    if view.src != entry.flow.initiator || view.payload.is_empty() {
        return None;
    }
    match entry.quic.step(view.payload, max) {
        Outcome::Pending => None,
        Outcome::Hello(handshake) => {
            Some(parse_client_hello(&handshake).map(|h| TlsInfo::from_hello(&h, Ja4Transport::Quic)).map_err(|_| ()))
        }
        Outcome::Failed => Some(Err(())),
    }
}

#[cfg(test)]
mod tests;
