//! App-focused network diagnosis (Go's `internal/netdiag`): the local network state and the
//! app's sockets joined with bounded probes of its remote endpoints (DNS through `dig`,
//! `traceroute`, TCP connects, TLS handshakes with chain verification), plus the host
//! trust-store check for affected CAs.
//!
//! The network sits behind [`Probes`]: [`HostProbes`] is the real one (rustls with the ring
//! provider; `rustls-platform-verifier` on macOS, Go's on-disk system roots and `gochain` on
//! Linux); [`FixedProbes`] replays a recording and verifies
//! against recorded roots with Go's own chain building (`gochain`). Certificates are decoded by
//! hand ([`x509`]), with Go's parser checks and error texts, so names, keys and errors print as
//! Go's `crypto/x509` and `pkix.Name` print them.

mod chain;
mod der;
mod ecdsa;
mod gochain;
mod gourl;
mod probe;
mod sysroots;
mod truststore;
mod verify;
pub mod x509;

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use jiff::tz::TimeZone;
use serde::Serialize;
use spectra_base::clock::Clock;
use spectra_base::gojson;

pub use chain::{AFFECTED_CAS_JSON, AffectedCa, affected_cas, probe_from_handshake, sha256_hex, spki_pin};
pub use probe::{FixedProbes, Handshake, HostProbes, Probes, join_host_port};
pub use truststore::{
    DARWIN_SYSTEM_ROOTS, LINUX_CA_BUNDLES, TrustStoreError, TrustStoreResult, check_trust_store, host_trust_findings, trust_store_findings,
};
pub use verify::{ChainError, go_verify, hostname_error, verify_hostname, webpki_chain};

use crate::cmdrun;
use crate::gosort;
use crate::netstate::{self, Connection, ProxyConfig, State, Throughput};
use crate::process::Info;

/// Go's `defaultTimeout`.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(3);

const SLOW_DNS_MS: i64 = 500;
const SLOW_TCP_MS: i64 = 750;
const SLOW_TLS_MS: i64 = 1000;

/// How many endpoints are probed at once (traceroute can block for ~12s each).
const MAX_ENDPOINT_CONCURRENCY: usize = 8;

/// One diagnosis (Go's `Options` without its seams).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub app_path: String,
    pub pid: i64,
    pub command: String,
    /// Explicit `host[:port]` targets, or host/port filters when the app has sockets.
    pub targets: Vec<String>,
    pub ports: Vec<i64>,
    /// Per-probe timeout; zero means [`DEFAULT_TIMEOUT`].
    pub timeout: Duration,
}

/// What the diagnosis reads and probes through.
pub struct Seams<'a> {
    /// The network-state collectors' runner, filesystem and OS; also runs `dig`, `traceroute`
    /// and the trust-store `security` queries, and reads the CA bundles.
    pub net: netstate::Host<'a>,
    /// The process table (Go's `ProcRunner`).
    pub processes: &'a (dyn Fn() -> Vec<Info> + Sync),
    pub clock: &'a dyn Clock,
    /// Go's `time.Local`, for verification error times.
    pub tz: &'a TimeZone,
    pub probes: &'a dyn Probes,
    /// The affected-CA table.
    pub affected: &'a [AffectedCa],
}

/// The app-centric diagnosis.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub app_path: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub pid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub command: String,
    pub network: State,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub processes: Vec<ProcessSummary>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub connections: Vec<Connection>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub throughput: Vec<Throughput>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub top_throughput: Vec<Throughput>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub endpoints: Vec<EndpointDiagnosis>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub findings: Vec<Finding>,
}

/// A matched process.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ProcessSummary {
    pub pid: i64,
    pub command: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub executable_path: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub app_path: String,
}

/// The probes of one remote host.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct EndpointDiagnosis {
    pub host: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub ports: Vec<PortDiagnosis>,
    pub dns: DnsProbe,
    pub traceroute: TraceProbe,
}

/// Connect and TLS outcomes for one `host:port`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct PortDiagnosis {
    pub port: i64,
    pub tcp: TcpProbe,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsProbe>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct DnsProbe {
    pub ok: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub duration_ms: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub status: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub server: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub query_ms: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub addresses: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub error: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct TcpProbe {
    pub ok: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub duration_ms: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub error: String,
}

/// What a TLS handshake and its presented chain showed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct TlsProbe {
    pub ok: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub duration_ms: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub server_name: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub version: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub issuer: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub subject: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub alpn: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub dns_names: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub zscaler_hint: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub error: String,
    /// The presented chain, leaf first.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub chain: Vec<CertInfo>,
    /// The base64 SHA-256 of the leaf SubjectPublicKeyInfo.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub leaf_spki_pin: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub signature_algorithm: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub key_type: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub key_bits: i64,
    pub trust_valid: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub trust_error: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub intercepted: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub interception_reason: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub leaf_expires_in_days: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub expiring_soon: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub compromised_ca: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub compromised_ca_detail: String,
}

/// One certificate of a presented chain.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub is_ca: bool,
    pub days_to_expiry: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub spki_pin: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub compromised_ca: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct TraceProbe {
    pub ok: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub hops: Vec<TraceHop>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub error: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct TraceHop {
    pub ttl: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub hosts: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub latency: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub timeout: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub severity: String,
    pub title: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub detail: String,
}

/// Go's `Diagnose`: local app network state, then bounded probes of explicit targets and the
/// app's connected endpoints.
pub fn diagnose(s: &Seams<'_>, opts: &Options) -> Report {
    let timeout = if opts.timeout.is_zero() { DEFAULT_TIMEOUT } else { opts.timeout };
    let conns = netstate::collect_connections(s.net.runner);
    let state = netstate::collect_with_connections(&s.net, &conns);
    let procs = (s.processes)();
    let mut report =
        Report { app_path: opts.app_path.clone(), pid: opts.pid, command: opts.command.clone(), network: state, ..Report::default() };
    report.processes = filter_processes(&procs, opts);
    let pids: BTreeSet<i64> = report.processes.iter().map(|p| p.pid).collect();
    report.connections = filter_rows(conns, &pids, opts, |c| (c.pid, c.command.as_str()));
    report.throughput = filter_rows(report.network.process_throughput.clone(), &pids, opts, |t| (t.pid, t.command.as_str()));
    report.top_throughput = top_throughput(&report.network.process_throughput, 5);

    let targets = endpoint_targets(&opts.targets, &report.connections, &opts.ports);
    let no_endpoints = !report.connections.is_empty() && targets.is_empty() && (!opts.targets.is_empty() || !opts.ports.is_empty());
    report.endpoints = diagnose_endpoints(s, &targets, timeout);
    report.findings = findings(&report);
    let trust = check_trust_store(s.net.os, s.net.fs, s.net.runner, s.affected);
    report.findings.extend(host_trust_findings(trust));
    if no_endpoints {
        report.findings.push(Finding {
            severity: "warning".into(),
            title: "app endpoint filters matched no active connections".into(),
            detail: "use broader --ports or positional hosts to include additional remote endpoints".into(),
        });
    }
    report
}

/// Go's `strings.EqualFold`.
fn equal_fold(a: &str, b: &str) -> bool {
    a.chars().flat_map(char::to_lowercase).eq(b.chars().flat_map(char::to_lowercase))
}

fn filter_processes(procs: &[Info], opts: &Options) -> Vec<ProcessSummary> {
    procs
        .iter()
        .filter(|p| opts.pid <= 0 || p.pid == opts.pid)
        .filter(|p| {
            opts.app_path.is_empty() || p.app_path == opts.app_path || p.executable_path.starts_with(&format!("{}/", opts.app_path))
        })
        .filter(|p| {
            opts.command.is_empty()
                || equal_fold(&p.command, &opts.command)
                || p.full_command_line.to_lowercase().contains(&opts.command.to_lowercase())
        })
        .map(|p| ProcessSummary {
            pid: p.pid,
            command: p.command.clone(),
            executable_path: p.executable_path.clone(),
            app_path: p.app_path.clone(),
        })
        .collect()
}

/// Go's `filterConnections` / `filterThroughput`.
fn filter_rows<T>(rows: Vec<T>, pids: &BTreeSet<i64>, opts: &Options, key: impl Fn(&T) -> (i64, &str)) -> Vec<T> {
    rows.into_iter()
        .filter(|row| {
            let (pid, command) = key(row);
            if opts.pid > 0 && pid != opts.pid {
                return false;
            }
            if !pids.is_empty() && !pids.contains(&pid) {
                return false;
            }
            !(!opts.command.is_empty() && !equal_fold(command, &opts.command) && pids.is_empty())
        })
        .collect()
}

fn throughput_total(t: &Throughput) -> i64 {
    t.bytes_in_per_sec + t.bytes_out_per_sec
}

fn top_throughput(rows: &[Throughput], limit: usize) -> Vec<Throughput> {
    let mut out = rows.to_vec();
    gosort::slice(&mut out, |a, b| throughput_total(a) > throughput_total(b));
    out.truncate(limit);
    out
}

/// One host to probe and its ports.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Target {
    host: String,
    ports: Vec<i64>,
}

fn endpoint_targets(explicit: &[String], conns: &[Connection], port_filters: &[i64]) -> Vec<Target> {
    let mut seen: BTreeMap<String, BTreeSet<i64>> = BTreeMap::new();
    if !conns.is_empty() {
        connection_targets(explicit, conns, port_filters, &mut seen);
    } else {
        for raw in explicit {
            let (host, ports) = split_target(raw, port_filters);
            add_target(&mut seen, &host, &ports);
        }
    }
    seen.into_iter().map(|(host, ports)| Target { host, ports: ports.into_iter().collect() }).collect()
}

fn connection_targets(filters: &[String], conns: &[Connection], port_filters: &[i64], seen: &mut BTreeMap<String, BTreeSet<i64>>) {
    let mut hosts = BTreeSet::new();
    let mut ports = port_filters.to_vec();
    for raw in filters {
        let (host, port) = split_host_port_loose(raw);
        if !host.is_empty() {
            hosts.insert(host.to_lowercase());
        }
        if port > 0 {
            ports.push(port);
        }
    }
    for c in conns {
        if c.remote_addr.is_empty() {
            continue;
        }
        let (host, port) = split_host_port_loose(&c.remote_addr);
        if host.is_empty() || (!hosts.is_empty() && !hosts.contains(&host.to_lowercase())) || (!ports.is_empty() && !ports.contains(&port))
        {
            continue;
        }
        add_target(seen, &host, &[port]);
    }
}

fn split_target(raw: &str, port_filters: &[i64]) -> (String, Vec<i64>) {
    let (host, port) = split_host_port_loose(raw);
    if port > 0 {
        return (host, vec![port]);
    }
    if !port_filters.is_empty() {
        return (host, port_filters.to_vec());
    }
    (host, vec![443])
}

fn add_target(seen: &mut BTreeMap<String, BTreeSet<i64>>, host: &str, ports: &[i64]) {
    let host = host.trim_matches(|c| matches!(c, '[' | ']' | ' '));
    if host.is_empty() || host == "*" {
        return;
    }
    seen.entry(host.to_string()).or_default().extend(ports.iter().copied().filter(|&p| p > 0));
}

/// Go's `strconv.Atoi`: `Err` on a syntax error; out-of-range values clamp, with an error.
fn go_atoi(s: &str) -> (i64, bool) {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return (0, false);
    }
    match s.parse::<i64>() {
        Ok(v) => (v, true),
        Err(_) => (if s.starts_with('-') { i64::MIN } else { i64::MAX }, false),
    }
}

/// Go's `net.SplitHostPort`.
fn split_host_port(hostport: &str) -> Option<(&str, &str)> {
    let i = hostport.rfind(':')?;
    let (host, j, k) = if hostport.starts_with('[') {
        let end = hostport.find(']')?;
        if end + 1 != i {
            return None;
        }
        (&hostport[1..end], 1, end + 1)
    } else {
        let host = &hostport[..i];
        if host.contains(':') {
            return None;
        }
        (host, 0, 0)
    };
    if hostport[j..].contains('[') || hostport[k..].contains(']') {
        return None;
    }
    Some((host, &hostport[i + 1..]))
}

/// Go's `splitHostPortLoose`.
fn split_host_port_loose(addr: &str) -> (String, i64) {
    if let Some((host, port)) = split_host_port(addr) {
        return (host.to_string(), go_atoi(port).0);
    }
    let trim = |s: &str| s.trim_matches(|c| c == '[' || c == ']').to_string();
    let idx = match addr.rfind(':') {
        Some(i) if i > 0 => i,
        _ => return (trim(addr), 0),
    };
    match go_atoi(&addr[idx + 1..]) {
        (port, true) => (trim(&addr[..idx]), port),
        _ => (trim(addr), 0),
    }
}

/// Go's `parsePortList`.
pub fn parse_port_list(raw: &str) -> Vec<i64> {
    raw.split(',')
        .filter_map(|part| match go_atoi(part.trim()) {
            (port, true) if port > 0 => Some(port),
            _ => None,
        })
        .collect()
}

/// Every target concurrently (bounded), in target order.
fn diagnose_endpoints(s: &Seams<'_>, targets: &[Target], timeout: Duration) -> Vec<EndpointDiagnosis> {
    let mut out = Vec::with_capacity(targets.len());
    for batch in targets.chunks(MAX_ENDPOINT_CONCURRENCY) {
        std::thread::scope(|scope| {
            let handles: Vec<_> = batch.iter().map(|t| scope.spawn(move || diagnose_endpoint(s, t, timeout))).collect();
            out.extend(handles.into_iter().map(|h| h.join().unwrap_or_default()));
        });
    }
    out
}

fn diagnose_endpoint(s: &Seams<'_>, t: &Target, timeout: Duration) -> EndpointDiagnosis {
    let mut diag =
        EndpointDiagnosis { host: t.host.clone(), dns: probe_dns(s, &t.host), traceroute: probe_trace(s, &t.host), ports: Vec::new() };
    for &port in &t.ports {
        let mut pd = PortDiagnosis { port, tcp: probe_tcp(s, &t.host, port, timeout), tls: None };
        if port == 443 || port == 8443 {
            pd.tls = Some(probe_tls(s, &t.host, port, timeout));
        }
        diag.ports.push(pd);
    }
    diag
}

fn elapsed_ms(clock: &dyn Clock, start: jiff::Timestamp) -> i64 {
    clock.now().duration_since(start).as_millis() as i64
}

fn probe_dns(s: &Seams<'_>, host: &str) -> DnsProbe {
    let start = s.clock.now();
    let (out, err) = cmdrun::bounded(s.net.runner, "dig", &["+time=2", "+tries=1", host]);
    let duration_ms = elapsed_ms(s.clock, start);
    if let Some(error) = err {
        return DnsProbe { duration_ms, error, ..DnsProbe::default() };
    }
    let mut probe = parse_dig(&out);
    if probe.duration_ms == 0 {
        probe.duration_ms = elapsed_ms(s.clock, start);
    }
    if probe.status.is_empty() {
        probe.status = "unknown".into();
    }
    probe.ok = equal_fold(&probe.status, "NOERROR") && !probe.addresses.is_empty();
    if !probe.ok && probe.error.is_empty() {
        probe.error = format!("dns status {}", probe.status);
    }
    probe
}

/// Go's `parseDig`.
pub fn parse_dig(out: &[u8]) -> DnsProbe {
    let mut probe = DnsProbe::default();
    for raw in out.split(|&b| b == b'\n') {
        let line = String::from_utf8_lossy(raw);
        let line = line.trim();
        if line.contains("status:") {
            probe.status = parse_dig_status(line);
        } else if line.starts_with(";; Query time:") {
            probe.query_ms = parse_dig_query_ms(line);
        } else if let Some(server) = line.strip_prefix(";; SERVER:") {
            probe.server = server.trim().to_string();
        } else if let Some(ip) = first_ip_field(line) {
            probe.addresses.push(ip);
        }
    }
    probe
}

fn parse_dig_status(line: &str) -> String {
    let Some((_, after)) = line.split_once("status:") else { return String::new() };
    let status = after.trim();
    status.split(',').next().unwrap_or(status).trim().to_string()
}

fn parse_dig_query_ms(line: &str) -> i64 {
    let fields: Vec<&str> = line.split_whitespace().collect();
    fields.iter().position(|f| *f == "time:").and_then(|i| fields.get(i + 1)).map_or(0, |v| go_atoi(v).0)
}

fn first_ip_field(line: &str) -> Option<String> {
    line.split_whitespace().find(|f| verify::parse_ip(f).is_some()).map(str::to_string)
}

fn probe_tcp(s: &Seams<'_>, host: &str, port: i64, timeout: Duration) -> TcpProbe {
    let start = s.clock.now();
    let result = s.probes.dial(host, port, timeout, s.clock);
    let duration_ms = elapsed_ms(s.clock, start);
    match result {
        Ok(()) => TcpProbe { ok: true, duration_ms, error: String::new() },
        Err(error) => TcpProbe { ok: false, duration_ms, error },
    }
}

fn probe_trace(s: &Seams<'_>, host: &str) -> TraceProbe {
    let (out, err) = cmdrun::bounded(s.net.runner, "traceroute", &["-n", "-m", "12", "-w", "1", host]);
    if let Some(error) = err {
        return TraceProbe { error, ..TraceProbe::default() };
    }
    let hops = parse_traceroute(&out);
    TraceProbe { ok: !hops.is_empty(), hops, error: String::new() }
}

/// Go's `parseTracerouteBytes`.
pub fn parse_traceroute(out: &[u8]) -> Vec<TraceHop> {
    let mut hops = Vec::new();
    for raw in out.split(|&b| b == b'\n') {
        let line = String::from_utf8_lossy(raw);
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 2 {
            continue;
        }
        let (ttl, ok) = go_atoi(fields[0]);
        if !ok {
            continue;
        }
        let mut hop = TraceHop { ttl, timeout: line.contains('*'), ..TraceHop::default() };
        for f in &fields[1..] {
            if verify::parse_ip(f).is_some() {
                hop.hosts.push((*f).to_string());
            } else if f.ends_with("ms") {
                hop.latency = (*f).to_string();
            }
        }
        hops.push(hop);
    }
    hops
}

/// Go's `realTLSProber.ProbeTLS`: the handshake through the probe source, explained against its
/// trust store at the clock's time.
fn probe_tls(s: &Seams<'_>, host: &str, port: i64, timeout: Duration) -> TlsProbe {
    let h = s.probes.handshake(host, port, timeout, s.clock);
    let now = s.clock.now();
    let verify = |chain: &[x509::Certificate]| s.probes.verify(s.net.os, chain, host, now, s.tz);
    probe_from_handshake(host, &h, &verify, now, s.affected)
}

fn findings(report: &Report) -> Vec<Finding> {
    let mut out = Vec::new();
    let f = |severity: &str, title: &str, detail: String| Finding { severity: severity.into(), title: title.into(), detail };
    if report.processes.is_empty() && (!report.app_path.is_empty() || report.pid > 0 || !report.command.is_empty()) {
        out.push(f("warning", "no matching running process", "diagnosis may only reflect explicit targets and host network state".into()));
    }
    if report.connections.is_empty() && !report.processes.is_empty() {
        out.push(f("info", "matched app has no active network sockets", String::new()));
    }
    if let Some(b) = bandwidth_finding(report) {
        out.push(b);
    }
    let proxy = &report.network.proxy;
    if !proxy.is_unset() {
        out.push(f("info", "system proxy configured", proxy_detail(proxy)));
        let raw = format!("{} {} {}", proxy.http, proxy.https, proxy.socks).to_lowercase();
        if raw.contains("zscaler") || raw.contains("zscloud") {
            out.push(f("info", "zscaler-like proxy configured", proxy_detail(proxy)));
        }
    }
    if report.network.vpn_active {
        out.push(f("info", "vpn/tunnel interfaces active", report.network.vpn_interfaces.join(", ")));
    }
    for ep in &report.endpoints {
        endpoint_findings(ep, &mut out);
    }
    out
}

fn endpoint_findings(ep: &EndpointDiagnosis, out: &mut Vec<Finding>) {
    let f = |severity: &str, title: &str, detail: String| Finding { severity: severity.into(), title: title.into(), detail };
    if !ep.dns.ok {
        out.push(f("warning", "dns lookup failed", format!("{}: {}", ep.host, ep.dns.error)));
    }
    if ep.dns.query_ms >= SLOW_DNS_MS {
        out.push(f("warning", "slow dns lookup", format!("{} query_ms={}", ep.host, ep.dns.query_ms)));
    }
    if ep.traceroute.hops.last().is_some_and(|h| h.timeout) {
        out.push(f("info", "traceroute has unanswered hops", ep.host.clone()));
    }
    for port in &ep.ports {
        port_findings(&ep.host, port, out);
    }
}

fn port_findings(host: &str, port: &PortDiagnosis, out: &mut Vec<Finding>) {
    let f = |severity: &str, title: &str, detail: String| Finding { severity: severity.into(), title: title.into(), detail };
    let p = port.port;
    if !port.tcp.ok {
        out.push(f("warning", "tcp connect failed", format!("{host}:{p} {}", port.tcp.error)));
    }
    if port.tcp.ok && port.tcp.duration_ms >= SLOW_TCP_MS {
        out.push(f("warning", "slow tcp connect", format!("{host}:{p} connect_ms={}", port.tcp.duration_ms)));
    }
    let Some(tls) = &port.tls else { return };
    if tls.ok && tls.duration_ms >= SLOW_TLS_MS {
        out.push(f("warning", "slow tls handshake", format!("{host}:{p} tls_ms={}", tls.duration_ms)));
    }
    if tls.compromised_ca {
        out.push(f(
            "high",
            "tls chain includes a compromised CA",
            format!(
                "{host}:{p} {}. Update OS/browser trust stores and reissue the certificate from an unaffected CA.",
                tls.compromised_ca_detail
            ),
        ));
    }
    if tls.zscaler_hint {
        out.push(f("info", "zscaler tls issuer/subject observed", host.to_string()));
    }
}

fn bandwidth_finding(report: &Report) -> Option<Finding> {
    let app: BTreeSet<i64> = report.processes.iter().map(|p| p.pid).collect();
    let app_bytes: i64 = report.throughput.iter().map(throughput_total).sum();
    report.top_throughput.iter().filter(|row| !app.contains(&row.pid)).find_map(|row| {
        let total = throughput_total(row);
        (total > 0 && (app_bytes == 0 || total >= app_bytes * 4)).then(|| Finding {
            severity: "info".into(),
            title: "other process dominates current network throughput".into(),
            detail: format!("pid={} {} total={total} B/s diagnosed_app_total={app_bytes} B/s", row.pid, row.command),
        })
    })
}

fn proxy_detail(p: &ProxyConfig) -> String {
    let mut parts = Vec::new();
    if !p.http.is_empty() {
        parts.push(format!("http={}", p.http));
    }
    if !p.https.is_empty() {
        parts.push(format!("https={}", p.https));
    }
    if !p.socks.is_empty() {
        parts.push(format!("socks={}", p.socks));
    }
    parts.join(" ")
}

#[cfg(test)]
mod tests;
