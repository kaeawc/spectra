//! A point-in-time snapshot of the machine's network configuration (Go's `internal/netstate`):
//! default route, DNS resolvers, proxy settings, `/etc/hosts` overrides, listening ports, VPN
//! tunnels and per-process throughput.
//!
//! macOS runs `route`, `scutil`, `lsof`, `ifconfig` and `nettop` through the [`Runner`]; Linux
//! reads `/proc/net/route`, `/etc/resolv.conf` and `/sys/class/net` through the [`Fs`] and the
//! socket tables through netlink `sock_diag` ([`Kernel`]), running `ss` only where netlink is
//! unavailable. Every source is best effort: a failed command or a missing file leaves its field empty.
//! All collection is user-privilege, read-only, no network I/O.

mod connections;
mod csv;
mod linux;
mod sockdiag;

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::Path;

use serde::{Deserialize, Serialize};
use spectra_base::env::Env;
use spectra_base::fs::Fs;
use spectra_base::gojson;
use spectra_base::hostos::Kind;
use spectra_base::proc::{Cmd, RunError, Runner};
use spectra_sys::kernel::Kernel;

use crate::cmdrun;

pub use connections::{
    AttributedConnection, Connection, collect_connections, group_connections_by_app, parse_lsof_connections, parse_netstat_connections,
};
pub use linux::{
    SOCKET_BYTES_ARGS, SocketBytes, collect_socket_bytes, count_ss_established, hex_le_to_ipv4, linux_vpn_interfaces, parse_proc_net_route,
    parse_resolv_conf, parse_ss_listen, parse_ss_tcp_info, proxy_from_env,
};

/// The NetworkState slice of a Spectra snapshot. It reads back from that JSON (the Go daemon's
/// `network.current` answers in it), a missing field, or a nil list, at its zero value.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub default_route_iface: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub default_route_gw: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub dns_servers: Vec<String>,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub proxy: ProxyConfig,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub hosts_overrides: Vec<HostsEntry>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub listening_ports: Vec<ListeningPort>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub established_connections_count: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub process_throughput: Vec<Throughput>,
    /// At least one tunnel interface is up with an address (macOS: a `utun*` with `inet`).
    pub vpn_active: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub vpn_interfaces: Vec<String>,
}

/// The system HTTP/HTTPS/SOCKS proxy configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyConfig {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub http: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub https: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub socks: String,
}

impl ProxyConfig {
    /// No proxy of any kind is set.
    pub fn is_unset(&self) -> bool {
        self.http.is_empty() && self.https.is_empty() && self.socks.is_empty()
    }
}

/// One non-default line from `/etc/hosts`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HostsEntry {
    pub ip: String,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub names: Vec<String>,
}

/// One TCP/UDP socket bound and listening.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ListeningPort {
    pub port: i64,
    /// `tcp` or `udp`.
    pub proto: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub local_addr: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub pid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub command: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub user: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub app_path: String,
}

/// A per-process network throughput sample from `nettop`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Throughput {
    pub pid: i64,
    pub command: String,
    pub bytes_in_per_sec: i64,
    pub bytes_out_per_sec: i64,
}

/// Where the collectors read on-disk state and the environment (Go's `netstate.Host` with the
/// OS it runs on).
#[derive(Clone, Copy)]
pub struct Host<'a> {
    /// [`Kind::Unknown`] means the host.
    pub os: Kind,
    pub runner: &'a dyn Runner,
    pub fs: &'a dyn Fs,
    pub env: &'a dyn Env,
    /// Linux socket tables; [`spectra_sys::kernel::NoKernel`] makes the collector run `ss`.
    pub kernel: &'a dyn Kernel,
}

impl Host<'_> {
    /// Go's `CmdRunner`: stdout when the command exited 0.
    pub(crate) fn run(&self, name: &str, args: &[&str]) -> Option<Vec<u8>> {
        cmdrun::succeeded(self.runner, name, args)
    }

    pub(crate) fn read(&self, path: &str) -> Option<Vec<u8>> {
        self.fs.read(Path::new(path)).ok()
    }
}

/// Go's `Collect`: the network state for `h.os`. Any sub-command failure is absorbed.
pub fn collect(h: &Host<'_>) -> State {
    if h.os.resolve() == Kind::Linux {
        return linux::collect_linux(h);
    }
    let conns = collect_connections(h.runner);
    collect_with_connections(h, &conns)
}

/// Go's `CollectWithConnections`: [`collect`] reusing an already gathered socket list for the
/// established-connection count.
pub fn collect_with_connections(h: &Host<'_>, conns: &[Connection]) -> State {
    if h.os.resolve() == Kind::Linux {
        return linux::collect_linux(h);
    }
    let mut s = State::default();
    if let Some(out) = h.run("route", &["-n", "get", "default"]) {
        (s.default_route_iface, s.default_route_gw) = parse_route(&String::from_utf8_lossy(&out));
    }
    if let Some(out) = h.run("scutil", &["--dns"]) {
        s.dns_servers = parse_dns(&String::from_utf8_lossy(&out));
    }
    if let Some(out) = h.run("scutil", &["--proxy"]) {
        s.proxy = parse_proxy(&String::from_utf8_lossy(&out));
    }
    s.hosts_overrides = read_hosts_overrides(h.fs, "/etc/hosts", HOSTS_DEFAULTS_DARWIN);
    if let Some(out) = h.run("lsof", &["-i", "-P", "-n", "-sTCP:LISTEN"]) {
        s.listening_ports = parse_lsof_listen(&String::from_utf8_lossy(&out));
    }
    if let Some(out) = h.run("ifconfig", &[]) {
        s.vpn_interfaces = parse_vpn_interfaces(&String::from_utf8_lossy(&out));
        s.vpn_active = !s.vpn_interfaces.is_empty();
    }
    s.established_connections_count = count_established_connections(conns);
    s.process_throughput = collect_throughput(h.runner);
    s
}

fn count_established_connections(conns: &[Connection]) -> i64 {
    conns.iter().filter(|c| c.proto == "tcp" && c.state == "established").count() as i64
}

/// The `nettop` arguments of [`collect_throughput`]: two CSV samples in delta mode.
pub const THROUGHPUT_ARGS: &[&str] = &["-P", "-L", "2", "-x", "-d", "-J", "bytes_in,bytes_out", "-t", "external"];

/// Go's `CollectThroughput`: per-process external-interface throughput from the final of two
/// `nettop` samples (the first is cumulative since process start on some macOS releases), only
/// the rows that moved bytes.
pub fn collect_throughput(runner: &dyn Runner) -> Vec<Throughput> {
    let Some(out) = cmdrun::succeeded(runner, "nettop", THROUGHPUT_ARGS) else { return Vec::new() };
    parse_nettop_throughput(&String::from_utf8_lossy(&out))
        .into_iter()
        .filter(|r| r.bytes_in_per_sec > 0 || r.bytes_out_per_sec > 0)
        .collect()
}

/// The external-interface bytes one process moved during one interval.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcessBytes {
    pub pid: i64,
    pub command: String,
    pub bytes_in: i64,
    pub bytes_out: i64,
}

/// Go's `ProcessBytesArgs`: the `nettop` invocation for an interval of `secs` whole seconds. In
/// delta mode (`-d`) the second block is what every flow moved during the delay, including
/// flows that closed in it.
pub fn process_bytes_args(secs: i64) -> Vec<String> {
    ["-P", "-x", "-d", "-L", "2", "-s"]
        .iter()
        .map(|s| (*s).to_string())
        .chain([secs.to_string()])
        .chain(["-J", "bytes_in,bytes_out", "-t", "external"].iter().map(|s| (*s).to_string()))
        .collect()
}

/// Why a sampling tool produced no counters.
#[derive(Debug)]
pub struct ToolError {
    /// The tool is not installed (Go's `exec.ErrNotFound`).
    pub missing: bool,
    /// Go's error text.
    pub message: String,
}

/// Go's text for an error from `proc.Output(ctx, r, name, args...)`.
pub fn go_output_error(e: &RunError) -> ToolError {
    match e {
        RunError::Spawn { cmd, source } => {
            let name = cmd.split(' ').next().unwrap_or_default();
            if source.kind() == std::io::ErrorKind::NotFound {
                return ToolError { missing: true, message: format!("exec: \"{name}\": executable file not found in $PATH") };
            }
            // A replayed recording carries Go's own text.
            let message = source.to_string();
            ToolError { missing: message.contains("executable file not found"), message }
        }
        RunError::TimedOut { .. } | RunError::Cancelled { .. } => ToolError { missing: false, message: "signal: killed".to_string() },
        other => ToolError { missing: false, message: other.to_string() },
    }
}

/// Go's `proc.Output`: stdout, or the error text for a failed start or a non-zero exit.
pub(crate) fn tool_output(runner: &dyn Runner, cmd: &Cmd) -> Result<Vec<u8>, ToolError> {
    spectra_base::proc::output(runner, cmd).map_err(|e| go_output_error(&e))
}

/// Go's `CollectProcessBytes`: `nettop` for one interval (rounded up to whole seconds, at least
/// one, since nettop's `-s` takes whole seconds) and the bytes each process moved in it.
/// `template` carries the timeout and cancel token the caller wants; its name and arguments are
/// replaced.
pub fn collect_process_bytes(runner: &dyn Runner, interval: std::time::Duration, template: &Cmd) -> Result<Vec<ProcessBytes>, ToolError> {
    let nanos = i64::try_from(interval.as_nanos()).unwrap_or(i64::MAX);
    let secs = (nanos / 1_000_000_000 + i64::from(nanos % 1_000_000_000 != 0)).max(1);
    let mut cmd = template.clone();
    cmd.name = "nettop".to_string();
    cmd.args = process_bytes_args(secs);
    let out = tool_output(runner, &cmd).map_err(|e| ToolError { missing: e.missing, message: format!("nettop: {}", e.message) })?;
    let blocks = parse_nettop_blocks(&String::from_utf8_lossy(&out));
    if blocks.len() < 2 {
        return Err(ToolError { missing: false, message: format!("nettop: want 2 sample blocks, got {}", blocks.len()) });
    }
    Ok(blocks[1]
        .iter()
        .map(|r| ProcessBytes { pid: r.pid, command: r.command.clone(), bytes_in: r.bytes_in_per_sec, bytes_out: r.bytes_out_per_sec })
        .collect())
}

fn is_header(record: &[String]) -> bool {
    record[0].is_empty() && record[1] == "bytes_in" && record[2] == "bytes_out"
}

/// Go's `parseNettopBlocks`: the sample blocks of nettop's CSV, one per header line; an empty
/// block is kept.
pub fn parse_nettop_blocks(out: &str) -> Vec<Vec<Throughput>> {
    let mut blocks: Vec<Vec<Throughput>> = Vec::new();
    for record in csv::records(out) {
        if record.len() < 3 {
            continue;
        }
        if is_header(&record) {
            blocks.push(Vec::new());
            continue;
        }
        if let (Some(row), Some(last)) = (parse_nettop_throughput_row(&record), blocks.last_mut()) {
            last.push(row);
        }
    }
    blocks
}

/// Go's `parseNettopThroughput`: the rows of the last non-empty sample block.
pub fn parse_nettop_throughput(out: &str) -> Vec<Throughput> {
    let mut sample: Option<Vec<Throughput>> = None;
    let mut last: Vec<Throughput> = Vec::new();
    for record in csv::records(out) {
        if record.len() < 3 {
            continue;
        }
        if is_header(&record) {
            if let Some(s) = sample.take() {
                last = s;
            }
            continue;
        }
        if let Some(row) = parse_nettop_throughput_row(&record) {
            sample.get_or_insert_with(Vec::new).push(row);
        }
    }
    sample.unwrap_or(last)
}

fn parse_nettop_throughput_row(record: &[String]) -> Option<Throughput> {
    let (command, pid) = split_nettop_process(&record[0])?;
    let bytes_in = crate::goerr::parse_int(record[1].trim()).ok()?;
    let bytes_out = crate::goerr::parse_int(record[2].trim()).ok()?;
    Some(Throughput { pid, command, bytes_in_per_sec: bytes_in, bytes_out_per_sec: bytes_out })
}

/// Go's `splitNettopProcess`: `name.pid`, the name possibly containing dots.
fn split_nettop_process(raw: &str) -> Option<(String, i64)> {
    let raw = raw.trim();
    let idx = raw.rfind('.')?;
    if idx == 0 || idx == raw.len() - 1 {
        return None;
    }
    let pid = crate::goerr::parse_int(&raw[idx + 1..]).ok().filter(|&p| p > 0)?;
    Some((raw[..idx].to_string(), pid))
}

/// Go's `n, _ := strconv.Atoi(s)`: 0 for a syntax error, the clamped limit when out of range.
pub(crate) fn atoi_lossy(s: &str) -> i64 {
    crate::goerr::parse_int(s).unwrap_or_else(|e| e.value)
}

/// Go's `parseRoute`: the interface and gateway of `route -n get default`.
pub fn parse_route(out: &str) -> (String, String) {
    let (mut iface, mut gw) = (String::new(), String::new());
    for line in out.split('\n') {
        if let Some((k, v)) = line.trim().split_once(':') {
            match k.trim() {
                "interface" => iface = v.trim().to_string(),
                "gateway" => gw = v.trim().to_string(),
                _ => {}
            }
        }
    }
    (iface, gw)
}

/// Go's `parseDNS`: the unique `nameserver[n] : addr` values of `scutil --dns`, in order.
pub fn parse_dns(out: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut result = Vec::new();
    for line in out.split('\n') {
        let line = line.trim();
        if !line.starts_with("nameserver") {
            continue;
        }
        let Some((_, v)) = line.split_once(':') else { continue };
        let ip = v.trim();
        if !ip.is_empty() && seen.insert(ip.to_string()) {
            result.push(ip.to_string());
        }
    }
    result
}

/// Go's `parseProxy`: the enabled HTTP, HTTPS and SOCKS proxies of `scutil --proxy`.
pub fn parse_proxy(out: &str) -> ProxyConfig {
    let kv = scutil_kv(out);
    let get = |k: &str| kv.get(k).map(String::as_str).unwrap_or_default();
    let proxy = |kind: &str| {
        if get(&format!("{kind}Enable")) == "1" {
            format!("{}{}", get(&format!("{kind}Proxy")), port_suffix(get(&format!("{kind}Port"))))
        } else {
            String::new()
        }
    };
    ProxyConfig { http: proxy("HTTP"), https: proxy("HTTPS"), socks: proxy("SOCKS") }
}

fn port_suffix(port: &str) -> String {
    if port.is_empty() || port == "0" { String::new() } else { format!(":{port}") }
}

/// Go's `scutilKV`: `Key : Value` lines, the last of a repeated key winning.
fn scutil_kv(out: &str) -> BTreeMap<String, String> {
    out.split('\n').filter_map(|line| line.trim().split_once(':').map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))).collect()
}

/// Stock `/etc/hosts` addresses keyed by canonical IP (Go's `hostsDefaults`). `None` skips the
/// line whatever it names; `Some(aliases)` only when every name on it is one of them.
pub type HostsDefaults = &'static [(&'static str, Option<&'static [&'static str]>)];

/// The stock macOS `/etc/hosts` IPs.
pub const HOSTS_DEFAULTS_DARWIN: HostsDefaults = &[("127.0.0.1", None), ("255.255.255.255", None), ("::1", None), ("fe80::1%lo0", None)];

/// The stock entries on common Linux distributions; the well-known IPv6 addresses only with
/// their stock aliases.
pub const HOSTS_DEFAULTS_LINUX: HostsDefaults = &[
    ("127.0.0.1", Some(&["localhost", "localhost.localdomain", "localhost4", "localhost4.localdomain4"])),
    ("127.0.1.1", None),
    (
        "::1",
        Some(&[
            "localhost",
            "ip6-localhost",
            "ip6-loopback",
            "ipv6-localhost",
            "ipv6-loopback",
            "localhost.localdomain",
            "localhost6",
            "localhost6.localdomain6",
        ]),
    ),
    ("fe00::", Some(&["ip6-localnet"])),
    ("ff00::", Some(&["ip6-mcastprefix"])),
    ("ff02::1", Some(&["ip6-allnodes"])),
    ("ff02::2", Some(&["ip6-allrouters"])),
    ("ff02::3", Some(&["ip6-allhosts"])),
];

/// Go's `net.ParseIP(s).String()`, or `None` when `s` is not an IP (an IPv4-mapped IPv6
/// address prints as IPv4, as in Go).
pub fn canonical_ip(s: &str) -> Option<String> {
    let ip: IpAddr = s.parse().ok()?;
    Some(match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or_else(|| v6.to_string(), |v4| v4.to_string()),
        IpAddr::V4(v4) => v4.to_string(),
    })
}

/// Go's `hostsDefaults.isDefault`.
fn is_default(defaults: HostsDefaults, ip: &str, names: &[String]) -> bool {
    let key = canonical_ip(ip).unwrap_or_else(|| ip.to_string());
    let Some((_, aliases)) = defaults.iter().find(|(k, _)| *k == key) else { return false };
    match aliases {
        None => true,
        Some(aliases) => names.iter().all(|n| aliases.iter().any(|a| a.eq_ignore_ascii_case(n) || unicode_fold_eq(a, n))),
    }
}

/// Go's `strings.EqualFold` beyond ASCII.
fn unicode_fold_eq(a: &str, b: &str) -> bool {
    a.chars().flat_map(char::to_lowercase).eq(b.chars().flat_map(char::to_lowercase))
}

/// Go's `readHostsOverrides`: the non-default, non-comment lines of `path` (`#` starts a comment
/// anywhere on a line). A missing file is no entries.
pub fn read_hosts_overrides(fs: &dyn Fs, path: &str, defaults: HostsDefaults) -> Vec<HostsEntry> {
    let Ok(data) = fs.read(Path::new(path)) else { return Vec::new() };
    let text = String::from_utf8_lossy(&data);
    let mut entries = Vec::new();
    for line in scanner_lines(&text) {
        let line = line.split('#').next().unwrap_or_default().trim();
        let fields: Vec<String> = line.split_whitespace().map(str::to_string).collect();
        if fields.len() < 2 {
            continue;
        }
        if is_default(defaults, &fields[0], &fields[1..]) {
            continue;
        }
        entries.push(HostsEntry { ip: fields[0].clone(), names: fields[1..].to_vec() });
    }
    entries
}

/// Go's `bufio.Scanner` lines: split on `\n`, one trailing `\r` dropped, no empty last line.
fn scanner_lines(text: &str) -> impl Iterator<Item = &str> {
    let body = text.strip_suffix('\n').unwrap_or(text);
    let mut lines: Vec<&str> = if text.is_empty() { Vec::new() } else { body.split('\n').collect() };
    for l in &mut lines {
        *l = l.strip_suffix('\r').unwrap_or(l);
    }
    lines.into_iter()
}

/// Go's `lsofNodeIndex`: the first `TCP` or `UDP` field.
pub(crate) fn lsof_node_index(fields: &[&str]) -> Option<usize> {
    fields.iter().position(|f| f.eq_ignore_ascii_case("tcp") || f.eq_ignore_ascii_case("udp"))
}

/// Go's `parseLSOFListen`: listening sockets of `lsof -i -P -n -sTCP:LISTEN`, deduplicated by
/// protocol, pid, address and port.
pub fn parse_lsof_listen(out: &str) -> Vec<ListeningPort> {
    let mut ports = Vec::new();
    let mut seen = BTreeSet::new();
    for line in out.split('\n') {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 9 {
            continue;
        }
        let Some(node) = lsof_node_index(&fields).filter(|&i| i + 1 < fields.len()) else { continue };
        let state = fields.get(node + 2).copied().unwrap_or_default();
        let name = fields[node + 1];
        if !(name.contains("(LISTEN)") || state == "(LISTEN)") {
            continue;
        }
        let Some((local, port)) = parse_listen_addr(name) else { continue };
        let pid = atoi_lossy(fields[1]);
        let proto = fields[node].to_lowercase();
        if !seen.insert(format!("{proto}/{pid}/{local}/{port}")) {
            continue;
        }
        ports.push(ListeningPort {
            port,
            proto,
            local_addr: local,
            pid,
            command: fields[0].to_string(),
            user: fields[2].to_string(),
            app_path: String::new(),
        });
    }
    ports
}

fn parse_listen_addr(name: &str) -> Option<(String, i64)> {
    let addr = name.strip_suffix("(LISTEN)").unwrap_or(name).trim();
    let idx = addr.rfind(':')?;
    if idx == addr.len() - 1 {
        return None;
    }
    let port = parse_port(&addr[idx + 1..]);
    if port <= 0 {
        return None;
    }
    let local = addr[..idx].trim();
    Some((if local.is_empty() { "*".to_string() } else { local.to_string() }, port))
}

/// Go's `parsePort`: decimal digits only, wrapping like Go's `int` on overflow.
fn parse_port(s: &str) -> i64 {
    let mut n: i64 = 0;
    for c in s.chars() {
        let Some(d) = c.to_digit(10) else { return 0 };
        n = n.wrapping_mul(10).wrapping_add(i64::from(d));
    }
    n
}

/// Go's `parseVPNInterfaces`: the `utun*` interfaces of `ifconfig` whose block has an `inet `
/// line.
pub fn parse_vpn_interfaces(out: &str) -> Vec<String> {
    let mut active = Vec::new();
    let mut current = String::new();
    let mut has_inet = false;
    let mut commit = |current: &mut String, has_inet: &mut bool| {
        if !current.is_empty() && *has_inet {
            active.push(std::mem::take(current));
        }
        current.clear();
        *has_inet = false;
    };
    for line in out.split('\n') {
        if !line.is_empty() && !line.starts_with(' ') && !line.starts_with('\t') {
            commit(&mut current, &mut has_inet);
            if let Some(idx) = line.find(':').filter(|&i| i > 0) {
                let name = &line[..idx];
                if name.starts_with("utun") {
                    current = name.to_string();
                }
            }
            continue;
        }
        if !current.is_empty() && line.contains("inet ") {
            has_inet = true;
        }
    }
    commit(&mut current, &mut has_inet);
    active
}

#[cfg(test)]
mod tests;
