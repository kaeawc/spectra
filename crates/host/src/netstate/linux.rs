//! The Linux backend (Go's `netstate/linux.go`): `/proc/net/route`, `/etc/resolv.conf` and
//! `/sys/class/net` through the [`Fs`], the proxy variables through the [`Env`], and the socket
//! tables from netlink `sock_diag` (`super::sockdiag`), falling back to `ss` through the
//! [`Runner`] where netlink is unavailable (a seccomp sandbox, a kernel without `inet_diag`).

use std::path::Path;

use spectra_base::env::Env;
use spectra_base::fs::Fs;
use spectra_base::proc::{Cmd, Runner};

use super::{HOSTS_DEFAULTS_LINUX, Host, ListeningPort, ProxyConfig, State, ToolError, atoi_lossy, read_hosts_overrides, tool_output};

/// Go's `collectLinux`. Per-process throughput has no unprivileged source on Linux, so it is
/// left empty.
pub(super) fn collect_linux(h: &Host<'_>) -> State {
    let mut s = State::default();
    if let Some(data) = h.read("/proc/net/route") {
        (s.default_route_iface, s.default_route_gw) = parse_proc_net_route(&String::from_utf8_lossy(&data));
    }
    if let Some(data) = h.read("/etc/resolv.conf") {
        s.dns_servers = parse_resolv_conf(&String::from_utf8_lossy(&data));
    }
    s.proxy = proxy_from_env(h.env);
    s.hosts_overrides = read_hosts_overrides(h.fs, "/etc/hosts", HOSTS_DEFAULTS_LINUX);
    s.listening_ports = collect_linux_listeners(h);
    s.vpn_interfaces = linux_vpn_interfaces(h.fs, "/sys/class/net");
    s.vpn_active = !s.vpn_interfaces.is_empty();
    s.established_connections_count = match super::sockdiag::established_count(h.kernel) {
        Ok(n) => n,
        Err(_) => h.run("ss", &["-tan"]).map_or(0, |out| count_ss_established(&String::from_utf8_lossy(&out))),
    };
    s
}

/// Go's `parseProcNetRoute`, extended: the interface and gateway of the up (`RTF_UP`) default
/// route with the lowest metric; the first row wins a tie.
pub fn parse_proc_net_route(data: &str) -> (String, String) {
    let mut best: Option<(u64, &str, &str)> = None;
    for line in data.split('\n').skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 || fields[1] != "00000000" {
            continue;
        }
        // Columns: Iface Destination Gateway Flags RefCnt Use Metric Mask.
        if let Some(flags) = fields.get(3).and_then(|f| u32::from_str_radix(f, 16).ok())
            && flags & RTF_UP == 0
        {
            continue;
        }
        if fields.get(7).is_some_and(|m| *m != "00000000") {
            continue;
        }
        let metric = fields.get(6).and_then(|m| m.parse::<u64>().ok()).unwrap_or(0);
        if best.is_none_or(|(m, _, _)| metric < m) {
            best = Some((metric, fields[0], fields[2]));
        }
    }
    best.map_or_else(|| (String::new(), String::new()), |(_, iface, gw)| (iface.to_string(), hex_le_to_ipv4(gw)))
}

/// `RTF_UP` in the `Flags` column of `/proc/net/route`.
const RTF_UP: u32 = 0x1;

/// Go's `hexLEToIPv4`: an 8-digit little-endian hex IPv4 address, dotted; empty when malformed
/// or unspecified.
pub fn hex_le_to_ipv4(h: &str) -> String {
    if h.len() != 8 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return String::new();
    }
    let b: Vec<u8> = (0..4).filter_map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).ok()).collect();
    if b.iter().all(|&x| x == 0) {
        return String::new();
    }
    format!("{}.{}.{}.{}", b[3], b[2], b[1], b[0])
}

/// Go's `parseResolvConf`: the unique nameserver addresses.
pub fn parse_resolv_conf(data: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in data.split('\n') {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(rest) = line.strip_prefix("nameserver") else { continue };
        // glibc ends the value at the first `#` or `;`, then at whitespace.
        let value = rest.split(['#', ';']).next().unwrap_or_default();
        let ip = value.split_whitespace().next().unwrap_or_default();
        if !ip.is_empty() && !out.iter().any(|s| s == ip) {
            out.push(ip.to_string());
        }
    }
    out
}

/// Go's `proxyFromEnv`: the conventional proxy variables, lower case first.
pub fn proxy_from_env(env: &dyn Env) -> ProxyConfig {
    let first = |keys: &[&str]| keys.iter().find_map(|k| env.var(k).filter(|v| !v.is_empty())).unwrap_or_default();
    ProxyConfig {
        http: first(&["http_proxy", "HTTP_PROXY"]),
        https: first(&["https_proxy", "HTTPS_PROXY"]),
        socks: first(&["all_proxy", "ALL_PROXY"]),
    }
}

fn collect_linux_listeners(h: &Host<'_>) -> Vec<ListeningPort> {
    if let Ok(ports) = super::sockdiag::listeners(h.kernel, h.fs, "/proc") {
        return ports;
    }
    let mut ports = Vec::new();
    if let Some(out) = h.run("ss", &["-tlnp"]) {
        ports.extend(parse_ss_listen(&String::from_utf8_lossy(&out), "tcp"));
    }
    if let Some(out) = h.run("ss", &["-ulnp"]) {
        ports.extend(parse_ss_listen(&String::from_utf8_lossy(&out), "udp"));
    }
    ports
}

/// Every `"name",pid=N` of an ss `users:(...)` field (Go's `ssProcessRe`).
fn ss_processes(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let b = s.as_bytes();
    let mut i = 0;
    while let Some(off) = s[i..].find('"') {
        let start = i + off + 1;
        let Some(len) = s[start..].find('"') else { break };
        let name_end = start + len;
        // `[^"]+`: at least one character.
        if len > 0 && s[name_end + 1..].starts_with(",pid=") {
            let digits_start = name_end + 6;
            let digits = b[digits_start..].iter().take_while(|c| c.is_ascii_digit()).count();
            if digits > 0 {
                out.push((s[start..name_end].to_string(), s[digits_start..digits_start + digits].to_string()));
                i = digits_start + digits;
                continue;
            }
        }
        // No match starting at this quote: the regexp tries the next one.
        i = start;
    }
    out
}

/// Go's `parseSSListen`: `State Recv-Q Send-Q Local:Port Peer:Port [Process]` rows.
pub fn parse_ss_listen(out: &str, proto: &str) -> Vec<ListeningPort> {
    let mut ports = Vec::new();
    for (i, line) in out.split('\n').enumerate() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 5 {
            continue;
        }
        if i == 0 && fields[0].eq_ignore_ascii_case("state") {
            continue;
        }
        let Some((local, port)) = split_host_port(fields[3]) else { continue };
        let mut lp = ListeningPort { port, proto: proto.to_string(), local_addr: local, ..ListeningPort::default() };
        if fields.len() >= 6
            && let Some((name, pid)) = ss_processes(&fields[5..].join(" ")).into_iter().next()
        {
            lp.command = name;
            lp.pid = atoi_lossy(&pid);
        }
        ports.push(lp);
    }
    ports
}

/// One TCP socket's cumulative counters from `ss -tinpeH`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SocketBytes {
    pub pid: i64,
    pub command: String,
    pub state: String,
    /// The kernel socket identity from ss's `sk:` field, empty when ss prints none.
    pub cookie: String,
    pub local_addr: String,
    pub remote_addr: String,
    /// `bytes_received`.
    pub bytes_in: i64,
    /// `bytes_acked`.
    pub bytes_out: i64,
}

/// Go's `SocketBytesArgs`.
pub const SOCKET_BYTES_ARGS: &[&str] = &["-tinpeH"];

/// Go's `CollectSocketBytes`: per-socket TCP counters. `template` carries the timeout and
/// cancel token; its name and arguments are replaced.
pub fn collect_socket_bytes(runner: &dyn Runner, template: &Cmd) -> Result<Vec<SocketBytes>, ToolError> {
    let mut cmd = template.clone();
    cmd.name = "ss".to_string();
    cmd.args = SOCKET_BYTES_ARGS.iter().map(|s| (*s).to_string()).collect();
    let out = tool_output(runner, &cmd).map_err(|e| ToolError { missing: e.missing, message: format!("ss: {}", e.message) })?;
    Ok(parse_ss_tcp_info(&String::from_utf8_lossy(&out)))
}

/// Go's `parseSSTCPInfo`: a socket line in column 0 followed by its indented `tcp_info` line.
/// Sockets without `users:` are skipped; a shared socket goes to the lowest pid.
pub fn parse_ss_tcp_info(out: &str) -> Vec<SocketBytes> {
    let mut records: Vec<Vec<&str>> = Vec::new();
    for line in out.split('\n') {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.is_empty() {
            continue;
        }
        let indented = line.starts_with(' ') || line.starts_with('\t');
        match records.last_mut() {
            Some(last) if indented => last.extend(fields),
            _ => records.push(fields),
        }
    }
    records.iter().filter_map(|r| parse_ss_tcp_record(r)).collect()
}

fn parse_ss_tcp_record(fields: &[&str]) -> Option<SocketBytes> {
    if fields.len() < 5 {
        return None;
    }
    let mut s = SocketBytes {
        state: fields[0].to_string(),
        local_addr: fields[3].to_string(),
        remote_addr: fields[4].to_string(),
        ..SocketBytes::default()
    };
    for (name, pid) in ss_processes(&fields[5..].join(" ")) {
        let Ok(pid) = crate::goerr::parse_int(&pid) else { continue };
        if pid <= 0 {
            continue;
        }
        if s.pid == 0 || pid < s.pid {
            (s.pid, s.command) = (pid, name);
        }
    }
    if s.pid == 0 {
        return None;
    }
    for f in &fields[5..] {
        s.note_field(f);
    }
    Some(s)
}

impl SocketBytes {
    /// Go's `noteField`: the counters from tcp_info and the cookie from `-e`; the last hex `sk:`
    /// wins.
    fn note_field(&mut self, f: &str) {
        if let Some(v) = f.strip_prefix("bytes_acked:") {
            self.bytes_out = parse_counter(v);
        } else if let Some(v) = f.strip_prefix("bytes_received:") {
            self.bytes_in = parse_counter(v);
        } else if let Some(v) = f.strip_prefix("sk:").filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_hexdigit())) {
            self.cookie = v.to_string();
        }
    }
}

fn parse_counter(s: &str) -> i64 {
    crate::goerr::parse_int(s).ok().filter(|&n| n >= 0).unwrap_or(0)
}

/// Go's `splitHostPort` (netstate): `addr:port` on the last `:`; an empty or `*` host is `*`.
fn split_host_port(s: &str) -> Option<(String, i64)> {
    let idx = s.rfind(':')?;
    if idx == s.len() - 1 {
        return None;
    }
    let p = crate::goerr::parse_int(&s[idx + 1..]).ok().filter(|&p| p > 0)?;
    // ss prints IPv6 as `[::]` and link-local or loopback addresses with a `%iface` scope id.
    // The scope id sits outside the brackets (`[fe80::1]%eth0:546`), so cut it before unbracketing.
    let host = s[..idx].split('%').next().unwrap_or_default();
    let host = host.trim_start_matches('[').trim_end_matches(']');
    Some((if host.is_empty() || host == "*" { "*".to_string() } else { host.to_string() }, p))
}

/// Go's `countSSEstablished`: the `ESTAB` rows of `ss -tan`.
pub fn count_ss_established(out: &str) -> i64 {
    let mut count = 0;
    for (i, line) in out.split('\n').enumerate() {
        let Some(first) = line.split_whitespace().next() else { continue };
        if i == 0 && first.eq_ignore_ascii_case("state") {
            continue;
        }
        if first == "ESTAB" {
            count += 1;
        }
    }
    count
}

/// Go's `linuxVPNInterfaces`: tunnel interfaces under `sys_class_net` that are not `down`
/// (tun devices often report `unknown` while up).
pub fn linux_vpn_interfaces(fs: &dyn Fs, sys_class_net: &str) -> Vec<String> {
    let Ok(entries) = fs.read_dir(Path::new(sys_class_net)) else { return Vec::new() };
    entries
        .into_iter()
        .filter(|e| is_vpn_iface_name(&e.name))
        .filter(|e| {
            let state = fs
                .read(&Path::new(sys_class_net).join(&e.name).join("operstate"))
                .map(|b| String::from_utf8_lossy(&b).trim().to_string())
                .unwrap_or_else(|_| "unknown".to_string());
            state != "down"
        })
        .map(|e| e.name)
        .collect()
}

fn is_vpn_iface_name(name: &str) -> bool {
    ["tun", "tap", "wg", "ppp", "tailscale"].iter().any(|p| name.starts_with(p)) || name == "utun"
}
