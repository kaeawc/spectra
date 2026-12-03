//! `spectra network` and its subcommands (`cmd/spectra/network.go`, `network_captive.go`,
//! `network_top.go`):
//!
//! - `network`: routes, DNS, VPN, proxies, `/etc/hosts` overrides, listening ports and
//!   per-process throughput ([`spectra_host::netstate`]);
//! - `network connections`: active sockets, filtered by protocol and state;
//! - `network captive`: the captive-portal probe, through `ctx.captive`;
//! - `network diagnose`: one app's sockets and bounded DNS, traceroute, TCP and TLS probes of
//!   its endpoints, through `ctx.netdiag` ([`spectra_host::netdiag`]);
//! - `network top`: processes ranked by bytes moved over a window ([`spectra_host::nettop`]);
//! - `network capture summarize`: DNS, TLS ClientHello and HTTP/1.x metadata from a pcap file
//!   ([`spectra_host::netcap`]);
//! - `network capture start|stop`: a bounded tcpdump capture through the privileged helper
//!   (`ctx.helper`), filed in the artifact manifest;
//! - `network firewall`: the pf rules, through the privileged helper.

pub mod captive;
pub mod capture;
pub mod diagnose;
pub mod firewall;
pub mod top;

use std::io::Write;

use serde::Serialize;
use spectra_base::gojson::Encoder;
use spectra_host::gosort;
use spectra_host::netstate::{self, Connection, HostsEntry, ListeningPort, ProxyConfig, State, Throughput};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::FlagSet;
use crate::process::truncate;

/// The netstate seams of `ctx`.
pub fn host(ctx: &Ctx) -> netstate::Host<'_> {
    netstate::Host { os: ctx.os, runner: ctx.runner.as_ref(), fs: ctx.fs.as_ref(), env: ctx.env.as_ref(), kernel: ctx.kernel.as_ref() }
}

/// What [`crate::api::network`] reports: the network state for `ctx.os` (Go's
/// `netstate.Collect`).
pub fn collect(ctx: &Ctx) -> State {
    netstate::collect(&host(ctx))
}

/// What [`crate::api::network_connections`] reads (the flags of `spectra network connections`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConnectionsOptions {
    /// Only this protocol (`tcp`, `udp`; any case); empty keeps all.
    pub proto: String,
    /// Only this state (`established`...; any case); empty keeps all.
    pub state: String,
}

/// The active sockets matching `opts` (Go's `runNetworkConnections` filter).
pub fn collect_connections(ctx: &Ctx, opts: &ConnectionsOptions) -> Vec<Connection> {
    let (proto, state) = (opts.proto.to_lowercase(), opts.state.to_lowercase());
    netstate::collect_connections(ctx.runner.as_ref())
        .into_iter()
        .filter(|c| (opts.proto.is_empty() || c.proto == proto) && (opts.state.is_empty() || c.state == state))
        .collect()
}

/// The message Go prints when the privileged helper does not answer.
pub(crate) const HELPER_NOT_RUNNING: &str = "privileged helper not running; install with: sudo spectra install-helper";

/// A helper result as Go decodes it into `map[string]any`: every number a float64, so it
/// encodes as Go's float64 does.
pub(crate) fn go_any(v: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match v {
        Value::Number(n) => n.as_f64().and_then(serde_json::Number::from_f64).map_or(Value::Null, Value::Number),
        Value::Array(a) => Value::Array(a.iter().map(go_any).collect()),
        Value::Object(m) => Value::Object(m.iter().map(|(k, v)| (k.clone(), go_any(v))).collect()),
        other => other.clone(),
    }
}

/// [`go_any`] over a decoded result map; Go's nil map stays `None` (`null`).
pub(crate) fn go_map(m: Option<&spectra_host::helperclient::ResultMap>) -> Option<serde_json::Value> {
    m.map(|m| go_any(&serde_json::Value::Object(m.clone())))
}

/// Go's `json.NewEncoder(os.Stdout)` with `SetIndent("", "  ")`; the error is ignored, as Go does.
pub(crate) fn encode<T: Serialize + ?Sized>(out: &mut dyn Write, v: &T) {
    let _ = Encoder { indent: true, escape_html: true }.encode(out, v);
}

const USAGE: &str = "usage: spectra network [--json]
       spectra network connections|firewall|capture|diagnose|captive|top ...

  top    rank processes by bytes moved over a window (who is using the network now)

";

/// The `network` command.
pub const COMMAND: Command = Command::new("network", 70, "Show current network state (routes, DNS, VPN, proxy, listening ports)", run);

/// Go's `runNetwork`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        Some("connections") => return run_connections(cli, &args[1..]),
        Some("firewall") => return firewall::run(cli, &args[1..]),
        Some("capture") => return capture::run(cli, &args[1..]),
        Some("diagnose") => return diagnose::run(cli, &args[1..]),
        Some("captive") => return captive::run(cli, &args[1..]),
        Some("top") => return top::run(cli, &args[1..]),
        _ => {}
    }
    let mut fs = FlagSet::new("spectra network");
    fs.set_usage(Box::new(|fs, out| {
        let _ = out.write_all(USAGE.as_bytes());
        fs.print_defaults(out);
    }));
    let as_json = fs.bool("json", false, "Emit JSON instead of a human summary");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let state = crate::api::network(cli.ctx);
    if as_json.get() {
        encode(cli.stdout, &state);
        return 0;
    }
    let _ = write_state(cli.stdout, &state);
    0
}

/// Go's `runNetworkConnections`.
fn run_connections(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra network connections");
    let as_json = fs.bool("json", false, "Emit JSON instead of a human summary");
    let proto = fs.string("proto", "", "Filter by protocol: tcp or udp");
    let state = fs.string("state", "", "Filter by connection state (e.g. established)");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let conns = crate::api::network_connections(cli.ctx, ConnectionsOptions { proto: proto.get(), state: state.get() });
    if as_json.get() {
        // Go's nil slice when nothing matched.
        encode(cli.stdout, &(!conns.is_empty()).then_some(&conns));
        return 0;
    }
    let _ = write_connections(cli.stdout, &conns);
    0
}

fn write_connections(out: &mut dyn Write, conns: &[Connection]) -> std::io::Result<()> {
    if conns.is_empty() {
        return writeln!(out, "no connections");
    }
    writeln!(out, "{:<7}  {:<5}  {:<11}  {:<25}  {:<25}  COMMAND", "PID", "PROTO", "STATE", "LOCAL", "REMOTE")?;
    writeln!(out, "{}", "-".repeat(90))?;
    for c in conns {
        writeln!(
            out,
            "{:<7}  {:<5}  {:<11}  {:<25}  {:<25}  {}",
            c.pid,
            c.proto,
            state_or_dash(&c.state),
            truncate(&c.local_addr, 25),
            truncate(&c.remote_addr, 25),
            truncate(&c.command, 30)
        )?;
    }
    Ok(())
}

/// Go's `stateOrDash`.
pub fn state_or_dash(s: &str) -> &str {
    if s.is_empty() { "-" } else { s }
}

/// Go's `printNetworkState`.
pub fn write_state(out: &mut dyn Write, s: &State) -> std::io::Result<()> {
    writeln!(out, "=== Network state ===")?;
    write_overview(out, s)?;
    write_proxy(out, &s.proxy)?;
    write_hosts_overrides(out, &s.hosts_overrides)?;
    write_listening_ports(out, &s.listening_ports)?;
    write_process_throughput(out, &s.process_throughput)
}

/// Go's `printNetworkOverview`.
pub fn write_overview(out: &mut dyn Write, s: &State) -> std::io::Result<()> {
    if !s.default_route_iface.is_empty() {
        writeln!(out, "default route: {} via {}", s.default_route_iface, s.default_route_gw)?;
    }
    if s.established_connections_count > 0 {
        writeln!(out, "connections:   {} established", s.established_connections_count)?;
    }
    if s.vpn_active {
        writeln!(out, "vpn:           active ({})", s.vpn_interfaces.join(", "))?;
    } else {
        writeln!(out, "vpn:           inactive")?;
    }
    if !s.dns_servers.is_empty() {
        writeln!(out, "dns:           {}", s.dns_servers.join(", "))?;
    }
    if !s.process_throughput.is_empty() {
        writeln!(out, "throughput:    {} active processes", s.process_throughput.len())?;
    }
    Ok(())
}

fn write_proxy(out: &mut dyn Write, p: &ProxyConfig) -> std::io::Result<()> {
    if p.is_unset() {
        return Ok(());
    }
    writeln!(out)?;
    writeln!(out, "proxy:")?;
    if !p.http.is_empty() {
        writeln!(out, "  http:  {}", p.http)?;
    }
    if !p.https.is_empty() {
        writeln!(out, "  https: {}", p.https)?;
    }
    if !p.socks.is_empty() {
        writeln!(out, "  socks: {}", p.socks)?;
    }
    Ok(())
}

fn write_hosts_overrides(out: &mut dyn Write, hosts: &[HostsEntry]) -> std::io::Result<()> {
    if hosts.is_empty() {
        return Ok(());
    }
    writeln!(out)?;
    writeln!(out, "hosts overrides ({}):", hosts.len())?;
    for h in hosts {
        writeln!(out, "  {:<16}  {}", h.ip, h.names.join(" "))?;
    }
    Ok(())
}

fn write_listening_ports(out: &mut dyn Write, listening: &[ListeningPort]) -> std::io::Result<()> {
    if listening.is_empty() {
        return Ok(());
    }
    let mut ports = listening.to_vec();
    gosort::slice(&mut ports, |a, b| {
        if a.port != b.port {
            return a.port < b.port;
        }
        if a.local_addr != b.local_addr {
            return a.local_addr < b.local_addr;
        }
        a.pid < b.pid
    });
    writeln!(out)?;
    writeln!(out, "listening ports ({}):", ports.len())?;
    for p in &ports {
        let addr = if p.local_addr.is_empty() { String::new() } else { format!(" addr={}", p.local_addr) };
        let pid = if p.pid <= 0 { String::new() } else { format!(" pid={}", p.pid) };
        let cmd = if p.command.is_empty() { String::new() } else { format!(" cmd={}", truncate(&p.command, 24)) };
        let app = if p.app_path.is_empty() { String::new() } else { format!(" ({})", p.app_path) };
        writeln!(out, "  {}/{}{addr}{pid}{cmd}{app}", p.proto, p.port)?;
    }
    Ok(())
}

fn write_process_throughput(out: &mut dyn Write, rows: &[Throughput]) -> std::io::Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let mut sorted = rows.to_vec();
    gosort::slice(&mut sorted, |a, b| a.bytes_in_per_sec + a.bytes_out_per_sec > b.bytes_in_per_sec + b.bytes_out_per_sec);
    sorted.truncate(10);
    writeln!(out)?;
    writeln!(out, "network throughput ({} active):", rows.len())?;
    for r in &sorted {
        writeln!(out, "  pid={} {:<24} in={} B/s out={} B/s", r.pid, truncate(&r.command, 24), r.bytes_in_per_sec, r.bytes_out_per_sec)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
