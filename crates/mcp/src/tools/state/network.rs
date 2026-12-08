//! `network`: Go's `toolNetwork` and its evidence helpers (`summarizeNetworkState`,
//! `networkEvidence`, `connectionEvidenceForHost`, `connectionEvidenceForPort`).
//!
//! `firewall`, `capture_start` and `capture_stop` are refused in Go's local-only server, with
//! the same text here.

use serde::{Serialize, Serializer};
use serde_json::value::RawValue;
use spectra_host::netstate::{self, Connection, State};
use spectra_host::process::{self, CollectOptions};

use crate::args::{Arg, Ty, decode_args};
use crate::ctx::CallCtx;
use crate::registry::Registry;
use crate::result::{ToolResult, tool_error, tool_text};
use crate::tools::{Deps, Envelope};

const NETWORK_ARGS: &[Arg] = &[
    Arg::new("operation", "Operation", Ty::Str),
    Arg::new("bundles", "Bundles", Ty::Strs),
    Arg::new("paths", "Paths", Ty::Strs),
    Arg::new("host", "Host", Ty::Str),
    Arg::new("port", "Port", Ty::Int),
    Arg::new("include_raw", "IncludeRaw", Ty::Bool),
];

pub fn register(reg: &mut Registry, deps: &Deps) {
    let d = deps.clone();
    let _ = reg.register("network", move |ctx: &CallCtx, raw: Option<&RawValue>| network(&d.bind(ctx), ctx, raw));
}

/// A connection list as Go marshals the collector's slice: `null` when it is nil, which it is
/// whenever no socket was found.
struct Connections<'a>(&'a [Connection]);

impl Serialize for Connections<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if self.0.is_empty() { s.serialize_none() } else { self.0.serialize(s) }
    }
}

/// `{"connections": ..., "state": ...}`, a Go map's keys sorted.
#[derive(Serialize)]
struct Diagnosis<'a> {
    connections: Connections<'a>,
    state: &'a State,
}

fn envelope<R: Serialize>(d: &Deps, summary: String, evidence: Vec<String>, raw: Option<R>) -> ToolResult {
    tool_text(&Envelope { summary, evidence, next_actions: Vec::new(), raw, timestamp: d.now() })
}

fn network(d: &Deps, _ctx: &CallCtx, raw: Option<&RawValue>) -> ToolResult {
    let a = match decode_args(raw, NETWORK_ARGS) {
        Ok(a) => a,
        Err(e) => return tool_error(e),
    };
    let include_raw = a.bool("include_raw");
    let op = a.string("operation");
    match op.as_str() {
        "state" | "" => {
            let state = spectra_cli::network::collect(&d.cli);
            envelope(d, summarize_state(&state), network_evidence(&state), include_raw.then_some(&state))
        }
        "connections" => {
            let conns = connections(d);
            envelope(d, format!("found {} active connection(s)", conns.len()), Vec::new(), Some(Connections(&conns)))
        }
        "by_app" => {
            let mut bundles = a.strings("bundles");
            bundles.extend(a.strings("paths"));
            let conns = connections(d);
            let seams = d.cli.process_seams(d.os());
            let procs = process::collect_all(&seams, &CollectOptions { bundle_paths: bundles, deep: false });
            let grouped = netstate::group_connections_by_app(&conns, &procs);
            envelope(d, format!("grouped {} connection(s) by app", conns.len()), Vec::new(), Some(&grouped))
        }
        "diagnose" => {
            let state = spectra_cli::network::collect(&d.cli);
            let conns = connections(d);
            let mut evidence = network_evidence(&state);
            let host = a.string("host");
            if !host.is_empty() {
                evidence.extend(connection_evidence_for_host(&conns, &host));
            }
            let port = a.int("port");
            if port > 0 {
                evidence.extend(connection_evidence_for_port(&conns, port));
            }
            let diagnosis = Diagnosis { connections: Connections(&conns), state: &state };
            envelope(d, "network diagnostic snapshot collected".to_string(), evidence, include_raw.then_some(diagnosis))
        }
        "firewall" | "capture_start" | "capture_stop" => tool_error(format!("network {op} is unavailable in the local-only MCP server")),
        other => tool_error(format!("unknown network operation: {other}")),
    }
}

/// Go's `CollectConnections`: every active socket, unfiltered.
fn connections(d: &Deps) -> Vec<Connection> {
    spectra_cli::network::collect_connections(&d.cli, &spectra_cli::network::ConnectionsOptions::default())
}

/// Go's `summarizeNetworkState`.
pub(super) fn summarize_state(s: &State) -> String {
    format!(
        "network iface={} vpn={} dns={} established={} listening={}",
        s.default_route_iface,
        s.vpn_active,
        s.dns_servers.len(),
        s.established_connections_count,
        s.listening_ports.len()
    )
}

/// Go's `networkEvidence`.
pub(super) fn network_evidence(s: &State) -> Vec<String> {
    let mut out = vec![format!("default route: iface={} gateway={}", s.default_route_iface, s.default_route_gw)];
    if !s.dns_servers.is_empty() {
        out.push(format!("dns: {}", s.dns_servers.join(", ")));
    }
    if !s.proxy.http.is_empty() || !s.proxy.https.is_empty() || !s.proxy.socks.is_empty() {
        out.push(format!("proxy: http={} https={} socks={}", s.proxy.http, s.proxy.https, s.proxy.socks));
    }
    if s.vpn_active {
        out.push(format!("vpn interfaces: {}", s.vpn_interfaces.join(", ")));
    }
    out
}

fn connection_line(c: &Connection) -> String {
    format!("connection pid={} cmd={} {} {}->{} state={}", c.pid, c.command, c.proto, c.local_addr, c.remote_addr, c.state)
}

/// Go's `connectionEvidenceForHost`.
pub(super) fn connection_evidence_for_host(conns: &[Connection], host: &str) -> Vec<String> {
    let mut out: Vec<String> =
        conns.iter().filter(|c| c.remote_addr.contains(host) || c.local_addr.contains(host)).map(connection_line).collect();
    if out.is_empty() {
        out.push(format!("no active connection matched host {host}"));
    }
    out
}

/// Go's `connectionEvidenceForPort`.
pub(super) fn connection_evidence_for_port(conns: &[Connection], port: i64) -> Vec<String> {
    let needle = format!(":{port}");
    let mut out: Vec<String> =
        conns.iter().filter(|c| c.remote_addr.contains(&needle) || c.local_addr.contains(&needle)).map(connection_line).collect();
    if out.is_empty() {
        out.push(format!("no active connection matched port {port}"));
    }
    out
}
