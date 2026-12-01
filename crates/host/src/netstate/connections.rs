//! Active sockets (Go's `netstate/connections.go`): `lsof -i -P -n`, falling back to
//! `netstat -an` (which has no pid or command).

use std::collections::BTreeMap;

use serde::Serialize;
use spectra_base::gojson;
use spectra_base::proc::Runner;

use super::{atoi_lossy, lsof_node_index};
use crate::cmdrun;
use crate::process::Info;

/// One active TCP or UDP socket.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Connection {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub pid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub command: String,
    /// `tcp` or `udp`.
    pub proto: String,
    pub local_addr: String,
    /// Empty for unconnected UDP.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub remote_addr: String,
    /// `established`, `close_wait`...
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub state: String,
}

/// A socket row joined to an app bundle path.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct AttributedConnection {
    #[serde(flatten)]
    pub connection: Connection,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub app_path: String,
}

/// Go's `CollectConnections`: every active (non-LISTEN) TCP and UDP socket.
pub fn collect_connections(runner: &dyn Runner) -> Vec<Connection> {
    if let Some(out) = cmdrun::succeeded(runner, "lsof", &["-i", "-P", "-n"]) {
        return parse_lsof_connections(&String::from_utf8_lossy(&out));
    }
    match cmdrun::succeeded(runner, "netstat", &["-an"]) {
        Some(out) => parse_netstat_connections(&String::from_utf8_lossy(&out)),
        None => Vec::new(),
    }
}

/// Go's `GroupConnectionsByApp`: connections by the app of their pid; unattributed ones under
/// the empty key.
pub fn group_connections_by_app(conns: &[Connection], procs: &[Info]) -> BTreeMap<String, Vec<AttributedConnection>> {
    let pid_app: BTreeMap<i64, &str> =
        procs.iter().filter(|p| p.pid > 0 && !p.app_path.is_empty()).map(|p| (p.pid, p.app_path.as_str())).collect();
    let mut grouped: BTreeMap<String, Vec<AttributedConnection>> = BTreeMap::new();
    for c in conns {
        let app = pid_app.get(&c.pid).copied().unwrap_or_default().to_string();
        grouped.entry(app.clone()).or_default().push(AttributedConnection { connection: c.clone(), app_path: app });
    }
    grouped
}

/// Go's `parseLSOFConnections`: `COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME [STATE]`,
/// NAME being `local` or `local->remote`; LISTEN rows are skipped.
pub fn parse_lsof_connections(out: &str) -> Vec<Connection> {
    let mut conns = Vec::new();
    for line in out.split('\n') {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 9 {
            continue;
        }
        let Some(node) = lsof_node_index(&fields).filter(|&i| i + 1 < fields.len()) else { continue };
        let proto = fields[node].to_lowercase();
        let name = fields[node + 1];
        let state = fields
            .get(node + 2)
            .and_then(|raw| raw.strip_prefix('(').and_then(|r| r.strip_suffix(')')))
            .map(str::to_lowercase)
            .unwrap_or_default();
        if state == "listen" {
            continue;
        }
        let (local, remote) = match name.split_once("->") {
            Some((l, r)) => (l.to_string(), r.to_string()),
            None => (name.to_string(), String::new()),
        };
        conns.push(Connection {
            pid: atoi_lossy(fields[1]),
            command: fields[0].to_string(),
            proto,
            local_addr: local,
            remote_addr: remote,
            state,
        });
    }
    conns
}

/// Go's `parseNetstatConnections`: the system-wide sockets of `netstat -an`, without
/// attribution.
pub fn parse_netstat_connections(out: &str) -> Vec<Connection> {
    let mut conns = Vec::new();
    for line in out.split('\n') {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        let proto = fields[0].to_lowercase();
        if !proto.starts_with("tcp") && !proto.starts_with("udp") {
            continue;
        }
        let state = if proto.starts_with("tcp") && fields.len() >= 6 { fields[5].to_lowercase() } else { String::new() };
        if state == "listen" {
            continue;
        }
        let remote = fields.get(4).map(|f| normalize_netstat_addr(f)).unwrap_or_default();
        conns.push(Connection {
            pid: 0,
            command: String::new(),
            proto: if proto.starts_with("tcp") { "tcp".into() } else { "udp".into() },
            local_addr: normalize_netstat_addr(fields[3]),
            remote_addr: remote,
            state,
        });
    }
    conns
}

/// Go's `normalizeNetstatAddr`: `host.port` as `host:port`; `*.*` is empty and `host.*` the host.
fn normalize_netstat_addr(addr: &str) -> String {
    let addr = addr.trim();
    if addr.is_empty() || addr == "*.*" {
        return String::new();
    }
    let Some(idx) = addr.rfind('.') else { return addr.to_string() };
    let (host, port) = (&addr[..idx], &addr[idx + 1..]);
    if port == "*" {
        return host.to_string();
    }
    if crate::goerr::parse_int(port).is_err() {
        return addr.to_string();
    }
    format!("{host}:{port}")
}
