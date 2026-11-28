//! A process's Mach port table summarized from `lsmp -p` output (Go's `internal/lsmp`): port
//! rights counted by type, so a leak (a service piling up send rights until it hits the per-task
//! limit) is obvious. Parsing is pure; `spectra lsmp` runs the tool through the Runner.

use serde::Serialize;
use spectra_base::gojson;

/// The total port count above which a leak note is added (Go's `portLeakThreshold`).
pub const PORT_LEAK_THRESHOLD: i64 = 10000;

/// The parsed Mach port picture of a process (Go's `Summary`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub total_ports: i64,
    pub recv_rights: i64,
    pub send_rights: i64,
    pub send_once_rights: i64,
    pub port_sets: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub notes: Vec<String>,
}

/// Go's `portNameToken`, `^0x[0-9a-fA-F]+$`: the hex port name that begins each data row.
fn is_port_name(s: &str) -> bool {
    s.strip_prefix("0x").is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Turns `lsmp -p` output into a rights summary (Go's `Parse`), keyed on the leading hex port
/// name (or `-` for a port-set member) and the rights keyword, so column spacing can vary.
pub fn parse(out: &str) -> Summary {
    let mut s = Summary::default();
    for line in out.split('\n') {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 2 || !(is_port_name(fields[0]) || fields[0] == "-") {
            continue;
        }
        s.total_ports += 1;
        match rights_of(&fields) {
            "port-set" => s.port_sets += 1,
            "send-once" => s.send_once_rights += 1,
            "send" => s.send_rights += 1,
            "recv" => s.recv_rights += 1,
            _ => {}
        }
    }
    if s.total_ports > PORT_LEAK_THRESHOLD {
        s.notes.push(format!("high Mach port count ({}) — investigate for a port-right leak", s.total_ports));
    }
    s
}

/// Go's `rightsOf`: the first rights keyword among a row's fields, or "".
fn rights_of<'a>(fields: &[&'a str]) -> &'a str {
    fields.iter().copied().find(|f| matches!(*f, "port-set" | "send-once" | "send" | "recv")).unwrap_or("")
}

#[cfg(test)]
mod tests;
