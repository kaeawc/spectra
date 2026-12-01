//! Network rules (Go's `network.go`).

use std::net::IpAddr;

use spectra_store::snapshot::Snapshot;

use super::jvm_rules::finding;
use super::types::{Finding, Rule, Severity};

pub(crate) fn network_proxy_configured() -> Rule {
    Rule::new("network.proxy_configured", Severity::Info, |s: &Snapshot| {
        let p = &s.network.proxy;
        let parts: Vec<String> = [("http", &p.http), ("https", &p.https), ("socks", &p.socks)]
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        if parts.is_empty() {
            return Vec::new();
        }
        vec![Finding {
            rule_id: "network.proxy_configured".into(),
            severity: Severity::Info,
            message: format!(
                "A system proxy is configured ({}). Proxy interception can explain unexpected TLS issuers or blocked endpoints.",
                parts.join(", ")
            ),
            fix: "Confirm the proxy is intended for this network; clear it if it is stale.".into(),
            subject: String::new(),
        }]
    })
}

pub(crate) fn network_hosts_override() -> Rule {
    Rule::new("network.hosts_override", Severity::Info, |s: &Snapshot| {
        let mut out = Vec::new();
        for entry in &s.network.hosts_overrides {
            if is_default_hosts_ip(&entry.ip) {
                continue;
            }
            let names = real_host_names(&entry.names);
            if names.is_empty() || is_stock_ipv6_hosts_entry(&entry.ip, &names) {
                continue;
            }
            out.push(finding(
                "network.hosts_override",
                Severity::Info,
                entry.ip.clone(),
                format!(
                    "/etc/hosts pins {} to {}, overriding DNS. This can silently redirect or break connectivity.",
                    names.join(", "),
                    entry.ip
                ),
                "Remove the /etc/hosts entry if it is stale or unintended.".into(),
            ));
        }
        out
    })
}

/// Go's `net.ParseIP`: dotted IPv4, IPv6, and IPv4-mapped forms; no zones.
fn parse_ip(ip: &str) -> Option<IpAddr> {
    if ip.contains('%') {
        return None;
    }
    ip.parse::<IpAddr>().ok()
}

fn is_default_hosts_ip(ip: &str) -> bool {
    if ip.is_empty() || ip == "255.255.255.255" {
        return true;
    }
    match parse_ip(ip) {
        Some(IpAddr::V4(v4)) => v4.is_loopback(),
        // Go's IsLoopback treats an IPv4-mapped loopback (::ffff:127.0.0.1) as loopback.
        Some(IpAddr::V6(v6)) => v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()),
        None => false,
    }
}

const STOCK_IPV6_HOSTS: &[(&str, &str)] = &[
    ("fe00::", "ip6-localnet"),
    ("ff00::", "ip6-mcastprefix"),
    ("ff02::1", "ip6-allnodes"),
    ("ff02::2", "ip6-allrouters"),
    ("ff02::3", "ip6-allhosts"),
];

fn is_stock_ipv6_hosts_entry(ip: &str, names: &[String]) -> bool {
    let Some(IpAddr::V6(v6)) = parse_ip(ip) else { return false };
    if v6.to_ipv4_mapped().is_some() {
        return false;
    }
    let canonical = v6.to_string();
    let Some((_, alias)) = STOCK_IPV6_HOSTS.iter().find(|(addr, _)| *addr == canonical) else { return false };
    names.iter().all(|n| n.to_lowercase() == *alias)
}

fn real_host_names(names: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for n in names {
        if let Some(i) = n.find('#') {
            let head = &n[..i];
            if !head.is_empty() {
                append_real_host_name(&mut out, head);
            }
            break;
        }
        append_real_host_name(&mut out, n);
    }
    out
}

fn append_real_host_name(out: &mut Vec<String>, n: &str) {
    match n.trim().to_lowercase().as_str() {
        "" | "localhost" | "broadcasthost" => {}
        _ => out.push(n.to_string()),
    }
}
