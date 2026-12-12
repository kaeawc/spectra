//! netstate: nettop CSV, lsof, scutil, route and ifconfig parsers.
use spectra_host::netstate::{
    Throughput, canonical_ip, parse_dns, parse_lsof_listen, parse_nettop_blocks, parse_nettop_throughput, parse_proxy, parse_route,
    parse_vpn_interfaces,
};
use tear_pbt::prelude::*;

fn name_gen() -> Gen<String> {
    gens::string_of(gens::constant_from(['a', 'b', 'z', '.', '-', '_', '1', ' ']), 1..=8).map(|s| format!("x{s}"))
}

fn row_gen() -> Gen<Throughput> {
    gens::tuple((name_gen(), gens::i64_range(1..=i64::MAX), gens::i64_range(0..=i64::MAX), gens::i64_range(0..=i64::MAX)))
        .map(|(n, pid, i, o)| Throughput { command: n.trim().to_string(), pid, bytes_in_per_sec: i, bytes_out_per_sec: o })
}

fn render_blocks(blocks: &[Vec<Throughput>]) -> String {
    let mut s = String::new();
    for b in blocks {
        s.push_str(",bytes_in,bytes_out,\n");
        for r in b {
            s.push_str(&format!("{}.{},{},{},\n", r.command, r.pid, r.bytes_in_per_sec, r.bytes_out_per_sec));
        }
    }
    s
}

fn blocks_gen() -> Gen<Vec<Vec<Throughput>>> {
    gens::vec(gens::vec(row_gen(), 0..=3), 1..=4)
}

#[tear_pbt::test]
fn nettop_blocks_round_trip() {
    property(blocks_gen(), |cx, blocks| {
        cx.collect(if blocks.iter().any(Vec::is_empty) { "has empty block" } else { "all non-empty" });
        prop_assert_eq!(parse_nettop_blocks(&render_blocks(&blocks)), blocks);
    })
    .check();
}

/// The throughput view is the last non-empty block of the blocks view.
#[tear_pbt::test]
fn nettop_throughput_is_last_non_empty_block() {
    property(blocks_gen(), |_cx, blocks| {
        let want = blocks.iter().rev().find(|b| !b.is_empty()).cloned().unwrap_or_default();
        prop_assert_eq!(parse_nettop_throughput(&render_blocks(&blocks)), want);
    })
    .check();
}

fn soup(vocab: &'static [&'static str], max: usize) -> Gen<String> {
    gens::vec(gens::constant_from(vocab.to_vec()), 0..=max).map(|v| v.concat())
}

#[tear_pbt::test]
fn netstate_parsers_never_panic() {
    const V: &[&str] = &[
        ",",
        "\n",
        " ",
        "bytes_in",
        "bytes_out",
        "\"",
        "a.12",
        ".",
        "-5",
        "9223372036854775808",
        "(LISTEN)",
        "TCP",
        "UDP",
        "*:80",
        "[::1]:8080",
        "utun1",
        "inet ",
        ":",
        "nameserver[0]",
        "interface",
        "gateway",
        "HTTPEnable",
        "1",
        "\t",
        "lsof",
        "root",
    ];
    property(soup(V, 24), |_cx, s| {
        let _ = parse_nettop_blocks(&s);
        let _ = parse_nettop_throughput(&s);
        let _ = parse_lsof_listen(&s);
        let _ = parse_vpn_interfaces(&s);
        let _ = parse_route(&s);
        let _ = parse_dns(&s);
        let _ = parse_proxy(&s);
    })
    .check();
}

fn lsof_line(cmd: &str, pid: u32, proto: &str, addr: &str, port: u32) -> String {
    format!("{cmd} {pid} bob 10u IPv4 0x1 0t0 {proto} {addr}:{port} (LISTEN)")
}

fn listen_gen() -> Gen<(String, u32, bool, String, u32)> {
    gens::tuple((
        gens::string_of(gens::constant_from(['n', 'g', 'i', 'x']), 1..=5),
        gens::u32_range(1..=99999),
        gens::bool(),
        gens::constant_from(vec!["*", "127.0.0.1", "[::1]", ""]).map(String::from),
        gens::u32_range(1..=65535),
    ))
}

#[tear_pbt::test]
fn lsof_listen_round_trips_and_dedups() {
    property(gens::vec(listen_gen(), 0..=6), |_cx, specs| {
        let mut text = String::from("COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n");
        for (cmd, pid, udp, addr, port) in &specs {
            let line = lsof_line(cmd, *pid, if *udp { "UDP" } else { "TCP" }, addr, *port);
            text.push_str(&line);
            text.push('\n');
            text.push_str(&line); // a duplicate row must not repeat the port
            text.push('\n');
        }
        let got = parse_lsof_listen(&text);
        let mut keys = std::collections::BTreeSet::new();
        for (cmd, pid, udp, addr, port) in &specs {
            keys.insert((
                if *udp { "udp" } else { "tcp" },
                *pid,
                if addr.is_empty() { "*".to_string() } else { addr.clone() },
                *port,
                cmd.clone(),
            ));
        }
        prop_assert_eq!(got.len(), keys.len());
        for p in &got {
            prop_assert!(p.port > 0 && (p.proto == "tcp" || p.proto == "udp"));
            prop_assert!(keys.contains(&(p.proto.as_str(), p.pid as u32, p.local_addr.clone(), p.port as u32, p.command.clone())));
        }
    })
    .check();
}

#[tear_pbt::test]
fn dns_is_unique_and_ordered() {
    let ip = gens::u8_range(0..=3).map(|n| format!("10.0.0.{n}"));
    property(gens::vec(ip, 0..=10), |_cx, ips| {
        let text: String = ips.iter().enumerate().map(|(i, ip)| format!("  nameserver[{i}] : {ip}\n")).collect();
        let mut want: Vec<String> = Vec::new();
        for ip in &ips {
            if !want.contains(ip) {
                want.push(ip.clone());
            }
        }
        prop_assert_eq!(parse_dns(&text), want);
    })
    .check();
}

#[tear_pbt::test]
fn route_and_proxy_read_back() {
    let word = gens::string_of(gens::constant_from(['e', 'n', '0', '.', '1']), 0..=6);
    property((word.clone(), word.clone(), gens::bool(), gens::u32_range(0..=70000)), |_cx, (iface, gw, on, port)| {
        let text = format!("   route to: default\n    gateway: {gw}\n  interface: {iface}\n");
        prop_assert_eq!(parse_route(&text), (iface.clone(), gw.clone()));
        let text = format!("<dictionary> {{\n  HTTPEnable : {}\n  HTTPProxy : {gw}\n  HTTPPort : {port}\n}}\n", u8::from(on));
        let p = parse_proxy(&text);
        let want = if !on {
            String::new()
        } else if port == 0 {
            gw.clone()
        } else {
            format!("{gw}:{port}")
        };
        prop_assert_eq!(p.http, want);
        prop_assert!(p.https.is_empty() && p.socks.is_empty());
    })
    .check();
}

/// An IP's canonical form is itself canonical, and parses to the same address.
#[tear_pbt::test]
fn canonical_ip_is_idempotent() {
    let g = gens::one_of(vec![
        gens::u32_range(0..=u32::MAX).map(|n| std::net::Ipv4Addr::from(n).to_string()),
        gens::u128_range(0..=u128::MAX).map(|n| std::net::Ipv6Addr::from(n).to_string()),
        gens::u32_range(0..=u32::MAX).map(|n| format!("::ffff:{}", std::net::Ipv4Addr::from(n))),
        gens::string_of(gens::constant_from(['1', ':', '.', 'f', 'x']), 0..=12),
    ]);
    property(g, |_cx, s| {
        if let Some(c) = canonical_ip(&s) {
            prop_assert_eq!(canonical_ip(&c), Some(c.clone()));
            prop_assert_eq!(
                c.parse::<std::net::IpAddr>().ok(),
                s.parse::<std::net::IpAddr>().ok().map(|a| match a {
                    std::net::IpAddr::V6(v) => v.to_ipv4_mapped().map_or(a, std::net::IpAddr::V4),
                    v => v,
                })
            );
        }
    })
    .check();
}

#[tear_pbt::test]
fn vpn_interfaces_need_inet() {
    property(gens::vec(gens::tuple((gens::u8_range(0..=3), gens::bool(), gens::bool())), 0..=6), |_cx, ifs| {
        let mut text = String::new();
        let mut want = Vec::new();
        for (n, inet, tun) in &ifs {
            let name = format!("{}{n}", if *tun { "utun" } else { "en" });
            text.push_str(&format!("{name}: flags=8051<UP> mtu 1380\n\toptions=0\n"));
            if *inet {
                text.push_str("\tinet 10.0.0.1 --> 10.0.0.1 netmask 0xffffffff\n");
            }
            if *tun && *inet {
                want.push(name);
            }
        }
        prop_assert_eq!(parse_vpn_interfaces(&text), want);
    })
    .check();
}
