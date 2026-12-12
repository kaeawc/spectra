//! hostport: `join_host_port` is Go's `net.JoinHostPort`, so what it writes splits back.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use spectra_netcore::hostport::join_host_port;
use tear_pbt::prelude::*;

fn ip() -> Gen<IpAddr> {
    gens::frequency([
        (1, gens::u32_range(0..=u32::MAX).map(|n| IpAddr::V4(Ipv4Addr::from(n)))),
        (1, gens::u128_range(0..=u128::MAX).map(|n| IpAddr::V6(Ipv6Addr::from(n)))),
        (1, gens::u32_range(0..=u32::MAX).map(|n| IpAddr::V6(Ipv4Addr::from(n).to_ipv6_mapped()))),
    ])
}

#[tear_pbt::test]
fn joined_ip_literals_parse_as_socket_addresses() {
    property((ip(), gens::u16_range(0..=u16::MAX)), |cx, (addr, port)| {
        let text = join_host_port(&addr.to_string(), i64::from(port));
        cx.collect(if addr.is_ipv6() { "v6" } else { "v4" });
        prop_assert_eq!(text.parse::<SocketAddr>(), Ok(SocketAddr::new(addr, port)), "{}", text);
    })
    .check();
}

#[tear_pbt::test]
fn the_host_is_bracketed_exactly_when_it_has_a_colon() {
    let host = gens::string_of(gens::constant_from(['a', '.', ':', '[', '1', '-']), 0..=8);
    property((host, gens::i64_range(i64::MIN..=i64::MAX)), |_cx, (host, port)| {
        let text = join_host_port(&host, port);
        if host.contains(':') {
            prop_assert_eq!(text, format!("[{host}]:{port}"));
        } else {
            prop_assert_eq!(text, format!("{host}:{port}"));
        }
    })
    .check();
}

#[tear_pbt::test]
fn the_port_is_the_text_after_the_last_colon() {
    let host = gens::string_of(gens::constant_from(['a', '.', ':', '1']), 0..=8);
    property((host, gens::i64_range(-1000..=70_000)), |_cx, (host, port)| {
        let text = join_host_port(&host, port);
        let (head, tail) = text.rsplit_once(':').expect("a port follows a colon");
        prop_assert_eq!(tail.parse::<i64>(), Ok(port));
        prop_assert_eq!(head.starts_with('['), host.contains(':'));
    })
    .check();
}
