use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::*;

/// One `SOCK_DIAG_BY_FAMILY` message as the kernel lays it out, with an optional SKV6ONLY attr.
fn diag_msg(family: u8, state: u8, local: &[u8], lport: u16, ifindex: u32, inode: u32, v6only: Option<u8>) -> Vec<u8> {
    let mut body = vec![family, state, 0, 0];
    body.extend_from_slice(&lport.to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes());
    let mut src = [0u8; 16];
    src[..local.len()].copy_from_slice(local);
    body.extend_from_slice(&src);
    body.extend_from_slice(&[0u8; 16]);
    body.extend_from_slice(&ifindex.to_ne_bytes());
    body.extend_from_slice(&[0u8; 8]); // cookie
    body.extend_from_slice(&[0u8; 12]); // expires, rqueue, wqueue
    body.extend_from_slice(&1000u32.to_ne_bytes());
    body.extend_from_slice(&inode.to_ne_bytes());
    if let Some(v) = v6only {
        body.extend_from_slice(&5u16.to_ne_bytes());
        body.extend_from_slice(&INET_DIAG_SKV6ONLY.to_ne_bytes());
        body.extend_from_slice(&[v, 0, 0, 0]);
    }
    nl(SOCK_DIAG_BY_FAMILY, &body)
}

fn nl(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&((NLMSG_HDRLEN + body.len()) as u32).to_ne_bytes());
    m.extend_from_slice(&kind.to_ne_bytes());
    m.extend_from_slice(&[0u8; 10]);
    m.extend_from_slice(body);
    m.resize(align4(m.len()), 0);
    m
}

#[test]
fn the_request_is_an_nlmsghdr_and_inet_diag_req_v2() {
    let req = sock_diag_request(AF_INET6, Proto::Udp, 1 << TCP_CLOSE, 7);
    assert_eq!(req.len(), 72);
    assert_eq!(u32_at(&req, 0), 72);
    assert_eq!(u16::from_ne_bytes([req[4], req[5]]), SOCK_DIAG_BY_FAMILY);
    assert_eq!(u16::from_ne_bytes([req[6], req[7]]), NLM_F_REQUEST | NLM_F_DUMP);
    assert_eq!(u32_at(&req, 8), 7);
    assert_eq!(&req[16..20], &[AF_INET6, 17, 0, 0]);
    assert_eq!(u32_at(&req, 20), 1 << 7);
    assert!(req[24..].iter().all(|&b| b == 0), "a zero sockid matches every socket");
}

#[test]
fn parses_ipv4_and_ipv6_sockets_and_the_v6only_attribute() {
    let mut buf = diag_msg(AF_INET, TCP_LISTEN, &[127, 0, 0, 53], 53, 1, 4242, None);
    buf.extend(diag_msg(AF_INET6, TCP_LISTEN, &[], 443, 0, 4343, Some(1)));
    buf.extend(diag_msg(AF_INET6, TCP_LISTEN, &[], 9100, 0, 4444, Some(0)));
    let got = parse_sock_diag(&buf, Proto::Tcp).expect("parse");
    assert!(!got.done);
    let s = &got.sockets;
    assert_eq!(s.len(), 3);
    assert_eq!(
        (s[0].local, s[0].local_port, s[0].ifindex, s[0].inode, s[0].uid),
        (IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53)), 53, 1, 4242, 1000)
    );
    assert_eq!((s[1].local, s[1].local_port, s[1].v6only), (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 443, true));
    assert!(!s[2].v6only);
    assert!(s.iter().all(|x| x.state == TCP_LISTEN && x.proto == Proto::Tcp));
}

#[test]
fn done_ends_the_dump_and_an_error_message_is_its_errno() {
    let mut buf = diag_msg(AF_INET, TCP_ESTABLISHED, &[10, 0, 0, 5], 22, 0, 1, None);
    buf.extend(nl(NLMSG_DONE, &0i32.to_ne_bytes()));
    let got = parse_sock_diag(&buf, Proto::Tcp).expect("parse");
    assert!(got.done);
    assert_eq!(got.sockets.len(), 1);

    let err = parse_sock_diag(&nl(NLMSG_ERROR, &(-13i32).to_ne_bytes()), Proto::Tcp).expect_err("EACCES");
    assert_eq!(err.raw_os_error(), Some(13));
}

#[test]
fn a_truncated_message_is_an_error_not_a_panic() {
    let mut buf = diag_msg(AF_INET, TCP_LISTEN, &[0, 0, 0, 0], 22, 0, 1, None);
    buf.truncate(40);
    assert!(parse_sock_diag(&buf, Proto::Tcp).is_err());
    let short = nl(SOCK_DIAG_BY_FAMILY, &[2, 10, 0, 0]);
    assert_eq!(parse_sock_diag(&short, Proto::Tcp).expect("short body skipped").sockets, Vec::new());
}

#[test]
fn fixed_kernel_filters_by_proto_and_state() {
    let sock = |proto, state| InetSocket {
        proto,
        state,
        local: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        local_port: 1,
        remote: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        remote_port: 0,
        ifindex: 0,
        v6only: false,
        uid: 0,
        inode: 1,
    };
    let k = FixedKernel {
        sockets: Some(vec![sock(Proto::Tcp, TCP_LISTEN), sock(Proto::Tcp, TCP_ESTABLISHED), sock(Proto::Udp, TCP_CLOSE)]),
        statvfs: None,
    };
    assert_eq!(k.inet_sockets(Proto::Tcp, 1 << TCP_LISTEN).expect("tcp").len(), 1);
    assert_eq!(k.inet_sockets(Proto::Udp, 1 << TCP_CLOSE).expect("udp").len(), 1);
    assert_eq!(k.statvfs("/").expect_err("no statvfs").kind(), io::ErrorKind::Unsupported);
    assert_eq!(NoKernel.inet_sockets(Proto::Tcp, !0).expect_err("none").kind(), io::ErrorKind::Unsupported);
}

/// On a Linux host the real dump finds a listener this test opened, unless a sandbox refuses
/// netlink (then the error says the source is unavailable).
#[cfg(target_os = "linux")]
#[test]
fn host_kernel_sees_a_listener_it_opened() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = l.local_addr().expect("addr").port();
    match HostKernel.inet_sockets(Proto::Tcp, 1 << TCP_LISTEN) {
        Ok(socks) => assert!(socks.iter().any(|s| s.local_port == port && s.local == IpAddr::V4(Ipv4Addr::LOCALHOST)), "{port}"),
        Err(e) => assert_eq!(e.kind(), io::ErrorKind::Unsupported, "{e}"),
    }
    let root = HostKernel.statvfs("/").expect("statvfs /");
    assert!(root.frsize > 0 && root.blocks >= root.bfree && root.bfree >= root.bavail, "{root:?}");
}
