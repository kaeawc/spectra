use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use spectra_base::env::MapEnv;
use spectra_base::hostos::Kind;
use spectra_base::proc::{FakeRunner, match_exact};
use spectra_sys::kernel::{FixedKernel, InetSocket, NoKernel, Proto, TCP_CLOSE, TCP_ESTABLISHED, TCP_LISTEN};

use super::super::{Host, State, collect};
use crate::testfs::MapFs;

fn sock(proto: Proto, state: u8, local: IpAddr, port: u16, inode: u64) -> InetSocket {
    InetSocket {
        proto,
        state,
        local,
        local_port: port,
        remote: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        remote_port: 0,
        ifindex: 0,
        v6only: false,
        uid: 0,
        inode,
    }
}

fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

/// The sockets behind `contract/cases/network/json-linux`'s recorded `ss` output: the same
/// listeners (the `%lo` scope is an ifindex, `[::]` a v6-only wildcard, `*` a dual-stack one)
/// and two established connections.
fn recorded_kernel() -> FixedKernel {
    let any6 = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
    let resolved = InetSocket { ifindex: 1, ..sock(Proto::Tcp, TCP_LISTEN, v4(127, 0, 0, 53), 53, 6001) };
    let nginx = InetSocket { v6only: true, ..sock(Proto::Tcp, TCP_LISTEN, any6, 443, 10116) };
    FixedKernel {
        sockets: Some(vec![
            sock(Proto::Tcp, TCP_LISTEN, v4(0, 0, 0, 0), 22, 7893),
            resolved,
            sock(Proto::Tcp, TCP_ESTABLISHED, v4(10, 0, 0, 5), 22, 0),
            sock(Proto::Tcp, TCP_ESTABLISHED, v4(10, 0, 0, 5), 51002, 0),
            nginx,
            sock(Proto::Tcp, TCP_LISTEN, any6, 9100, 9100),
            InetSocket { ifindex: 1, ..sock(Proto::Udp, TCP_CLOSE, v4(127, 0, 0, 53), 53, 6002) },
            sock(Proto::Udp, TCP_CLOSE, v4(0, 0, 0, 0), 5353, 5353),
            sock(Proto::Udp, TCP_CLOSE, v4(0, 0, 0, 0), 0, 1),
        ]),
        statvfs: None,
    }
}

/// `/proc` with each owner's comm and fd links; nginx's socket is shared by two workers.
fn recorded_proc() -> MapFs {
    MapFs::new([
        ("/proc/600/comm", "systemd-resolve\n"),
        ("/proc/789/comm", "sshd\n"),
        ("/proc/1011/comm", "nginx\n"),
        ("/proc/1012/comm", "nginx\n"),
        ("/proc/self/comm", "spectra\n"),
    ])
    .with_links([
        ("/proc/600/fd/13", "socket:[6002]"),
        ("/proc/600/fd/14", "socket:[6001]"),
        ("/proc/600/fd/2", "/dev/null"),
        ("/proc/789/fd/3", "socket:[7893]"),
        ("/proc/1012/fd/6", "socket:[10116]"),
        ("/proc/1011/fd/6", "socket:[10116]"),
    ])
}

fn recorded_ss() -> FakeRunner {
    #[derive(serde::Deserialize)]
    struct Call {
        args: Vec<String>,
        stdout: String,
    }
    let calls: Vec<Call> =
        serde_json::from_str(include_str!("../../../../../contract/cases/network/json-linux/calls.json")).expect("calls");
    let r = FakeRunner::new();
    for c in calls {
        let args: Vec<&str> = c.args.iter().map(String::as_str).collect();
        r.on_stdout(match_exact("ss", &args), c.stdout);
    }
    r
}

fn sockets_of(s: &State) -> (Vec<super::ListeningPort>, i64) {
    (s.listening_ports.clone(), s.established_connections_count)
}

#[test]
fn sock_diag_matches_the_recorded_ss_output() {
    let env = MapEnv::default();
    let fs = recorded_proc();
    let (ss, none) = (recorded_ss(), FakeRunner::new());
    let kernel = recorded_kernel();
    let native = collect(&Host { os: Kind::Linux, runner: &none, fs: &fs, env: &env, kernel: &kernel });
    let old = collect(&Host { os: Kind::Linux, runner: &ss, fs: &fs, env: &env, kernel: &NoKernel });
    assert_eq!(sockets_of(&native), sockets_of(&old));
    assert_eq!(old.listening_ports.len(), 6, "the recorded case lists six listeners");
    assert!(none.calls().is_empty(), "no ss when netlink answers: {:?}", none.calls());
}

#[test]
fn an_unavailable_kernel_falls_back_to_ss() {
    let (env, fs) = (MapEnv::default(), MapFs::default());
    let ss = recorded_ss();
    let s = collect(&Host { os: Kind::Linux, runner: &ss, fs: &fs, env: &env, kernel: &NoKernel });
    let args: Vec<Vec<String>> = ss.calls().into_iter().filter(|c| c.name == "ss").map(|c| c.args).collect();
    assert_eq!(args, [["-tlnp"], ["-ulnp"], ["-tan"]]);
    assert_eq!(s.established_connections_count, 2);
}

#[test]
fn shared_sockets_go_to_the_lowest_pid_and_unreadable_owners_stay_blank() {
    let fs = recorded_proc();
    let ports = super::listeners(&recorded_kernel(), &fs, "/proc").expect("listeners");
    let nginx = ports.iter().find(|p| p.port == 443).expect("443");
    assert_eq!((nginx.pid, nginx.command.as_str(), nginx.local_addr.as_str()), (1011, "nginx", "::"));
    let exporter = ports.iter().find(|p| p.port == 9100).expect("9100");
    assert_eq!((exporter.pid, exporter.command.as_str(), exporter.local_addr.as_str()), (0, "", "*"));
    assert!(!ports.iter().any(|p| p.port == 0), "port 0 is not a listener");
}

#[test]
fn socket_inode_reads_only_socket_links() {
    assert_eq!(super::socket_inode("socket:[12345]"), Some(12345));
    assert_eq!(super::socket_inode("pipe:[12345]"), None);
    assert_eq!(super::socket_inode("socket:[x]"), None);
}
