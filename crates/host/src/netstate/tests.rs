//! Ported from `internal/netstate/{netstate,connections,linux,processbytes}_test.go`.

use std::time::Duration;

use spectra_base::env::MapEnv;
use spectra_base::hostos::Kind;
use spectra_base::proc::{Cmd, FakeRunner, Output, match_exact, match_prefix};

use super::*;
use crate::process::Info;
use crate::testfs::MapFs;
use spectra_sys::kernel::NoKernel;

fn host<'a>(os: Kind, runner: &'a FakeRunner, fs: &'a MapFs, env: &'a MapEnv) -> Host<'a> {
    Host { os, runner, fs, env, kernel: &NoKernel }
}

#[test]
fn parse_route_reads_interface_and_gateway() {
    let out = "   route to: default\ndestination: default\n       mask: default\n    gateway: 192.168.1.1\n  interface: en0\n      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>\n";
    assert_eq!(parse_route(out), ("en0".to_string(), "192.168.1.1".to_string()));
}

#[test]
fn parse_dns_dedupes() {
    let out = "DNS configuration\n\nresolver #1\n  nameserver[0] : 8.8.8.8\n  nameserver[1] : 8.8.4.4\n  flags    : Request A records, Request AAAA records\n  reach    : 0x00000002 (Reachable)\n\nresolver #2\n  nameserver[0] : 8.8.8.8\n  flags    : ...\n";
    assert_eq!(parse_dns(out), ["8.8.8.8", "8.8.4.4"]);
}

#[test]
fn parse_proxy_http_and_socks() {
    let pc = parse_proxy(
        "<dictionary> {\n  HTTPEnable : 1\n  HTTPProxy : proxy.example.com\n  HTTPPort : 8080\n  HTTPSEnable : 0\n  SOCKSEnable : 0\n}",
    );
    assert_eq!((pc.http.as_str(), pc.https.as_str()), ("proxy.example.com:8080", ""));
    let pc = parse_proxy("SOCKSEnable : 1\nSOCKSProxy : socks.example.com\nSOCKSPort : 1080\n");
    assert_eq!(pc.socks, "socks.example.com:1080");
}

fn hosts(content: &str, defaults: HostsDefaults) -> Vec<HostsEntry> {
    read_hosts_overrides(&MapFs::new([("/etc/hosts", content)]), "/etc/hosts", defaults)
}

#[test]
fn hosts_overrides_skip_stock_entries() {
    let content = "# default /etc/hosts\n127.0.0.1       localhost\n::1             localhost\n255.255.255.255 broadcasthost\n\n# custom entries\n10.0.0.5        internal.corp.example.com\n192.168.50.10   dev-db.local devdb\n";
    let entries = hosts(content, HOSTS_DEFAULTS_DARWIN);
    assert_eq!(entries.len(), 2, "{entries:?}");
    assert_eq!((entries[0].ip.as_str(), entries[1].ip.as_str(), entries[1].names.len()), ("10.0.0.5", "192.168.50.10", 2));
    assert!(read_hosts_overrides(&MapFs::default(), "/nonexistent/hosts", HOSTS_DEFAULTS_DARWIN).is_empty());
}

#[test]
fn hosts_defaults_linux() {
    let e = hosts(
        "127.0.0.1 localhost\n127.0.1.1 myhost\n::1 localhost ip6-localhost\nff02::1 ip6-allnodes\n10.1.2.3 corp.internal\n",
        HOSTS_DEFAULTS_LINUX,
    );
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].ip, "10.1.2.3");
    let debian = "127.0.0.1\tlocalhost\n127.0.1.1\tdebian.example\tdebian\n\n# The following lines are desirable for IPv6 capable hosts\n::1     localhost ip6-localhost ip6-loopback\nfe00::0 ip6-localnet\nff00::0 ip6-mcastprefix\nff02::1 ip6-allnodes\nff02::2 ip6-allrouters\n";
    assert!(hosts(debian, HOSTS_DEFAULTS_LINUX).is_empty());
}

#[test]
fn hosts_overrides_strip_inline_comments() {
    let content = "127.0.0.1 localhost # loopback\n::1 localhost ip6-localhost ip6-loopback # IPv6 loopback\nfe00::0 ip6-localnet #local net\nff02::1 ip6-allnodes # IPv6 multicast\nff02::2 ip6-allrouters#routers\n10.0.0.5 api.example.com # pinned during the outage\n   # indented comment\n";
    let e = hosts(content, HOSTS_DEFAULTS_LINUX);
    assert_eq!(e, [HostsEntry { ip: "10.0.0.5".into(), names: vec!["api.example.com".into()] }]);
}

#[test]
fn hosts_defaults_linux_keep_a_real_name_on_a_stock_address() {
    let content = "127.0.0.1\tlocalhost\n::1     localhost ip6-localhost ip6-loopback\nfe00::0 ip6-localnet\nff00::0 ip6-mcastprefix\nff02::1 ip6-allnodes\nff02::2 ip6-allrouters\nff02::3 api.example.com\nff02::1 ip6-allnodes corp.internal\n";
    let e = hosts(content, HOSTS_DEFAULTS_LINUX);
    assert_eq!(e.len(), 2);
    assert_eq!((e[0].ip.as_str(), e[0].names[0].as_str(), e[1].ip.as_str()), ("ff02::3", "api.example.com", "ff02::1"));
}

#[test]
fn canonical_ip_matches_go() {
    assert_eq!(canonical_ip("fe00::0").as_deref(), Some("fe00::"));
    assert_eq!(canonical_ip("::ffff:127.0.0.1").as_deref(), Some("127.0.0.1"));
    assert_eq!(canonical_ip("0:0:0:0:0:0:0:1").as_deref(), Some("::1"));
    assert_eq!(canonical_ip("fe80::1%lo0"), None);
    assert_eq!(canonical_ip("host"), None);
}

const LSOF_LISTEN: &str = "COMMAND    PID   USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\nSlack      412   alice  29u  IPv4  12345      0t0  TCP *:8080 (LISTEN)\nGoogle     999   alice  12u  IPv4  99999      0t0  TCP *:9090 (LISTEN)\nSlack      412   alice  30u  IPv4  12346      0t0  TCP *:8080 (LISTEN)\n";

#[test]
fn parse_lsof_listen_dedupes_and_attributes() {
    let ports = parse_lsof_listen(LSOF_LISTEN);
    assert_eq!(ports.len(), 2, "{ports:?}");
    let slack = &ports[0];
    assert_eq!((slack.port, slack.pid, slack.command.as_str(), slack.user.as_str()), (8080, 412, "Slack", "alice"));
    assert_eq!((slack.local_addr.as_str(), slack.proto.as_str()), ("*", "tcp"));
    assert_eq!(ports[1].port, 9090);
    let inline = parse_lsof_listen(
        "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\nnode    512 alice 12u IPv6 0x123 0t0 TCP [::1]:9229(LISTEN)\n",
    );
    assert_eq!(inline.len(), 1);
    assert_eq!((inline[0].local_addr.as_str(), inline[0].port, inline[0].pid), ("[::1]", 9229, 512));
    assert!(parse_lsof_listen("").is_empty());
}

const IFCONFIG_VPN: &str = "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\nen0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tinet 192.168.1.42 netmask 0xffffff00 broadcast 192.168.1.255\nutun0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380\n\tinet6 fe80::1%utun0 prefixlen 64 scopeid 0xa\nutun3: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280\n\tinet 100.64.0.1 --> 100.64.0.1 netmask 0xffffffff\n";
const IFCONFIG_NO_VPN: &str = "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\nutun0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380\n\tinet6 fe80::1%utun0 prefixlen 64 scopeid 0xa\n";

#[test]
fn vpn_interfaces_need_an_inet_line() {
    assert_eq!(parse_vpn_interfaces(IFCONFIG_VPN), ["utun3"]);
    assert!(parse_vpn_interfaces(IFCONFIG_NO_VPN).is_empty());
    assert!(parse_vpn_interfaces("").is_empty());
}

const NETTOP: &str = ",bytes_in,bytes_out,\nSlack Helper.412,1000,2000,\nGoogle Chrome H.999,3000,4000,\n,bytes_in,bytes_out,\nSlack Helper.412,7,11,\nGoogle Chrome H.999,0,0,\nbad-row,1,2,\n";

#[test]
fn nettop_throughput_uses_the_final_sample() {
    let rows = parse_nettop_throughput(NETTOP);
    assert_eq!(rows.len(), 2);
    assert_eq!((rows[0].command.as_str(), rows[0].pid, rows[0].bytes_in_per_sec, rows[0].bytes_out_per_sec), ("Slack Helper", 412, 7, 11));
    assert_eq!((rows[1].command.as_str(), rows[1].pid), ("Google Chrome H", 999));
}

#[test]
fn collect_throughput_filters_inactive_rows() {
    let r = FakeRunner::new();
    r.on_stdout(match_prefix("nettop", &[]), NETTOP);
    let rows = collect_throughput(&r);
    let args = &r.calls()[0].args;
    assert!(["-d", "-P", "external"].iter().all(|a| args.iter().any(|x| x == a)), "{args:?}");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].pid, 412);
}

const LSOF: &str = "COMMAND    PID   USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME\nSlack      412   alice  29u  IPv4 0xabc          0t0  TCP  192.168.1.100:55123->52.1.2.3:443 (ESTABLISHED)\nSlack      412   alice  31u  IPv4 0xabc          0t0  TCP  *:3000 (LISTEN)\nfirefox    789   alice  41u  IPv4 0xdef          0t0  UDP  192.168.1.100:54812->8.8.8.8:53\nnetbiosd   999   root   6u   IPv4 0x111          0t0  UDP  *:138\n";
const NETSTAT: &str = "Active Internet connections (including servers)\nProto Recv-Q Send-Q  Local Address          Foreign Address        (state)\ntcp4       0      0  192.168.1.100.55123   52.1.2.3.443          ESTABLISHED\ntcp4       0      0  *.3000                *.*                   LISTEN\nudp4       0      0  192.168.1.100.54812   8.8.8.8.53\nudp4       0      0  *.138                 *.*\n";

fn darwin_runner(lsof_ok: bool) -> FakeRunner {
    let r = FakeRunner::new();
    r.on_stdout(match_exact("route", &["-n", "get", "default"]), "interface: en0\ngateway: 10.0.0.1\n");
    r.on_stdout(match_exact("scutil", &["--dns"]), "nameserver[0] : 1.1.1.1\n");
    r.on_stdout(match_exact("scutil", &["--proxy"]), "HTTPEnable : 0\n");
    r.on_stdout(match_exact("lsof", &["-i", "-P", "-n", "-sTCP:LISTEN"]), LSOF_LISTEN);
    if lsof_ok {
        r.on_stdout(match_exact("lsof", &["-i", "-P", "-n"]), LSOF);
    } else {
        r.on(match_exact("lsof", &["-i", "-P", "-n"]), Output { exit_code: 1, ..Output::default() });
        r.on_stdout(match_exact("netstat", &["-an"]), NETSTAT);
    }
    r.on_stdout(match_exact("ifconfig", &[]), IFCONFIG_VPN);
    r.on_stdout(match_prefix("nettop", &[]), NETTOP);
    r
}

#[test]
fn collect_darwin() {
    let (r, fs, env) = (darwin_runner(true), MapFs::default(), MapEnv::default());
    let s = collect(&host(Kind::Darwin, &r, &fs, &env));
    assert_eq!((s.default_route_iface.as_str(), s.dns_servers.as_slice()), ("en0", &["1.1.1.1".to_string()][..]));
    assert_eq!(s.listening_ports.len(), 2);
    assert!(s.vpn_active);
    assert_eq!(s.vpn_interfaces, ["utun3"]);
    assert_eq!(s.established_connections_count, 1);
    assert_eq!(s.process_throughput.len(), 1);
    assert_eq!(s.process_throughput[0].pid, 412);
}

#[test]
fn collect_darwin_counts_from_netstat_when_lsof_fails() {
    let (r, fs, env) = (darwin_runner(false), MapFs::default(), MapEnv::default());
    assert_eq!(collect(&host(Kind::Darwin, &r, &fs, &env)).established_connections_count, 1);
}

#[test]
fn collect_darwin_all_fail_and_no_vpn() {
    let (r, fs, env) = (FakeRunner::new(), MapFs::default(), MapEnv::default());
    let s = collect(&host(Kind::Darwin, &r, &fs, &env));
    assert_eq!(s, State::default());
    r.on_stdout(match_exact("ifconfig", &[]), IFCONFIG_NO_VPN);
    assert!(!collect(&host(Kind::Darwin, &r, &fs, &env)).vpn_active);
}

#[test]
fn lsof_connections() {
    let conns = parse_lsof_connections(LSOF);
    assert_eq!(conns.len(), 3, "the LISTEN entry is excluded");
    let slack = &conns[0];
    assert_eq!(
        (
            slack.command.as_str(),
            slack.pid,
            slack.proto.as_str(),
            slack.local_addr.as_str(),
            slack.remote_addr.as_str(),
            slack.state.as_str()
        ),
        ("Slack", 412, "tcp", "192.168.1.100:55123", "52.1.2.3:443", "established")
    );
    assert_eq!((conns[1].proto.as_str(), conns[1].remote_addr.as_str(), conns[1].state.as_str()), ("udp", "8.8.8.8:53", ""));
    assert!(conns.iter().all(|c| c.state != "listen"));
    assert!(parse_lsof_connections("").is_empty());
}

#[test]
fn netstat_connections() {
    let conns = parse_netstat_connections(NETSTAT);
    assert_eq!(conns.len(), 3);
    assert_eq!((conns[0].pid, conns[0].command.as_str()), (0, ""));
    assert_eq!(
        (conns[0].proto.as_str(), conns[0].local_addr.as_str(), conns[0].remote_addr.as_str(), conns[0].state.as_str()),
        ("tcp", "192.168.1.100:55123", "52.1.2.3:443", "established")
    );
    assert_eq!((conns[1].proto.as_str(), conns[1].remote_addr.as_str()), ("udp", "8.8.8.8:53"));
}

#[test]
fn collect_connections_sources() {
    let failing = FakeRunner::new();
    assert!(collect_connections(&failing).is_empty());
    let fallback = FakeRunner::new();
    fallback.on_error(match_prefix("lsof", &[]), "lsof failed");
    fallback.on_stdout(match_exact("netstat", &["-an"]), NETSTAT);
    assert_eq!(collect_connections(&fallback).len(), 3);
    let ok = FakeRunner::new();
    ok.on_stdout(match_prefix("lsof", &[]), LSOF);
    assert_eq!(collect_connections(&ok).len(), 3);
}

#[test]
fn group_connections_by_app_attributes_by_pid() {
    let c = |pid, cmd: &str| Connection { pid, command: cmd.into(), proto: "tcp".into(), ..Connection::default() };
    let conns = [c(412, "Slack"), c(789, "firefox"), c(999, "netbiosd")];
    let p = |pid, app: &str| Info { pid, app_path: app.into(), ..Info::default() };
    let grouped = group_connections_by_app(&conns, &[p(412, "/Applications/Slack.app"), p(789, "/Applications/Firefox.app")]);
    assert_eq!(grouped["/Applications/Slack.app"].len(), 1);
    assert_eq!(grouped["/Applications/Slack.app"][0].app_path, "/Applications/Slack.app");
    assert_eq!(grouped["/Applications/Firefox.app"].len(), 1);
    assert_eq!(grouped[""].len(), 1);
    assert_eq!(grouped[""][0].app_path, "");
    assert!(group_connections_by_app(&[], &[]).is_empty());
}

// --- linux --------------------------------------------------------------

#[test]
fn proc_net_route_default_row() {
    let data = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\neth0\t0000FEA9\t00000000\t0001\t0\t0\t1000\t0000FFFF\neth0\t00000000\t0102A8C0\t0003\t0\t0\t100\t00000000\n";
    assert_eq!(parse_proc_net_route(data), ("eth0".to_string(), "192.168.2.1".to_string()));
    assert_eq!(hex_le_to_ipv4("00000000"), "");
    assert_eq!(hex_le_to_ipv4("zz"), "");
}

#[test]
fn resolv_conf_dedupes() {
    assert_eq!(
        parse_resolv_conf("# comment\nnameserver 1.1.1.1\nsearch lan\nnameserver 8.8.8.8\nnameserver 1.1.1.1\n"),
        ["1.1.1.1", "8.8.8.8"]
    );
}

#[test]
fn ss_listen() {
    let out = "State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\nLISTEN 0      128    0.0.0.0:22         0.0.0.0:*         users:((\"sshd\",pid=789,fd=3))\nLISTEN 0      4096   [::]:443           [::]:*            users:((\"nginx\",pid=1011,fd=6))\n";
    let ports = parse_ss_listen(out, "tcp");
    assert_eq!(ports.len(), 2);
    assert_eq!((ports[0].port, ports[0].command.as_str(), ports[0].pid, ports[0].proto.as_str()), (22, "sshd", 789, "tcp"));
    assert_eq!((ports[1].port, ports[1].command.as_str(), ports[1].local_addr.as_str()), (443, "nginx", "::"));
}

#[test]
fn ss_listen_strips_scope_ids_and_brackets_for_tcp_and_udp() {
    let tcp = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\nLISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*\nLISTEN 0 4096 [fe80::1%eth0]:546 [::]:*\n";
    let udp = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\nUNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*\n";
    let t = parse_ss_listen(tcp, "tcp");
    let u = parse_ss_listen(udp, "udp");
    assert_eq!(t[0].local_addr, "127.0.0.53");
    assert_eq!(t[0].local_addr, u[0].local_addr);
    assert_eq!(t[1].local_addr, "fe80::1");
}

#[test]
fn proc_net_route_picks_lowest_metric_up_default() {
    let data = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\nwlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\ndown0\t00000000\t0102A8C0\t0002\t0\t0\t1\t00000000\neth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\n";
    assert_eq!(parse_proc_net_route(data), ("eth0".to_string(), "10.0.0.1".to_string()));
}

#[test]
fn resolv_conf_strips_inline_comments() {
    assert_eq!(parse_resolv_conf("nameserver 1.1.1.1 # cloudflare\nnameserver 8.8.8.8#g\n"), ["1.1.1.1", "8.8.8.8"]);
}

#[test]
fn hosts_linux_keeps_extra_names_on_loopback() {
    let e = hosts("127.0.0.1 localhost ads.example.com\n::1 localhost ip6-localhost\n", HOSTS_DEFAULTS_LINUX);
    assert_eq!(e, [HostsEntry { ip: "127.0.0.1".into(), names: vec!["localhost".into(), "ads.example.com".into()] }]);
}

#[test]
fn hosts_darwin_defaults_unchanged() {
    assert!(hosts("127.0.0.1 localhost ads.example.com\n", HOSTS_DEFAULTS_DARWIN).is_empty());
}

#[test]
fn ss_established_count() {
    let out = "State  Recv-Q Send-Q Local Address:Port Peer Address:Port\nESTAB  0      0      10.0.0.1:22        10.0.0.2:51000\nLISTEN 0      128    0.0.0.0:22         0.0.0.0:*\nESTAB  0      0      10.0.0.1:443       10.0.0.9:51001\nTIME-WAIT 0   0      10.0.0.1:80        10.0.0.3:40000\n";
    assert_eq!(count_ss_established(out), 2);
}

#[test]
fn linux_vpn_interfaces_skip_down_and_non_tunnels() {
    let fs = MapFs::new([
        ("/sys/class/net/tailscale0/operstate", "unknown\n"),
        ("/sys/class/net/wg0/operstate", "up\n"),
        ("/sys/class/net/eth0/operstate", "up\n"),
        ("/sys/class/net/tun9/operstate", "down\n"),
    ]);
    assert_eq!(linux_vpn_interfaces(&fs, "/sys/class/net"), ["tailscale0", "wg0"]);
}

#[test]
fn proxy_from_env_prefers_lower_case() {
    let env = MapEnv::new([
        ("http_proxy", "http://proxy:3128"),
        ("HTTPS_PROXY", "http://sproxy:3129"),
        ("all_proxy", "socks5://sox:1080"),
        ("HTTP_PROXY", "x"),
    ]);
    let pc = proxy_from_env(&env);
    assert_eq!((pc.http.as_str(), pc.https.as_str(), pc.socks.as_str()), ("http://proxy:3128", "http://sproxy:3129", "socks5://sox:1080"));
}

#[test]
fn collect_linux_uses_ss_not_macos_tools() {
    let r = FakeRunner::new();
    let (fs, env) = (MapFs::default(), MapEnv::default());
    let _ = collect(&host(Kind::Linux, &r, &fs, &env));
    let names: Vec<String> = r.calls().into_iter().map(|c| c.name).collect();
    assert!(names.iter().any(|n| n == "ss"), "{names:?}");
    assert!(!names.iter().any(|n| ["route", "scutil", "nettop"].contains(&n.as_str())), "{names:?}");
}

const SS_TCP_INFO: &str = "ESTAB 0      0      192.168.1.10:22      192.168.1.2:51514  users:((\"sshd\",pid=1234,fd=4),(\"sshd\",pid=1200,fd=4))\n\t cubic wscale:7,7 rto:204 rtt:0.523/0.12 ato:40 mss:1448 pmtu:1500 rcvmss:1072 advmss:1448 cwnd:10 bytes_sent:52341 bytes_acked:52341 bytes_received:8812 segs_out:210 segs_in:300 data_segs_out:200 data_segs_in:100 send 221Mbps lastsnd:4 lastrcv:4 lastack:4 pacing_rate 442Mbps delivery_rate 30.1Mbps delivered:201 app_limited busy:120ms rcv_space:14480 rcv_ssthresh:64088 minrtt:0.2\nESTAB 0      0      [2001:db8::5]:443    [2001:db8::9]:40112 users:((\"Web Content\",pid=900,fd=12))\n\t cubic wscale:7,7 rto:212 rtt:10.2/3 mss:1428 cwnd:10 bytes_sent:1000 bytes_acked:999 bytes_received:4096 segs_out:9 segs_in:8 send 11.2Mbps\nESTAB 0      0      10.0.0.5:5432        10.0.0.9:41000\n\t cubic wscale:7,7 rto:204 bytes_acked:100 bytes_received:200\nSYN-SENT 0   1      10.0.0.5:39000       93.184.216.34:443   users:((\"curl\",pid=77,fd=5))\n\t cubic rto:1000 mss:524 cwnd:1\n";

#[test]
fn ss_tcp_info() {
    let socks = parse_ss_tcp_info(SS_TCP_INFO);
    assert_eq!(socks.len(), 3);
    let ssh = &socks[0];
    assert_eq!((ssh.pid, ssh.command.as_str(), ssh.bytes_out, ssh.bytes_in), (1200, "sshd", 52341, 8812));
    assert_eq!((ssh.local_addr.as_str(), ssh.remote_addr.as_str(), ssh.state.as_str()), ("192.168.1.10:22", "192.168.1.2:51514", "ESTAB"));
    let v6 = &socks[1];
    assert_eq!(
        (v6.pid, v6.command.as_str(), v6.remote_addr.as_str(), v6.bytes_in, v6.bytes_out),
        (900, "Web Content", "[2001:db8::9]:40112", 4096, 999)
    );
    assert_eq!((socks[2].pid, socks[2].bytes_in, socks[2].bytes_out), (77, 0, 0));
}

#[test]
fn ss_tcp_info_extended() {
    let out = "ESTAB 0      0      192.168.1.10:51000   140.82.112.3:443    users:((\"git-remote-http\",pid=4242,fd=5)) uid:1000 ino:58925 sk:3c cgroup:/user.slice/user-1000.slice/session-2.scope <->\n\t cubic wscale:7,7 rto:232 bytes_sent:1200 bytes_acked:1200 bytes_received:98000 segs_out:40\nESTAB 0      0      [2001:db8::5]:40112  [2606:4700::1]:443  users:((\"curl\",pid=70,fd=3)) uid:1000 ino:61002 sk:ffff9a3c41e2b2c0 <->\n\t cubic bytes_sent:5 bytes_acked:5 bytes_received:7\nESTAB 0      0      10.0.0.5:52000       10.0.0.9:443        users:((\"my sk:abc tool\",pid=80,fd=7)) uid:1000 ino:61100 sk:1a2b cgroup:/system.slice/my.service <->\n\t cubic rto:204 bytes_acked:10 bytes_received:20\nESTAB 0      0      10.0.0.5:52001       10.0.0.9:443        users:((\"old\",pid=81,fd=7))\n\t cubic rto:204 bytes_acked:1 bytes_received:2\n";
    let socks = parse_ss_tcp_info(out);
    assert_eq!(socks.len(), 4);
    let git = &socks[0];
    assert_eq!(
        (git.pid, git.command.as_str(), git.cookie.as_str(), git.bytes_in, git.bytes_out),
        (4242, "git-remote-http", "3c", 98000, 1200)
    );
    assert_eq!(
        (socks[1].pid, socks[1].cookie.as_str(), socks[1].remote_addr.as_str(), socks[1].bytes_in),
        (70, "ffff9a3c41e2b2c0", "[2606:4700::1]:443", 7)
    );
    assert_eq!((socks[2].command.as_str(), socks[2].cookie.as_str(), socks[2].bytes_out), ("my sk:abc tool", "1a2b", 10));
    assert_eq!((socks[3].cookie.as_str(), socks[3].pid, socks[3].bytes_in), ("", 81, 2));
}

#[test]
fn collect_socket_bytes_runs_ss() {
    let r = FakeRunner::new();
    r.on_stdout(match_exact("ss", &["-tinpeH"]), SS_TCP_INFO);
    assert_eq!(collect_socket_bytes(&r, &Cmd::default()).expect("ss").len(), 3);
    let failing = FakeRunner::new();
    failing.on_error(match_prefix("ss", &[]), "exec: \"ss\": executable file not found in $PATH");
    let e = collect_socket_bytes(&failing, &Cmd::default()).expect_err("missing");
    assert!(e.missing);
    assert_eq!(e.message, "ss: exec: \"ss\": executable file not found in $PATH");
}

// --- process bytes ----------------------------------------------------------

const NETTOP_DELTA: &str = ",bytes_in,bytes_out,\napsd.376,5694,23492,\nmDNSResponder.519,52868346,11865217,\nRunner.Listener.18550,15965,58139,\nGoogle Chrome H.69559,15011,15724,\nssh.8112,10190,4406,\ncurl.8183,2776036,519,\n,bytes_in,bytes_out,\napsd.376,0,0,\nmDNSResponder.519,3023,576,\nRunner.Listener.18550,246,2585,\nGoogle Chrome H.69559,0,0,\nssh.8112,124,96,\ncurl.8183,233783,0,\n";

#[test]
fn process_bytes_use_the_delta_block() {
    let args = process_bytes_args(3);
    let r = FakeRunner::new();
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    r.on_stdout(match_exact("nettop", &refs), NETTOP_DELTA);
    let rows = collect_process_bytes(&r, Duration::from_millis(2500), &Cmd::default()).expect("nettop");
    assert_eq!(rows.len(), 6);
    assert_eq!((rows[5].pid, rows[5].command.as_str(), rows[5].bytes_in, rows[5].bytes_out), (8183, "curl", 233783, 0));
    assert_eq!((rows[3].pid, rows[3].command.as_str(), rows[3].bytes_in), (69559, "Google Chrome H", 0));
    assert!(args.iter().any(|a| a == "-d") && args.iter().any(|a| a == "3") && args.iter().any(|a| a == "external"));
    assert_eq!((args[5].as_str(), args[6].as_str()), ("-s", "3"));
}

#[test]
fn process_bytes_round_up_to_whole_seconds() {
    for (ms, want) in [(0, "1"), (300, "1"), (1000, "1"), (1001, "2")] {
        let r = FakeRunner::new();
        r.on_stdout(match_prefix("nettop", &[]), NETTOP_DELTA);
        collect_process_bytes(&r, Duration::from_millis(ms), &Cmd::default()).expect("nettop");
        let args = &r.calls()[0].args;
        assert_eq!((args[5].as_str(), args[6].as_str()), ("-s", want), "{ms}ms");
    }
}

#[test]
fn process_bytes_empty_interval_is_not_the_totals() {
    let r = FakeRunner::new();
    r.on_stdout(match_prefix("nettop", &[]), ",bytes_in,bytes_out,\ncurl.1,500,5,\n,bytes_in,bytes_out,\n");
    assert!(collect_process_bytes(&r, Duration::from_secs(1), &Cmd::default()).expect("nettop").is_empty());
}

#[test]
fn process_bytes_errors() {
    let short = FakeRunner::new();
    short.on_stdout(match_prefix("nettop", &[]), ",bytes_in,bytes_out,\ncurl.1,5,5,\n");
    assert_eq!(
        collect_process_bytes(&short, Duration::from_secs(1), &Cmd::default()).expect_err("one block").message,
        "nettop: want 2 sample blocks, got 1"
    );
    let failed = FakeRunner::new();
    failed.on(match_prefix("nettop", &[]), Output { exit_code: 64, stderr: b"usage".to_vec(), ..Output::default() });
    let e = collect_process_bytes(&failed, Duration::from_secs(1), &Cmd::default()).expect_err("exit");
    assert_eq!(e.message, "nettop: nettop -P -x -d -L 2 -s 1 -J bytes_in,bytes_out -t external exited 64: usage");
    assert!(!e.missing);
    let missing = FakeRunner::new();
    missing.on_error(match_prefix("nettop", &[]), "exec: \"nettop\": executable file not found in $PATH");
    assert!(collect_process_bytes(&missing, Duration::from_secs(1), &Cmd::default()).expect_err("missing").missing);
}

#[test]
fn ss_listen_scope_id_outside_brackets() {
    let tcp = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\nLISTEN 0 4096 [fe80::a00:27ff:fe8e:8aa8]%enp0s3:546 [::]:*\nLISTEN 0 4096 [fe80::1]%eth0:546 [::]:*\nLISTEN 0 128 [::]:22 [::]:*\nLISTEN 0 4096 127.0.0.1%lo:53 0.0.0.0:*\n";
    let t = parse_ss_listen(tcp, "tcp");
    let addrs: Vec<&str> = t.iter().map(|p| p.local_addr.as_str()).collect();
    assert_eq!(addrs, ["fe80::a00:27ff:fe8e:8aa8", "fe80::1", "::", "127.0.0.1"]);
}

#[test]
fn hosts_defaults_linux_fedora_and_opensuse() {
    let fedora = "127.0.0.1   localhost localhost.localdomain localhost4 localhost4.localdomain4\n::1         localhost localhost.localdomain localhost6 localhost6.localdomain6\n";
    assert!(hosts(fedora, HOSTS_DEFAULTS_LINUX).is_empty());
    assert!(hosts("::1 localhost ipv6-localhost ipv6-loopback\n", HOSTS_DEFAULTS_LINUX).is_empty());
}

#[test]
fn hosts_defaults_darwin_unchanged() {
    assert_eq!(
        HOSTS_DEFAULTS_DARWIN,
        &[("127.0.0.1", None), ("255.255.255.255", None), ("::1", None), ("fe80::1%lo0", None)] as HostsDefaults
    );
    assert_eq!(hosts("127.0.0.1 localhost4\n", HOSTS_DEFAULTS_DARWIN).len(), 0);
}

#[test]
fn resolv_conf_cuts_at_semicolon_and_whitespace() {
    assert_eq!(
        parse_resolv_conf("nameserver 1.1.1.1 ; cloudflare\nnameserver 8.8.8.8 extra\nnameserver 9.9.9.9;x\n"),
        ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
    );
}
