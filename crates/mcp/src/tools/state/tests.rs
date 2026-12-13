use std::sync::Arc;

use serde_json::value::RawValue;
use spectra_base::clock::FakeClock;
use spectra_base::hostos::Kind;
use spectra_base::proc::{FakeRunner, Output};
use spectra_cli::api::Ctx;
use spectra_host::netstate::{Connection, ProxyConfig, State};

use super::network::{connection_evidence_for_host, connection_evidence_for_port, network_evidence, summarize_state};
use crate::ctx::CallCtx;
use crate::registry::Registry;
use crate::tools::Deps;

fn conn(pid: i64, command: &str, local: &str, remote: &str, state: &str) -> Connection {
    Connection {
        pid,
        command: command.into(),
        proto: "tcp".into(),
        local_addr: local.into(),
        remote_addr: remote.into(),
        state: state.into(),
    }
}

fn registry(os: Kind) -> Registry {
    let cli = Ctx { os, clock: Arc::new(FakeClock::new("2026-11-20T12:00:00Z".parse().expect("timestamp"))), ..Ctx::system("test") };
    let mut reg = Registry::new();
    super::register(&mut reg, &Deps::new(cli));
    reg
}

fn call(reg: &Registry, tool: &str, args: &str) -> crate::result::ToolResult {
    let raw = RawValue::from_string(args.to_string()).expect("json");
    (reg.handler(tool))(&CallCtx::default(), Some(&raw))
}

#[test]
fn registers_the_state_tools() {
    let reg = registry(Kind::Linux);
    for tool in ["services", "logs", "updates", "timemachine", "network"] {
        assert!(reg.is_registered(tool), "{tool}");
    }
}

#[test]
fn network_summary_and_evidence_follow_go() {
    let mut s = State {
        default_route_iface: "en0".into(),
        default_route_gw: "192.168.1.1".into(),
        dns_servers: vec!["1.1.1.1".into(), "8.8.8.8".into()],
        established_connections_count: 4,
        ..State::default()
    };
    assert_eq!(summarize_state(&s), "network iface=en0 vpn=false dns=2 established=4 listening=0");
    assert_eq!(network_evidence(&s), ["default route: iface=en0 gateway=192.168.1.1", "dns: 1.1.1.1, 8.8.8.8"]);
    s.proxy = ProxyConfig { http: "p:8080".into(), ..ProxyConfig::default() };
    s.vpn_active = true;
    s.vpn_interfaces = vec!["utun3".into(), "utun4".into()];
    assert_eq!(
        network_evidence(&s)[2..],
        ["proxy: http=p:8080 https= socks=", "vpn interfaces: utun3, utun4"],
        "a proxy shows every field, a VPN lists its interfaces"
    );
    assert!(summarize_state(&s).contains("vpn=true"));
}

#[test]
fn connection_evidence_matches_hosts_and_ports_as_substrings() {
    let conns = [
        conn(400, "Google", "192.168.1.42:50000", "142.250.80.46:443", "established"),
        conn(730, "node", "192.168.1.42:51001", "104.16.0.1:8443", "close_wait"),
    ];
    assert_eq!(
        connection_evidence_for_host(&conns, "142.250"),
        ["connection pid=400 cmd=Google tcp 192.168.1.42:50000->142.250.80.46:443 state=established"]
    );
    assert_eq!(connection_evidence_for_host(&conns, "nowhere"), ["no active connection matched host nowhere"]);
    assert_eq!(connection_evidence_for_port(&conns, 443).len(), 1, ":8443 does not contain :443");
    assert_eq!(connection_evidence_for_port(&conns, 9), ["no active connection matched port 9"]);
}

#[test]
fn macos_tools_refuse_off_macos_with_the_structured_report() {
    let reg = registry(Kind::Linux);
    let res = call(&reg, "timemachine", "{}");
    assert!(res.is_error);
    let text = res.text();
    assert!(text.starts_with(r#"{"error":"unsupported_platform""#), "{text}");
    assert!(text.contains(r#""feature":"Time Machine""#), "{text}");
}

#[test]
fn logs_reads_the_journal_on_linux() {
    let runner = Arc::new(FakeRunner::new());
    let line = r#"{"__REALTIME_TIMESTAMP":"1795174200000000","PRIORITY":"3","SYSLOG_IDENTIFIER":"sshd","_PID":"7","MESSAGE":"boom"}"#;
    runner.on(Box::new(|c| c.name == "journalctl"), Output { stdout: format!("{line}\n").into_bytes(), ..Output::default() });
    let cli = Ctx {
        os: Kind::Linux,
        runner: runner.clone(),
        clock: Arc::new(FakeClock::new("2026-11-20T12:00:00Z".parse().expect("timestamp"))),
        ..Ctx::system("test")
    };
    let mut reg = Registry::new();
    super::register(&mut reg, &Deps::new(cli));
    let res = call(&reg, "logs", r#"{"process":"sshd"}"#);
    assert!(!res.is_error, "{}", res.text());
    assert!(
        res.text().contains(r#""summary": "ran bounded journal query""#) && res.text().contains(r#""event_message": "boom""#),
        "{}",
        res.text()
    );
    assert_eq!(runner.calls()[0].args, ["--output=json", "--no-pager", "--identifier=sshd", "--priority=info", "--since=@1795172400"]);
}

#[test]
fn services_reads_systemd_on_linux() {
    let runner = Arc::new(FakeRunner::new());
    runner.on(
        Box::new(|c| c.name == "systemctl" && c.args.first().map(String::as_str) == Some("list-units")),
        Output { stdout: br#"[{"unit":"ssh.service"}]"#.to_vec(), ..Output::default() },
    );
    runner.on(
        Box::new(|c| c.name == "systemctl" && c.args.last().map(String::as_str) == Some("ssh.service")),
        Output { stdout: b"Id=ssh.service\nMainPID=812\n".to_vec(), ..Output::default() },
    );
    let cli = Ctx { os: Kind::Linux, runner: runner.clone(), ..Ctx::system("test") };
    let mut reg = Registry::new();
    super::register(&mut reg, &Deps::new(cli));
    let res = call(&reg, "services", "{}");
    assert!(!res.is_error, "{}", res.text());
    assert!(
        res.text().contains(r#""summary": "collected systemd services""#) && res.text().contains(r#""label": "ssh.service""#),
        "{}",
        res.text()
    );
    // Go decodes the arguments before anything else.
    assert_eq!(call(&reg, "services", "[1]").text(), "invalid params: json: cannot unmarshal array into Go value of type struct {}");
}

#[test]
fn updates_and_network_reject_unknown_operations() {
    let reg = registry(Kind::Linux);
    assert_eq!(call(&reg, "updates", r#"{"operation":"bogus"}"#).text(), "unknown updates operation: bogus");
    assert_eq!(call(&reg, "network", r#"{"operation":"bogus"}"#).text(), "unknown network operation: bogus");
    for op in ["firewall", "capture_start", "capture_stop"] {
        assert_eq!(
            call(&reg, "network", &format!(r#"{{"operation":"{op}"}}"#)).text(),
            format!("network {op} is unavailable in the local-only MCP server")
        );
    }
}
