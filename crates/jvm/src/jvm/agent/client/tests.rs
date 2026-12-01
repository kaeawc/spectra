//! Go's `agent_test.go` (the client over an injected transport, the detached and Unix-socket
//! transports, propagated errors), plus the request texts Go's `url.Error` wraps.

use std::io::{BufRead, BufReader, Write};

use super::*;
use crate::testrun::{FnRunner, ok};

const PROPS: &str = "42:\nspectra.agent.port=49152\nspectra.agent.token=secret\n";

fn answer(status: u16, body: &str) -> Exchange {
    Exchange { status, response: body.into(), ..Exchange::default() }
}

fn attached() -> FnRunner<impl Fn(&str, &[String]) -> crate::testrun::Answer + Send + Sync> {
    FnRunner::new(|_, _| ok(PROPS))
}

#[test]
fn client_uses_the_transport_for_mbeans_and_probes() {
    let run = attached();
    let t = FixedTransport::new(vec![
        answer(200, r#"{"mbeans":[{"name":"java.lang:type=Memory"}]}"#),
        answer(200, r#"{"threads":{"live":7}}"#),
    ]);
    let c = AgentClient { runner: &run, transport: &t };
    let m = c.mbeans(42).expect("mbeans");
    assert_eq!(m.mbeans.as_deref().map(|v| v[0].name.as_str()), Some("java.lang:type=Memory"));
    assert_eq!(c.probes(42).expect("probes").threads.live, 7);
    let urls: Vec<String> = t.log().iter().map(|e| format!("{} {} {} {}", e.endpoint, e.method, e.url, e.token)).collect();
    assert_eq!(
        urls,
        ["tcp:127.0.0.1:49152 GET http://127.0.0.1:49152/mbeans secret", "tcp:127.0.0.1:49152 GET http://127.0.0.1:49152/probes secret"]
    );
    assert_eq!(run.calls()[0], ["jcmd", "42", "VM.system_properties"]);
}

#[test]
fn client_reads_mbean_attribute_with_escaped_query() {
    let run = attached();
    let t = FixedTransport::new(vec![answer(
        200,
        r#"{"mbean":"java.lang:type=Memory","attribute":"Verbose","type":"java.lang.Boolean","value":true}"#,
    )]);
    let got =
        AgentClient { runner: &run, transport: &t }.read_mbean_attribute(42, "java.lang:type=Memory", "Heap Memory Usage").expect("read");
    assert_eq!(got.attribute, "Verbose");
    assert_eq!(got.value, Some(serde_json::Value::Bool(true)));
    assert_eq!(t.log()[0].url, "http://127.0.0.1:49152/mbean-attribute?name=java.lang%3Atype%3DMemory&attribute=Heap%20Memory%20Usage");
}

#[test]
fn client_invokes_mbean_operation_with_body() {
    let run = attached();
    let t = FixedTransport::new(vec![answer(200, r#"{"mbean":"java.lang:type=Memory","operation":"gc","type":"null"}"#)]);
    let got = AgentClient { runner: &run, transport: &t }.invoke_mbean_operation(42, "java.lang:type=Memory", "gc").expect("invoke");
    assert_eq!(got.operation, "gc");
    let sent = &t.log()[0];
    assert_eq!((sent.method.as_str(), sent.content_type.as_str()), ("POST", "application/json"));
    assert_eq!(sent.body, r#"{"name":"java.lang:type=Memory","operation":"gc"}"#);
}

#[test]
fn detached_status_is_rejected_before_any_request() {
    let t = FixedTransport::default();
    let err = exchange(&AgentStatus { pid: 42, ..AgentStatus::default() }, &t, "GET", "/mbeans", None).expect_err("detached");
    assert_eq!(err, "spectra agent is not attached to PID 42; run `spectra jvm attach 42` first");
    let unix = AgentStatus { pid: 42, attached: true, transport: "unix".into(), ..AgentStatus::default() };
    assert_eq!(exchange(&unix, &t, "GET", "/mbeans", None), Err("spectra agent did not publish a Unix socket for PID 42".into()));
    assert!(t.log().is_empty());
}

#[test]
fn transport_status_and_url_errors_read_as_go() {
    let status =
        AgentStatus { pid: 42, attached: true, transport: "http".into(), port: 49152, token: "secret".into(), ..AgentStatus::default() };
    let t = FixedTransport::new(vec![
        Exchange { error: "dial tcp 127.0.0.1:49152: connect: connection refused".into(), ..Exchange::default() },
        answer(401, " {\"error\":\"unauthorized\"}\n"),
        Exchange { error: "boom".into(), ..Exchange::default() },
    ]);
    assert_eq!(
        exchange(&status, &t, "GET", "/mbeans", None),
        Err("agent request: Get \"http://127.0.0.1:49152/mbeans\": dial tcp 127.0.0.1:49152: connect: connection refused".into())
    );
    assert_eq!(exchange(&status, &t, "GET", "/probes", None), Err("agent returned HTTP 401: {\"error\":\"unauthorized\"}".into()));
    assert_eq!(
        exchange(&status, &t, "POST", "/mbean-operation", Some(b"{}".to_vec())),
        Err("agent request: Post \"http://127.0.0.1:49152/mbean-operation\": boom".into())
    );
    assert_eq!(
        exchange(&status, &t, "GET", "/mbean-attribute?name=a\nb", None),
        Err("parse \"http://127.0.0.1:49152/mbean-attribute?name=a\\nb\": net/url: invalid control character in URL".into())
    );
}

#[cfg(unix)]
#[test]
fn unix_transport_uses_the_socket() {
    use std::os::unix::net::UnixListener;
    let socket = std::env::temp_dir().join(format!("spectra-agent-test-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket).expect("bind");
    let server = std::thread::spawn(move || {
        let (conn, _) = listener.accept().expect("accept");
        let mut reader = BufReader::new(conn.try_clone().expect("clone"));
        let mut token = String::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).expect("line");
            if line == "\r\n" || line.is_empty() {
                break;
            }
            if let Some(v) = line.strip_prefix("X-Spectra-Agent-Token: ") {
                token = v.trim().to_string();
            }
        }
        let body = r#"{"mbeans":[{"name":"java.lang:type=Memory"}]}"#;
        let mut conn = conn;
        write!(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).expect("write");
        token
    });
    let status = AgentStatus {
        pid: 42,
        attached: true,
        transport: "unix".into(),
        socket: socket.to_string_lossy().into_owned(),
        token: "secret".into(),
        ..AgentStatus::default()
    };
    let raw = exchange(&status, &super::super::http::HostTransport, "GET", "/mbeans", None).expect("exchange");
    let got = super::super::decode::mbeans(&raw).expect("decode");
    assert_eq!(server.join().expect("server"), "secret");
    let _ = std::fs::remove_file(&socket);
    assert_eq!(got.mbeans.expect("mbeans")[0].name, "java.lang:type=Memory");
}
