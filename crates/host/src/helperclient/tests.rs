use std::os::unix::net::{UnixListener, UnixStream};

use super::*;

/// Answers one request on `server` with `reply`, returning the request it read.
fn serve(mut server: UnixStream, reply: &'static str) -> std::thread::JoinHandle<serde_json::Value> {
    std::thread::spawn(move || {
        let req = read_message(&mut server).expect("request");
        write_message(&mut server, reply.as_bytes()).expect("reply");
        serde_json::from_slice(&req).expect("json")
    })
}

/// A socket in a short /tmp directory (macOS caps socket paths at 104 bytes), answered once.
struct OneShot {
    dir: std::path::PathBuf,
    client: Client,
    handle: std::thread::JoinHandle<Vec<u8>>,
}

impl OneShot {
    #[allow(clippy::disallowed_methods)] // a real socket in a scratch directory
    fn new(tag: &str, reply: &'static str) -> OneShot {
        let dir = std::path::PathBuf::from(format!("/tmp/hc-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let sock = dir.join("s");
        let ln = UnixListener::bind(&sock).expect("listen");
        let handle = std::thread::spawn(move || {
            let (mut conn, _) = ln.accept().expect("accept");
            let req = read_message(&mut conn).expect("request");
            write_message(&mut conn, reply.as_bytes()).expect("reply");
            req
        });
        OneShot { client: Client::with_path(&sock.to_string_lossy()), dir, handle }
    }

    fn request(self) -> serde_json::Value {
        let raw = self.handle.join().expect("server");
        let _ = std::fs::remove_dir_all(&self.dir);
        serde_json::from_slice(&raw).expect("json")
    }
}

#[test]
fn requests_the_tasks_sampler_and_returns_the_plist() {
    let (mut client, server) = UnixStream::pair().expect("pair");
    let h = serve(server, r#"{"jsonrpc":"2.0","id":1,"result":{"raw_plist":"<plist/>"}}"#);
    assert_eq!(powermetrics_tasks_over(&mut client, 250), Ok(b"<plist/>".to_vec()));
    let req = h.join().expect("server");
    assert_eq!(req["method"], "helper.powermetrics.sample");
    assert_eq!(req["params"]["duration_ms"], 250);
    assert_eq!(req["params"]["samplers"], serde_json::json!(["tasks", "cpu_power", "gpu_power", "ane_power"]));
}

// Go: TestPowermetricsParamsOmitsNonPositiveDuration.
#[test]
fn powermetrics_params_omit_a_non_positive_duration() {
    for ms in [0, -1] {
        assert!(powermetrics_params(ms, None).get("duration_ms").is_none(), "{ms}");
    }
    let p = powermetrics_params(250, Some(&["tasks"]));
    assert_eq!(p["duration_ms"], 250);
    assert_eq!(p["samplers"], serde_json::json!(["tasks"]));
    assert!(powermetrics_params(250, None).get("samplers").is_none());
}

#[test]
fn a_non_positive_duration_is_left_to_the_helper_default() {
    let (mut client, server) = UnixStream::pair().expect("pair");
    let h = serve(server, r#"{"result":{"raw_plist":""}}"#);
    assert_eq!(powermetrics_tasks_over(&mut client, 0), Ok(Vec::new()));
    assert!(h.join().expect("server")["params"].get("duration_ms").is_none());
}

#[test]
fn the_request_is_go_marshalled_with_sorted_keys() {
    let got = request_payload(7, "helper.tcc.system.query", &serde_json::json!({"bundle_id": "a<b"})).expect("payload");
    assert_eq!(
        String::from_utf8(got).expect("utf8"),
        r#"{"id":7,"jsonrpc":"2.0","method":"helper.tcc.system.query","params":{"bundle_id":"a"#.to_owned() + "\\u003c" + r#"b"}}"#
    );
    let got = request_payload(1, "helper.health", &Value::Null).expect("payload");
    assert_eq!(String::from_utf8(got).expect("utf8"), r#"{"id":1,"jsonrpc":"2.0","method":"helper.health","params":null}"#);
}

#[test]
fn rpc_errors_carry_the_code() {
    let (mut client, server) = UnixStream::pair().expect("pair");
    serve(server, r#"{"error":{"code":-32001,"message":"rate limited"}}"#);
    let e = powermetrics_tasks_over(&mut client, 100).expect_err("rpc error");
    assert_eq!(e, HelperError::Rpc { code: -32001, message: "rate limited".to_string() });
    assert_eq!(e.to_string(), "helper error -32001: rate limited");
    assert!(e.is_rate_limited() && !e.is_method_not_found() && !e.is_unavailable());
}

#[test]
fn a_missing_socket_is_unavailable() {
    let h = HostHelper { sock_path: "/nonexistent/spectra-helper.sock".to_string() };
    assert_eq!(h.powermetrics_tasks(100), Err(HelperError::Unavailable));
    let c = Client::with_path("/nonexistent/spectra-helper.sock");
    assert!(!c.available());
    assert!(c.health().expect_err("unavailable").is_unavailable());
}

#[test]
fn garbage_responses_are_other_errors() {
    let (mut client, server) = UnixStream::pair().expect("pair");
    serve(server, "not json");
    let e = powermetrics_tasks_over(&mut client, 100).expect_err("garbage");
    assert!(e.to_string().starts_with("helperclient: unmarshal: "), "{e}");
}

#[test]
fn framing_round_trips_and_caps_the_size() {
    let mut buf = Vec::new();
    write_message(&mut buf, br#"{"jsonrpc":"2.0","id":1,"method":"helper.health"}"#).expect("write");
    assert_eq!(read_message(&mut buf.as_slice()).expect("read"), br#"{"jsonrpc":"2.0","id":1,"method":"helper.health"}"#.to_vec());
    let mut empty = Vec::new();
    write_message(&mut empty, b"").expect("write empty");
    assert_eq!(read_message(&mut empty.as_slice()).expect("read empty"), Vec::<u8>::new());
    let large = vec![0u8; usize::try_from(MAX_MESSAGE).expect("fits") + 1];
    assert_eq!(write_message(&mut Vec::new(), &large).expect_err("too large").to_string(), "helper: message too large (4194305 > 4194304)");
    let mut hdr = (MAX_MESSAGE + 1).to_be_bytes().to_vec();
    hdr.extend_from_slice(b"x");
    assert_eq!(read_message(&mut hdr.as_slice()).expect_err("too large").to_string(), "helper: message too large (4194305 > 4194304)");
}

#[test]
fn short_reads_have_go_texts() {
    assert_eq!(read_message(&mut [].as_slice()).expect_err("eof").to_string(), "helper: read header: EOF");
    assert_eq!(read_message(&mut [0u8, 0, 0].as_slice()).expect_err("short").to_string(), "helper: read header: unexpected EOF");
    let mut msg = 4u64.to_be_bytes().to_vec();
    msg.extend_from_slice(b"ab");
    assert_eq!(read_message(&mut msg.as_slice()).expect_err("short").to_string(), "helper: read payload: unexpected EOF");
}

// Go: TestLaunchdSystemPrepareSendsLabelAndAction.
#[test]
fn launchd_prepare_sends_label_and_action() {
    let srv = OneShot::new(
        "prep",
        r#"{"jsonrpc":"2.0","id":1,"result":{"label":"com.example.d","action":"disable","refused":false,"token":"t","planned":[["/bin/launchctl","disable","system/com.example.d"]]}}"#,
    );
    let res = srv.client.launchd_system_prepare("com.example.d", "disable").expect("prepare");
    assert_eq!(res.token, "t");
    assert_eq!(res.planned.len(), 1);
    let req = srv.request();
    assert_eq!(req["method"], wire::METHOD_LAUNCHD_PREPARE);
    assert_eq!(req["params"], serde_json::json!({"label": "com.example.d", "action": "disable"}));
}

// Go: TestLaunchdSystemChangeSendsOnlyToken.
#[test]
fn launchd_change_sends_only_the_token() {
    let srv = OneShot::new("chg", r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"too many changes"}}"#);
    let err = srv.client.launchd_system_change("enable", "tok").expect_err("rate limited");
    assert!(err.is_rate_limited(), "{err}");
    let unknown = srv.client.launchd_system_change("kickstart", "tok").expect_err("unknown action");
    assert_eq!(unknown.to_string(), r#"helperclient: unknown launchd action "kickstart""#);
    let req = srv.request();
    assert_eq!(req["method"], wire::METHOD_LAUNCHD_ENABLE);
    assert_eq!(req["params"], serde_json::json!({"token": "tok"}));
}

#[test]
fn launchd_results_round_trip_in_go_order() {
    let res = LaunchdChangeResult { action: "disable".into(), label: "a.b".into(), domain: "system".into(), ..Default::default() };
    assert_eq!(
        String::from_utf8(gojson::to_vec(&res).expect("json")).expect("utf8"),
        r#"{"action":"disable","label":"a.b","domain":"system","via":"","refused":false,"commands":null,"pending":false,"mismatch":"","outcome":""}"#
    );
    let back: LaunchdChangeResult = serde_json::from_str(r#"{"commands":null,"after":{"loaded":true,"pid":3}}"#).expect("decode");
    assert_eq!(back.commands, None);
    assert_eq!(back.after, Some(LaunchdState { loaded: true, pid: 3, ..Default::default() }));
}

#[test]
fn eslogger_sample_omits_defaults_and_decodes_the_window() {
    assert_eq!(eslogger_params(0, 0), serde_json::json!({}));
    assert_eq!(eslogger_params(2000, 50), serde_json::json!({"duration_ms": 2000, "max_events": 50}));
    let h = RecordedHelper::new(vec![Exchange {
        method: eslog::METHOD_ESLOGGER_SAMPLE.into(),
        result: Some(r#"{"duration_ms":2000,"max_events":50,"stop_reason":"max_events","events":[{"type":"exit","time":"t","seq":9,"pid":5,"ppid":1,"uid":501,"status":0}],"unparsed":1,"oversize":0}"#.into()),
        ..Exchange::default()
    }]);
    let s = h.eslogger_sample(2000, 50).expect("sample");
    assert_eq!(s.stop_reason, eslog::STOP_MAX_EVENTS);
    assert_eq!(s.events.len(), 1);
    assert_eq!(s.events[0].status, Some(0));
    assert_eq!(h.sent(), [(eslog::METHOD_ESLOGGER_SAMPLE.to_string(), serde_json::json!({"duration_ms": 2000, "max_events": 50}))]);
    // Round trip: the helper's encoding is what the client decodes.
    let back: EsSample = serde_json::from_slice(&spectra_base::gojson::to_vec(&s).expect("encode")).expect("decode");
    assert_eq!(back, s);
}
