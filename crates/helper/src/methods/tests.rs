use std::sync::Mutex;

use super::*;
use crate::testworld::FakeStarter;

type Calls = Arc<Mutex<Vec<(String, Vec<String>)>>>;

/// A dispatcher whose commands answer `out` and are recorded.
fn recorded(out: &'static str) -> (Dispatcher, Calls) {
    let calls: Calls = Arc::default();
    let c = Arc::clone(&calls);
    let d = Dispatcher::new();
    let run: Arc<CmdRunner> = Arc::new(move |name: &str, args: &[String]| {
        c.lock().expect("lock").push((name.into(), args.to_vec()));
        Ok(out.as_bytes().to_vec())
    });
    register_all_with(
        &d,
        Options {
            run: Some(run),
            fs_usage: Some(Arc::new(FakeStarter { output: "open /tmp/example\n".into(), error: String::new() })),
            ..Default::default()
        },
    );
    (d, calls)
}

fn json(resp: Vec<u8>) -> serde_json::Value {
    serde_json::from_slice(&resp).expect("json")
}

// Go: TestTCCQueryUsesAllowlistedBundleID, TestTCCQueryRequiresBundleID and
// TestTCCQueryRejectsInvalidBundleID.
#[test]
fn tcc_queries_only_an_allowlisted_bundle_id() {
    let (d, calls) = recorded("kTCCServiceCamera|2\n");
    let resp =
        json(d.handle(501, br#"{"jsonrpc":"2.0","id":1,"method":"helper.tcc.system.query","params":{"bundle_id":"com.example.App-1"}}"#));
    assert_eq!(resp["result"]["raw_rows"], "kTCCServiceCamera|2\n");
    assert_eq!(
        calls.lock().expect("lock").clone(),
        [(
            "sqlite3".to_string(),
            vec![
                "/Library/Application Support/com.apple.TCC/TCC.db".to_string(),
                "SELECT service, auth_value FROM access WHERE client=\"com.example.App-1\"".to_string()
            ]
        )]
    );
    for params in ["{}", r#"{"bundle_id":"x'; --"}"#] {
        let resp =
            json(d.handle(501, format!(r#"{{"jsonrpc":"2.0","id":1,"method":"helper.tcc.system.query","params":{params}}}"#).as_bytes()));
        assert!(resp.get("error").is_some(), "{params}");
    }
    assert_eq!(calls.lock().expect("lock").len(), 1, "refused queries ran sqlite3");
}

// Go: TestFirewallRulesUsesPFCTL.
#[test]
fn firewall_rules_run_pfctl() {
    let (d, calls) = recorded("block drop all\npass out all\n");
    let resp = json(d.handle(501, br#"{"jsonrpc":"2.0","id":4,"method":"helper.firewall.rules"}"#));
    assert_eq!(resp["result"]["raw_rules"], "block drop all\npass out all\n");
    assert_eq!(calls.lock().expect("lock").clone(), [("pfctl".to_string(), vec!["-s".to_string(), "rules".to_string()])]);
}

// Go: TestPowermetricsAcceptsAllowlistedSamplers and its fallback and bounds tests.
#[test]
fn powermetrics_runs_allowlisted_samplers_within_bounds() {
    let (d, calls) = recorded("<plist/>");
    let resp = json(d.handle(
        501,
        br#"{"jsonrpc":"2.0","id":1,"method":"helper.powermetrics.sample","params":{"duration_ms":250,"samplers":["tasks","cpu_power","ane_power"]}}"#,
    ));
    assert_eq!(resp["result"]["raw_plist"], "<plist/>");
    let want: Vec<String> =
        ["--samplers", "tasks,cpu_power,ane_power", "-n", "1", "-i", "250", "--format", "plist"].map(String::from).to_vec();
    assert_eq!(calls.lock().expect("lock").clone(), [("powermetrics".to_string(), want)]);
    assert_eq!(validate_samplers(&["tasks".into(), "tasks".into(), "cpu_power".into()]), "tasks,cpu_power");
    assert_eq!(validate_samplers(&["tasks".into(), "bogus".into()]), "");
    assert_eq!(validate_samplers(&[]), "");
    for (params, want) in [
        (None, Ok(500)),
        (Some("{}"), Ok(500)),
        (Some("null"), Ok(500)),
        (Some(r#"{"duration_ms":10000}"#), Ok(10_000)),
        (Some(r#"{"duration_ms":10001}"#), Err(())),
        (Some(r#"{"duration_ms":2147483647}"#), Err(())),
        (Some(r#"{"duration_ms":0}"#), Err(())),
        (Some(r#"{"duration_ms":-5}"#), Err(())),
        (Some(r#"{"duration_ms":"forever"}"#), Err(())),
    ] {
        let got = parse_powermetrics_params(params.map(str::as_bytes)).map(|(ms, _)| ms).map_err(|_| ());
        assert_eq!(got, want, "{params:?}");
    }
}

// Go: TestFSUsageStartRejectsInvalidParams, TestFSUsageStartStop and
// TestFSUsageStopEnforcesOwnership.
#[test]
fn fs_usage_traces_belong_to_their_starter() {
    let (d, _) = recorded("");
    let call = |uid: u32, method: &str, params: &str| {
        json(d.handle(uid, format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#).as_bytes()))
    };
    assert!(call(501, "helper.fs_usage.start", r#"{"mode":"filesys"}"#).get("error").is_some());
    assert!(call(501, "helper.fs_usage.start", r#"{"pid":42,"mode":"bad"}"#).get("error").is_some());
    let start = call(501, "helper.fs_usage.start", r#"{"pid":42,"mode":"pathname","duration_ms":1000}"#);
    assert_eq!(start["result"], serde_json::json!({"duration_ms": 1000, "handle": "fsu-1", "mode": "pathname", "pid": 42}));
    let foreign = call(502, "helper.fs_usage.stop", r#"{"handle":"fsu-1"}"#);
    assert_eq!(foreign["error"]["message"], "helper.fs_usage.stop handle \"fsu-1\" belongs to another UID");
    assert!(foreign.get("result").is_none());
    let stop = call(501, "helper.fs_usage.stop", r#"{"handle":"fsu-1"}"#);
    assert_eq!(stop["result"], serde_json::json!({"handle": "fsu-1", "raw_output": "open /tmp/example\n", "stopped": true}));
    call(501, "helper.fs_usage.start", r#"{"pid":42}"#);
    assert!(call(0, "helper.fs_usage.stop", r#"{"handle":"fsu-2"}"#).get("result").is_some(), "root stops any trace");
}
