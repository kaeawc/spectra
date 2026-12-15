#![allow(clippy::disallowed_methods)] // real sockets, threads and waits

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::Value;
use spectra_base::clock::FakeClock;

use super::*;
use crate::client::{CallError, Client};
use crate::protocol::CODE_INVALID_PARAMS;
use crate::testutil::{RunningServer, ShortDir};

const T: Duration = Duration::from_secs(5);

fn raw(text: &str) -> Box<serde_json::value::RawValue> {
    serde_json::value::RawValue::from_string(text.to_string()).expect("json")
}

fn constant(text: &'static str) -> CollectFn {
    Arc::new(move |_| Ok(raw(text)))
}

fn counting(calls: &Arc<AtomicU32>) -> CollectFn {
    let calls = Arc::clone(calls);
    Arc::new(move |_| Ok(raw(&(calls.fetch_add(1, Ordering::SeqCst) + 1).to_string())))
}

fn service(collectors: Collectors) -> (Arc<Service>, Arc<FakeClock>) {
    let clock = Arc::new(FakeClock::new(jiff::Timestamp::from_second(1000).expect("ts")));
    let svc = Service::new(Options { collectors, clock: clock.clone(), timeout: Duration::ZERO, answer_within: Duration::ZERO });
    (Arc::new(svc), clock)
}

fn serve(svc: &Arc<Service>) -> (RunningServer, Client) {
    let dir = ShortDir::new();
    let server = Server::new(RunningServer::options(&dir));
    svc.register(&server);
    let running = RunningServer::start(dir, &server);
    let client = running.client();
    (running, client)
}

fn rpc_error(e: CallError) -> (i64, String) {
    match e {
        CallError::Rpc(e) => (e.code, e.message),
        other => panic!("not an rpc error: {other}"),
    }
}

fn all_constant(text: &'static str) -> Collectors {
    Collectors {
        memory: Some(constant(text)),
        thermal: Some(constant(text)),
        power: Some(constant(text)),
        network: Some(constant(text)),
        whatswrong: Some(constant(text)),
        load: None,
        idle: None,
    }
}

// Go: TestMethodsOverDaemonSocket.
#[test]
fn every_served_method_answers_over_the_socket_and_shows_in_the_status() {
    let (svc, _) = service(all_constant("{\"v\":7}"));
    let (mut running, client) = serve(&svc);
    let st = client.status(T).expect("status");
    for m in [METHOD_MEMORY, METHOD_THERMAL, METHOD_POWER, METHOD_NETWORK, METHOD_WHATSWRONG] {
        assert!(st.methods.iter().any(|x| x == m), "daemon.status methods {:?} missing {m}", st.methods);
        let out: BTreeMap<String, i64> = client.call(m, Some(&BTreeMap::from([("refresh", true)])), T).expect(m);
        assert_eq!(out.get("v"), Some(&7), "{m}");
    }
    running.stop().expect("clean stop");
}

#[test]
fn a_method_without_a_collector_is_not_served() {
    let (svc, _) = service(Collectors { memory: Some(constant("1")), ..Collectors::default() });
    let (_running, client) = serve(&svc);
    let st = client.status(T).expect("status");
    assert!(st.methods.contains(&METHOD_MEMORY.to_string()));
    for m in [METHOD_THERMAL, METHOD_POWER, METHOD_NETWORK, METHOD_WHATSWRONG, METHOD_LOAD, METHOD_IDLE] {
        assert!(!st.methods.iter().any(|x| x == m), "{m} registered without a collector");
        let (code, message) = rpc_error(client.call::<(), Value>(m, None, T).expect_err("not found"));
        assert_eq!((code, message.as_str()), (-32601, "method not found"));
    }
}

// Go: TestMethodsHaveSeparateCaches.
#[test]
fn methods_have_separate_caches() {
    let (mem, net) = (Arc::new(AtomicU32::new(0)), Arc::new(AtomicU32::new(0)));
    let (svc, _) = service(Collectors { memory: Some(counting(&mem)), network: Some(counting(&net)), ..Collectors::default() });
    let (_running, client) = serve(&svc);
    for m in [METHOD_MEMORY, METHOD_NETWORK, METHOD_MEMORY] {
        let _: Value = client.call::<(), Value>(m, None, T).expect(m);
    }
    assert_eq!((mem.load(Ordering::SeqCst), net.load(Ordering::SeqCst)), (1, 1));
}

// Go: TestBadParams.
#[test]
fn bad_params_are_invalid_params() {
    let (svc, _) = service(all_constant("1"));
    let (_running, client) = serve(&svc);
    let (code, message) = rpc_error(client.call::<_, Value>(METHOD_MEMORY, Some(&"bad"), T).expect_err("bad params"));
    assert_eq!(code, CODE_INVALID_PARAMS);
    assert_eq!(
        message,
        "invalid params: json: cannot unmarshal string into Go value of type struct { Refresh bool \"json:\\\"refresh\\\"\" }"
    );
    let (code, message) =
        rpc_error(client.call::<_, Value>(METHOD_MEMORY, Some(&BTreeMap::from([("refresh", "yes")])), T).expect_err("bad field"));
    assert_eq!(code, CODE_INVALID_PARAMS);
    assert_eq!(message, "invalid params: json: cannot unmarshal string into Go struct field .refresh of type bool");
}

// Go: TestPowerTimeoutBelowClientBudget.
#[test]
fn the_slow_methods_time_out_below_the_clients_budget() {
    let (svc, _) = service(all_constant("1"));
    assert_eq!(svc.method(METHOD_POWER).expect("power").policy().timeout, DEFAULT_POWER_TIMEOUT);
    let w = svc.method(METHOD_WHATSWRONG).expect("whatswrong").policy().timeout;
    assert!(w == DEFAULT_WHATSWRONG_TIMEOUT && w < Duration::from_secs(20));
    assert_eq!(svc.method(METHOD_MEMORY).expect("memory").policy().timeout, DEFAULT_TIMEOUT);
    let clock = Arc::new(FakeClock::new(jiff::Timestamp::from_second(0).expect("ts")));
    let svc =
        Service::new(Options { collectors: all_constant("1"), clock, timeout: Duration::from_secs(1), answer_within: Duration::ZERO });
    assert_eq!(svc.method(METHOD_POWER).expect("power").policy().timeout, Duration::from_secs(1));
}

#[test]
fn each_method_has_its_own_ttl_and_stale_window() {
    let (svc, _) = service(all_constant("1"));
    let p = |m: &str| {
        let p = svc.method(m).expect(m).policy();
        (p.ttl, p.stale)
    };
    assert_eq!(p(METHOD_MEMORY), (DEFAULT_MEMORY_TTL, Duration::ZERO));
    assert_eq!(p(METHOD_THERMAL), (DEFAULT_THERMAL_TTL, Duration::ZERO));
    assert_eq!(p(METHOD_POWER), (DEFAULT_POWER_TTL, DEFAULT_POWER_STALE));
    assert_eq!(p(METHOD_NETWORK), (DEFAULT_NETWORK_TTL, Duration::ZERO));
    assert_eq!(p(METHOD_WHATSWRONG), (DEFAULT_WHATSWRONG_TTL, DEFAULT_WHATSWRONG_STALE));
}

// Go: TestTTLHitAndExpiryPerMethod, over the socket.
#[test]
fn a_reply_is_cached_until_its_ttl_passes() {
    let calls = Arc::new(AtomicU32::new(0));
    let (svc, clock) = service(Collectors { memory: Some(counting(&calls)), ..Collectors::default() });
    let (_running, client) = serve(&svc);
    let call = || client.call::<(), i64>(METHOD_MEMORY, None, T).expect("memory");
    assert_eq!(call(), 1);
    clock.advance(DEFAULT_MEMORY_TTL - Duration::from_millis(1));
    assert_eq!(call(), 1);
    clock.advance(Duration::from_millis(1));
    assert_eq!(call(), 2);
}

#[test]
fn a_collection_error_is_the_calls_error() {
    let (svc, _) =
        service(Collectors { memory: Some(Arc::new(|_| Err("memory: not supported on this OS".into()))), ..Collectors::default() });
    let (_running, client) = serve(&svc);
    let (code, message) = rpc_error(client.call::<(), Value>(METHOD_MEMORY, None, T).expect_err("fails"));
    assert_eq!((code, message.as_str()), (-32603, "memory: not supported on this OS"));
}

// ---- load.report and idle.report ----

type Seen<T> = Arc<Mutex<Vec<T>>>;

fn load_collector(seen: &Seen<LoadRequest>) -> LoadFn {
    let seen = Arc::clone(seen);
    Arc::new(move |req, _| {
        seen.lock().expect("lock").push(req.clone());
        Ok(raw("{\"decision\":\"admit\"}"))
    })
}

fn idle_collector(seen: &Seen<IdleRequest>) -> IdleFn {
    let seen = Arc::clone(seen);
    Arc::new(move |req, _| {
        seen.lock().expect("lock").push(req.clone());
        Ok(raw("{\"holders\":[]}"))
    })
}

fn report_service() -> (RunningServer, Client, Seen<LoadRequest>, Seen<IdleRequest>) {
    let (load, idle) = (Seen::default(), Seen::default());
    let (svc, _) = service(Collectors { load: Some(load_collector(&load)), idle: Some(idle_collector(&idle)), ..Collectors::default() });
    let (running, client) = serve(&svc);
    (running, client, load, idle)
}

fn load_params() -> Value {
    serde_json::json!({"top": 5, "max_load_per_cpu": 1.5, "min_free_gb": 8, "backoff_free_gb": 4, "sample_ms": 0, "boot_window_ms": 60000})
}

fn idle_params() -> Value {
    serde_json::json!({"min_age_ms": 600000, "max_cpu": 1, "window_ms": 5000, "timeout_ms": 60000, "exclude_pid": 30})
}

fn with(mut base: Value, k: &str, v: Value) -> Value {
    base[k] = v;
    base
}

// Go: TestLoadReportMatchesLocalBuild (the call's options reach the builder).
#[test]
fn a_load_call_hands_its_flags_to_the_builder_and_answers_with_its_report() {
    let (_running, client, load, _) = report_service();
    let params = with(load_params(), "roots", serde_json::json!(["/work"]));
    let out: Value = client.call(METHOD_LOAD, Some(&params), T).expect("load");
    assert_eq!(out, serde_json::json!({"decision": "admit"}));
    let seen = load.lock().expect("lock");
    assert_eq!(seen.len(), 1);
    let o = &seen[0].options;
    assert_eq!(
        (o.top, o.roots.clone(), o.max_load_per_cpu, o.min_free_gb, o.backoff_free_gb),
        (5, vec!["/work".to_string()], 1.5, 8.0, 4.0)
    );
    assert_eq!((o.sample.0, o.boot_window.0), (0, 60_000_000_000));
    assert_eq!(seen[0].caller_pid, 0);
}

// Go: TestLoadReportReadsCallerCgroup.
#[test]
fn a_load_call_names_the_callers_cgroup() {
    let (_running, client, load, _) = report_service();
    let params = with(load_params(), "caller_pid", 4242.into());
    let _: Value = client.call(METHOD_LOAD, Some(&params), T).expect("load");
    assert_eq!(load.lock().expect("lock")[0].caller_pid, 4242);
}

#[test]
fn a_load_call_passes_the_disk_options_and_defaults_them_for_old_callers() {
    let (_running, client, load, _) = report_service();
    let params = with(load_params(), "path", serde_json::json!("/work"));
    let params = with(with(params, "min_free_disk_gb", 20.0.into()), "backoff_free_disk_gb", 10.0.into());
    let _: Value = client.call(METHOD_LOAD, Some(&params), T).expect("load");
    {
        let seen = load.lock().expect("lock");
        let o = &seen[0].options;
        assert_eq!((o.path.as_str(), o.min_free_disk_gb, o.backoff_free_disk_gb), ("/work", 20.0, 10.0));
    }
    let old = load_params();
    let _: Value = client.call(METHOD_LOAD, Some(&old), T).expect("old load");
    let seen = load.lock().expect("lock");
    let o = &seen[1].options;
    assert_eq!((o.path.as_str(), o.min_free_disk_gb, o.backoff_free_disk_gb), ("", 0.0, 0.0));
}

// Go: TestReportParamsRejected.
#[test]
fn report_params_are_rejected_with_go_s_texts() {
    let (_running, client, load, idle) = report_service();
    let cases: Vec<(&str, &str, Option<Value>, &str)> = vec![
        ("load without params", METHOD_LOAD, None, "params are required"),
        ("load null params", METHOD_LOAD, Some(Value::Null), "params are required"),
        (
            "load relative root",
            METHOD_LOAD,
            Some(with(load_params(), "roots", serde_json::json!(["work"]))),
            "root \"work\" must be absolute",
        ),
        (
            "load invalid option",
            METHOD_LOAD,
            Some(with(load_params(), "top", 0.into())),
            "invalid load options: need top >= 1, max_load_per_cpu > 0, min_free_gb and backoff_free_gb >= 0, min_free_disk_gb and backoff_free_disk_gb >= 0, path when a disk threshold is set, sample >= 0, boot_window > 0",
        ),
        (
            "load wrong shape",
            METHOD_LOAD,
            Some(Value::String("x".into())),
            "invalid params: json: cannot unmarshal string into Go value of type daemonhost.LoadParams",
        ),
        ("idle without scope", METHOD_IDLE, Some(idle_params()), "roots or pids are required"),
        (
            "idle relative root",
            METHOD_IDLE,
            Some(with(idle_params(), "roots", serde_json::json!(["lane"]))),
            "root \"lane\" must be absolute",
        ),
        (
            "idle long timeout",
            METHOD_IDLE,
            Some(with(with(idle_params(), "pids", serde_json::json!([20])), "timeout_ms", 3_600_000.into())),
            "timeout must be at most 5m0s",
        ),
        (
            "idle invalid options",
            METHOD_IDLE,
            Some(with(with(idle_params(), "pids", serde_json::json!([20])), "window_ms", 10.into())),
            "invalid idle options: need min_age >= 0, max_cpu > 0, window >= 100ms, timeout > window",
        ),
        (
            "idle negative min age",
            METHOD_IDLE,
            Some(with(with(idle_params(), "pids", serde_json::json!([20])), "min_age_ms", (-1).into())),
            "invalid idle options: need min_age >= 0, max_cpu > 0, window >= 100ms, timeout > window",
        ),
        (
            "idle bad pid",
            METHOD_IDLE,
            Some(with(idle_params(), "pids", serde_json::json!([20, -4]))),
            "invalid idle options: invalid pid -4",
        ),
    ];
    for (name, method, params, want) in cases {
        let got = rpc_error(client.call::<_, Value>(method, params.as_ref(), T).expect_err(name));
        assert_eq!(got.1, want, "{name}");
        assert_eq!(got.0, CODE_INVALID_PARAMS, "{name}");
    }
    assert!(load.lock().expect("lock").is_empty() && idle.lock().expect("lock").is_empty(), "a rejected call reached a builder");
}

// Go: TestIdleReportExcludesCaller.
#[test]
fn an_idle_call_excludes_the_caller_and_asks_for_its_window() {
    let (_running, client, _, idle) = report_service();
    let params = with(with(idle_params(), "roots", serde_json::json!(["/work"])), "window_ms", 2000.into());
    let out: Value = client.call(METHOD_IDLE, Some(&params), T).expect("idle");
    assert_eq!(out, serde_json::json!({"holders": []}));
    let seen = idle.lock().expect("lock");
    assert_eq!(seen[0].exclude_pid, 30);
    assert_eq!(seen[0].options.window, Duration::from_secs(2));
    assert_eq!(seen[0].options.roots, ["/work"]);
    assert_eq!(seen[0].options.min_age, Duration::from_secs(600));
}

#[test]
fn a_builder_error_is_the_calls_error() {
    let (svc, _) =
        service(Collectors { load: Some(Arc::new(|_, _| Err("read /proc/loadavg: permission denied".into()))), ..Collectors::default() });
    let (_running, client) = serve(&svc);
    let (code, message) = rpc_error(client.call::<_, Value>(METHOD_LOAD, Some(&load_params()), T).expect_err("fails"));
    assert_eq!((code, message.as_str()), (-32603, "read /proc/loadavg: permission denied"));
}

#[test]
fn a_call_that_outlives_its_timeout_has_its_token_cancelled() {
    let (tx, rx) = std::sync::mpsc::channel();
    let tx = Mutex::new(tx);
    let (svc, _) = service(Collectors {
        idle: Some(Arc::new(move |_, token| {
            while !token.is_cancelled() {
                std::thread::sleep(Duration::from_millis(2));
            }
            let _ = tx.lock().expect("lock").send(());
            Ok(raw("{\"gave_up\":true}"))
        })),
        ..Collectors::default()
    });
    let (_running, client) = serve(&svc);
    let params = with(with(with(idle_params(), "pids", serde_json::json!([20])), "timeout_ms", 200.into()), "window_ms", 100.into());
    let started = std::time::Instant::now();
    let out: Value = client.call(METHOD_IDLE, Some(&params), T).expect("idle");
    assert_eq!(out, serde_json::json!({"gave_up": true}));
    assert!(started.elapsed() >= Duration::from_millis(190) && started.elapsed() < Duration::from_secs(4), "{:?}", started.elapsed());
    rx.recv_timeout(T).expect("the builder saw its token cancelled");
}
