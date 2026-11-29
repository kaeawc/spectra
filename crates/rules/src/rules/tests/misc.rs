//! Ports of `app_posture_test.go`, `electron_eol_test.go`, `network_test.go`,
//! `process_memory_test.go` and `engine_test.go`.

use serde_json::{Value, json};
use spectra_base::fs::{Fs, OsFs};
use spectra_store::snapshot::Snapshot;

use super::{empty_seams, run, snap};
use crate::rules::{Finding, Rule, Severity, builtins, evaluate};

const GIB: u64 = 1 << 30;

fn apps(list: Value) -> Snapshot {
    snap(json!({ "apps": list }))
}

// --- app_posture_test.go ---

#[test]
fn app_debuggable_posture_fires() {
    let s = apps(json!([{"Path": "/Applications/Debuggable.app", "TeamID": "TEAM1", "Entitlements": ["app-sandbox", "get-task-allow"]}]));
    let f = run("app-debuggable-posture", &s);
    assert_eq!(f.len(), 1);
    let f = &f[0];
    assert_eq!((f.rule_id.as_str(), f.severity), ("app-debuggable-posture", Severity::High));
    assert_eq!(f.subject, "Debuggable");
    assert!(f.message.contains("get-task-allow") && !f.fix.is_empty());
}

#[test]
fn app_debuggable_posture_silent_without_entitlement() {
    let s = apps(json!([
        {"Path": "/Applications/Clean.app", "TeamID": "TEAM1", "Entitlements": ["app-sandbox", "network.client"]},
        {"Path": "/Applications/NoEnts.app", "TeamID": "TEAM2"}]));
    assert!(run("app-debuggable-posture", &s).is_empty());
}

#[test]
fn app_debuggable_posture_in_catalog() {
    assert!(builtins(&empty_seams()).iter().any(|r| r.id == "app-debuggable-posture"));
}

/// Go's `hasEntitlement`, through the rule: an exact entry match only.
#[test]
fn has_entitlement() {
    let fires = |ents: Value| !run("app-debuggable-posture", &apps(json!([{"Path": "/A.app", "Entitlements": ents}]))).is_empty();
    assert!(fires(json!(["app-sandbox", "get-task-allow"])));
    assert!(!fires(json!(["network.client"])));
    assert!(!fires(json!(["get-task-allow-ish"])));
    assert!(!fires(Value::Null));
}

// --- electron_eol_test.go ---

/// After Electron 36's GA (2025-05-27), so every tracked major counts as released.
const EL_AS_OF: &str = "2025-06-01T00:00:00Z";

fn el_app(name: &str, version: &str) -> Value {
    json!({"Path": format!("/Applications/{name}.app"), "UI": "Electron", "ElectronVersion": version})
}

fn electron(list: Value) -> Vec<Finding> {
    run("electron-chromium-eol", &snap(json!({"taken_at": EL_AS_OF, "apps": list})))
}

/// Go's `electronMajor`, through the rule's message: the leading integer, no `1.` special case.
#[test]
fn electron_major() {
    for (version, major) in [("22.3.27", "22"), ("1.8.4", "1"), ("9", "9")] {
        let f = electron(json!([el_app("App", version)]));
        assert_eq!(f.len(), 1, "{version}");
        assert!(
            f[0].message.contains(&format!("Electron {major} ")) || f[0].message.contains(&format!("Electron {major},")),
            "{}",
            f[0].message
        );
    }
    assert!(electron(json!([el_app("App", "36.0.0")])).is_empty());
    for unparseable in ["", "abc"] {
        assert!(electron(json!([el_app("App", unparseable)])).is_empty(), "{unparseable:?}");
    }
}

/// Go's `TestElectronReleaseTableEmbeds`: the floor is 10 and Electron 22 bundles Chromium 108.
#[test]
fn electron_release_table_embeds() {
    let below = electron(json!([el_app("Nine", "9.0.0")]));
    assert!(below.len() == 1 && below[0].message.contains("predates tracked Electron releases"), "{below:?}");
    let ten = electron(json!([el_app("Ten", "10.0.0")]));
    assert!(ten.len() == 1 && ten[0].message.contains("(Chromium 85,"), "{ten:?}");
    let f = electron(json!([el_app("Old", "22.0.0")]));
    assert!(f.len() == 1 && f[0].message.contains("Chromium 108"), "{f:?}");
}

#[test]
fn electron_chromium_eol_severity() {
    for (name, version, want) in [
        ("Ancient", "22.3.27", Some(Severity::High)),
        ("WellBehind", "30.0.0", Some(Severity::High)),
        ("OutOfWindow", "33.0.0", Some(Severity::Medium)),
        ("OldestSupported", "34.0.0", None),
        ("Supported", "35.1.0", None),
        ("BelowFloor", "9.0.0", Some(Severity::High)),
        ("NewerThanTable", "99.0.0", None),
    ] {
        let f = electron(json!([el_app(name, version)]));
        match want {
            None => assert!(f.is_empty(), "{name}: {f:?}"),
            Some(severity) => {
                assert_eq!(f.len(), 1, "{name}");
                assert_eq!(f[0].severity, severity, "{name}");
                assert_eq!(f[0].rule_id, "electron-chromium-eol");
                assert_eq!(f[0].subject, name);
            }
        }
    }
}

#[test]
fn electron_chromium_eol_message_names_chromium() {
    let f = electron(json!([el_app("LegacyChatApp", "22.3.27")]));
    assert_eq!(f.len(), 1);
    assert!(f[0].message.contains("Chromium 108"), "{}", f[0].message);
    assert!(!f[0].fix.is_empty());
}

#[test]
fn electron_chromium_eol_skips_irrelevant() {
    let f = electron(json!([
        {"Path": "/Applications/Native.app", "UI": "AppKit", "ElectronVersion": "22.0.0"},
        el_app("NoVersion", ""),
        el_app("Garbage", "abc")]));
    assert!(f.is_empty(), "{f:?}");
}

#[test]
fn electron_chromium_eol_in_catalog() {
    assert!(builtins(&empty_seams()).iter().any(|r| r.id == "electron-chromium-eol"));
}

// --- network_test.go ---

fn net(network: Value) -> Snapshot {
    snap(json!({ "network": network }))
}

fn hosts(entries: Vec<(String, Vec<String>)>) -> Vec<Finding> {
    let list: Vec<Value> = entries.into_iter().map(|(ip, names)| json!({"ip": ip, "names": names})).collect();
    run("network.hosts_override", &net(json!({ "hosts_overrides": list })))
}

fn entry(ip: &str, names: &[&str]) -> (String, Vec<String>) {
    (ip.to_string(), names.iter().map(|n| (*n).to_string()).collect())
}

/// Go's `hostsFileEntries`: an /etc/hosts fixture parsed without netstate's default filtering.
fn hosts_file_entries(name: &str) -> Vec<(String, Vec<String>)> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../internal/rules/testdata").join(name);
    let text = OsFs.read_to_string(&path).expect("hosts fixture");
    text.split('\n')
        .filter_map(|line| {
            let line = line.split('#').next().unwrap_or("");
            let fields: Vec<String> = line.split_whitespace().map(str::to_string).collect();
            (fields.len() >= 2).then(|| (fields[0].clone(), fields[1..].to_vec()))
        })
        .collect()
}

#[test]
fn network_proxy_configured_fires() {
    let f = run("network.proxy_configured", &net(json!({"proxy": {"https": "proxy.corp:8080"}})));
    assert!(f.len() == 1 && f[0].message.contains("proxy.corp:8080"), "{f:?}");
    assert!(run("network.proxy_configured", &net(json!({}))).is_empty());
}

#[test]
fn network_hosts_override_flags_real_host_only() {
    let f = hosts(vec![
        entry("127.0.0.1", &["localhost"]),
        entry("255.255.255.255", &["broadcasthost"]),
        entry("::1", &["localhost"]),
        entry("10.0.0.5", &["api.example.com"]),
    ]);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].message.contains("api.example.com") && f[0].subject == "10.0.0.5", "{:?}", f[0]);
}

#[test]
fn network_hosts_override_ignores_stock_debian_hosts() {
    let entries = hosts_file_entries("hosts-debian");
    assert_eq!(entries.len(), 7);
    assert!(hosts(entries).is_empty());
}

#[test]
fn network_hosts_override_flags_real_name_on_stock_ipv6_address() {
    let mut entries = hosts_file_entries("hosts-debian");
    entries.push(entry("ff02::1", &["ip6-allnodes", "api.example.com"]));
    entries.push(entry("2001:db8::5", &["ip6-allnodes"]));
    entries.push(entry("10.0.0.5", &["corp.internal"]));
    let f = hosts(entries);
    let subjects: Vec<&str> = f.iter().map(|f| f.subject.as_str()).collect();
    assert_eq!(subjects, ["ff02::1", "2001:db8::5", "10.0.0.5"]);
}

#[test]
fn network_hosts_override_commented_entries() {
    let f = hosts(hosts_file_entries("hosts-commented"));
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].subject, "10.0.0.5");
    assert!(!f[0].message.contains('#') && !f[0].message.contains("outage"), "{}", f[0].message);
}

#[test]
fn network_hosts_override_ignores_comment_tokens() {
    let f = hosts(vec![
        entry("ff02::1", &["ip6-allnodes", "#", "IPv6", "multicast"]),
        entry("ff02::2", &["ip6-allrouters#routers"]),
        entry("10.0.0.5", &["api.example.com", "#pinned", "during", "outage"]),
    ]);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].subject, "10.0.0.5");
    assert!(f[0].message.contains("pins api.example.com to"), "{}", f[0].message);
}

#[test]
fn network_hosts_override_ignores_loopback_with_real_name() {
    assert!(hosts(vec![entry("127.0.0.1", &["dev.local"])]).is_empty());
}

// --- process_memory_test.go ---

fn mem(ram: u64, procs: Value) -> Vec<Finding> {
    run("process-memory-hog", &snap(json!({"host": {"ram_bytes": ram}, "processes": procs})))
}

#[test]
fn process_memory_hog_fires_above_threshold() {
    let f = mem(16 * GIB, json!([{"pid": 900, "command": "hungry", "rss_kib": 6 * 1024 * 1024}]));
    assert_eq!(f.len(), 1);
    assert!(f[0].rule_id == "process-memory-hog" && f[0].message.contains("hungry"), "{:?}", f[0]);
}

#[test]
fn process_memory_hog_respects_floor_and_share() {
    let f = mem(
        64 * GIB,
        json!([{"pid": 1, "command": "small", "rss_kib": 500 * 1024}, {"pid": 2, "command": "modest", "rss_kib": 3 * 1024 * 1024}]),
    );
    assert!(f.is_empty(), "{f:?}");
}

#[test]
fn process_memory_hog_skips_unknown_ram() {
    assert!(mem(0, json!([{"pid": 3, "command": "x", "rss_kib": 100 * 1024 * 1024}])).is_empty());
}

// --- engine_test.go ---

fn fixed_rule(id: &str, findings: Vec<Finding>) -> Rule {
    Rule::new(id, Severity::Info, move |_: &Snapshot| findings.clone())
}

fn finding(rule_id: &str, severity: Severity, subject: &str) -> Finding {
    Finding { rule_id: rule_id.into(), severity, subject: subject.into(), ..Finding::default() }
}

#[test]
fn evaluate_sorts_by_severity_then_rule_id_then_subject() {
    let catalog = vec![
        fixed_rule("r-low", vec![finding("z-low", Severity::Low, "")]),
        fixed_rule("r-high", vec![finding("m-high", Severity::High, "")]),
        fixed_rule("r-high2", vec![finding("a-high", Severity::High, "")]),
        fixed_rule("r-info", vec![finding("b-info", Severity::Info, "")]),
        fixed_rule("r-med", vec![finding("c-med", Severity::Medium, "")]),
    ];
    let got = evaluate(&Snapshot::default(), &catalog);
    let order: Vec<&str> = got.iter().map(|f| f.rule_id.as_str()).collect();
    assert_eq!(order, ["a-high", "m-high", "c-med", "z-low", "b-info"]);
}

#[test]
fn evaluate_stable_by_subject_within_same_rule() {
    let catalog = vec![fixed_rule("r", vec![finding("same", Severity::High, "b"), finding("same", Severity::High, "a")])];
    let got = evaluate(&Snapshot::default(), &catalog);
    assert_eq!((got[0].subject.as_str(), got[1].subject.as_str()), ("a", "b"));
}
