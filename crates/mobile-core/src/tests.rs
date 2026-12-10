//! The engine end to end: the committed captures from crates/flow, synthetic packets for
//! tracker hosts and attribution, and the tier and feature gates.

use std::net::Ipv4Addr;

use spectra_flow::{PcapReader, ip_payload};

use super::*;

const TLS_TCP: &[u8] = include_bytes!("../../flow/testdata/tls_tcp_le.pcap");
const DNS_ETHERNET: &[u8] = include_bytes!("../../flow/testdata/dns_ethernet_be.pcap");
const ECH_LOOP: &[u8] = include_bytes!("../../flow/testdata/ech_loop_be.pcap");

const T0: u64 = 1_700_000_000_000_000;
const CLIENT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
const RESOLVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);
const TRACKER_ADDR: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 5);
const AD_ADDR: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 6);
const APP_UID: u32 = 10_123;

fn engine() -> Engine {
    Engine::new(EngineConfig::default()).expect("engine")
}

fn ingest_pcap(engine: &Engine, capture: &[u8], uid: Option<u32>) {
    let reader = PcapReader::new(capture).expect("pcap");
    let link = reader.link_type();
    for rec in reader {
        let rec = rec.expect("record");
        let ip = ip_payload(link, rec.data).expect("ip payload");
        assert!(engine.ingest_packet(ip.to_vec(), rec.ts_micros, uid));
    }
}

// ---------------------------------------------------------------------------------------------
// Synthetic packets (no checksums: the flow parser does not verify them)
// ---------------------------------------------------------------------------------------------

fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0x45, 0];
    p.extend_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    p.extend_from_slice(&[0, 0, 0x40, 0, 64, proto, 0, 0]);
    p.extend_from_slice(&src.octets());
    p.extend_from_slice(&dst.octets());
    p.extend_from_slice(payload);
    p
}

fn udp4(src: (Ipv4Addr, u16), dst: (Ipv4Addr, u16), payload: &[u8]) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&src.1.to_be_bytes());
    d.extend_from_slice(&dst.1.to_be_bytes());
    d.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    d.extend_from_slice(&[0, 0]);
    d.extend_from_slice(payload);
    ipv4(src.0, dst.0, 17, &d)
}

fn tcp4(src: (Ipv4Addr, u16), dst: (Ipv4Addr, u16), flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut s = Vec::new();
    s.extend_from_slice(&src.1.to_be_bytes());
    s.extend_from_slice(&dst.1.to_be_bytes());
    s.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, flags, 0xfa, 0xf0, 0, 0, 0, 0]);
    s.extend_from_slice(payload);
    ipv4(src.0, dst.0, 6, &s)
}

const SYN: u8 = 0x02;
const ACK: u8 = 0x10;

/// A DNS response: `name` has the A record `addr`.
fn dns_answer(id: u16, name: &str, addr: Ipv4Addr) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
    for label in name.split('.') {
        m.push(label.len() as u8);
        m.extend_from_slice(label.as_bytes());
    }
    m.extend_from_slice(&[0, 0, 1, 0, 1]);
    m.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0x01, 0x2c, 0, 4]);
    m.extend_from_slice(&addr.octets());
    m
}

/// The resolver answers `name` -> `addr`, then the client opens a TCP connection to it on 443
/// and the server answers, at `t`, `t+1ms` and `t+2ms`.
fn resolve_and_connect(engine: &Engine, t: u64, name: &str, addr: Ipv4Addr, port: u16, uid: Option<u32>) {
    let answer = udp4((RESOLVER, 53), (CLIENT, 5353), &dns_answer(7, name, addr));
    assert!(engine.ingest_packet(answer, t, None));
    assert!(engine.ingest_packet(tcp4((CLIENT, port), (addr, 443), SYN, b""), t + 1_000, uid));
    assert!(engine.ingest_packet(tcp4((addr, 443), (CLIENT, port), SYN | ACK, b""), t + 2_000, uid));
}

fn app_meta() -> AppMetadata {
    AppMetadata { uid: APP_UID, app_id: "com.example.app".into(), label: "Example".into(), ..AppMetadata::default() }
}

#[cfg(feature = "intel")]
#[test]
fn a_failed_tracker_dataset_is_reported_and_turns_trackers_off() {
    let ok = crate::trackers::intel_info_of("v1", "attr", None);
    assert!(Capabilities::with_intel(Some(&ok)).trackers);
    let failed = crate::trackers::intel_info_of("", "", Some("intel: trackers: bad json"));
    assert_eq!(failed.load_error.as_deref(), Some("intel: trackers: bad json"));
    let c = Capabilities::with_intel(Some(&failed));
    assert!(!c.trackers);
    assert!(c.persistence == cfg!(feature = "persist"));
    // The embedded dataset loads, so the live report carries no error and omits the key.
    let e = engine();
    assert_eq!(e.report(T0).intel.expect("intel").load_error, None);
    assert!(!e.report_json(T0).expect("json").contains("load_error"));
    assert!(e.capabilities().trackers);
}

// ---------------------------------------------------------------------------------------------
// Flows from the committed captures
// ---------------------------------------------------------------------------------------------

#[test]
fn pcap_tls_flow_names_alpn_and_ja4() {
    let e = engine();
    ingest_pcap(&e, TLS_TCP, None);
    let flows = e.flows();
    assert_eq!(flows.len(), 1);
    let f = &flows[0];
    assert_eq!((f.protocol, f.initiator_addr.as_str(), f.initiator_port), (6, "192.0.2.10", 50000));
    assert_eq!((f.responder_addr.as_str(), f.responder_port), ("192.0.2.20", 443));
    assert_eq!((f.packets_sent, f.packets_received), (6, 3));
    assert_eq!((f.first_seen_micros, f.last_seen_micros), (T0, T0 + 8_000));
    assert_eq!(f.display_name.as_deref(), Some("www.example.com"));
    assert_eq!(f.name_source, NameSource::Sni);
    assert_eq!(f.sni.as_deref(), Some("www.example.com"));
    assert_eq!(f.alpn, vec!["h2".to_string(), "http/1.1".to_string()]);
    assert_eq!(f.ja4.as_deref(), Some("t13d1516h2_8daaf6152771_e5627efa2ab1"));
    assert!(!f.ech);
    assert!(f.trackers.is_empty());
    assert_eq!((f.app_uid, f.app_id.as_deref()), (None, None));
    assert_eq!(e.report(T0).stats.tls_client_hellos, 1);
}

#[test]
fn pcap_dns_names_the_answered_flow() {
    let e = engine();
    ingest_pcap(&e, DNS_ETHERNET, None);
    let flows = e.flows();
    assert_eq!(flows.len(), 2);
    assert_eq!((flows[0].protocol, flows[0].responder_port, flows[0].display_name.as_deref()), (17, 53, None));
    let http = &flows[1];
    assert_eq!((http.responder_addr.as_str(), http.responder_port), ("198.51.100.7", 80));
    assert_eq!(http.display_name.as_deref(), Some("www.example.com"));
    assert_eq!(http.name_source, NameSource::Dns);
    assert_eq!(http.dns_name.as_deref(), Some("www.example.com"));
    assert_eq!(http.ja4, None);
}

#[test]
fn pcap_ech_flow_is_ip_only() {
    let e = engine();
    ingest_pcap(&e, ECH_LOOP, None);
    let flows = e.flows();
    assert_eq!(flows.len(), 1);
    assert!(flows[0].ech);
    assert_eq!(flows[0].name_source, NameSource::EchIpOnly);
    assert_eq!(flows[0].sni, None);
    assert_eq!(flows[0].display_name.as_deref(), Some("public.example.com"));
}

#[test]
fn undecodable_packet_is_counted_not_fatal() {
    let e = engine();
    assert!(!e.ingest_packet(vec![0x45, 0, 0], T0, Some(APP_UID)));
    assert!(!e.ingest_packet(Vec::new(), T0, None));
    let stats = e.report(T0).stats;
    assert_eq!((stats.packets, stats.decode_errors, stats.flows_active), (2, 2, 0));
}

// ---------------------------------------------------------------------------------------------
// Per-app attribution
// ---------------------------------------------------------------------------------------------

#[test]
fn packets_carry_the_app_uid() {
    let e = engine();
    e.set_app_metadata(app_meta());
    resolve_and_connect(&e, T0, "cdn.example.net", TRACKER_ADDR, 40000, Some(APP_UID));
    let flows = e.flows();
    let tcp = flows.iter().find(|f| f.protocol == 6).expect("tcp flow");
    assert_eq!(tcp.app_uid, Some(APP_UID));
    assert_eq!(tcp.app_id.as_deref(), Some("com.example.app"));
    assert_eq!(tcp.display_name.as_deref(), Some("cdn.example.net"));
    // The DNS answer came without a uid.
    assert_eq!(flows.iter().find(|f| f.protocol == 17).expect("dns flow").app_uid, None);
}

#[test]
fn first_packet_attribution_wins_over_later_packets() {
    let e = engine();
    resolve_and_connect(&e, T0, "cdn.example.net", TRACKER_ADDR, 40000, Some(APP_UID));
    assert!(e.ingest_packet(tcp4((CLIENT, 40000), (TRACKER_ADDR, 443), ACK, b""), T0 + 3_000, Some(1)));
    let flows = e.flows();
    assert_eq!(flows.iter().find(|f| f.protocol == 6).expect("tcp").app_uid, Some(APP_UID));
}

#[test]
fn attribute_flow_seam_names_a_live_flow_in_either_direction() {
    let e = engine();
    e.set_app_metadata(app_meta());
    resolve_and_connect(&e, T0, "cdn.example.net", TRACKER_ADDR, 40000, None);
    // The key as the shell sees it from the remote side: direction does not matter.
    let key = FlowKeyRecord {
        protocol: 6,
        local_addr: TRACKER_ADDR.to_string(),
        local_port: 443,
        remote_addr: CLIENT.to_string(),
        remote_port: 40000,
    };
    assert_eq!(e.attribute_flow(key.clone(), APP_UID), Ok(true));
    let flows = e.flows();
    let tcp = flows.iter().find(|f| f.protocol == 6).expect("tcp");
    assert_eq!((tcp.app_uid, tcp.app_id.as_deref()), (Some(APP_UID), Some("com.example.app")));

    let unknown = FlowKeyRecord { remote_port: 40001, ..key.clone() };
    assert_eq!(e.attribute_flow(unknown, APP_UID), Ok(false));
    let bad = FlowKeyRecord { local_addr: "not-an-ip".into(), ..key };
    assert_eq!(e.attribute_flow(bad, APP_UID), Err(MobileError::InvalidAddress("not-an-ip".into())));
}

#[test]
fn metadata_set_after_the_packets_still_applies() {
    let e = engine();
    resolve_and_connect(&e, T0, "cdn.example.net", TRACKER_ADDR, 40000, Some(APP_UID));
    assert_eq!(e.flows().iter().find(|f| f.protocol == 6).expect("tcp").app_id, None);
    e.set_app_metadata(app_meta());
    assert_eq!(e.flows().iter().find(|f| f.protocol == 6).expect("tcp").app_id.as_deref(), Some("com.example.app"));
}

// ---------------------------------------------------------------------------------------------
// Expiry and eviction
// ---------------------------------------------------------------------------------------------

#[test]
fn expire_finishes_idle_flows_and_keeps_their_totals() {
    let e = Engine::new(EngineConfig { idle_timeout_micros: 10_000_000, ..EngineConfig::default() }).expect("engine");
    resolve_and_connect(&e, T0, "cdn.example.net", TRACKER_ADDR, 40000, Some(APP_UID));
    // The DNS flow was last seen at T0 and the TCP flow at T0+2ms.
    assert!(e.expire(T0 + 9_999_999).is_empty());
    let first = e.expire(T0 + 10_000_000);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].protocol, 17);
    let second = e.expire(T0 + 10_002_000);
    assert_eq!(second.len(), 1);
    assert_eq!((second[0].protocol, second[0].app_uid), (6, Some(APP_UID)));
    assert!(e.flows().is_empty());

    let report = e.report(T0 + 20_000_000);
    assert_eq!((report.stats.flows_active, report.stats.flows_expired), (0, 2));
    let app = report.apps.iter().find(|a| a.app_uid == Some(APP_UID)).expect("app summary");
    assert_eq!(app.flows, 1);
    assert_eq!(app.bytes_sent, second[0].bytes_sent);
    // An expired flow's attribution is forgotten with it.
    let key = FlowKeyRecord {
        protocol: 6,
        local_addr: CLIENT.to_string(),
        local_port: 40000,
        remote_addr: TRACKER_ADDR.to_string(),
        remote_port: 443,
    };
    assert_eq!(e.attribute_flow(key, APP_UID), Ok(false));
}

#[test]
fn evicted_flows_are_folded_not_lost() {
    let e = Engine::new(EngineConfig { max_flows: 1, ..EngineConfig::default() }).expect("engine");
    assert!(e.ingest_packet(tcp4((CLIENT, 40000), (TRACKER_ADDR, 443), SYN, b""), T0, Some(APP_UID)));
    assert!(e.ingest_packet(tcp4((CLIENT, 40001), (AD_ADDR, 443), SYN, b""), T0 + 1, Some(APP_UID)));
    let report = e.report(T0 + 2);
    assert_eq!((report.stats.flows_active, report.stats.flows_evicted), (1, 1));
    assert_eq!(report.apps.iter().find(|a| a.app_uid == Some(APP_UID)).expect("app").flows, 2);
}

#[test]
fn zero_max_flows_is_rejected() {
    let err = Engine::new(EngineConfig { max_flows: 0, ..EngineConfig::default() }).expect_err("max_flows 0");
    assert!(matches!(err, MobileError::InvalidConfig(_)));
}

// ---------------------------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------------------------

#[test]
fn report_json_shape() {
    let e = engine();
    e.set_app_metadata(app_meta());
    resolve_and_connect(&e, T0, "cdn.example.net", TRACKER_ADDR, 40000, Some(APP_UID));
    let json = e.report_json(T0 + 5_000).expect("json");
    let v: serde_json::Value = serde_json::from_str(&json).expect("parse");
    // Field order is the struct's.
    let keys: Vec<&str> = ["generated_at_micros", "capabilities", "stats", "apps", "findings", "intel"].to_vec();
    let mut at = 0;
    for k in &keys {
        let pos = json.find(&format!("\"{k}\":")).unwrap_or_else(|| panic!("{k} missing in {json}"));
        assert!(pos >= at, "{k} out of order in {json}");
        at = pos;
    }
    assert_eq!(v["generated_at_micros"], T0 + 5_000);
    assert_eq!(v["capabilities"]["tier"], serde_json::json!(format!("{:?}", Tier::compiled()).to_lowercase()));
    assert_eq!(v["stats"]["packets"], 3);
    assert_eq!(v["stats"]["flows_active"], 2);
    // Attributed apps first, then unattributed traffic.
    assert_eq!(v["apps"][0]["app_uid"], APP_UID);
    assert_eq!(v["apps"][0]["app_id"], "com.example.app");
    assert_eq!(v["apps"][0]["label"], "Example");
    assert_eq!(v["apps"][1]["app_uid"], serde_json::Value::Null);
    assert!(v["findings"].is_array());
    assert_eq!(v["intel"].is_null(), !cfg!(feature = "intel"));
}

#[test]
fn declared_permissions_and_hosts_reach_the_app_summary_sorted() {
    let e = engine();
    let api = DeclaredHost { host: "api.example.com".into(), include_subdomains: true, cleartext_allowed: false };
    let legacy = DeclaredHost { host: "legacy.example.com".into(), include_subdomains: false, cleartext_allowed: true };
    e.set_app_metadata(AppMetadata {
        declared_permissions: vec![
            "android.permission.INTERNET".into(),
            "android.permission.CAMERA".into(),
            "android.permission.INTERNET".into(),
        ],
        declared_hosts: vec![legacy.clone(), api.clone(), legacy.clone()],
        ..app_meta()
    });
    resolve_and_connect(&e, T0, "cdn.example.net", TRACKER_ADDR, 40000, Some(APP_UID));
    let report = e.report(T0 + 5_000);
    let app = report.apps.iter().find(|a| a.app_uid == Some(APP_UID)).expect("app");
    assert_eq!(app.declared_permissions, vec!["android.permission.CAMERA".to_string(), "android.permission.INTERNET".to_string()]);
    assert_eq!(app.declared_hosts, vec![api, legacy]);
    // Unattributed traffic has no metadata to carry.
    let none = report.apps.iter().find(|a| a.app_uid.is_none()).expect("unattributed");
    assert!(none.declared_permissions.is_empty() && none.declared_hosts.is_empty());

    let v: serde_json::Value = serde_json::from_str(&e.report_json(T0 + 5_000).expect("json")).expect("parse");
    assert_eq!(v["apps"][0]["declared_permissions"], serde_json::json!(["android.permission.CAMERA", "android.permission.INTERNET"]));
    assert_eq!(
        v["apps"][0]["declared_hosts"][0],
        serde_json::json!({"host": "api.example.com", "include_subdomains": true, "cleartext_allowed": false})
    );
    assert_eq!(v["apps"][1]["declared_hosts"], serde_json::json!([]));
}

#[test]
fn capabilities_follow_the_features() {
    let c = engine().capabilities();
    assert_eq!(c, Capabilities::compiled());
    assert_eq!(c.trackers, cfg!(feature = "intel"));
    assert_eq!(c.persistence, cfg!(feature = "persist"));
    assert_eq!(c.packet_capture, cfg!(feature = "tier-developer"));
    assert_eq!(c.packet_capture, c.tier == Tier::Developer);
}

// ---------------------------------------------------------------------------------------------
// Trackers and findings (intel)
// ---------------------------------------------------------------------------------------------

#[cfg(feature = "intel")]
mod intel {
    use super::*;

    const APPSFLYER: u32 = 12;
    const ADMOB: u32 = 312;

    #[test]
    fn flow_to_an_exodus_host_names_its_tracker() {
        let e = engine();
        resolve_and_connect(&e, T0, "t.appsflyer.com", TRACKER_ADDR, 40000, Some(APP_UID));
        let flows = e.flows();
        let tcp = flows.iter().find(|f| f.protocol == 6).expect("tcp");
        assert_eq!(tcp.display_name.as_deref(), Some("t.appsflyer.com"));
        let ids: Vec<u32> = tcp.trackers.iter().map(|t| t.id).collect();
        assert_eq!(ids, vec![APPSFLYER]);
        assert_eq!(tcp.trackers[0].name, "AppsFlyer");
        assert_eq!(tcp.trackers[0].categories, vec!["Analytics".to_string()]);
    }

    #[test]
    fn findings_are_tracker_contacts_per_app() {
        let e = engine();
        e.set_app_metadata(app_meta());
        resolve_and_connect(&e, T0, "t.appsflyer.com", TRACKER_ADDR, 40000, Some(APP_UID));
        resolve_and_connect(&e, T0 + 10_000, "t.appsflyer.com", TRACKER_ADDR, 40001, Some(APP_UID));
        resolve_and_connect(&e, T0 + 20_000, "googleads.g.doubleclick.net", AD_ADDR, 40002, None);

        let findings = e.findings();
        let app: Vec<&Finding> = findings.iter().filter(|f| f.app_uid == Some(APP_UID)).collect();
        assert_eq!(app.len(), 1);
        let f = app[0];
        assert_eq!(f.rule_id, TRACKER_CONTACT_RULE);
        assert_eq!(f.severity, Severity::Info);
        assert_eq!(f.app_id.as_deref(), Some("com.example.app"));
        assert_eq!(f.tracker.id, APPSFLYER);
        assert_eq!(f.hosts, vec!["t.appsflyer.com".to_string()]);
        assert_eq!(f.flows, 2);
        assert_eq!((f.first_seen_micros, f.last_seen_micros), (T0 + 1_000, T0 + 12_000));
        assert_eq!(f.message, "com.example.app contacted AppsFlyer (Analytics) over 2 flows");

        // The ad host was not attributed; AdMob is an advertiser, so a warning.
        let unattributed: Vec<&Finding> = findings.iter().filter(|f| f.app_uid.is_none()).collect();
        let admob = unattributed.iter().find(|f| f.tracker.id == ADMOB).expect("admob finding");
        assert_eq!(admob.severity, Severity::Warning);
        assert!(admob.message.starts_with("unattributed traffic contacted Google AdMob"));
        // Attributed apps come before unattributed traffic.
        assert_eq!(findings[0].app_uid, Some(APP_UID));
    }

    #[test]
    fn findings_survive_expiry_and_report_counts_categories() {
        let e = Engine::new(EngineConfig { idle_timeout_micros: 1_000, ..EngineConfig::default() }).expect("engine");
        e.set_app_metadata(app_meta());
        resolve_and_connect(&e, T0, "t.appsflyer.com", TRACKER_ADDR, 40000, Some(APP_UID));
        assert_eq!(e.expire(T0 + 1_000_000).len(), 2);
        assert!(e.flows().is_empty());
        let findings = e.findings();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].tracker.id, APPSFLYER);

        let report = e.report(T0 + 2_000_000);
        let app = report.apps.iter().find(|a| a.app_uid == Some(APP_UID)).expect("app");
        assert_eq!(app.trackers, 1);
        assert_eq!(app.categories, vec![CategoryCount { category: "Analytics".into(), trackers: 1 }]);
        let intel = report.intel.expect("intel info");
        assert!(!intel.dataset_version.is_empty());
        assert!(intel.attribution.contains("Exodus"), "{}", intel.attribution);
    }

    const HYPERTRACK: u32 = 77;

    fn location_findings(e: &Engine) -> Vec<Finding> {
        e.findings().into_iter().filter(|f| f.tracker.id == HYPERTRACK).collect()
    }

    #[test]
    fn location_tracker_without_a_location_permission_is_a_warning() {
        let e = engine();
        e.set_app_metadata(AppMetadata { declared_permissions: vec!["android.permission.INTERNET".into()], ..app_meta() });
        resolve_and_connect(&e, T0, "api.hypertrack.com", TRACKER_ADDR, 40000, Some(APP_UID));
        let found = location_findings(&e);
        let rules: Vec<&str> = found.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(rules, vec![TRACKER_CONTACT_RULE, TRACKER_WITHOUT_PERMISSION_RULE]);
        let f = &found[1];
        assert_eq!(f.severity, Severity::Warning);
        assert_eq!((f.app_uid, f.app_id.as_deref()), (Some(APP_UID), Some("com.example.app")));
        assert_eq!(f.hosts, vec!["api.hypertrack.com".to_string()]);
        assert_eq!(f.flows, found[0].flows);
        assert_eq!(f.message, "com.example.app contacted the location tracker HyperTrack without declaring a location permission");
    }

    #[test]
    fn the_deprecated_ios_always_key_counts_as_a_location_permission() {
        assert!(LOCATION_PERMISSIONS.contains(&"NSLocationAlwaysUsageDescription"));
    }

    #[test]
    fn location_tracker_with_a_location_permission_is_only_a_contact() {
        for permission in LOCATION_PERMISSIONS {
            let e = engine();
            e.set_app_metadata(AppMetadata { declared_permissions: vec![permission.to_string()], ..app_meta() });
            resolve_and_connect(&e, T0, "api.hypertrack.com", TRACKER_ADDR, 40000, Some(APP_UID));
            let rules: Vec<String> = location_findings(&e).into_iter().map(|f| f.rule_id).collect();
            assert_eq!(rules, vec![TRACKER_CONTACT_RULE.to_string()], "{permission}");
        }
    }

    #[test]
    fn permission_finding_needs_metadata_and_a_location_tracker() {
        // No metadata: the app's permissions are unknown, not undeclared.
        let e = engine();
        resolve_and_connect(&e, T0, "api.hypertrack.com", TRACKER_ADDR, 40000, Some(APP_UID));
        assert!(e.findings().iter().all(|f| f.rule_id == TRACKER_CONTACT_RULE));
        // A tracker outside the Location category.
        let e = engine();
        e.set_app_metadata(app_meta());
        resolve_and_connect(&e, T0, "t.appsflyer.com", TRACKER_ADDR, 40000, Some(APP_UID));
        assert!(e.findings().iter().all(|f| f.rule_id == TRACKER_CONTACT_RULE));
    }

    #[test]
    fn non_tracker_hosts_produce_no_findings() {
        let e = engine();
        ingest_pcap(&e, TLS_TCP, Some(APP_UID));
        assert!(e.findings().is_empty());
    }
}

#[cfg(not(feature = "intel"))]
#[test]
fn flow_only_has_no_trackers_or_findings() {
    let e = engine();
    resolve_and_connect(&e, T0, "t.appsflyer.com", TRACKER_ADDR, 40000, Some(APP_UID));
    assert!(e.flows().iter().all(|f| f.trackers.is_empty()));
    assert!(e.findings().is_empty());
    assert_eq!(e.report(T0).intel, None);
}

// ---------------------------------------------------------------------------------------------
// Tier gating
// ---------------------------------------------------------------------------------------------

#[test]
fn compiled_tier_is_the_highest_enabled() {
    let want = if cfg!(feature = "tier-developer") {
        Tier::Developer
    } else if cfg!(feature = "tier-direct") {
        Tier::Direct
    } else {
        Tier::Store
    };
    assert_eq!(Tier::compiled(), want);
    assert!(Tier::Store < Tier::Direct && Tier::Direct < Tier::Developer);
}

/// Below the developer tier the capture is compiled out: `Engine::export_pcap` does not exist
/// (a call would not compile) and a config asking for a capture is refused.
#[cfg(not(feature = "tier-developer"))]
#[test]
fn capture_is_compiled_out_below_developer() {
    let err = Engine::new(EngineConfig { capture_max_bytes: 1 << 20, ..EngineConfig::default() }).expect_err("capture refused");
    assert_eq!(err, MobileError::NotCompiled("packet capture needs tier-developer".into()));
    assert!(!Capabilities::compiled().packet_capture);
}

#[cfg(feature = "tier-developer")]
mod developer {
    use super::*;

    #[test]
    fn export_pcap_round_trips_through_the_reader() {
        let e = Engine::new(EngineConfig { capture_max_bytes: 1 << 20, ..EngineConfig::default() }).expect("engine");
        ingest_pcap(&e, TLS_TCP, None);
        let pcap = e.export_pcap().expect("pcap");
        let reader = PcapReader::new(&pcap).expect("reader");
        let link = reader.link_type();
        let replay = Engine::new(EngineConfig::default()).expect("engine");
        let mut n = 0;
        for rec in reader {
            let rec = rec.expect("record");
            assert!(replay.ingest_packet(ip_payload(link, rec.data).expect("ip").to_vec(), rec.ts_micros, None));
            n += 1;
        }
        assert_eq!(n, 9);
        assert_eq!(replay.flows(), e.flows());
    }

    #[test]
    fn capture_ring_keeps_the_newest_packets_within_its_bound() {
        let first = tcp4((CLIENT, 40000), (TRACKER_ADDR, 443), SYN, b"");
        let e = Engine::new(EngineConfig { capture_max_bytes: (first.len() * 2) as u64, ..EngineConfig::default() }).expect("engine");
        for i in 0..5u16 {
            assert!(e.ingest_packet(tcp4((CLIENT, 40000 + i), (TRACKER_ADDR, 443), SYN, b""), T0 + u64::from(i), None));
        }
        let pcap = e.export_pcap().expect("pcap");
        let ts: Vec<u64> = PcapReader::new(&pcap).expect("reader").map(|r| r.expect("record").ts_micros).collect();
        assert_eq!(ts, vec![T0 + 3, T0 + 4]);
    }

    #[test]
    fn export_pcap_refuses_timestamps_past_32_bit_seconds() {
        let last_ok = (u64::from(u32::MAX) + 1) * 1_000_000 - 1;
        let e = Engine::new(EngineConfig { capture_max_bytes: 1 << 20, ..EngineConfig::default() }).expect("engine");
        assert!(e.ingest_packet(tcp4((CLIENT, 40000), (TRACKER_ADDR, 443), SYN, b""), last_ok, None));
        let pcap = e.export_pcap().expect("representable");
        let ts: Vec<u64> = PcapReader::new(&pcap).expect("reader").map(|r| r.expect("record").ts_micros).collect();
        assert_eq!(ts, vec![last_ok]);

        assert!(e.ingest_packet(tcp4((CLIENT, 40001), (TRACKER_ADDR, 443), SYN, b""), last_ok + 1, None));
        let err = e.export_pcap().expect_err("past 2106");
        assert!(matches!(err, MobileError::InvalidTimestamp(_)), "{err}");
    }

    #[test]
    fn capture_off_exports_an_empty_pcap() {
        let e = engine();
        ingest_pcap(&e, TLS_TCP, None);
        assert_eq!(PcapReader::new(&e.export_pcap().expect("pcap")).expect("reader").count(), 0);
    }
}

// ---------------------------------------------------------------------------------------------
// Persistence
// ---------------------------------------------------------------------------------------------

#[cfg(not(feature = "persist"))]
#[test]
fn store_path_needs_persist() {
    let err = Engine::new(EngineConfig { store_path: Some("/nonexistent/x.db".into()), ..EngineConfig::default() }).expect_err("refused");
    assert!(matches!(err, MobileError::NotCompiled(_)));
}

#[cfg(feature = "persist")]
mod state_machine;

#[cfg(feature = "persist")]
mod persist {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use spectra_base::clock::FakeClock;
    use spectra_base::idgen::Sequence;
    use spectra_store::store::{Db, Options};

    use super::*;

    /// A fresh directory removed on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> TempDir {
            static N: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!("spectra-mobile-core-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
            let _ = std::fs::remove_dir_all(&dir);
            TempDir(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn options() -> Options {
        let start = jiff::Timestamp::from_second(1_700_000_000).expect("time");
        Options { clock: Some(Arc::new(FakeClock::new(start))), ids: Some(Arc::new(Sequence::new("issue"))) }
    }

    #[test]
    fn persist_without_a_store_path_fails() {
        let err = engine().persist(T0).expect_err("no store");
        assert!(matches!(err, MobileError::InvalidConfig(_)));
    }

    #[test]
    fn empty_store_path_is_rejected() {
        let err = Engine::new(EngineConfig { store_path: Some(String::new()), ..EngineConfig::default() }).expect_err("empty path");
        assert!(matches!(err, MobileError::InvalidConfig(_)));
    }

    #[test]
    fn persist_writes_mobile_snapshots_and_reconciles_issues() {
        let dir = TempDir::new();
        let path = dir.0.join("nested").join("mobile.db");
        let config = EngineConfig { store_path: Some(path.display().to_string()), device_id: "device-1".into(), ..EngineConfig::default() };
        let e = Engine::with_store_options(config, options()).expect("engine");
        e.set_app_metadata(app_meta());
        resolve_and_connect(&e, T0, "t.appsflyer.com", TRACKER_ADDR, 40000, Some(APP_UID));
        let first = e.persist(T0 + 10_000).expect("persist");
        let second = e.persist(T0 + 20_000).expect("persist again");
        drop(e);

        let db = Db::open(&path).expect("reopen");
        let snaps = db.list_snapshots("device-1").expect("snapshots");
        assert_eq!(snaps.len(), 2);
        assert!(snaps.iter().all(|s| s.kind == "mobile" && s.app_count == 1));
        let json = db.get_snapshot_json(&snaps[0].id).expect("json").expect("stored");
        let v: serde_json::Value = serde_json::from_slice(&json).expect("report json");
        assert_eq!(v["apps"][0]["app_id"], "com.example.app");

        if cfg!(feature = "intel") {
            // One app-tracker contact is one issue, refreshed by the second persist.
            assert_eq!(first.len(), 1);
            assert_eq!(first, second);
            // The subject is keyed on the uid; the app id is in the human-readable message.
            let issues = db.list_issues("device-1", "").expect("issues");
            assert_eq!(issues[0].subject, format!("uid:{APP_UID}/AppsFlyer"));
            assert!(issues[0].message.starts_with("com.example.app contacted AppsFlyer"), "{}", issues[0].message);
        } else {
            assert!(first.is_empty() && second.is_empty());
        }
    }

    fn store_engine(dir: &TempDir) -> (Engine, PathBuf) {
        let path = dir.0.join("mobile.db");
        let config = EngineConfig { store_path: Some(path.display().to_string()), device_id: "device-1".into(), ..EngineConfig::default() };
        (Engine::with_store_options(config, options()).expect("engine"), path)
    }

    #[test]
    fn persist_rejects_a_timestamp_not_after_the_last_without_writing() {
        let dir = TempDir::new();
        let (e, path) = store_engine(&dir);
        resolve_and_connect(&e, T0, "t.appsflyer.com", TRACKER_ADDR, 40000, Some(APP_UID));
        e.persist(T0 + 10_000).expect("persist");
        for stale in [T0 + 10_000, T0 + 5_000] {
            let err = e.persist(stale).expect_err("not after the last");
            assert!(matches!(err, MobileError::InvalidTimestamp(_)), "{err}");
        }
        e.persist(T0 + 20_000).expect("later persist");
        drop(e);
        let db = Db::open(&path).expect("reopen");
        assert_eq!(db.list_snapshots("device-1").expect("snapshots").len(), 2);
    }

    #[test]
    fn every_registered_app_is_stored_with_its_uid_key() {
        let dir = TempDir::new();
        let (e, path) = store_engine(&dir);
        e.set_app_metadata(app_meta());
        e.set_app_metadata(AppMetadata {
            uid: APP_UID + 1,
            app_id: "com.example.other".into(),
            label: "Other".into(),
            ..AppMetadata::default()
        });
        e.persist(T0).expect("persist");
        drop(e);
        let db = Db::open(&path).expect("reopen");
        let snaps = db.list_snapshots("device-1").expect("snapshots");
        assert_eq!(snaps[0].app_count, 2);
        let mut apps: Vec<(String, String)> =
            db.get_snapshot_apps(&snaps[0].id).expect("apps").into_iter().map(|a| (a.app_path, a.app_name)).collect();
        apps.sort();
        let want =
            vec![(format!("mobile:uid:{APP_UID}"), "Example".to_string()), (format!("mobile:uid:{}", APP_UID + 1), "Other".to_string())];
        assert_eq!(apps, want);
    }

    #[cfg(feature = "intel")]
    #[test]
    fn issue_subject_stays_on_the_uid_when_metadata_arrives() {
        let dir = TempDir::new();
        let (e, path) = store_engine(&dir);
        resolve_and_connect(&e, T0, "t.appsflyer.com", TRACKER_ADDR, 40000, Some(APP_UID));
        let before = e.persist(T0 + 10_000).expect("persist");
        e.set_app_metadata(app_meta());
        let after = e.persist(T0 + 20_000).expect("persist after metadata");
        assert_eq!(before, after);
        drop(e);
        let db = Db::open(&path).expect("reopen");
        let issues = db.list_issues("device-1", "").expect("issues");
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].subject, format!("uid:{APP_UID}/AppsFlyer"));
    }

    #[cfg(feature = "intel")]
    #[test]
    fn the_store_clock_is_the_persist_timestamp() {
        let dir = TempDir::new();
        let (e, path) = store_engine(&dir);
        resolve_and_connect(&e, T0, "t.appsflyer.com", TRACKER_ADDR, 40000, Some(APP_UID));
        // The store keeps whole seconds, so the persists sit on whole seconds.
        let at = |micros: u64| jiff::Timestamp::from_microsecond(i64::try_from(micros).expect("fits")).expect("time");
        e.persist(T0 + 10_000_000).expect("persist");
        let db = Db::open(&path).expect("reopen");
        let issue = db.list_issues("device-1", "").expect("issues").remove(0);
        assert_eq!(issue.created_at.instant, at(T0 + 10_000_000));
        assert_eq!(issue.updated_at.instant, at(T0 + 10_000_000));
        drop(db);
        e.persist(T0 + 20_000_000).expect("persist again");
        let db = Db::open(&path).expect("reopen");
        let issue = db.list_issues("device-1", "").expect("issues").remove(0);
        assert_eq!(issue.created_at.instant, at(T0 + 10_000_000));
        assert_eq!(issue.updated_at.instant, at(T0 + 20_000_000));
    }

    #[cfg(feature = "intel")]
    #[test]
    fn an_open_issue_takes_the_named_message_once_metadata_arrives() {
        let dir = TempDir::new();
        let (e, path) = store_engine(&dir);
        resolve_and_connect(&e, T0, "t.appsflyer.com", TRACKER_ADDR, 40000, Some(APP_UID));
        e.persist(T0 + 10_000).expect("persist");
        let db = Db::open(&path).expect("reopen");
        let before = db.list_issues("device-1", "").expect("issues").remove(0);
        assert!(before.message.starts_with(&format!("uid {APP_UID} contacted")), "{}", before.message);
        e.set_app_metadata(app_meta());
        e.persist(T0 + 20_000).expect("persist after metadata");
        let issues = db.list_issues("device-1", "").expect("issues");
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].id, before.id);
        assert!(issues[0].message.starts_with("com.example.app contacted AppsFlyer"), "{}", issues[0].message);
    }

    #[test]
    fn read_back_without_a_store_path_fails() {
        let e = engine();
        assert!(matches!(e.stored_issues(), Err(MobileError::InvalidConfig(_))));
        assert!(matches!(e.stored_reports(0, u64::MAX), Err(MobileError::InvalidConfig(_))));
    }

    #[test]
    fn a_restarted_engine_reads_back_the_reports_it_persisted() {
        let dir = TempDir::new();
        let (e, _) = store_engine(&dir);
        e.set_app_metadata(app_meta());
        resolve_and_connect(&e, T0, "t.appsflyer.com", TRACKER_ADDR, 40000, Some(APP_UID));
        let reports = [e.report(T0 + 10_000), e.report(T0 + 20_000), e.report(T0 + 30_000)];
        for r in &reports {
            e.persist(r.generated_at_micros).expect("persist");
        }
        drop(e);

        let (e, _) = store_engine(&dir);
        assert!(e.findings().is_empty(), "a new engine starts with no traffic");
        assert_eq!(e.stored_reports(0, u64::MAX).expect("all"), reports);
        assert_eq!(e.stored_reports(T0 + 10_001, T0 + 30_000).expect("range"), reports[1..]);
        assert_eq!(e.stored_reports(T0 + 20_000, T0 + 20_000).expect("one"), reports[1..2]);
        assert!(e.stored_reports(T0 + 30_001, u64::MAX).expect("after").is_empty());
        assert!(e.stored_reports(T0 + 20_000, T0 + 10_000).expect("inverted").is_empty());
    }

    #[test]
    fn stored_reports_are_this_devices_only() {
        let dir = TempDir::new();
        let (e, path) = store_engine(&dir);
        e.persist(T0).expect("persist");
        drop(e);
        let config = EngineConfig { store_path: Some(path.display().to_string()), device_id: "device-2".into(), ..EngineConfig::default() };
        let other = Engine::with_store_options(config, options()).expect("other device");
        assert!(other.stored_reports(0, u64::MAX).expect("other").is_empty());
        assert!(other.stored_issues().expect("other").is_empty());
    }

    #[cfg(feature = "intel")]
    #[test]
    fn a_restarted_engine_reads_back_open_and_acknowledged_issues() {
        let dir = TempDir::new();
        let (e, path) = store_engine(&dir);
        e.set_app_metadata(app_meta());
        resolve_and_connect(&e, T0, "t.appsflyer.com", TRACKER_ADDR, 40000, Some(APP_UID));
        resolve_and_connect(&e, T0 + 1, "googleads.g.doubleclick.net", AD_ADDR, 40002, None);
        let ids = e.persist(T0 + 10_001).expect("persist");
        e.persist(T0 + 20_002).expect("persist again");
        let findings = e.findings();
        drop(e);

        let (e, _) = store_engine(&dir);
        let issues = e.stored_issues().expect("issues");
        assert_eq!(issues.len(), findings.len());
        let mut got: Vec<_> = issues.iter().map(|i| i.id.clone()).collect();
        let mut want = ids.clone();
        got.sort();
        want.sort();
        assert_eq!(got, want);
        let flyer = issues.iter().find(|i| i.tracker == "AppsFlyer").expect("AppsFlyer issue");
        let finding = findings.iter().find(|f| f.tracker.name == "AppsFlyer").expect("AppsFlyer finding");
        assert_eq!(flyer.app_uid, Some(APP_UID));
        assert_eq!((flyer.rule_id.as_str(), flyer.severity), (finding.rule_id.as_str(), finding.severity));
        assert_eq!(flyer.message, finding.message);
        // Exact to the microsecond: the persists' own timestamps, not the store's whole seconds.
        assert_eq!((flyer.first_seen_micros, flyer.last_seen_micros), (T0 + 10_001, T0 + 20_002));
        assert!(!flyer.acknowledged);
        let unattributed = issues.iter().find(|i| i.app_uid.is_none()).expect("unattributed issue");

        let db = Db::open(&path).expect("store");
        db.update_issue_status(&flyer.id, "acknowledged").expect("ack");
        db.update_issue_status(&unattributed.id, "dismissed").expect("dismiss");
        let after = e.stored_issues().expect("issues after triage");
        // Triage moves the store's updated_at, not when the tracker was last seen.
        assert!(after.iter().any(|i| i.id == flyer.id && i.acknowledged && i.last_seen_micros == T0 + 20_002));
        assert!(after.iter().all(|i| i.id != unattributed.id), "a dismissed issue is not listed");
    }

    #[cfg(feature = "intel")]
    #[test]
    fn stored_issues_skip_other_rules_and_outlast_many_triaged_issues() {
        use spectra_store::store::FindingInput;
        let dir = TempDir::new();
        let (e, path) = store_engine(&dir);
        resolve_and_connect(&e, T0, "t.appsflyer.com", TRACKER_ADDR, 40000, Some(APP_UID));
        e.persist(T0 + 10_000).expect("persist");
        let db = Db::open(&path).expect("store");
        // 600 triaged issues updated after the open one, and one of a rule this crate never writes.
        let other = |i: usize| FindingInput {
            rule_id: "desktop-rule".into(),
            subject: format!("no slash {i}"),
            severity: "critical".into(),
            message: String::new(),
            fix: String::new(),
        };
        let triaged: Vec<FindingInput> = (0..600).map(other).collect();
        for id in db.upsert_issues("device-1", "snap-x", &triaged).expect("upsert") {
            db.update_issue_status(&id, "dismissed").expect("dismiss");
        }
        db.upsert_issues("device-1", "snap-x", &[other(1_000)]).expect("open other rule");
        let issues = e.stored_issues().expect("issues");
        assert_eq!(issues.len(), 1, "{issues:?}");
        assert_eq!(issues[0].tracker, "AppsFlyer");
    }

    fn pruning_engine(dir: &TempDir, keep: Option<u32>) -> (Engine, PathBuf) {
        let path = dir.0.join("mobile.db");
        let config = EngineConfig {
            store_path: Some(path.display().to_string()),
            device_id: "device-1".into(),
            keep_snapshots: keep,
            ..EngineConfig::default()
        };
        (Engine::with_store_options(config, options()).expect("engine"), path)
    }

    #[test]
    fn keep_snapshots_prunes_to_the_newest_n_and_issues_still_read() {
        let dir = TempDir::new();
        let (e, path) = pruning_engine(&dir, Some(2));
        e.set_app_metadata(app_meta());
        resolve_and_connect(&e, T0, "t.appsflyer.com", TRACKER_ADDR, 40000, Some(APP_UID));
        for i in 1..=5u64 {
            e.persist(T0 + i * 10_000).expect("persist");
        }
        drop(e);
        let db = Db::open(&path).expect("reopen");
        // A desktop snapshot on the same machine id is not the engine's to prune.
        let live = spectra_store::store::SnapshotInput {
            id: "live-1".into(),
            machine_uuid: "device-1".into(),
            kind: "live".into(),
            ..spectra_store::store::SnapshotInput::default()
        };
        db.save_snapshot(&live).expect("live snapshot");
        drop(db);
        let (e, path) = pruning_engine(&dir, Some(2));
        e.persist(T0 + 60_000).expect("persist after reopen");
        drop(e);

        let db = Db::open(&path).expect("reopen");
        let snaps = db.list_snapshots("device-1").expect("snapshots");
        let mobile: Vec<&str> = snaps.iter().filter(|s| s.kind == "mobile").map(|s| s.id.as_str()).collect();
        assert_eq!(mobile, vec![format!("mobile-device-1-{}", T0 + 60_000), format!("mobile-device-1-{}", T0 + 50_000)]);
        assert!(snaps.iter().any(|s| s.id == "live-1"));
        let issues = db.list_issues("device-1", "").expect("issues readable after pruning");
        if cfg!(feature = "intel") {
            // The reopened engine has no flows, so the issue's last snapshot is the newest one
            // that found it; its first snapshot was pruned and stays a plain id.
            assert_eq!(issues.len(), 1);
            assert_eq!(issues[0].first_seen_snapshot_id, format!("mobile-device-1-{}", T0 + 10_000));
            assert_eq!(issues[0].last_seen_snapshot_id, format!("mobile-device-1-{}", T0 + 50_000));
            db.get_snapshot(&issues[0].last_seen_snapshot_id).expect("last seen snapshot kept");
        } else {
            assert!(issues.is_empty());
        }
    }

    #[test]
    fn keep_snapshots_keeps_a_snapshot_older_than_the_stored_ones_after_a_restart() {
        let dir = TempDir::new();
        let (e, _) = pruning_engine(&dir, Some(2));
        for i in 4..=5u64 {
            e.persist(T0 + i * 10_000).expect("persist");
        }
        drop(e);
        // A fresh engine has no last-persist timestamp, so a rolled-back clock gets through.
        let (e, path) = pruning_engine(&dir, Some(2));
        e.persist(T0 + 5_000).expect("older persist");
        drop(e);
        let db = Db::open(&path).expect("reopen");
        let mut ids: Vec<String> = db.list_snapshots("device-1").expect("snapshots").into_iter().map(|s| s.id).collect();
        ids.sort();
        // The just-saved one plus the newest of the others: the total stays at N.
        assert_eq!(ids, vec![format!("mobile-device-1-{}", T0 + 5_000), format!("mobile-device-1-{}", T0 + 50_000)]);
    }

    #[test]
    fn keep_snapshots_none_keeps_every_snapshot() {
        let dir = TempDir::new();
        let (e, path) = pruning_engine(&dir, None);
        for i in 1..=5u64 {
            e.persist(T0 + i * 10_000).expect("persist");
        }
        drop(e);
        let db = Db::open(&path).expect("reopen");
        assert_eq!(db.list_snapshots("device-1").expect("snapshots").len(), 5);
    }

    #[test]
    fn keep_snapshots_zero_is_rejected() {
        let dir = TempDir::new();
        let config = EngineConfig {
            store_path: Some(dir.0.join("mobile.db").display().to_string()),
            keep_snapshots: Some(0),
            ..EngineConfig::default()
        };
        let err = Engine::with_store_options(config, options()).expect_err("keep 0");
        assert_eq!(err, MobileError::InvalidConfig("keep_snapshots must be at least 1".into()));
    }

    /// Concurrent persists commit in timestamp order: a stale one is refused, never written
    /// after a newer snapshot, so the issue's last-seen snapshot is the newest stored.
    #[cfg(feature = "intel")]
    #[test]
    fn concurrent_persists_commit_in_timestamp_order() {
        let dir = TempDir::new();
        let (e, path) = store_engine(&dir);
        resolve_and_connect(&e, T0, "t.appsflyer.com", TRACKER_ADDR, 40000, Some(APP_UID));
        let e = Arc::new(e);
        let results: Vec<(u64, bool)> = std::thread::scope(|scope| {
            let handles: Vec<_> = (1..=16u64)
                .map(|i| {
                    let e = Arc::clone(&e);
                    scope.spawn(move || {
                        let t = T0 + i * 100;
                        match e.persist(t) {
                            Ok(_) => (t, true),
                            Err(MobileError::InvalidTimestamp(_)) => (t, false),
                            Err(err) => panic!("persist {t}: {err}"),
                        }
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().expect("thread")).collect()
        });
        drop(e);
        let saved: Vec<u64> = results.iter().filter(|(_, ok)| *ok).map(|(t, _)| *t).collect();
        assert!(!saved.is_empty());
        let newest = saved.iter().max().expect("newest");
        let db = Db::open(&path).expect("reopen");
        assert_eq!(db.list_snapshots("device-1").expect("snapshots").len(), saved.len());
        let issues = db.list_issues("device-1", "").expect("issues");
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].last_seen_snapshot_id, format!("mobile-device-1-{newest}"));
    }

    /// Two racing persists (the #1204 class) under every interleaving of the engine's locks that
    /// loom can reach: a snapshot is never committed after a newer one, so the newest stored
    /// timestamp is the one committed last and the issue's last-seen snapshot. The persist,
    /// report and SQLite code are the real ones; only the locks are loom's. Run by
    /// scripts/concurrency.sh (`--cfg spectra_loom`); without the cfg it is not compiled.
    #[cfg(all(spectra_loom, feature = "intel"))]
    #[test]
    fn loom_persist_timestamps_never_go_backwards() {
        static SCHEDULES: AtomicU64 = AtomicU64::new(0);
        // SQLite and the report need more stack than loom's coroutines get by default.
        fn spawn<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> loom::thread::JoinHandle<T> {
            loom::thread::Builder::new().stack_size(1 << 20).spawn(f).expect("spawn")
        }
        loom::model(|| {
            SCHEDULES.fetch_add(1, Ordering::SeqCst);
            spawn(|| {
                let dir = TempDir::new();
                let (e, path) = store_engine(&dir);
                resolve_and_connect(&e, T0, "t.appsflyer.com", TRACKER_ADDR, 40000, Some(APP_UID));
                let e = Arc::new(e);
                let racers: Vec<_> = [T0 + 200, T0 + 100]
                    .into_iter()
                    .map(|t| {
                        let e = Arc::clone(&e);
                        spawn(move || match e.persist(t) {
                            Ok(_) => Some(t),
                            Err(MobileError::InvalidTimestamp(_)) => None,
                            Err(err) => panic!("persist {t}: {err}"),
                        })
                    })
                    .collect();
                let saved: Vec<u64> = racers.into_iter().filter_map(|h| h.join().expect("racer")).collect();
                drop(e);
                let newest = *saved.iter().max().expect("one persist commits");
                let db = Db::open(&path).expect("reopen");
                assert_eq!(db.list_snapshots("device-1").expect("snapshots").len(), saved.len());
                let issues = db.list_issues("device-1", "").expect("issues");
                assert_eq!(issues.len(), 1);
                assert_eq!(
                    issues[0].last_seen_snapshot_id,
                    format!("mobile-device-1-{newest}"),
                    "an older snapshot committed after a newer one (saved {saved:?})"
                );
            })
            .join()
            .expect("model");
        });
        eprintln!("loom_persist: {} schedules explored", SCHEDULES.load(Ordering::SeqCst));
    }
}

// ---------------------------------------------------------------------------------------------
// Bindings (`ffi`)
// ---------------------------------------------------------------------------------------------

/// The `uniffi(default = ...)` values on [`EngineConfig`]'s fields are what the Kotlin and Swift
/// constructors fill in; they must stay [`EngineConfig::default`].
#[test]
fn binding_defaults_match_engine_config_default() {
    let src = include_str!("types.rs");
    let start = src.find("pub struct EngineConfig {").expect("EngineConfig");
    let body = &src[start..start + src[start..].find("\n}").expect("end of EngineConfig")];
    let d = EngineConfig::default();
    let mut pending: Option<String> = None;
    let mut checked = 0;
    for line in body.lines().skip(1).map(str::trim) {
        if let Some(rest) = line.strip_prefix("#[cfg_attr(feature = \"ffi\", uniffi(default = ") {
            pending = Some(rest.trim_end_matches("))]").replace('_', ""));
            continue;
        }
        let Some(field) = line.strip_prefix("pub ").and_then(|l| l.split(':').next()) else { continue };
        let want = match field {
            "max_flows" => d.max_flows.to_string(),
            "max_names" => d.max_names.to_string(),
            "max_hello_bytes" => d.max_hello_bytes.to_string(),
            "idle_timeout_micros" => d.idle_timeout_micros.to_string(),
            "store_path" => format!("{:?}", d.store_path),
            "device_id" => format!("{:?}", d.device_id),
            "capture_max_bytes" => d.capture_max_bytes.to_string(),
            "keep_snapshots" => format!("{:?}", d.keep_snapshots),
            other => panic!("EngineConfig.{other} has no expected default here"),
        };
        let got = pending.take().unwrap_or_else(|| panic!("EngineConfig.{field} has no uniffi default"));
        assert_eq!(got, want.replace('_', ""), "EngineConfig.{field}");
        checked += 1;
    }
    assert_eq!(checked, 8);
}

/// The bindings hold the engine in an `Arc` and call it from any thread.
#[cfg(feature = "ffi")]
#[test]
fn engine_is_shared_through_an_arc() {
    let e = std::sync::Arc::new(engine());
    std::thread::scope(|s| {
        for i in 0..4u64 {
            let e = std::sync::Arc::clone(&e);
            s.spawn(move || assert!(!e.ingest_packet(vec![0xff; 4], T0 + i, None)));
        }
    });
    assert_eq!(e.report(T0).stats.decode_errors, 4);
    assert!(matches!(
        e.attribute_flow(
            FlowKeyRecord { protocol: 6, local_addr: "nope".into(), local_port: 1, remote_addr: "192.0.2.1".into(), remote_port: 2 },
            APP_UID
        ),
        Err(MobileError::InvalidAddress(_))
    ));
}
