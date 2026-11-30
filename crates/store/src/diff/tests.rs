//! Go's `internal/diff/diff_test.go`, plus the serialized shape and the ordering Go pins.

use jiff::Timestamp;
use spectra_base::gojson::{self, GoTime};
use spectra_host::memstate::PressureLevel;
use spectra_host::netstate::ListeningPort;
use spectra_host::toolchain::{BrewFormula, JdkInstall, RuntimeInstall};
use spectra_macos::detect;
use spectra_macos::timemachine::{TimeMachineState, TmDestination, TmLocalSnapshot};
use spectra_macos::updates::InstallEntry;

use super::{Change, ChangeKind, Result, Section, compare};
use crate::snapshot::{KIND_LIVE, Snapshot};

fn base() -> Snapshot {
    let mut s = Snapshot { id: "snap-a".into(), kind: KIND_LIVE.into(), ..Snapshot::default() };
    s.host.hostname = "mac-a".into();
    s.host.os_version = "14.4".into();
    s.host.os_build = "23E214".into();
    s.host.cpu_brand = "Apple M3".into();
    s.host.cpu_cores = 10;
    s.host.ram_bytes = 17_179_869_184;
    s.host.architecture = "arm64".into();
    s
}

fn app(bundle_id: &str, version: &str) -> detect::Result {
    detect::Result { bundle_id: bundle_id.into(), app_version: version.into(), ..detect::Result::default() }
}

fn section<'a>(r: &'a Result, name: &str) -> &'a Section {
    r.sections.iter().find(|s| s.name == name).unwrap_or_else(|| panic!("{name} section missing"))
}

fn has(changes: &[Change], kind: ChangeKind, key: &str) -> bool {
    changes.iter().any(|c| c.kind == kind && c.key == key)
}

fn keys(sec: &Section) -> Vec<(ChangeKind, &str)> {
    sec.changes.iter().map(|c| (c.kind, c.key.as_str())).collect()
}

fn ts(s: &str) -> GoTime {
    GoTime::utc(s.parse::<Timestamp>().expect("test value"))
}

#[test]
fn identical_snapshots_have_no_changes() {
    let a = base();
    let r = compare(&a, &a);
    assert!(!r.has_changes(), "{r:?}");
    assert_eq!(r.sections.len(), 11);
}

#[test]
fn host_fields_changed() {
    let a = base();
    let mut b = base();
    b.host.os_version = "15.0".into();
    b.host.os_build = "24A336".into();
    let r = compare(&a, &b);
    let sec = section(&r, "host");
    assert!(has(&sec.changes, ChangeKind::Changed, "os_version"));
    assert!(has(&sec.changes, ChangeKind::Changed, "os_build"));
    assert!(!has(&sec.changes, ChangeKind::Changed, "hostname"));
}

#[test]
fn host_memory_changed() {
    let mut a = base();
    let mut b = base();
    a.host.memory.compressor_occupied = 1024;
    a.host.memory.compressor_stored = 2048;
    a.host.memory.pressure_level = PressureLevel::Normal;
    b.host.memory.compressor_occupied = 4096;
    b.host.memory.compressor_stored = 8192;
    b.host.memory.pressure_level = PressureLevel::Warning;
    b.host.memory.swap.used_bytes = 1024;
    let r = compare(&a, &b);
    let sec = section(&r, "host");
    for key in ["memory.compressor_occupied", "memory.compressor_stored", "memory.swap_used", "memory.pressure_level"] {
        assert!(has(&sec.changes, ChangeKind::Changed, key), "{key}: {:?}", sec.changes);
    }
    let level = sec.changes.iter().find(|c| c.key == "memory.pressure_level").expect("test value");
    assert_eq!((level.before.as_str(), level.after.as_str()), ("Normal", "Warning"));
}

fn tm(dest: &str, snapshot: &str) -> Option<TimeMachineState> {
    Some(TimeMachineState {
        destinations: vec![TmDestination { id: dest.into(), ..TmDestination::default() }],
        local_snapshots: vec![TmLocalSnapshot { name: snapshot.into(), ..TmLocalSnapshot::default() }],
        ..TimeMachineState::default()
    })
}

#[test]
fn host_time_machine_changed() {
    let mut a = base();
    let mut b = base();
    a.host.time_machine = tm("old", "snap-a");
    b.host.time_machine = tm("new", "snap-b");
    let r = compare(&a, &b);
    let sec = section(&r, "host");
    for key in ["time_machine.destinations", "time_machine.local_snapshots"] {
        assert!(has(&sec.changes, ChangeKind::Changed, key), "{key}: {:?}", sec.changes);
    }
}

#[test]
fn time_machine_keys_fall_back_and_sort() {
    let mut a = base();
    a.host.time_machine = Some(TimeMachineState {
        destinations: vec![
            TmDestination { name: "zeta".into(), ..TmDestination::default() },
            TmDestination { mount_point: "/Volumes/b".into(), ..TmDestination::default() },
            TmDestination::default(),
            TmDestination { id: "alpha".into(), name: "ignored".into(), ..TmDestination::default() },
        ],
        ..TimeMachineState::default()
    });
    let b = base();
    let r = compare(&a, &b);
    let c = &section(&r, "host").changes[0];
    assert_eq!(c.key, "time_machine.destinations");
    assert_eq!(c.before, "/Volumes/b,alpha,zeta");
    assert_eq!(c.after, "");
}

#[test]
fn apps_added_and_removed() {
    let mut a = base();
    let mut b = base();
    a.apps = Some(vec![app("com.example.old", "1.0")]);
    b.apps = Some(vec![app("com.example.new", "2.0")]);
    let r = compare(&a, &b);
    let sec = section(&r, "apps");
    assert!(has(&sec.changes, ChangeKind::Removed, "com.example.old"));
    assert!(has(&sec.changes, ChangeKind::Added, "com.example.new"));
    assert_eq!(sec.changes[0].before, "1.0");
    assert_eq!(sec.changes[1].after, "2.0");
}

#[test]
fn apps_without_bundle_id_match_by_path() {
    let mut a = base();
    let mut b = base();
    a.apps = Some(vec![detect::Result { path: "/Applications/X.app".into(), app_version: "1".into(), ..Default::default() }]);
    b.apps = Some(vec![detect::Result { path: "/Applications/X.app".into(), app_version: "2".into(), ..Default::default() }]);
    let r = compare(&a, &b);
    assert!(has(&section(&r, "apps").changes, ChangeKind::Changed, "/Applications/X.app"));
}

#[test]
fn apps_version_changed() {
    let mut a = base();
    let mut b = base();
    a.apps = Some(vec![app("com.example.app", "1.0")]);
    b.apps = Some(vec![app("com.example.app", "2.0")]);
    let r = compare(&a, &b);
    assert!(has(&section(&r, "apps").changes, ChangeKind::Changed, "com.example.app"));
}

#[test]
fn apps_hardened_runtime_changed() {
    let mut a = base();
    let mut b = base();
    a.apps = Some(vec![detect::Result {
        bundle_id: "com.example.app".into(),
        team_id: "TEAM1".into(),
        hardened_runtime: true,
        ..Default::default()
    }]);
    b.apps = Some(vec![detect::Result { bundle_id: "com.example.app".into(), team_id: "TEAM1".into(), ..Default::default() }]);
    let r = compare(&a, &b);
    let sec = section(&r, "apps");
    assert!(has(&sec.changes, ChangeKind::Changed, "com.example.app:hardened-runtime"), "{:?}", sec.changes);
    assert_eq!((sec.changes[0].before.as_str(), sec.changes[0].after.as_str()), ("true", "false"));
}

#[test]
fn apps_gatekeeper_changed_unless_one_side_is_empty() {
    let gk = |s: &str| detect::Result { bundle_id: "com.example.app".into(), gatekeeper_status: s.into(), ..Default::default() };
    let (mut a, mut b) = (base(), base());
    a.apps = Some(vec![gk("accepted")]);
    b.apps = Some(vec![gk("rejected")]);
    assert!(has(&section(&compare(&a, &b), "apps").changes, ChangeKind::Changed, "com.example.app:gatekeeper"));

    // An empty status means spctl was unavailable: not a change.
    a.apps = Some(vec![gk("")]);
    b.apps = Some(vec![gk("accepted")]);
    assert!(section(&compare(&a, &b), "apps").changes.is_empty());
}

#[test]
fn apps_team_id_changed_prints_unsigned() {
    let team = |t: &str| detect::Result { bundle_id: "com.example.app".into(), team_id: t.into(), ..Default::default() };
    let (mut a, mut b) = (base(), base());
    a.apps = Some(vec![team("")]);
    b.apps = Some(vec![team("NEWTEAM")]);
    let r = compare(&a, &b);
    let c = &section(&r, "apps").changes[0];
    assert_eq!(c.key, "com.example.app:team-id");
    assert_eq!((c.before.as_str(), c.after.as_str()), ("(unsigned)", "NEWTEAM"));
}

#[test]
fn apps_nil_and_empty_lists_compare_alike() {
    let mut a = base();
    let mut b = base();
    a.apps = None;
    b.apps = Some(Vec::new());
    assert!(!compare(&a, &b).has_changes());
}

fn jdk(major: i64, minor: i64, patch: i64, source: &str) -> JdkInstall {
    JdkInstall {
        version_major: major,
        version_minor: minor,
        version_patch: patch,
        vendor: "Temurin".into(),
        source: source.into(),
        path: format!("/jdk/{major}"),
        ..Default::default()
    }
}

#[test]
fn jdks_added_removed_and_relocated() {
    let (mut a, mut b) = (base(), base());
    a.toolchains.jdks = vec![jdk(17, 0, 5, "brew"), jdk(11, 0, 1, "brew")];
    b.toolchains.jdks = vec![jdk(21, 0, 1, "brew"), jdk(11, 0, 1, "sdkman")];
    let r = compare(&a, &b);
    let sec = section(&r, "jdks");
    // Same identity at another path or source is not drift.
    assert_eq!(sec.changes.len(), 2, "{:?}", sec.changes);
    assert_eq!(sec.changes[0].key, "17.0.5/Temurin@brew");
    assert_eq!(sec.changes[0].before, "/jdk/17");
    assert_eq!(sec.changes[1].key, "21.0.1/Temurin@brew");
    assert_eq!(sec.changes[1].after, "/jdk/21");
}

fn formula(name: &str, version: &str) -> BrewFormula {
    BrewFormula { name: name.into(), version: version.into(), ..Default::default() }
}

#[test]
fn brew_formulae() {
    let (mut a, mut b) = (base(), base());
    a.toolchains.brew.formulae = vec![formula("wget", "1.21"), formula("curl", "8.1")];
    b.toolchains.brew.formulae = vec![formula("wget", "1.22"), formula("jq", "1.7")];
    let r = compare(&a, &b);
    let sec = section(&r, "brew_formulae");
    assert_eq!(keys(sec), [(ChangeKind::Removed, "curl"), (ChangeKind::Changed, "wget"), (ChangeKind::Added, "jq")]);
}

#[test]
fn install_history_added() {
    let (mut a, mut b) = (base(), base());
    let old = InstallEntry {
        name: "XProtectPlistConfigData".into(),
        version: "5278".into(),
        source: "Apple".into(),
        install_date: ts("2026-05-18T14:12:01Z"),
        package_ids: Vec::new(),
    };
    let new = InstallEntry {
        name: "ExampleTool".into(),
        version: "1.2.3".into(),
        source: "3rd Party".into(),
        install_date: ts("2026-05-20T10:00:00Z"),
        package_ids: vec!["com.example.tool.pkg".into()],
    };
    a.updates.history.entries = Some(vec![old.clone()]);
    b.updates.history.entries = Some(vec![old, new]);
    let r = compare(&a, &b);
    let sec = section(&r, "install_history");
    assert_eq!(keys(sec), [(ChangeKind::Added, "ExampleTool")]);
    assert_eq!(sec.changes[0].after, "2026-05-20 10:00:00 \u{b7} version 1.2.3 \u{b7} 3rd Party");
}

#[test]
fn install_history_label_uses_the_entry_zone_and_key_uses_utc() {
    let (mut a, mut b) = (base(), base());
    let at = |s: &str| GoTime::parse_rfc3339(s).expect("test value");
    let entry = |date: GoTime| InstallEntry { name: "Tool".into(), install_date: date, ..Default::default() };
    // The same instant written in two zones is the same install.
    a.updates.history.entries = Some(vec![entry(at("2026-05-20T10:00:00Z"))]);
    b.updates.history.entries = Some(vec![entry(at("2026-05-20T05:00:00-05:00"))]);
    assert!(!compare(&a, &b).has_changes());
    // A new one prints its own wall clock.
    a.updates.history.entries = None;
    let r = compare(&a, &b);
    assert_eq!(section(&r, "install_history").changes[0].after, "2026-05-20 05:00:00");
}

fn port(port: i64, proto: &str) -> ListeningPort {
    ListeningPort { port, proto: proto.into(), ..Default::default() }
}

#[test]
fn listening_ports() {
    let (mut a, mut b) = (base(), base());
    a.network.listening_ports = vec![port(8080, "tcp")];
    b.network.listening_ports = vec![port(9090, "tcp")];
    let r = compare(&a, &b);
    assert_eq!(keys(section(&r, "listening_ports")), [(ChangeKind::Removed, "tcp:8080"), (ChangeKind::Added, "tcp:9090")]);
}

fn dirs(d: &[&str]) -> Vec<String> {
    d.iter().map(|s| s.to_string()).collect()
}

#[test]
fn path_dirs_added_removed() {
    let (mut a, mut b) = (base(), base());
    a.toolchains.env.path_dirs = dirs(&["/usr/local/bin", "/usr/bin", "/bin"]);
    b.toolchains.env.path_dirs = dirs(&["/opt/homebrew/bin", "/usr/bin", "/bin"]);
    let r = compare(&a, &b);
    let sec = section(&r, "path_dirs");
    assert_eq!(keys(sec), [(ChangeKind::Removed, "/usr/local/bin"), (ChangeKind::Added, "/opt/homebrew/bin")]);
    assert_eq!(sec.changes[0].before, "pos 0");
    assert_eq!(sec.changes[1].after, "pos 0");
}

#[test]
fn path_dirs_reordered() {
    let (mut a, mut b) = (base(), base());
    a.toolchains.env.path_dirs = dirs(&["/usr/bin", "/usr/local/bin"]);
    b.toolchains.env.path_dirs = dirs(&["/usr/local/bin", "/usr/bin"]);
    let r = compare(&a, &b);
    let sec = section(&r, "path_dirs");
    assert_eq!(keys(sec), [(ChangeKind::Changed, "/usr/local/bin"), (ChangeKind::Changed, "/usr/bin")]);
    assert_eq!((sec.changes[0].before.as_str(), sec.changes[0].after.as_str()), ("pos 1", "pos 0"));
}

#[test]
fn path_dirs_repeated_entry_keeps_its_last_position() {
    let (mut a, mut b) = (base(), base());
    a.toolchains.env.path_dirs = dirs(&["/x", "/y", "/x"]);
    b.toolchains.env.path_dirs = dirs(&["/y"]);
    let r = compare(&a, &b);
    let sec = section(&r, "path_dirs");
    // Both /x entries are reported, each with the last position (2).
    assert_eq!(keys(sec), [(ChangeKind::Removed, "/x"), (ChangeKind::Removed, "/x"), (ChangeKind::Changed, "/y")]);
    assert_eq!(sec.changes[0].before, "pos 2");
    assert_eq!((sec.changes[2].before.as_str(), sec.changes[2].after.as_str()), ("pos 1", "pos 0"));
}

#[test]
fn sysctls() {
    let (mut a, mut b) = (base(), base());
    a.sysctls = [("hw.ncpu", "10"), ("hw.memsize", "17179869184"), ("kern.x", "1")].map(|(k, v)| (k.to_string(), v.to_string())).into();
    b.sysctls = [("hw.ncpu", "10"), ("kern.maxfiles", "12288"), ("kern.x", "2")].map(|(k, v)| (k.to_string(), v.to_string())).into();
    let r = compare(&a, &b);
    let sec = section(&r, "sysctls");
    assert_eq!(keys(sec), [(ChangeKind::Removed, "hw.memsize"), (ChangeKind::Changed, "kern.x"), (ChangeKind::Added, "kern.maxfiles")]);
    assert!(!has(&sec.changes, ChangeKind::Changed, "hw.ncpu"));
}

#[test]
fn system_limits() {
    let (mut a, mut b) = (base(), base());
    a.system_limits.pty.pct = 40.0;
    b.system_limits.pty.pct = 98.0;
    a.system_limits.files.pct = 30.0;
    b.system_limits.files.pct = 30.04;
    a.system_limits.procs.pct = 0.25;
    b.system_limits.procs.pct = 0.35;
    let r = compare(&a, &b);
    let sec = section(&r, "system_limits");
    assert_eq!(keys(sec), [(ChangeKind::Changed, "pty:pct"), (ChangeKind::Changed, "procs:pct")]);
    assert_eq!((sec.changes[0].before.as_str(), sec.changes[0].after.as_str()), ("40.0", "98.0"));
    // Go's %.1f rounds the exact binary value half to even: 0.25 -> 0.2, 0.35 (just under) -> 0.3.
    assert_eq!((sec.changes[1].before.as_str(), sec.changes[1].after.as_str()), ("0.2", "0.3"));
}

#[test]
fn vpn() {
    let (mut a, mut b) = (base(), base());
    b.network.vpn_active = true;
    let r = compare(&a, &b);
    let sec = section(&r, "vpn");
    assert_eq!(keys(sec), [(ChangeKind::Changed, "vpn_active")]);
    assert_eq!((sec.changes[0].before.as_str(), sec.changes[0].after.as_str()), ("false", "true"));
    a.network.vpn_active = true;
    assert!(section(&compare(&a, &b), "vpn").changes.is_empty());
}

fn runtime(version: &str, active: bool) -> RuntimeInstall {
    RuntimeInstall { version: version.into(), source: "nvm".into(), active, ..Default::default() }
}

#[test]
fn active_runtimes() {
    let (mut a, mut b) = (base(), base());
    a.toolchains.node = vec![runtime("v18.20.4", true), runtime("v22.1.0", false)];
    b.toolchains.node = vec![runtime("v18.20.4", false), runtime("v22.1.0", true)];
    b.toolchains.go = vec![runtime("1.22.3", true)];
    a.toolchains.ruby = vec![runtime("3.3.0", true)];
    let r = compare(&a, &b);
    let sec = section(&r, "active_runtimes");
    assert_eq!(keys(sec), [(ChangeKind::Changed, "node"), (ChangeKind::Added, "go"), (ChangeKind::Removed, "ruby")]);
    assert_eq!((sec.changes[0].before.as_str(), sec.changes[0].after.as_str()), ("v18.20.4", "v22.1.0"));
    assert_eq!(sec.changes[1].after, "1.22.3");
    assert_eq!(sec.changes[2].before, "3.3.0");

    a.toolchains.node = vec![runtime("v18.20.4", true)];
    b.toolchains.node = vec![runtime("v18.20.4", true)];
    b.toolchains.go.clear();
    a.toolchains.ruby.clear();
    assert!(section(&compare(&a, &b), "active_runtimes").changes.is_empty());
}

#[test]
fn json_is_go_untagged_struct_with_null_changes() {
    let (mut a, mut b) = (base(), base());
    b.id = "snap-b".into();
    b.network.vpn_active = true;
    let r = compare(&a, &b);
    let mut out = Vec::new();
    gojson::Encoder { indent: true, escape_html: true }.encode(&mut out, &r).expect("test value");
    let text = String::from_utf8(out).expect("test value");
    assert!(text.starts_with("{\n  \"AID\": \"snap-a\",\n  \"BID\": \"snap-b\",\n  \"Sections\": [\n    {\n      \"Name\": \"host\",\n      \"Changes\": null\n    },"), "{text}");
    assert!(text.contains(
        "\"Name\": \"vpn\",\n      \"Changes\": [\n        {\n          \"Kind\": \"changed\",\n          \"Key\": \"vpn_active\",\n          \"Before\": \"false\",\n          \"After\": \"true\"\n        }\n      ]"
    ), "{text}");
    a.id = b.id.clone();
}
