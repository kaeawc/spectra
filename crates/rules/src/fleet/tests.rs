//! Ports of `internal/fleet/{fleet,reconcile,rollup_findings}_test.go`.

use spectra_host::toolchain::{BrewFormula, BrewInventory, EnvSnapshot, JdkInstall, RuntimeInstall, Toolchains};
use spectra_macos::detect::Result as App;
use spectra_store::snapshot::Snapshot;

use super::*;

/// The built-in catalog over a filesystem with nothing on it and a fixed clock.
fn catalog() -> Vec<Rule> {
    let fs = std::sync::Arc::new(spectra_base::fs::RootedFs::new(std::path::PathBuf::from("/nonexistent-spectra-fleet-root")));
    let clock = std::sync::Arc::new(spectra_base::clock::FakeClock::new("2026-11-28T00:00:00Z".parse().expect("timestamp")));
    crate::rules::builtins(&crate::rules::Seams { fs, home: "/Users/placeholder".into(), clock })
}

fn host(name: &str, apps: Vec<App>, jdks: Vec<JdkInstall>) -> HostSnapshot {
    let snap = Snapshot { apps: Some(apps), toolchains: Toolchains { jdks, ..Toolchains::default() }, ..Snapshot::default() };
    HostSnapshot { hostname: name.into(), snap, ..HostSnapshot::default() }
}

fn offline() -> HostSnapshot {
    HostSnapshot { hostname: "offline".into(), empty: true, ..HostSnapshot::default() }
}

fn app(path: &str, team: &str) -> App {
    App { path: path.into(), team_id: team.into(), ..App::default() }
}

fn jdk(major: i64, release: &str, vendor: &str) -> JdkInstall {
    JdkInstall { version_major: major, release_string: release.into(), vendor: vendor.into(), ..JdkInstall::default() }
}

fn by_host(cells: &[DriftCell]) -> HashMap<&str, &str> {
    cells.iter().map(|c| (c.host.as_str(), c.value.as_str())).collect()
}

#[test]
fn rollup_symptom_groups_hosts() {
    let hosts = vec![
        host("laptop", vec![app("/Applications/Unsigned.app", "")], vec![]),
        host("work-mac", vec![app("/Applications/Signed.app", "TEAM1")], vec![]),
        offline(),
    ];
    let r = rollup_symptom(&hosts, "app-unsigned", &catalog());
    assert_eq!(r.firing, Some(vec!["laptop".to_string()]));
    assert_eq!(r.clear, Some(vec!["work-mac".to_string()]));
    assert_eq!(r.unknown, Some(vec!["offline".to_string()]));
}

#[test]
fn rollup_symptom_json_keeps_nil_lists() {
    let r = rollup_symptom(&[offline()], "app-unsigned", &catalog());
    assert_eq!(
        String::from_utf8(gojson::to_vec(&r).expect("json")).expect("utf-8"),
        r#"{"rule_id":"app-unsigned","firing":null,"clear":null,"unknown":["offline"]}"#
    );
}

#[test]
fn drift_jdk_values() {
    let hosts = vec![
        host("laptop", vec![], vec![jdk(21, "21.0.6", "Temurin")]),
        host("ci-mac", vec![], vec![jdk(17, "17.0.10", "Zulu")]),
        host("bare", vec![], vec![]),
        host("dup", vec![], vec![jdk(11, "", ""), jdk(11, "", ""), jdk(8, "1.8.0_402", "")]),
        offline(),
    ];
    let cells = drift_jdk(&hosts);
    let got = by_host(&cells);
    assert_eq!(got["laptop"], "21.0.6 (Temurin)");
    assert_eq!(got["ci-mac"], "17.0.10 (Zulu)");
    assert_eq!(got["bare"], "none");
    assert_eq!(got["dup"], "1.8.0_402, 11");
    assert_eq!(got["offline"], "unknown");
    let order: Vec<&str> = cells.iter().map(|c| c.host.as_str()).collect();
    assert_eq!(order, ["bare", "ci-mac", "dup", "laptop", "offline"]);
}

#[test]
fn duplicate_hostnames_disambiguated() {
    let mut a = host("MacBook-Pro", vec![], vec![jdk(21, "21", "")]);
    a.machine_uuid = "AAAAAAAA-1111".into();
    let mut b = host("MacBook-Pro", vec![], vec![jdk(17, "17", "")]);
    b.machine_uuid = "BBBBBBBB-2222".into();
    let cells = drift_jdk(&[a, b]);
    let hosts: Vec<&str> = cells.iter().map(|c| c.host.as_str()).collect();
    assert_eq!(hosts, ["MacBook-Pro (AAAAAAAA)", "MacBook-Pro (BBBBBBBB)"]);
}

#[test]
fn labels_without_hostname() {
    let a = HostSnapshot { machine_uuid: "uuid-1".into(), empty: true, ..HostSnapshot::default() };
    let b = HostSnapshot { empty: true, ..HostSnapshot::default() };
    assert_eq!(display_labels(&[a, b]), ["uuid-1", "unknown-host"]);
}

#[test]
fn drift_app_values() {
    let hosts = vec![
        host("laptop", vec![App { bundle_id: "com.example.app".into(), app_version: "2.1".into(), ..App::default() }], vec![]),
        host("ci-mac", vec![App { bundle_id: "com.other".into(), app_version: "9".into(), ..App::default() }], vec![]),
        host("bare-mac", vec![App { bundle_id: "com.example.app".into(), ..App::default() }], vec![]),
        offline(),
    ];
    let cells = drift_app(&hosts, "com.example.app");
    let got = by_host(&cells);
    assert_eq!(got["laptop"], "2.1");
    assert_eq!(got["ci-mac"], "absent");
    assert_eq!(got["bare-mac"], "installed");
    assert_eq!(got["offline"], "unknown");
}

#[test]
fn reconcile_installs_missing_jdk() {
    let from = Toolchains { jdks: vec![jdk(17, "17.0.10", "Zulu")], ..Toolchains::default() };
    let to = Toolchains {
        jdks: vec![jdk(17, "17.0.10", "Zulu"), JdkInstall { source: "brew".into(), ..jdk(21, "21.0.6", "Temurin") }],
        ..Toolchains::default()
    };
    assert_eq!(
        reconcile(&from, &to),
        [step("jdk", "install", "install a JDK 21 to match target (target has 21.0.6, vendor Temurin, via brew)".into())]
    );
}

#[test]
fn reconcile_jdk_note_and_release_fallback() {
    let from = Toolchains { jdks: vec![jdk(11, "", "")], ..Toolchains::default() };
    let to = Toolchains {
        jdks: vec![JdkInstall { version_major: 21, version_minor: 0, version_patch: 4, ..JdkInstall::default() }],
        ..Toolchains::default()
    };
    assert_eq!(
        reconcile(&from, &to),
        [
            step("jdk", "install", "install a JDK 21 to match target (target has 21.0.4, vendor n/a, via n/a)".into()),
            step("jdk", "note", "you have JDK 11 that the target does not".into()),
        ]
    );
}

fn formula(name: &str, version: &str) -> BrewFormula {
    BrewFormula { name: name.into(), version: version.into(), ..BrewFormula::default() }
}

#[test]
fn reconcile_brew_install_and_upgrade() {
    let from =
        Toolchains { brew: BrewInventory { formulae: vec![formula("foo", "1.0")], ..BrewInventory::default() }, ..Toolchains::default() };
    let to = Toolchains {
        brew: BrewInventory { formulae: vec![formula("foo", "2.0"), formula("bar", "3.1")], ..BrewInventory::default() },
        ..Toolchains::default()
    };
    assert_eq!(
        reconcile(&from, &to),
        [
            step("brew", "install", "install Homebrew formula bar (target 3.1)".into()),
            step("brew", "upgrade", "align Homebrew formula foo: target 2.0, you have 1.0".into()),
        ]
    );
}

fn runtime(version: &str, active: bool) -> RuntimeInstall {
    RuntimeInstall { version: version.into(), active, ..RuntimeInstall::default() }
}

#[test]
fn reconcile_runtime_and_env() {
    let from = Toolchains {
        node: vec![runtime("18.19.0", true)],
        env: EnvSnapshot { java_home: "/old/jdk17".into(), ..EnvSnapshot::default() },
        ..Toolchains::default()
    };
    let to = Toolchains {
        node: vec![runtime("18.0.0", false), runtime("20.11.0", true)],
        python: vec![runtime("3.12.1", false)],
        active_jvm_manager: "sdkman".into(),
        env: EnvSnapshot { java_home: "/new/jdk21".into(), ..EnvSnapshot::default() },
        ..Toolchains::default()
    };
    assert_eq!(
        reconcile(&from, &to),
        [
            step("node", "note", "target uses node 20.11.0; you have 18.19.0".into()),
            step("python", "note", "target uses python 3.12.1; you have n/a".into()),
            step("env", "note", "target JAVA_HOME points at /new/jdk21; yours is /old/jdk17".into()),
            step("env", "note", "target's active JVM manager is sdkman; yours is n/a".into()),
        ]
    );
}

#[test]
fn reconcile_identical_is_empty() {
    let tc = Toolchains {
        jdks: vec![jdk(21, "21.0.6", "")],
        brew: BrewInventory { formulae: vec![formula("foo", "1.0")], ..BrewInventory::default() },
        ..Toolchains::default()
    };
    assert!(reconcile(&tc, &tc).is_empty());
}

#[test]
fn rollup_findings_dedupes_across_hosts() {
    let hosts = vec![
        host("laptop", vec![app("/Applications/Shared.app", "")], vec![]),
        host("ci-mac", vec![app("/Applications/Shared.app", "")], vec![]),
        host("other-mac", vec![app("/Applications/Solo.app", "")], vec![]),
    ];
    let findings = rollup_findings(&hosts, &catalog());
    let idx = |subject: &str| findings.iter().position(|f| f.rule_id == "app-unsigned" && f.subject == subject).expect(subject);
    let (shared, solo) = (idx("Shared"), idx("Solo"));
    assert_eq!(findings[shared].hosts, ["ci-mac", "laptop"]);
    assert_eq!(findings[solo].hosts, ["other-mac"]);
    assert!(shared < solo, "the 2-host finding should rank ahead of the 1-host finding");
}

#[test]
fn rollup_findings_skips_empty_hosts() {
    let hosts = vec![host("laptop", vec![app("/Applications/X.app", "")], vec![]), offline()];
    for f in rollup_findings(&hosts, &catalog()) {
        assert!(!f.hosts.iter().any(|h| h == "offline"), "an empty host must not appear in any finding");
    }
}

#[test]
fn rollup_findings_ranks_by_severity_then_rule() {
    let s = vec![
        Rule::new("b-low", crate::rules::Severity::Low, |_| vec![finding("b-low", crate::rules::Severity::Low)]),
        Rule::new("a-low", crate::rules::Severity::Low, |_| vec![finding("a-low", crate::rules::Severity::Low)]),
        Rule::new("z-high", crate::rules::Severity::High, |_| vec![finding("z-high", crate::rules::Severity::High)]),
    ];
    let got: Vec<String> = rollup_findings(&[host("h", vec![], vec![])], &s).into_iter().map(|f| f.rule_id).collect();
    assert_eq!(got, ["z-high", "a-low", "b-low"]);
}

fn finding(id: &str, severity: crate::rules::Severity) -> crate::rules::Finding {
    crate::rules::Finding { rule_id: id.into(), severity, message: "m".into(), ..crate::rules::Finding::default() }
}
