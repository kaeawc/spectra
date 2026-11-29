//! Ports of `yaml_test.go`, `overrides_test.go`, `profile_test.go` and `profile_yaml_test.go`,
//! plus the Rust-only YAML behaviour (refused CEL functions, line numbers).

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::json;
use spectra_base::fs::{DirEntry, FileInfo, Fs};
use spectra_jvm::jvm::Info;

use super::snap;
use crate::rules::{
    AppProfile, BuiltinCatalogSource, CatalogSource, Finding, Overrides, Rule, Severity, YamlRuleSpec, apply_overrides, builtin_profiles,
    compare_version_strings, compile_yaml_rule, evaluate, has_tag, load_catalog, load_files, load_profiles_from_yaml, match_profile,
    merge_catalogs, merge_profiles, override_warnings, parse_overrides, resolve_profile_catalog, tags,
};

/// Files held in memory, for the loaders' `Fs`.
struct MemFs(BTreeMap<PathBuf, Vec<u8>>);

impl MemFs {
    fn with(files: &[(&str, &str)]) -> MemFs {
        MemFs(files.iter().map(|(p, b)| (PathBuf::from(p), b.as_bytes().to_vec())).collect())
    }
}

impl Fs for MemFs {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        self.0.get(path).cloned().ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
    }
    fn read_dir(&self, _: &Path) -> io::Result<Vec<DirEntry>> {
        Err(io::Error::from(io::ErrorKind::NotFound))
    }
    fn metadata(&self, _: &Path) -> io::Result<FileInfo> {
        Err(io::Error::from(io::ErrorKind::NotFound))
    }
    fn symlink_metadata(&self, _: &Path) -> io::Result<FileInfo> {
        Err(io::Error::from(io::ErrorKind::NotFound))
    }
    fn read_link(&self, _: &Path) -> io::Result<PathBuf> {
        Err(io::Error::from(io::ErrorKind::NotFound))
    }
}

fn load_one(body: &str) -> Result<Vec<Rule>, crate::rules::RuleError> {
    load_files(&MemFs::with(&[("/rules.yml", body)]), &["/rules.yml".to_string()])
}

fn spec(id: &str, severity: &str, m: &str, message: &str) -> YamlRuleSpec {
    YamlRuleSpec { id: id.into(), severity: severity.into(), r#match: m.into(), message: message.into(), ..YamlRuleSpec::default() }
}

#[test]
fn yaml_rule_for_each_jvm() {
    let catalog = load_one(
        r#"
rules:
  - id: yaml-jvm-eol
    severity: medium
    for_each: jvms
    match: item.version_major < 11
    subject: "jvm:{{ .item.pid }}"
    message: "JDK {{ .item.jdk_version }} is old"
    fix: "Upgrade {{ .item.main_class }}"
"#,
    )
    .expect("load");
    let s = snap(json!({"jvms": [
        {"pid": 1, "main_class": "ok.App", "jdk_version": "17.0.10"},
        {"pid": 2, "main_class": "old.App", "jdk_version": "1.8.0_402"}]}));
    let findings = evaluate(&s, &catalog);
    assert_eq!(findings.len(), 1, "{findings:#?}");
    assert_eq!(findings[0].subject, "jvm:2");
    assert_eq!(findings[0].message, "JDK 1.8.0_402 is old");
    assert_eq!(findings[0].fix, "Upgrade old.App");
}

#[test]
fn yaml_rule_matches_gc_and_history() {
    let catalog = load_one(
        r#"
rules:
  - id: yaml-jvm-oldgen-rising
    severity: high
    for_each: jvms
    match: item.gc.old_gen_used_pct > 90 && item.history.rising_old_gen
    subject: "jvm:{{ .item.pid }}"
    message: "old gen high and rising"
"#,
    )
    .expect("load");
    let s = snap(json!({
        "jvms": [{"pid": 1, "gc": {"oc": 1000, "ou": 950}}, {"pid": 2, "gc": {"oc": 1000, "ou": 960}}, {"pid": 3, "gc": {"oc": 1000, "ou": 500}}],
        "jvm_history": [
            {"pid": 2, "old_gen_pct": 80}, {"pid": 2, "old_gen_pct": 88}, {"pid": 2, "old_gen_pct": 96},
            {"pid": 3, "old_gen_pct": 30}, {"pid": 3, "old_gen_pct": 40}, {"pid": 3, "old_gen_pct": 50}]}));
    let findings = evaluate(&s, &catalog);
    assert_eq!(findings.len(), 1, "{findings:#?}");
    assert_eq!(findings[0].subject, "jvm:2");
}

#[test]
fn yaml_rule_host_level() {
    let rule = compile_yaml_rule(&YamlRuleSpec {
        id: "yaml-low-ram".into(),
        severity: "low".into(),
        r#match: "host.ram_mb < 8192u".into(),
        message: "Host {{ .host.hostname }} has low RAM".into(),
        ..YamlRuleSpec::default()
    })
    .expect("compile");
    let findings = rule.matches(&snap(json!({"host": {"hostname": "tiny", "ram_bytes": 4u64 << 30}})));
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].message, "Host tiny has low RAM");
}

#[test]
fn yaml_rule_helper_functions() {
    let rule = compile_yaml_rule(&spec(
        "yaml-helper-functions",
        "info",
        r#"percent(host.ram_bytes, 8 * 1024 * 1024 * 1024) == 50.0 && bytesGB(host.ram_bytes) == 4.0 && semverCompare("21.0.6", "17.0.10") > 0"#,
        "helpers work",
    ))
    .expect("compile");
    assert_eq!(rule.matches(&snap(json!({"host": {"ram_bytes": 4u64 << 30}}))).len(), 1);
}

#[test]
fn compare_version_strings_numeric() {
    assert!(compare_version_strings("21.0.6", "17.0.10") > 0);
    assert_eq!(compare_version_strings("1.8.0_402", "8.0.402"), -1);
    assert_eq!(compare_version_strings("1.2", "1.2.0"), 0);
}

#[test]
fn load_yaml_rules_rejects_duplicate_ids() {
    let body = "\n- id: dup\n  severity: info\n  match: \"true\"\n  message: \"duplicate\"\n";
    let fs = MemFs::with(&[("/a.yml", body), ("/b.yml", body)]);
    let err = load_files(&fs, &["/a.yml".into(), "/b.yml".into()]).expect_err("duplicate");
    assert_eq!(err.to_string(), "/b.yml:2: dup: duplicate rule ID, already defined in /a.yml");
}

#[test]
fn load_yaml_rules_rejects_unknown_field() {
    let err = load_one("\n- id: bad\n  severity: info\n  match: \"true\"\n  message: \"bad\"\n  typo: true\n").expect_err("typo");
    assert_eq!(err.to_string(), "/rules.yml:2: unknown rule field \"typo\"");
}

#[test]
fn merge_catalogs_rejects_duplicate_built_in_id() {
    let base = vec![Rule::new("built-in", Severity::Info, |_| Vec::new())];
    let ext = vec![Rule::new("built-in", Severity::Low, |_| Vec::new()).with_source("rules.yml")];
    let err = merge_catalogs(base, ext).expect_err("duplicate");
    assert_eq!(err.to_string(), "rules.yml: built-in: duplicate rule ID, already defined in built-in");
}

struct StaticSource(&'static str, &'static str);

impl CatalogSource for StaticSource {
    fn name(&self) -> &str {
        self.0
    }
    fn load_rules(&self) -> Result<Vec<Rule>, crate::rules::RuleError> {
        Ok(vec![Rule::new(self.1, Severity::Info, |_| Vec::new())])
    }
}

#[test]
fn load_catalog_sources() {
    let catalog = load_catalog(&[&StaticSource("one", "one"), &StaticSource("two", "two")]).expect("load");
    assert_eq!(catalog.len(), 2);
    let builtin = BuiltinCatalogSource { seams: super::empty_seams() };
    assert_eq!(builtin.name(), "built-in");
    let err = load_catalog(&[&builtin, &StaticSource("dup", "jvm-eol-version")]).expect_err("duplicate");
    assert!(err.to_string().ends_with("jvm-eol-version: duplicate rule ID, already defined in built-in"), "{err}");
}

#[test]
fn yaml_rules_refuse_functions_this_build_cannot_run() {
    let err = load_one(
        "- id: ts\n  severity: low\n  match: timestamp(\"2020-01-01T00:00:00Z\") < timestamp(\"2021-01-01T00:00:00Z\")\n  message: m\n",
    )
    .expect_err("timestamps are refused");
    assert_eq!(
        err.to_string(),
        "/rules.yml:1: ts: CEL function 'timestamp' is not supported by this build (timestamps and durations are not implemented)"
    );
}

#[test]
fn yaml_rule_lines_come_from_the_file() {
    let err = load_one("# header\n\nrules:\n  - id: ok\n    severity: low\n    match: \"true\"\n    message: m\n  - id: bad\n    severity: nope\n    match: \"true\"\n    message: m\n")
        .expect_err("bad severity");
    assert_eq!(err.to_string(), "/rules.yml:8: bad: invalid severity \"nope\"");
    let err = load_files(&MemFs::with(&[]), &["/missing.yml".into()]).expect_err("missing");
    assert_eq!(err.to_string(), "open /missing.yml: no such file or directory");
    assert!(load_one("").expect("empty file").is_empty());
}

#[test]
fn yaml_rule_tags_and_catalog_metadata() {
    let rules =
        load_one("- id: t\n  severity: low\n  match: \"true\"\n  message: \"msg {{ .x }}\"\n  fix: f\n  tags: [a, b]\n").expect("load");
    let summary = crate::rules::summarize_catalog(&rules);
    assert_eq!(summary[0].source, "/rules.yml");
    assert_eq!(summary[0].message, "msg {{ .x }}");
    assert_eq!(summary[0].fix, "f");
    let findings = rules[0].matches(&snap(json!({})));
    assert_eq!(
        findings,
        vec![Finding {
            rule_id: "t".into(),
            severity: Severity::Low,
            message: "msg <no value>".into(),
            fix: "f".into(),
            subject: String::new()
        }]
    );
}

#[test]
fn parse_overrides_reads_disabled_and_severity() {
    let got = parse_overrides(
        b"\nrules:\n  disabled:\n    - app-unsigned\n    - brew-stale-pinned # local exception\n  severity:\n    jvm-eol-version: high\n    library-storage-footprint: low\n",
    )
    .expect("parse");
    assert!(got.disabled.contains("app-unsigned"));
    assert!(got.disabled.contains("brew-stale-pinned"));
    assert_eq!(got.severity.get("jvm-eol-version"), Some(&Severity::High));
    assert_eq!(got.severity.get("library-storage-footprint"), Some(&Severity::Low));
}

#[test]
fn parse_overrides_rejects_invalid_severity() {
    let err = parse_overrides(b"\nrules:\n  severity:\n    jvm-eol-version: urgent\n").expect_err("urgent");
    assert_eq!(err.to_string(), "line 4: invalid severity \"urgent\"");
    let err = parse_overrides(b"rules:\n  enabled:\n").expect_err("enabled");
    assert_eq!(err.to_string(), "line 2: unsupported rules key \"enabled:\"");
}

#[test]
fn apply_overrides_drops_and_reweights() {
    let catalog = vec![
        Rule::new("keep", Severity::Low, |_| vec![Finding { rule_id: "keep".into(), severity: Severity::Low, ..Finding::default() }]),
        Rule::new("drop", Severity::High, |_| vec![Finding { rule_id: "drop".into(), severity: Severity::High, ..Finding::default() }]),
    ];
    let overrides = Overrides {
        disabled: ["drop".to_string()].into_iter().collect(),
        severity: [("keep".to_string(), Severity::Medium)].into_iter().collect(),
    };
    let got = apply_overrides(catalog, &overrides);
    assert_eq!(got.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), vec!["keep"]);
    assert_eq!(got[0].severity, Severity::Medium);
    let findings = evaluate(&snap(json!({})), &got);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, Severity::Medium);
}

#[test]
fn override_warnings_name_unknown_rules() {
    let overrides = Overrides {
        disabled: ["known".to_string(), "unknown-a".to_string()].into_iter().collect(),
        severity: [("unknown-b".to_string(), Severity::High)].into_iter().collect(),
    };
    let warnings = override_warnings(&overrides, &[Rule::new("known", Severity::Info, |_| Vec::new())]);
    assert_eq!(
        warnings,
        vec![r#"rules override references unknown rule "unknown-a""#, r#"rules override references unknown rule "unknown-b""#]
    );
}

fn jvm(main_class: &str, java_home: &str, vm_args: &str) -> Info {
    Info { main_class: main_class.into(), java_home: java_home.into(), vm_args: vm_args.into(), ..Info::default() }
}

#[test]
fn match_profile_jetbrains_toolbox() {
    let profiles = builtin_profiles();
    let got = match_profile(&jvm("", "/Applications/JetBrains Toolbox.app/Contents/jre/Contents/Home", ""), &profiles);
    assert_eq!(got.map(|p| p.id.as_str()), Some("jetbrains-toolbox"));
    assert!(has_tag(got, tags::TIGHT_HEAP_EXPECTED));
    assert!(has_tag(got, tags::LAUNCHER));
}

#[test]
fn match_profile_gradle_daemon() {
    let profiles = builtin_profiles();
    let got = match_profile(&jvm("org.gradle.launcher.daemon.bootstrap.GradleDaemon", "", ""), &profiles);
    assert_eq!(got.map(|p| p.id.as_str()), Some("gradle-daemon"));
    assert!(has_tag(got, tags::BUILD_TOOL_DAEMON));
}

#[test]
fn match_profile_no_match() {
    assert!(match_profile(&jvm("com.example.MyServer", "/opt/java", ""), &builtin_profiles()).is_none());
}

#[test]
fn match_profile_all_matchers_must_hold() {
    let profiles = builtin_profiles();
    let got = match_profile(&jvm("", "/Applications/Android Studio.app/Contents/jbr/Contents/Home", ""), &profiles);
    assert!(got.is_none_or(|p| p.id != "android-studio"));
}

#[test]
fn match_profile_empty_profile_never_matches() {
    let empty = vec![AppProfile { id: "empty".into(), ..AppProfile::default() }];
    assert!(match_profile(&jvm("anything", "/anywhere", "-Xmx2g"), &empty).is_none());
}

#[test]
fn has_tag_none() {
    assert!(!has_tag(None, tags::TIGHT_HEAP_EXPECTED));
}

#[test]
fn match_profile_vm_args_has() {
    let catalog = vec![AppProfile {
        id: "kotlin-compose".into(),
        vm_args_has: vec!["-Dskiko.metal".into(), "-Xmx190m".into()],
        tags: vec!["compose-desktop".into()],
        ..AppProfile::default()
    }];
    assert!(match_profile(&jvm("", "", "-Xmx190m -Dskiko.metal.gpu.priority=integrated"), &catalog).is_some());
    assert!(match_profile(&jvm("", "", "-Xmx190m"), &catalog).is_none());
}

fn profiles_from(body: &str) -> Result<Vec<AppProfile>, crate::rules::RuleError> {
    load_profiles_from_yaml(&MemFs::with(&[("/profiles.yml", body)]), &["/profiles.yml".to_string()])
}

#[test]
fn load_profiles_from_yaml_top_level_list() {
    let got = profiles_from(
        "\n- id: my-server\n  name: Acme App Server\n  main_class_contains: com.acme.server.Main\n  tags: [tight_heap_expected]\n- id: ephemeral-tool\n  java_home_contains: /tmp/ephemeral\n  tags: [build_tool_daemon]\n",
    )
    .expect("load");
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].id, "my-server");
    assert_eq!(got[0].main_class_contains, "com.acme.server.Main");
    assert!(has_tag(Some(&got[0]), tags::TIGHT_HEAP_EXPECTED));
}

#[test]
fn load_profiles_from_yaml_mapping_with_profiles_key() {
    let got = profiles_from("\nprofiles:\n  - id: only-one\n    java_home_contains: /opt/only\n    tags: [ide]\n").expect("load");
    assert_eq!(got.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(), vec!["only-one"]);
}

#[test]
fn load_profiles_from_yaml_rejects_no_matchers() {
    let err = profiles_from("\n- id: phantom\n  name: Phantom\n  tags: [danger]\n").expect_err("no matchers");
    assert_eq!(err.to_string(), "/profiles.yml: profile \"phantom\" has no matchers (would never match)");
}

#[test]
fn load_profiles_from_yaml_rejects_missing_id() {
    let err = profiles_from("\n- main_class_contains: x\n  tags: [a]\n").expect_err("missing id");
    assert_eq!(err.to_string(), "/profiles.yml: profile is missing id");
}

#[test]
fn load_profiles_from_yaml_rejects_unknown_field() {
    let err = profiles_from("\n- id: x\n  main_class_contains: y\n  bogus_field: 1\n").expect_err("unknown field");
    assert_eq!(err.to_string(), "/profiles.yml:2: unknown profile field \"bogus_field\"");
}

#[test]
fn merge_profiles_user_overrides_builtin_by_id() {
    let user = vec![AppProfile {
        id: "jetbrains-toolbox".into(),
        name: "MY Toolbox Override".into(),
        java_home_contains: "different-path".into(),
        tags: vec!["my_tag".into()],
        ..AppProfile::default()
    }];
    let merged = merge_profiles(builtin_profiles(), user);
    let p = merged.iter().find(|p| p.id == "jetbrains-toolbox").expect("present");
    assert_eq!(p.name, "MY Toolbox Override");
    assert!(has_tag(Some(p), "my_tag"));
    assert_eq!(merged.len(), builtin_profiles().len());
}

#[test]
fn merge_profiles_appends_new() {
    let user = vec![AppProfile {
        id: "custom-server".into(),
        main_class_contains: "com.example".into(),
        tags: vec!["x".into()],
        ..AppProfile::default()
    }];
    let merged = merge_profiles(builtin_profiles(), user);
    assert_eq!(merged.len(), builtin_profiles().len() + 1);
    assert_eq!(merged.last().map(|p| p.id.as_str()), Some("custom-server"));
}

#[test]
fn resolve_profile_catalog_no_paths() {
    assert_eq!(resolve_profile_catalog(&MemFs::with(&[]), &[]).expect("resolve").len(), builtin_profiles().len());
}

#[test]
fn resolve_profile_catalog_end_to_end_matching() {
    let fs = MemFs::with(&[("/p.yml", "\n- id: acme-runtime\n  main_class_contains: com.acme.Runtime\n  tags: [tight_heap_expected]\n")]);
    let catalog = resolve_profile_catalog(&fs, &["/p.yml".into()]).expect("resolve");
    let got = match_profile(&jvm("com.acme.Runtime$App", "", ""), &catalog);
    assert_eq!(got.map(|p| p.id.as_str()), Some("acme-runtime"));
    assert!(has_tag(got, tags::TIGHT_HEAP_EXPECTED));
}

#[test]
fn seams_os_reads_the_host() {
    let seams = crate::rules::Seams::os("/Users/placeholder");
    assert_eq!(seams.home, "/Users/placeholder");
    let _: Arc<dyn Fs> = seams.fs.clone();
}
