//! Ported from `cmd/spectra/rules_test.go` and `rules_warnings_test.go`.

use std::sync::Arc;

use spectra_base::fs::RootedFs;
use spectra_rules::rules::Severity;

use super::*;

/// A context whose relative paths (and absolute ones) resolve under a fresh directory.
fn ctx_in(files: &[(&str, &str)]) -> (Ctx, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("spectra-cli-rules-{}-{}", std::process::id(), files.len()));
    let dir = dir.join(format!("{:x}", files.iter().map(|(n, b)| n.len() + b.len()).sum::<usize>()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    for (name, body) in files {
        spectra_base::fsutil::write_file_atomic(&dir.join(name), body.as_bytes(), 0o644).expect("write");
    }
    let ctx = Ctx {
        fs: Arc::new(RootedFs::new(&dir)),
        env: Arc::new(spectra_base::env::MapEnv::new([("HOME", "/Users/user")])),
        ..Ctx::system("test")
    };
    (ctx, dir)
}

fn find<'a>(catalog: &'a Catalog, id: &str) -> Option<&'a Rule> {
    catalog.rules.iter().find(|r| r.id == id)
}

#[test]
fn load_rule_catalog_uses_project_config() {
    let (ctx, dir) = ctx_in(&[("spectra.yml", "\nrules:\n  disabled:\n    - app-unsigned\n  severity:\n    jvm-eol-version: high\n")]);
    let catalog = load_catalog(&ctx, &CatalogOptions::default()).expect("catalog");
    assert!(find(&catalog, "app-unsigned").is_none(), "app-unsigned was not disabled");
    assert_eq!(find(&catalog, "jvm-eol-version").map(|r| r.severity), Some(Severity::High));
    assert!(catalog.warnings.is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn load_rule_catalog_ignores_missing_default_config() {
    let (ctx, dir) = ctx_in(&[]);
    let catalog = load_catalog(&ctx, &CatalogOptions::default()).expect("catalog");
    assert_eq!(catalog.rules.len(), crate::fleet::catalog(&ctx).len());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn load_rule_catalog_errors_on_missing_explicit_config() {
    let (ctx, dir) = ctx_in(&[]);
    let err = load_catalog(&ctx, &CatalogOptions { config_path: "missing.yml".into(), ..CatalogOptions::default() }).err();
    assert_eq!(err.as_deref(), Some("open missing.yml: no such file or directory"));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn load_rule_catalog_warns_on_unknown_rule() {
    let (ctx, dir) = ctx_in(&[("custom.yml", "\nrules:\n  disabled:\n    - no-such-rule\n")]);
    let catalog = load_catalog(&ctx, &CatalogOptions { config_path: "custom.yml".into(), ..CatalogOptions::default() }).expect("catalog");
    assert_eq!(catalog.warnings, ["rules override references unknown rule \"no-such-rule\""]);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn load_rule_catalog_loads_yaml_rules() {
    let (ctx, dir) = ctx_in(&[("rules.yml", "\n- id: yaml-host\n  severity: info\n  match: \"true\"\n  message: \"host finding\"\n")]);
    let catalog =
        load_catalog(&ctx, &CatalogOptions { rule_paths: vec!["rules.yml".into()], ..CatalogOptions::default() }).expect("catalog");
    assert_eq!(find(&catalog, "yaml-host").map(|r| r.source.as_str()), Some("rules.yml"));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn load_rule_catalog_rejects_yaml_duplicate_built_in() {
    let (ctx, dir) = ctx_in(&[("dup.yml", "\n- id: app-unsigned\n  severity: info\n  match: \"true\"\n  message: \"duplicate\"\n")]);
    assert!(load_catalog(&ctx, &CatalogOptions { rule_paths: vec!["dup.yml".into()], ..CatalogOptions::default() }).is_err());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn parses_pid_lists() {
    assert_eq!(parse_pid_list(" 10, 20,,30 "), Ok(vec![10, 20, 30]));
    assert_eq!(parse_pid_list(""), Ok(Vec::new()));
    for bad in ["abc", "0", "-5"] {
        assert!(parse_pid_list(bad).is_err(), "{bad}");
    }
}

#[test]
fn rejects_thread_dump_with_stored_snapshot() {
    let ctx = Ctx::system("test");
    let run_rules = |args: &[&str]| {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(&mut Cli::new(&ctx, false, &mut out, &mut err), &args);
        (code, String::from_utf8(err).expect("utf8"))
    };
    assert_eq!(
        run_rules(&["--snapshot", "snap-x", "--thread-dump-pid", "10"]),
        (2, "rules: --thread-dump-pid requires a live snapshot, not --snapshot\n".to_string())
    );
    assert_eq!(run_rules(&["--thread-dump-pid", "nope"]), (2, "rules: --thread-dump-pid: invalid pid \"nope\"\n".to_string()));
}

#[test]
fn prints_snapshot_warnings_in_text_mode_only() {
    let snap = Snapshot { warnings: vec!["jvm: jps not found in PATH".into()], ..Snapshot::default() };
    let ctx = Ctx {
        live_snapshot: Arc::new(crate::snapshot::FixedLive(snap)),
        local: Arc::new(spectra_store::RootedDisk(std::env::temp_dir().join(format!("spectra-rules-warn-{}", std::process::id())))),
        ..ctx_in(&[]).0
    };
    let call = |args: &[&str]| {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        run(&mut Cli::new(&ctx, false, &mut out, &mut err), &args);
        String::from_utf8(err).expect("utf8")
    };
    assert_eq!(call(&[]), "warning: jvm: jps not found in PATH\n");
    assert_eq!(call(&["--json"]), "");
}
