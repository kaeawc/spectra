#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;

use spectra_base::fs::OsFs;

use super::*;
use crate::process::test_dir;

// Go: TestClassify.
#[test]
fn classify_table() {
    let cases: [(&str, &[&str], bool, Class); 6] = [
        ("go-build", &[], false, Class::Safe),
        ("com.corp.SomeApp", &[], false, Class::Regenerable),
        ("com.corp.SomeApp", &["cookie"], false, Class::Risky),
        ("go-build", &[".sqlite"], false, Class::Risky),
        ("Homebrew", &[], false, Class::Safe),
        ("go-build", &[], true, Class::Risky),
    ];
    for (name, markers, incomplete, want) in cases {
        let (got, reason) = classify(name, markers, incomplete);
        assert_eq!(got, want, "classify({name:?}, {markers:?}, incomplete={incomplete})");
        assert!(got == Class::Regenerable || !reason.is_empty(), "{name}: class {got:?} with no reason");
    }
}

// Go: TestRiskyMarker.
#[test]
fn risky_marker_table() {
    let cases = [
        ("Cookies", Some("cookie")),
        ("state.sqlite", Some(".sqlite")),
        ("creds.token", Some("token")),
        ("photo.jpg", None),
        ("000003.ldb", Some(".ldb")),
    ];
    for (name, want) in cases {
        assert_eq!(risky_marker(name), want, "{name}");
    }
}

fn layout_deps(layout: BTreeMap<&'static str, Vec<(&'static str, i64)>>) -> Deps<'static> {
    Deps {
        subdirs: Box::new(|_| Ok(vec!["go-build".into(), "com.corp.big".into(), "com.corp.private".into()])),
        scan: Box::new(move |dir, visit| {
            for (name, sz) in layout.get(dir.rsplit('/').next().unwrap_or(dir)).into_iter().flatten() {
                visit(name, *sz);
            }
            (ScanResult::default(), None)
        }),
    }
}

// Go: TestTriageClassifiesAndTotals.
#[test]
fn triage_classifies_and_totals() {
    let layout: BTreeMap<&str, Vec<(&str, i64)>> = [
        ("go-build", vec![("a.o", 1000), ("b.o", 2000)]),
        ("com.corp.big", vec![("blob1", 5000), ("blob2", 5000)]),
        ("com.corp.private", vec![("Cookies", 10), ("data.sqlite", 900)]),
    ]
    .into_iter()
    .collect();
    let rep = triage("/caches", &layout_deps(layout)).expect("triage");
    let entries = rep.entries.expect("entries");
    let class_of = |n: &str| entries.iter().find(|e| e.name == n).map(|e| e.class);
    assert_eq!(class_of("go-build"), Some(Class::Safe));
    assert_eq!(class_of("com.corp.big"), Some(Class::Regenerable));
    assert_eq!(class_of("com.corp.private"), Some(Class::Risky));
    assert_eq!(rep.total_bytes, 3000 + 10_000 + 910);
    assert_eq!(rep.reclaimable_bytes, 3000 + 10_000);
    assert_eq!(rep.risky_bytes, 910);
    assert_eq!(entries[0].name, "com.corp.big", "entries are sorted by size, largest first");
}

// Go: TestTriageSubdirsError.
#[test]
fn triage_fails_when_the_root_cannot_be_listed() {
    let deps = Deps { subdirs: Box::new(|_| Err("cannot read cache root".into())), scan: Box::new(|_, _| (ScanResult::default(), None)) };
    assert_eq!(triage("/nope", &deps), Err("cannot read cache root".to_string()));
}

// Go: TestTriageIncompleteScanHeldBack.
#[test]
fn a_truncated_scan_is_held_back() {
    let deps = Deps {
        subdirs: Box::new(|_| Ok(vec!["go-build".into()])),
        scan: Box::new(|_, visit| {
            visit("a.o", 1000);
            (ScanResult { truncated: true, incomplete: false }, None)
        }),
    };
    let rep = triage("/caches", &deps).expect("triage");
    let e = &rep.entries.expect("entries")[0];
    assert!(e.class == Class::Risky && e.incomplete, "{e:?}");
    assert_eq!((rep.reclaimable_bytes, rep.risky_bytes), (0, 1000));
}

// Go: TestTriageScanErrorHeldBack.
#[test]
fn a_scan_error_holds_the_entry_back() {
    let deps = Deps {
        subdirs: Box::new(|_| Ok(vec!["com.corp.app".into()])),
        scan: Box::new(|_, _| (ScanResult::default(), Some("permission denied".into()))),
    };
    let rep = triage("/caches", &deps).expect("triage");
    assert_eq!(rep.entries.expect("entries")[0].class, Class::Risky);
    assert_eq!(rep.reclaimable_bytes, 0);
}

#[test]
fn the_filesystem_deps_list_dirs_and_scan_apparent_sizes() {
    let root = test_dir("ct-fs");
    std::fs::create_dir_all(root.join("go-build/sub")).expect("mkdir");
    std::fs::write(root.join("go-build/a.o"), vec![0u8; 700]).expect("write");
    std::fs::write(root.join("go-build/sub/b.o"), vec![0u8; 300]).expect("write");
    std::fs::create_dir_all(root.join("app")).expect("mkdir");
    std::fs::write(root.join("app/Cookies"), b"x").expect("write");
    std::fs::write(root.join("loose-file"), b"y").expect("write");
    let root_s = root.to_str().expect("utf8").to_string();
    let rep = triage(&root_s, &Deps::for_fs(&OsFs)).expect("triage");
    let entries = rep.entries.expect("entries");
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["go-build", "app"], "only directories, largest first");
    assert_eq!(entries[0].size_bytes, 1000);
    assert_eq!(entries[1].class, Class::Risky);
    assert_eq!(rep.reclaimable_bytes, 1000);
    std::fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn an_unlistable_root_reports_gos_error_text() {
    let err = triage("/nonexistent-spectra-caches", &Deps::for_fs(&OsFs)).expect_err("missing");
    assert_eq!(err, "open /nonexistent-spectra-caches: no such file or directory");
}

#[test]
fn a_root_with_no_subdirectories_has_null_entries() {
    let root = test_dir("ct-empty");
    let rep = triage(root.to_str().expect("utf8"), &Deps::for_fs(&OsFs)).expect("triage");
    assert_eq!(rep.entries, None);
    let json = String::from_utf8(spectra_base::gojson::to_vec(&rep).expect("json")).expect("utf8");
    assert!(json.contains(r#""entries":null"#), "{json}");
    std::fs::remove_dir_all(root).expect("cleanup");
}
