//! Ports of `cmd/spectra/inspect_test.go` and `inspect_gatekeeper_test.go`; the recorded cases
//! in `contract/cases/inspect` and `contract/cases/list` cover the rest byte for byte.

use std::sync::Arc;

use spectra_base::fs::RootedFs;
use spectra_macos::detect::{GATEKEEPER_REASON_SEAL_INVALID, GATEKEEPER_REASON_SEAL_UNCHECKED};

use super::*;

fn r() -> Inspection {
    Inspection::default()
}

// Go: TestGatekeeperLine.
#[test]
fn gatekeeper_line_table() {
    let s = |v: &str| v.to_string();
    let cases = [
        (
            Inspection {
                gatekeeper_status: s("accepted"),
                gatekeeper_source: s("Notarized Developer ID"),
                gatekeeper_likely: s("accepted"),
                ..r()
            },
            "accepted (Notarized Developer ID)",
        ),
        (Inspection { gatekeeper_status: s("rejected"), ..r() }, "rejected"),
        (
            Inspection { gatekeeper_likely: s("accepted"), gatekeeper_likely_source: s("Mac App Store"), ..r() },
            "likely accepted (Mac App Store, from signature; not assessed)",
        ),
        (
            Inspection {
                gatekeeper_likely: s("accepted"),
                gatekeeper_likely_source: s("Notarized Developer ID"),
                gatekeeper_error: s("timeout"),
                ..r()
            },
            "likely accepted (Notarized Developer ID, from signature; not assessed); spctl: timeout",
        ),
        (
            Inspection { gatekeeper_likely_reason: s(GATEKEEPER_REASON_SEAL_INVALID), ..r() },
            "likely not accepted: resource seal invalid (from signature; not assessed)",
        ),
        (
            Inspection { gatekeeper_likely_reason: format!("{GATEKEEPER_REASON_SEAL_UNCHECKED}: timeout"), ..r() },
            "unknown: seal not checked: timeout (from signature; not assessed)",
        ),
        (Inspection { gatekeeper_error: s("timeout"), ..r() }, "spctl: timeout"),
        (r(), ""),
    ];
    for (input, want) in cases {
        assert_eq!(gatekeeper_line(&input), want);
    }
}

fn darwin_ctx(root: &std::path::Path) -> Ctx {
    Ctx {
        os: Kind::Darwin,
        fs: Arc::new(RootedFs::new(root)),
        runner: Arc::new(spectra_base::proc::FakeRunner::new()),
        env: Arc::new(spectra_base::env::MapEnv::default()),
        ..Ctx::system("test")
    }
}

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("spectra-inspect-{name}-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("plain-dir")).expect("mkdir");
    dir
}

// Go: TestScanInspectCountsFailures.
#[test]
fn scan_counts_failures() {
    let dir = scratch("failures");
    let ctx = darwin_ctx(&dir);
    let report = collect(&ctx, &Options { paths: vec!["/Missing.app".into(), "/plain-dir".into()], ..Options::default() }).expect("darwin");
    assert!(report.results.is_empty());
    let failures: Vec<(&str, &str)> = report.failures.iter().map(|f| (f.path.as_str(), f.error.as_str())).collect();
    assert_eq!(
        failures,
        [
            ("/Missing.app", "stat /Missing.app: stat /Missing.app: no such file or directory"),
            ("/plain-dir", "/plain-dir is not a .app bundle")
        ]
    );
    std::fs::remove_dir_all(dir).expect("cleanup");
}

// Go: TestRunInspectExitsNonZeroOnBadPath.
#[test]
fn run_exits_non_zero_on_bad_path() {
    let dir = scratch("bad-path");
    let ctx = darwin_ctx(&dir);
    for args in [vec!["inspect", "/Missing.app"], vec!["inspect", "--json", "/Missing.app"]] {
        let args: Vec<String> = args.into_iter().map(String::from).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(crate::run(&args, &ctx, &mut out, &mut err), 1, "{args:?}");
        assert_eq!(
            String::from_utf8(err).expect("utf8"),
            "/Missing.app: stat /Missing.app: stat /Missing.app: no such file or directory\n"
        );
    }
    std::fs::remove_dir_all(dir).expect("cleanup");
}

#[test]
fn api_refuses_off_macos_and_list_adds_applications() {
    let ctx = Ctx { os: Kind::Linux, ..Ctx::system("test") };
    let err = crate::inspect::collect(&ctx, &Options::default()).expect_err("linux");
    assert_eq!(err.to_string(), "app-bundle inspection: unsupported on host OS (linux)");
    let dir = scratch("list");
    std::fs::create_dir_all(dir.join("Applications/Utilities/U.app")).expect("mkdir");
    std::fs::create_dir_all(dir.join("Applications/B.app")).expect("mkdir");
    let ctx = darwin_ctx(&dir);
    assert_eq!(
        paths(&ctx, &Options { all: true, paths: vec!["/x.app".into()], ..Options::default() }),
        ["/Applications/B.app", "/Applications/Utilities/U.app", "/x.app"]
    );
    let report = crate::inspect::list(&ctx, Options::default()).expect("darwin");
    let names: Vec<&str> = report.results.iter().map(|r| r.path.as_str()).collect();
    assert_eq!(names, ["/Applications/B.app", "/Applications/Utilities/U.app"]);
    std::fs::remove_dir_all(dir).expect("cleanup");
}

#[test]
fn text_helpers_match_go() {
    assert_eq!(human_size(0), "0 B");
    assert_eq!(human_size(1536), "2 KiB");
    assert_eq!(human_size(3 * 1024 * 1024 + 1), "3 MiB");
    assert_eq!(human_size(5 * 1024 * 1024 * 1024 / 2), "2.5 GiB");
    let items: Vec<String> = (1..=7).map(|i| i.to_string()).collect();
    assert_eq!(truncate_list(&items, 6), "1, 2, 3, 4, 5, 6, … +1 more");
    assert_eq!(truncate_list(&items[..2], 6), "1, 2");
    let m = NativeModule { name: "a.node".into(), package_name: "pkg".into(), ..NativeModule::default() };
    assert_eq!(native_module_label(&m), "a.node (pkg)");
    let li = LoginItem { label: "l".into(), scope: "system".into(), keep_alive: true, ..LoginItem::default() };
    assert_eq!(login_item_label(&li), "l (system, keep-alive)");
}
