use super::*;
use spectra_base::proc::{FakeRunner, Output, match_exact};

const ASN: &str = "ASN:0x0-0x1f01f:";

fn info(r: &FakeRunner, key: &str, stdout: &str) {
    r.on_stdout(match_exact(PROGRAM, &["info", "-only", key, ASN]), stdout.to_string());
}

fn safari() -> FakeRunner {
    let r = FakeRunner::new();
    r.on_stdout(match_exact(PROGRAM, &["front"]), format!("{ASN}\n"));
    info(&r, "pid", "\"pid\"=412\n");
    info(&r, "bundlepath", "\"LSBundlePath\"=\"/Applications/Safari.app\"\n");
    info(&r, "bundleid", "\"CFBundleIdentifier\"=\"com.apple.Safari\"\n");
    info(&r, "name", "\"LSDisplayName\"=\"Safari\"\n");
    r
}

#[test]
fn reads_the_front_app_from_its_asn() {
    let got = frontmost(&safari()).expect("front");
    let want =
        FocusedApp { pid: 412, bundle_id: "com.apple.Safari".into(), name: "Safari".into(), path: "/Applications/Safari.app".into() };
    assert_eq!(got, Some(want));
}

#[test]
fn every_call_is_bounded() {
    let r = safari();
    frontmost(&r).expect("front");
    assert!(r.calls().iter().all(|c| c.name == PROGRAM));
    assert!(TIMEOUT <= Duration::from_secs(1));
}

#[test]
fn an_unbundled_app_falls_back_to_its_executable_and_missing_items_stay_empty() {
    let r = FakeRunner::new();
    r.on_stdout(match_exact(PROGRAM, &["front"]), format!("{ASN}\n"));
    info(&r, "pid", "\"pid\"=77\n");
    info(&r, "bundlepath", "\"LSBundlePath\"=[ NULL ]\n");
    info(&r, "executablepath", "\"LSExecutablePath\"=\"/usr/local/bin/tool\"\n");
    info(&r, "bundleid", "");
    // `name` is unmatched: the FakeRunner fails it, which leaves the name empty.
    let got = frontmost(&r).expect("front").expect("app");
    assert_eq!(got, FocusedApp { pid: 77, path: "/usr/local/bin/tool".into(), ..FocusedApp::default() });
}

#[test]
fn parses_asns_defensively() {
    assert_eq!(parse_asn("ASN:0x0-0x1f01f:\n"), Some(ASN.into()));
    assert_eq!(parse_asn("ASN:0x0-1f01f:"), Some(ASN.into()));
    assert_eq!(parse_asn("  \"Safari\" ASN:0x0-0x1f01f: \n"), Some(ASN.into()));
    for garbled in ["", "[ NULL ]", "ASN:", "ASN:0x0", "ASN:0x0-zz:", "ASN:-0x1:", "front app"] {
        assert_eq!(parse_asn(garbled), None, "{garbled:?}");
    }
}

#[test]
fn parses_values_defensively() {
    assert_eq!(parse_value("\"pid\"=123\n"), Some("123".into()));
    assert_eq!(parse_value("\"pid\" = 123"), Some("123".into()));
    assert_eq!(parse_value("\"LSDisplayName\"=\"A = B\"\n"), Some("A = B".into()));
    for none in ["", "\n", "pid", "\"pid\"=", "\"pid\"=[ NULL ]", "\"pid\"=NULL"] {
        assert_eq!(parse_value(none), None, "{none:?}");
    }
}

#[test]
fn no_front_app_is_none() {
    let r = FakeRunner::new();
    r.on_stdout(match_exact(PROGRAM, &["front"]), "[ NULL ]\n");
    assert_eq!(frontmost(&r), Ok(None));
    assert_eq!(r.calls().len(), 1);
}

#[test]
fn a_garbled_front_is_a_failure_and_a_garbled_pid_is_no_app() {
    let r = FakeRunner::new();
    r.on_stdout(match_exact(PROGRAM, &["front"]), "kLSNoApplicationError\n");
    assert!(matches!(frontmost(&r), Err(Error::Failed(_))));

    let r = FakeRunner::new();
    r.on_stdout(match_exact(PROGRAM, &["front"]), format!("{ASN}\n"));
    info(&r, "pid", "\"pid\"=abc\n");
    assert_eq!(frontmost(&r), Ok(None));
}

#[test]
fn a_missing_program_and_a_failing_one_are_told_apart() {
    let r = FakeRunner::new();
    r.on_error(match_exact(PROGRAM, &["front"]), "No such file or directory");
    assert!(frontmost(&r).expect_err("missing").is_missing());

    let r = FakeRunner::new();
    r.on(match_exact(PROGRAM, &["front"]), Output { stderr: b"no session".to_vec(), exit_code: 1, ..Output::default() });
    let err = frontmost(&r).expect_err("failed");
    assert!(!err.is_missing());
    assert_eq!(err.to_string(), "lsappinfo front exited 1: no session");
}
