use super::*;
use crate::api::Ctx;

fn run(args: &[&str]) -> (i32, String, String) {
    let ctx = Ctx { os: spectra_base::hostos::Kind::Linux, ..Ctx::system("test") };
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = crate::run(&args, &ctx, &mut out, &mut err);
    (code, String::from_utf8(out).expect("utf8"), String::from_utf8(err).expect("utf8"))
}

#[test]
fn report_takes_the_first_stderr_line() {
    let r = Report::new("cache", 2, b"\nflag provided but not defined: -json\nUsage of cache:\n");
    assert_eq!(r.message, "flag provided but not defined: -json");
    assert_eq!(r.error, "invalid_arguments");
    assert_eq!(Report::new("x", 1, b"").message, "");
    assert_eq!(Report::new("x", 1, b"boom\n").error, "command_failed");
}

#[test]
fn flag_error_under_json_is_a_json_error() {
    let (code, out, err) = run(&["procdiag", "--json"]);
    assert_eq!(code, 2);
    let got: serde_json::Value = serde_json::from_str(&out).expect("stdout is JSON");
    assert_eq!(got["command"], "procdiag");
    assert_eq!(got["error"], "invalid_arguments");
    assert_eq!(got["exit_code"], 2);
    assert_eq!(got["message"], err.lines().next().expect("a stderr line"));
}

#[test]
fn no_json_error_without_json_or_on_success() {
    let (code, out, err) = run(&["procdiag"]);
    assert_eq!((code, out.as_str()), (2, ""));
    assert!(!err.is_empty());
    let (code, out, _) = run(&["procdiag", "--json=false"]);
    assert_eq!((code, out.as_str()), (2, ""));
    let (code, out, _) = run(&["capabilities", "--json"]);
    assert_eq!(code, 0);
    assert!(serde_json::from_str::<serde_json::Value>(&out).expect("JSON").get("error").is_none());
}

// The macOS-only gate's report already is the JSON: no second object.
#[test]
fn unsupported_report_is_not_doubled() {
    let (code, out, _) = run(&["vmmap", "--json", "1"]);
    assert_eq!(code, 1);
    let got: serde_json::Value = serde_json::from_str(&out).expect("one JSON object");
    assert_eq!(got["error"], "unsupported_platform");
}
