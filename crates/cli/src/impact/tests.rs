use std::sync::Arc;

use spectra_base::env::MapEnv;
use spectra_base::hostos::Kind;
use spectra_base::proc::{FakeRunner, match_exact};
use spectra_host::sysinfo::rusage::FixedRusage;

use super::*;
use crate::api::FixedStdin;

fn ctx(stdin: &str, env: &[(&str, &str)], assertions: &str) -> Ctx {
    let r = FakeRunner::new();
    r.on_stdout(match_exact("pmset", &["-g", "assertions"]), assertions);
    Ctx {
        os: Kind::Darwin,
        env: Arc::new(MapEnv::new(env.iter().copied())),
        runner: Arc::new(r),
        stdin: Arc::new(FixedStdin(stdin.as_bytes().to_vec())),
        ..Ctx::system("test")
    }
}

fn run_impact(ctx: &Ctx, args: &[&str]) -> (i32, String, String) {
    let args: Vec<String> = std::iter::once("impact").chain(args.iter().copied()).map(String::from).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = crate::run(&args, ctx, &mut out, &mut err);
    (code, String::from_utf8(out).expect("utf8"), String::from_utf8(err).expect("utf8"))
}

fn rows(out: &str) -> Vec<serde_json::Value> {
    serde_json::from_str(out).unwrap_or_else(|e| panic!("decode: {e}\n{out}"))
}

// Go: TestRunImpactFormulaFlag.
#[test]
fn formula_prints_the_formula_and_exits() {
    let (code, out, err) = run_impact(&ctx("", &[], ""), &["--formula"]);
    assert_eq!((code, err.as_str()), (0, ""));
    for want in ["score = energy", "billed_energy_J", "SPECTRA_IMPACT_WEIGHTS"] {
        assert!(out.contains(want), "formula output missing {want:?}:\n{out}");
    }
}

// Go: TestRunImpactReadsInputsFromStdin.
#[test]
fn stdin_records_are_scored_highest_first() {
    let raw = r#"[{"pid":91829,"command":"Claude Helper (GPU)","interval_ns":1000000000,"billed_energy_j":0.28,"gpu_time_ns":41000000},
                  {"pid":407,"command":"WindowServer","interval_ns":1000000000,"billed_energy_j":0.18,"gpu_time_ns":148000000}]"#;
    let (code, out, err) = run_impact(&ctx(raw, &[], ""), &["--from-json", "-", "--json"]);
    assert_eq!((code, err.as_str()), (0, ""));
    let got = rows(&out);
    assert_eq!(got.len(), 2);
    assert_eq!(got[0]["input"]["pid"], 407, "WindowServer beats the helper on GPU: {got:?}");
    assert!(got[0]["breakdown"]["from_gpu"].as_f64().unwrap_or(0.0) > 0.0);
}

// Go: TestRunImpactHumanTableShowsBreakdown.
#[test]
fn the_table_has_a_column_per_component() {
    let raw = r#"[{"pid":100,"command":"yes","interval_ns":1000000000,"billed_energy_j":3.0}]"#;
    let (code, out, _) = run_impact(&ctx(raw, &[], ""), &["--from-json", "-"]);
    assert_eq!(code, 0);
    for want in ["PID", "SCORE", "ENERGY", "WAKE", "GPU", "ASRT", "IO", "COMMAND", "yes"] {
        assert!(out.contains(want), "table missing {want:?}:\n{out}");
    }
}

// Go: TestRunImpactWeightOverrideViaEnv.
#[test]
fn weights_come_from_the_environment() {
    let raw = r#"[{"pid":1,"interval_ns":1000000000,"billed_energy_j":1.0}]"#;
    let ctx = ctx(raw, &[("SPECTRA_IMPACT_WEIGHTS", "energy=200")], "");
    let (code, out, _) = run_impact(&ctx, &["--from-json", "-", "--json"]);
    assert_eq!(code, 0);
    assert_eq!(rows(&out)[0]["breakdown"]["from_energy"], 200.0);
}

// Go: TestRunImpactBadEnvIsError.
#[test]
fn a_bad_weight_spec_exits_two_before_anything_else() {
    let (code, out, err) = run_impact(&ctx("", &[("SPECTRA_IMPACT_WEIGHTS", "garbage=1")], ""), &[]);
    assert_eq!((code, out.as_str()), (2, ""));
    assert!(err.contains("unknown key"), "{err}");
}

// Go: TestRunImpactAssertionRanksAboveIdle.
#[test]
fn an_assertion_outranks_an_idle_pid() {
    let raw =
        r#"[{"pid":500,"command":"caffeinate","interval_ns":1000000000},{"pid":501,"command":"idle-daemon","interval_ns":1000000000}]"#;
    let asrt = "   pid 500(caffeinate): [0x1] 00:00:04 PreventUserIdleSleep named: \"x\"\n";
    let (code, out, _) = run_impact(&ctx(raw, &[], asrt), &["--from-json", "-", "--json"]);
    assert_eq!(code, 0);
    assert_eq!(rows(&out)[0]["input"]["pid"], 500);
}

// Go: TestRunImpactFlagError.
#[test]
fn an_unknown_flag_exits_two() {
    assert_eq!(run_impact(&ctx("", &[], ""), &["--nope"]).0, 2);
}

// Go: TestRunImpactAcceptsWakeupsPerSecKey.
#[test]
fn wakeups_per_second_are_turned_back_into_a_count() {
    let raw = r#"[{"pid":1,"interval_ns":2000000000,"interrupt_wakeups_per_sec":5000}]"#;
    let (code, out, _) = run_impact(&ctx(raw, &[], ""), &["--from-json", "-", "--json"]);
    assert_eq!(code, 0);
    assert_eq!(rows(&out)[0]["breakdown"]["from_wakeups"], 5.0);
    assert_eq!(rows(&out)[0]["input"]["interrupt_wakeups"], 10_000);
}

// Go: TestRunImpactLiveUnsupportedExits3.
#[test]
fn live_sampling_needs_rusage() {
    let r = FakeRunner::new();
    let ps = " 1 0 0.0 1 1 0 root Mon Nov 23 10:00:00 2026 /sbin/launchd\n";
    r.on_stdout(match_exact("ps", &["-axwwo", spectra_host::process::PS_COLUMNS]), ps);
    let ctx = Ctx { runner: Arc::new(r), rusage: Arc::new(FixedRusage::new(Default::default(), true)), ..ctx("", &[], "") };
    let (code, out, err) = run_impact(&ctx, &[]);
    assert_eq!((code, out.as_str()), (3, ""));
    assert!(err.contains("per-pid energy unavailable"), "{err}");
}

#[test]
fn the_row_limit_applies_after_scoring() {
    let raw = r#"[{"pid":1,"billed_energy_j":1},{"pid":2,"billed_energy_j":3},{"pid":3,"billed_energy_j":2}]"#;
    let (_, out, _) = run_impact(&ctx(raw, &[], ""), &["--from-json", "-", "--json", "--top", "2"]);
    let pids: Vec<i64> = rows(&out).iter().map(|r| r["input"]["pid"].as_i64().unwrap_or(0)).collect();
    assert_eq!(pids, [2, 3]);
}

#[test]
fn decode_errors_use_gos_words() {
    let cases = [
        ("", "decode impact inputs: EOF"),
        ("<x>", "decode impact inputs: invalid character '<' looking for beginning of value"),
        ("[{\"pid\":1", "decode impact inputs: unexpected EOF"),
        ("{}", "decode impact inputs: json: cannot unmarshal object into Go value of type []sysinfo.ImpactInput"),
        ("7", "decode impact inputs: json: cannot unmarshal number into Go value of type []sysinfo.ImpactInput"),
        ("[1 2]", "decode impact inputs: invalid character '2' after array element"),
    ];
    for (stdin, want) in cases {
        let (code, out, err) = run_impact(&ctx(stdin, &[], ""), &["--from-json", "-"]);
        assert_eq!((code, out.as_str(), err.trim_end()), (1, "", want), "{stdin:?}");
    }
}

#[test]
fn null_input_and_null_records_are_accepted() {
    let (code, out, _) = run_impact(&ctx("null", &[], ""), &["--from-json", "-", "--json"]);
    assert_eq!((code, out.as_str()), (0, "[]\n"));
    let (_, out, _) = run_impact(&ctx("[null]", &[], ""), &["--from-json", "-", "--json"]);
    assert_eq!(rows(&out).len(), 1);
}
