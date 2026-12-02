use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use spectra_base::clock::FakeClock;
use spectra_base::env::MapEnv;
use spectra_base::hostos::Kind;
use spectra_base::proc::{FakeRunner, Output, match_exact};
use spectra_host::artifact::{ManifestWriter, MemWriter};
use spectra_macos::nativeprofile::{FileOp, FixtureFiles};

use super::*;
use crate::dispatch::EXIT_NOT_PORTED;
use crate::web::tests::{MemFs, ctx_with, run_on};

/// Go's `cmd/spectra/testdata/sample_report.txt`, recorded from the Go build (removed).
const SAMPLE_REPORT: &str = include_str!("../../../macos/testdata/nativeprofile/sample_report.txt");
const TEMP: &str = "/tmp/spectra-1.sample.txt";

struct Fixture {
    ctx: Ctx,
    log: Arc<Mutex<Vec<FileOp>>>,
    manifest: Arc<MemWriter>,
}

/// A macOS context whose files are `files`, whose `sample(1)` wrote `report` (when given), and
/// whose runner is `runner`.
fn fixture(files: &[(&str, &[u8])], report: Option<&str>, runner: FakeRunner, env: &[(&str, &str)]) -> Fixture {
    let mut all: Vec<(&str, &[u8])> = files.to_vec();
    if let Some(r) = report {
        all.push((TEMP, r.as_bytes()));
    }
    let log = Arc::new(Mutex::new(Vec::new()));
    let native = FixtureFiles {
        reads: Box::new(MemFs::new(&all)),
        temp: TEMP.into(),
        create_error: None,
        write_errors: BTreeMap::new(),
        log: Arc::clone(&log),
    };
    let manifest = Arc::new(MemWriter::default());
    let ctx = Ctx {
        env: Arc::new(MapEnv::new(env.iter().copied())),
        clock: Arc::new(FakeClock::new("2023-11-14T22:13:20Z".parse().expect("time"))),
        native: Arc::new(native),
        artifacts: Arc::clone(&manifest) as Arc<dyn ManifestWriter>,
        ..ctx_with(MemFs::new(files), runner)
    };
    Fixture { ctx, log, manifest }
}

fn sample_runner(args: &[&str]) -> FakeRunner {
    let runner = FakeRunner::new();
    runner.on(match_exact("sample", args), Output::default());
    runner
}

fn writes(f: &Fixture) -> BTreeMap<String, String> {
    f.log.lock().expect("log").iter().filter(|o| o.op == "write").map(|o| (o.path.clone(), o.data.clone())).collect()
}

// Go: TestSampleJSONShape.
#[test]
fn sample_json_shape() {
    for flag in ["-json", "--json"] {
        let f = fixture(&[], Some(SAMPLE_REPORT), sample_runner(&["412", "2", "10", "-file", TEMP]), &[]);
        let (code, out, err) = run_on(&f.ctx, &["sample", "--no-cache", flag, "--duration", "2", "412"]);
        assert_eq!(code, 0, "{flag}: {err}");
        let v: serde_json::Value = serde_json::from_str(&out).expect("json");
        assert_eq!(
            (v["pid"].as_i64(), v["process"].as_str(), v["duration_ms"].as_i64(), v["interval_ms"].as_i64()),
            (Some(412), Some("Finder"), Some(2000), Some(10))
        );
        assert_eq!(
            (v["total_samples"].as_i64(), v["stack_count"].as_i64(), v["stacks"].as_array().map(Vec::len)),
            (Some(130), Some(4), Some(4))
        );
        let top = &v["stacks"][0];
        assert_eq!(
            (top["count"].as_i64(), top["frames"][3].as_str(), top["percent"].as_f64()),
            (Some(70), Some("mach_msg2_trap"), Some(53.85))
        );
        assert_eq!(v["main_thread"]["found"].as_bool(), Some(true));
    }
}

// Go: TestSampleTextUnchanged.
#[test]
fn sample_text_unchanged() {
    let f = fixture(&[], Some(SAMPLE_REPORT), sample_runner(&["412", "1", "10", "-file", TEMP]), &[]);
    let (code, out, _) = run_on(&f.ctx, &["sample", "--no-cache", "412"]);
    assert_eq!((code, out.as_str()), (0, SAMPLE_REPORT));
}

// Go: TestSampleJSONErrorWritesNothingToStdout; since #1022 the one JSON error object.
#[test]
fn sample_json_error_is_a_json_error() {
    let runner = FakeRunner::new();
    runner.on(match_exact("sample", &["412", "1", "10", "-file", TEMP]), Output { exit_code: 1, ..Output::default() });
    let f = fixture(&[], None, runner, &[]);
    let (code, out, err) = run_on(&f.ctx, &["sample", "--no-cache", "--json", "412"]);
    assert_eq!(err, "sample failed for PID 412: sample pid 412: exit status 1\n");
    assert_eq!((code, out), (1, crate::jsonerror::expected("sample", 1, &err)));
}

// Go: TestSampleUsageErrors.
#[test]
fn sample_usage_errors() {
    let f = fixture(&[], None, FakeRunner::new(), &[]);
    assert_eq!(run_on(&f.ctx, &["sample", "--json"]).0, 2);
    let (code, out, err) = run_on(&f.ctx, &["sample", "--json", "abc"]);
    assert_eq!(err, "invalid PID \"abc\"\n");
    assert_eq!((code, out), (2, crate::jsonerror::expected("sample", 2, &err)));
    assert_eq!(run_on(&f.ctx, &["sample", "0x10"]).2, "invalid PID \"0x10\"\n", "Atoi is base 10");
}

#[test]
fn sample_without_no_cache_takes_the_not_ported_path() {
    let f = fixture(&[], Some(SAMPLE_REPORT), FakeRunner::new(), &[]);
    let (code, out, err) = run_on(&f.ctx, &["sample", "--json", "412"]);
    assert_eq!((code, out.as_str()), (EXIT_NOT_PORTED, ""));
    assert!(err.starts_with("spectra sample without --no-cache (the blob cache): not yet ported"), "{err}");
    assert!(f.log.lock().expect("log").is_empty(), "nothing captured");
}

#[test]
fn sample_files_the_capture_in_the_manifest() {
    let f = fixture(&[], Some(SAMPLE_REPORT), sample_runner(&["412", "1", "10", "-file", TEMP]), &[("HOME", "/Users/user")]);
    assert_eq!(run_on(&f.ctx, &["sample", "--no-cache", "412"]).0, 0);
    let w = f.manifest.writes();
    assert_eq!((w[0].op.as_str(), w[0].path.as_str(), w[0].mode.as_str()), ("mkdir_all", "/Users/user/.spectra", "0700"));
    assert_eq!((w[1].path.as_str(), w[1].mode.as_str()), ("/Users/user/.spectra/artifacts.json", "0600"));
    for want in [
        "\"kind\": \"process_sample\"",
        "\"command\": \"spectra sample\"",
        "\"cache_kind\": \"samples\"",
        "\"pid\": 412",
        "\"duration\": \"1\"",
    ] {
        assert!(w[1].data.contains(want), "{want} in {}", w[1].data);
    }
}

const FG_SAMPLE: &str = "Call graph:
    100 Thread_1   main-thread
      100 start  (in dyld) + 1  [0x1]
        100 main  (in App) + 2  [0x2]
          100 work  (in App) + 3  [0x3]
";

// Go: TestRunFlamegraphCapture.
#[test]
fn flamegraph_capture() {
    let f = fixture(&[], Some(FG_SAMPLE), sample_runner(&["4012", "2", "10", "-file", TEMP]), &[]);
    let (code, out, err) = run_on(&f.ctx, &["flamegraph", "4012"]);
    assert_eq!(code, 0, "{err}");
    let svg = &writes(&f)["4012.flamegraph.svg"];
    assert!(svg.starts_with("<svg") && svg.contains("work"), "{svg}");
    assert_eq!(out, "wrote 4012.flamegraph.svg (1 folded stacks)\n");
}

// Go: TestRunFlamegraphInput.
#[test]
fn flamegraph_input() {
    let f = fixture(&[("/s.txt", FG_SAMPLE.as_bytes())], None, FakeRunner::new(), &[]);
    let (code, _, err) = run_on(&f.ctx, &["flamegraph", "--input", "/s.txt", "--out", "/g.svg"]);
    assert_eq!(code, 0, "{err}");
    assert!(writes(&f)["/g.svg"].starts_with("<svg"));
}

// Go: TestRunFlamegraphCaptureError.
#[test]
fn flamegraph_capture_error() {
    let f = fixture(&[], None, FakeRunner::new(), &[]);
    assert_eq!(run_on(&f.ctx, &["flamegraph", "4012"]).0, 1);
}

// Go: TestRunFlamegraphNoStacks.
#[test]
fn flamegraph_no_stacks() {
    let f = fixture(&[], Some("no call graph here\n"), sample_runner(&["4012", "2", "10", "-file", TEMP]), &[]);
    let (code, _, err) = run_on(&f.ctx, &["flamegraph", "4012"]);
    assert_eq!(code, 1);
    assert!(err.contains("no stacks"), "{err}");
}

// Go: TestRunFlamegraphArgValidation.
#[test]
fn flamegraph_arg_validation() {
    let f = fixture(&[("/s.txt", FG_SAMPLE.as_bytes())], None, FakeRunner::new(), &[]);
    for args in [&["flamegraph"][..], &["flamegraph", "notapid"], &["flamegraph", "1", "2"], &["flamegraph", "--input", "/s.txt", "9"]] {
        assert_eq!(run_on(&f.ctx, args).0, 2, "{args:?}");
    }
}

const HANG_LOCK: &str = "Call graph:
    900 Thread_2   DispatchQueue_1: com.apple.main-thread  (serial)
      900 main  (in App) + 1  [0x1]
        900 __psynch_mutexwait  (in libsystem_kernel.dylib) + 1  [0x2]
";

const HANG_IDLE: &str = "Call graph:
    900 Thread_2   DispatchQueue_1: com.apple.main-thread  (serial)
      900 CFRunLoopRunSpecific  (in CoreFoundation) + 1  [0x1]
        900 mach_msg2_trap  (in libsystem_kernel.dylib) + 1  [0x2]
";

fn hang_fixture(report: Option<&str>) -> Fixture {
    fixture(&[("/s.txt", HANG_LOCK.as_bytes())], report, sample_runner(&["4012", "2", "10", "-file", TEMP]), &[])
}

// Go: TestRunHangLockedExit3.
#[test]
fn hang_locked_exit_3() {
    let (code, out, _) = run_on(&hang_fixture(Some(HANG_LOCK)).ctx, &["hang", "4012"]);
    assert_eq!(code, 3);
    assert!(out.contains("lock-blocked"), "{out}");
}

// Go: TestRunHangIdleExit0.
#[test]
fn hang_idle_exit_0() {
    let (code, out, _) = run_on(&hang_fixture(Some(HANG_IDLE)).ctx, &["hang", "4012"]);
    assert_eq!(code, 0);
    assert_eq!(
        out,
        "=== hang analysis ===\n  main thread: idle\n  main thread is idle in its run loop waiting for events (mach_msg2_trap)\n  stack (leaf last):\n    Thread_2\n    CFRunLoopRunSpecific\n    mach_msg2_trap\n"
    );
}

// Go: TestRunHangInput.
#[test]
fn hang_input() {
    assert_eq!(run_on(&hang_fixture(None).ctx, &["hang", "--input", "/s.txt"]).0, 3);
}

// Go: TestRunHangJSON.
#[test]
fn hang_json() {
    let (code, out, _) = run_on(&hang_fixture(Some(HANG_IDLE)).ctx, &["hang", "--json", "4012"]);
    assert_eq!(code, 0);
    assert!(out.contains("\"main_thread\"") && out.contains("\"verdict\": \"idle\""), "{out}");
}

// Go: TestRunHangCaptureError.
#[test]
fn hang_capture_error() {
    let (code, _, err) = run_on(&hang_fixture(None).ctx, &["hang", "4012"]);
    assert_eq!(code, 1);
    assert_eq!(
        err,
        format!("hang: capture failed for PID 4012: sample pid 4012: read sample report: open {TEMP}: no such file or directory\n")
    );
}

// Go: TestRunHangArgValidation.
#[test]
fn hang_arg_validation() {
    let f = hang_fixture(None);
    for args in [&["hang"][..], &["hang", "notapid"], &["hang", "1", "2"], &["hang", "--input", "/s.txt", "9"]] {
        assert_eq!(run_on(&f.ctx, args).0, 2, "{args:?}");
    }
}

const CLI_REPORT: &str = "Duration:         2.0s

Process:          Foo [4012]
  100  Thread_1
    100  main + 1 (Foo + 1) [0x1]
      90  work + 2 (Foo + 2) [0x2]
";

fn spindump_fixture(name: &str, args: &[&str], out: Output) -> Fixture {
    let runner = FakeRunner::new();
    runner.on(match_exact(name, args), out);
    fixture(&[("/reports/report.txt", CLI_REPORT.as_bytes()), ("/f", CLI_REPORT.as_bytes())], None, runner, &[])
}

fn report_out() -> Output {
    Output { stdout: CLI_REPORT.as_bytes().to_vec(), ..Output::default() }
}

// Go: TestRunSpindumpInput.
#[test]
fn spindump_input() {
    let f = spindump_fixture("none", &[], Output::default());
    let (code, out, err) = run_on(&f.ctx, &["spindump", "--input", "/reports/report.txt"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, "=== spindump summary ===\nduration: 2.0s\n  Foo [4012]\n       100  main\n        90  work\n");
}

// Go: TestRunSpindumpCaptureWritesOut.
#[test]
fn spindump_capture_writes_out() {
    let f = spindump_fixture(np::SPINDUMP_BIN, &["4012", "1", "-stdout"], report_out());
    let (code, out, err) = run_on(&f.ctx, &["spindump", "--duration", "1", "--out", "/tmp/raw.txt", "4012"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("Foo [4012]"), "{out}");
    assert_eq!(writes(&f)["/tmp/raw.txt"], CLI_REPORT);
    assert_eq!(f.log.lock().expect("log")[0].mode, "0600");
}

// Go: TestRunSpindumpRootErrorMessage.
#[test]
fn spindump_root_error_message() {
    let out =
        Output { stdout: b"spindump must be run as root when sampling the live system\n".to_vec(), exit_code: 1, ..Output::default() };
    let f = spindump_fixture(np::SPINDUMP_BIN, &["4012", "2", "-stdout"], out);
    let (code, _, err) = run_on(&f.ctx, &["spindump", "4012"]);
    assert_eq!(code, 1);
    assert!(err.contains("--sudo"), "{err}");
}

// Go: TestRunSpindumpSudoUsesAbsolutePaths.
#[test]
fn spindump_sudo_uses_absolute_paths() {
    let f = spindump_fixture(np::SUDO_BIN, &[np::SPINDUMP_BIN, "4012", "2", "-stdout"], report_out());
    assert_eq!(run_on(&f.ctx, &["spindump", "--sudo", "4012"]).0, 0);
}

// Go: TestRunSpindumpRejectsOutWithInput.
#[test]
fn spindump_rejects_out_with_input() {
    let f = spindump_fixture("none", &[], Output::default());
    assert_eq!(run_on(&f.ctx, &["spindump", "--input", "/f", "--out", "/o"]).0, 2);
}

// Go: TestRunSpindumpArgValidation.
#[test]
fn spindump_arg_validation() {
    let f = spindump_fixture("none", &[], Output::default());
    for args in [&["spindump"][..], &["spindump", "notapid"], &["spindump", "--input", "/f", "4012"]] {
        let code = run_on(&f.ctx, args).0;
        assert!(code == 2 || code == 1, "{args:?}: {code}");
    }
}

#[test]
fn spindump_without_processes_says_so() {
    let mut out = Vec::new();
    write_spindump(&mut out, &SpindumpReport::default()).expect("write");
    assert_eq!(String::from_utf8(out).expect("utf8"), "=== spindump summary ===\n  (no processes parsed)\n");
}

#[test]
fn the_four_commands_are_refused_off_macos() {
    for cmd in ["sample", "flamegraph", "hang", "spindump"] {
        let f = fixture(&[], None, FakeRunner::new(), &[]);
        let ctx = Ctx { os: Kind::Linux, ..f.ctx };
        let (code, out, err) = run_on(&ctx, &[cmd, "1"]);
        assert_eq!((code, out.as_str()), (1, ""), "{cmd}");
        assert!(err.starts_with(&format!("spectra {cmd}: ")) && err.contains("spectra procdiag <pid>"), "{cmd}: {err}");
    }
}
