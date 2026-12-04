use std::sync::Arc;

use spectra_base::proc::{FakeRunner, Output, match_prefix};

use super::*;
use crate::web::tests::{MemFs, ctx_with, run_on};

const MH_ALL_BY_SIZE: &str = "Malloc stack logging: recording
16 calls for 262144 bytes: start | main | bar | operator new
8 calls for 131072 bytes: start | main | foo | malloc
";

fn mh_ctx(stdout: &str, stderr: &str, code: i32) -> (Ctx, Arc<FakeRunner>) {
    let runner = Arc::new(FakeRunner::new());
    let out = Output { stdout: stdout.as_bytes().to_vec(), stderr: stderr.as_bytes().to_vec(), exit_code: code };
    runner.on(match_prefix(MALLOC_HISTORY_BIN, &[]), out.clone());
    runner.on(match_prefix(MALLOC_SUDO_BIN, &[]), out);
    (Ctx { runner: runner.clone(), ..ctx_with(MemFs::default(), FakeRunner::new()) }, runner)
}

fn args_of(runner: &FakeRunner) -> Vec<String> {
    runner.calls()[0].args.clone()
}

// Go: TestRunMallocHistoryAllBySize.
#[test]
fn all_by_size() {
    let (ctx, runner) = mh_ctx(MH_ALL_BY_SIZE, "", 0);
    let (code, out, err) = run_on(&ctx, &["malloc-history", "4012"]);
    assert_eq!((code, err.as_str()), (0, ""));
    // malloc_history takes the pid before the mode.
    assert_eq!(args_of(&runner), ["4012", "-allBySize"]);
    assert_eq!(
        out,
        "=== malloc-history pid 4012 — top allocation sites ===\n  256 KiB in 16 calls  operator new\n  128 KiB in 8 calls  malloc\n"
    );
}

// Go: TestRunMallocHistoryAddressArgOrder.
#[test]
fn address_arg_order() {
    let (ctx, runner) = mh_ctx("ALLOC 0x1: a | b\n", "", 0);
    assert_eq!(run_on(&ctx, &["malloc-history", "--address", "0x1", "4012"]).0, 0);
    assert_eq!(args_of(&runner), ["4012", "0x1"]);
}

// Go: TestRunMallocHistoryAddress.
#[test]
fn address() {
    let (ctx, _) = mh_ctx("ALLOC 0x600000abcdef [size=17]: start | main | leak | malloc\n", "", 0);
    let (code, out, _) = run_on(&ctx, &["malloc-history", "--address", "0x600000abcdef", "4012"]);
    assert_eq!(code, 0);
    assert_eq!(out, "=== malloc-history pid 4012 @ 0x600000abcdef ===\n  ALLOC: start ← main ← leak ← malloc\n");
}

// Go: TestRunMallocHistoryStackLoggingDisabled.
#[test]
fn stack_logging_disabled() {
    let (ctx, _) = mh_ctx("", "malloc_history: stack logging not enabled for this process\n", 1);
    let (code, _, err) = run_on(&ctx, &["malloc-history", "4012"]);
    assert_eq!(code, 1);
    assert_eq!(
        err,
        "malloc-history: PID 4012 has no malloc stack logging — relaunch the target with MallocStackLogging=1 in its environment\n"
    );
}

// Go: TestRunMallocHistoryJSON.
#[test]
fn json() {
    let (ctx, _) = mh_ctx(MH_ALL_BY_SIZE, "", 0);
    let (code, out, _) = run_on(&ctx, &["malloc-history", "--json", "--top", "1", "4012"]);
    assert_eq!(code, 0);
    assert_eq!(
        out,
        "{\n  \"pid\": 4012,\n  \"sites\": [\n    {\n      \"bytes\": 262144,\n      \"calls\": 16,\n      \"stack\": [\n        \"start\",\n        \"main\",\n        \"bar\",\n        \"operator new\"\n      ]\n    }\n  ]\n}\n"
    );
}

// Go: TestRunMallocHistorySudoAbsolutePaths.
#[test]
fn sudo_absolute_paths() {
    let (ctx, runner) = mh_ctx(MH_ALL_BY_SIZE, "", 0);
    assert_eq!(run_on(&ctx, &["malloc-history", "--sudo", "4012"]).0, 0);
    assert_eq!(runner.calls()[0].name, MALLOC_SUDO_BIN);
    assert_eq!(args_of(&runner), [MALLOC_HISTORY_BIN, "4012", "-allBySize"]);
}

// Go: TestRunMallocHistoryArgValidation.
#[test]
fn arg_validation() {
    let cases: [&[&str]; 5] = [
        &["malloc-history"],
        &["malloc-history", "notapid"],
        &["malloc-history", "1", "2"],
        &["malloc-history", "--address", "nothex", "4012"],
        &["malloc-history", "--top", "-1", "4012"],
    ];
    for args in cases {
        assert_eq!(run_on(&mh_ctx(MH_ALL_BY_SIZE, "", 0).0, args).0, 2, "{args:?}");
    }
}

#[test]
fn hex_addresses() {
    for ok in ["0x1", "0X1", "0x0Xff", "ABC", "0000000000000000000001", "ffffffffffffffff"] {
        assert!(is_hex_addr(ok), "{ok}");
    }
    for bad in ["", "0x", "+1", "0x+1", "1_0", "10000000000000000", "0xg"] {
        assert!(!is_hex_addr(bad), "{bad}");
    }
}

#[test]
fn empty_results() {
    let (ctx, _) = mh_ctx("nothing here\n", "", 0);
    assert_eq!(
        run_on(&ctx, &["malloc-history", "4012"]).1,
        "=== malloc-history pid 4012 — top allocation sites ===\n  (no allocation sites parsed)\n"
    );
    let (ctx, _) = mh_ctx("nothing here\n", "", 0);
    assert_eq!(
        run_on(&ctx, &["malloc-history", "--address", "0x1", "--json", "4012"]).1,
        "{\n  \"pid\": 4012,\n  \"address\": \"0x1\"\n}\n"
    );
}
