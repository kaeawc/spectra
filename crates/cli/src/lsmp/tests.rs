use std::sync::Arc;

use spectra_base::proc::{FakeRunner, Output, match_prefix};

use super::*;
use crate::web::tests::{MemFs, ctx_with, run_on};

const LSMP_CLI_OUT: &str = "  name      ipc-object  rights
0x107  0x1a  recv
0x20b  0x2b  send
0x30c  0x3c  send
";

fn lsmp_ctx(stdout: &str, stderr: &str, code: i32) -> (Ctx, Arc<FakeRunner>) {
    let runner = Arc::new(FakeRunner::new());
    let out = Output { stdout: stdout.as_bytes().to_vec(), stderr: stderr.as_bytes().to_vec(), exit_code: code };
    runner.on(match_prefix(LSMP_BIN, &[]), out.clone());
    runner.on(match_prefix(LSMP_SUDO_BIN, &[]), out);
    (Ctx { runner: runner.clone(), ..ctx_with(MemFs::default(), FakeRunner::new()) }, runner)
}

// Go: TestRunLsmpHuman.
#[test]
fn human() {
    let (code, out, _) = run_on(&lsmp_ctx(LSMP_CLI_OUT, "", 0).0, &["lsmp", "4012"]);
    assert_eq!(code, 0);
    assert_eq!(
        out,
        "=== lsmp Mach ports (pid 4012) ===\n  total ports: 3\n  recv:      1\n  send:      2\n  send-once: 0\n  port-sets: 0\n"
    );
}

// Go: TestRunLsmpJSON.
#[test]
fn json() {
    let (code, out, _) = run_on(&lsmp_ctx(LSMP_CLI_OUT, "", 0).0, &["lsmp", "--json", "4012"]);
    assert_eq!(
        (code, out.as_str()),
        (0, "{\n  \"total_ports\": 3,\n  \"recv_rights\": 1,\n  \"send_rights\": 2,\n  \"send_once_rights\": 0,\n  \"port_sets\": 0\n}\n")
    );
}

// Go: TestRunLsmpPermission.
#[test]
fn permission() {
    let (code, _, err) =
        run_on(&lsmp_ctx("", "warning: should run as root for best output.\ntask_for_pid() failed: (null)\n", 0).0, &["lsmp", "4012"]);
    assert_eq!(code, 1);
    assert_eq!(err, "lsmp: cannot read ports for PID 4012 — lsmp needs root; re-run with --sudo (or as root)\n");
}

// Go: TestRunLsmpEmptyReport.
#[test]
fn empty_report() {
    let (code, _, err) = run_on(&lsmp_ctx("  name  ipc-object  rights\n", "", 0).0, &["lsmp", "4012"]);
    assert_eq!(code, 1);
    assert_eq!(err, "lsmp: no ports parsed for PID 4012 — if the report was empty, lsmp likely needs root (--sudo)\n");
}

// Go: TestRunLsmpSudoUsesAbsolutePaths.
#[test]
fn sudo_uses_absolute_paths() {
    let (ctx, runner) = lsmp_ctx(LSMP_CLI_OUT, "", 0);
    assert_eq!(run_on(&ctx, &["lsmp", "--sudo", "4012"]).0, 0);
    let call = &runner.calls()[0];
    assert_eq!((call.name.as_str(), call.args.as_slice()), (LSMP_SUDO_BIN, &[LSMP_BIN.to_string(), "-p".into(), "4012".into()][..]));
}

// Go: TestRunLsmpArgValidation.
#[test]
fn arg_validation() {
    for args in [&["lsmp"][..], &["lsmp", "notapid"], &["lsmp", "0"], &["lsmp", "1", "2"]] {
        assert_eq!(run_on(&lsmp_ctx(LSMP_CLI_OUT, "", 0).0, args).0, 2, "{args:?}");
    }
}

// Go: TestRunLsmpRunnerError.
#[test]
fn runner_error() {
    let (code, _, err) = run_on(&lsmp_ctx("", "", 1).0, &["lsmp", "4012"]);
    assert_eq!((code, err.as_str()), (1, "lsmp failed for PID 4012: lsmp -p: exit status 1\n"));
}
