use spectra_base::proc::{FakeRunner, Output, match_exact, match_prefix};

use super::*;
use crate::web::tests::{MemFs, ctx_with, run_on};

const VMMAP_CLI_OUT: &str = "Physical footprint:         1665K
Physical footprint (peak):  1681K

REGION TYPE                        SIZE     SIZE     SIZE     SIZE
===========                     ======= ========    =====  =======
MALLOC_SMALL                      40.0M     304K     304K       0K
Stack                             8176K      32K      32K       0K
===========                     ======= ========    =====  =======
TOTAL                            929.0M   263.9M    1681K       0K
";

/// A context whose every `/usr/bin/vmmap` run prints `stdout` and `stderr` and exits `code`.
pub(crate) fn vmmap_ctx(stdout: &str, stderr: &str, code: i32) -> Ctx {
    let runner = FakeRunner::new();
    let out = Output { stdout: stdout.as_bytes().to_vec(), stderr: stderr.as_bytes().to_vec(), exit_code: code };
    runner.on(match_prefix(VMMAP_BIN, &[]), out);
    ctx_with(MemFs::default(), runner)
}

// Go: TestRunVmmapHuman.
#[test]
fn human() {
    let (code, out, err) = run_on(&vmmap_ctx(VMMAP_CLI_OUT, "", 0), &["vmmap", "4012"]);
    assert_eq!((code, err.as_str()), (0, ""));
    assert_eq!(
        out,
        "=== vmmap composition (pid 4012) ===
footprint: 2 MiB (peak 2 MiB)
  REGION                            VIRTUAL   RESIDENT      DIRTY    SWAPPED
  MALLOC_SMALL                       40 MiB    304 KiB    304 KiB        0 B
  Stack                               8 MiB     32 KiB     32 KiB        0 B
  TOTAL                             929 MiB    264 MiB      2 MiB        0 B
"
    );
}

// Go: TestRunVmmapJSON.
#[test]
fn json() {
    let (code, out, _) = run_on(&vmmap_ctx(VMMAP_CLI_OUT, "", 0), &["vmmap", "--json", "--top", "1", "4012"]);
    assert_eq!(code, 0);
    assert!(out.starts_with("{\n  \"footprint_bytes\": 1704960,\n  \"footprint_peak_bytes\": 1721344,\n  \"regions\": [\n"), "{out}");
    assert_eq!(out.matches("\"type\"").count(), 1, "--top 1 keeps one region");
}

// Go: TestRunVmmapPermissionMessage.
#[test]
fn permission_message() {
    let (code, _, err) = run_on(&vmmap_ctx("", "vmmap: Unable to access process. Not permitted.\n", 1), &["vmmap", "4012"]);
    assert_eq!(code, 1);
    assert_eq!(err, "vmmap: not permitted for PID 4012 — it likely belongs to another user; re-run as root (sudo)\n");
    // The hint also wins when vmmap exits 0.
    assert_eq!(run_on(&vmmap_ctx("Only root can do that\n", "", 0), &["vmmap", "4012"]).0, 1);
}

// Go: TestRunVmmapArgValidation.
#[test]
fn arg_validation() {
    for args in [&["vmmap"][..], &["vmmap", "notapid"], &["vmmap", "0"], &["vmmap", "1", "2"], &["vmmap", "--top", "-1", "4012"]] {
        assert_eq!(run_on(&vmmap_ctx(VMMAP_CLI_OUT, "", 0), args).0, 2, "{args:?}");
    }
    let (_, _, err) = run_on(&vmmap_ctx("", "", 0), &["vmmap", "--", "-5"]);
    assert_eq!(err, "invalid PID \"-5\"\n");
}

// Go: TestRunVmmapGenericError.
#[test]
fn generic_error() {
    let (code, _, err) = run_on(&vmmap_ctx("", "", 1), &["vmmap", "4012"]);
    assert_eq!((code, err.as_str()), (1, "vmmap failed for PID 4012: vmmap --summary: exit status 1\n"));
    let runner = FakeRunner::new();
    runner.on_error(match_exact(VMMAP_BIN, &["--summary", "4012"]), "fork/exec /usr/bin/vmmap: no such file or directory");
    let (code, _, err) = run_on(&ctx_with(MemFs::default(), runner), &["vmmap", "4012"]);
    assert_eq!(
        (code, err.as_str()),
        (1, "vmmap failed for PID 4012: vmmap --summary: fork/exec /usr/bin/vmmap: no such file or directory\n")
    );
    let (_, _, err) = run_on(&vmmap_ctx("", "", -1), &["vmmap", "4012"]);
    assert_eq!(err, "vmmap failed for PID 4012: vmmap --summary: signal: killed\n");
}

#[test]
fn api_refuses_off_macos() {
    let ctx = Ctx { os: Kind::Linux, ..vmmap_ctx(VMMAP_CLI_OUT, "", 0) };
    assert_eq!(
        crate::vmmap::collect(&ctx, &Options { pid: 1, top: 0 }),
        Err("spectra vmmap: vmmap memory composition: unsupported on host OS (linux)".into())
    );
}
