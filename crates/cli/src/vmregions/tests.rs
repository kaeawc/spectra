use spectra_base::proc::{FakeRunner, Output, match_exact};

use super::*;
use crate::web::tests::{MemFs, ctx_with, run_on};

const VR_CLI_OUT: &str =
    "REGION TYPE                    START - END         [ VSIZE  RSDNT  DIRTY   SWAP] PRT/MAX SHRMOD PURGE    REGION DETAIL
__TEXT                      102300000-102388000    [  544K   528K     0K     0K] r-x/r-x SM=COW          /bin/zsh
JIT region                  400000000-400100000    [ 1024K   512K   512K     0K] rwx/rwx SM=PRV
";

fn vr_ctx(stdout: &str, stderr: &str, code: i32) -> Ctx {
    let runner = FakeRunner::new();
    let out = Output { stdout: stdout.as_bytes().to_vec(), stderr: stderr.as_bytes().to_vec(), exit_code: code };
    runner.on(match_exact(VMREGIONS_BIN, &["4012"]), out);
    ctx_with(MemFs::default(), runner)
}

// Go: TestRunVmregionsHuman.
#[test]
fn human() {
    let (code, out, err) = run_on(&vr_ctx(VR_CLI_OUT, "", 0), &["vmregions", "4012"]);
    assert_eq!((code, err.as_str()), (0, ""));
    assert_eq!(
        out,
        "=== vmregions composition (pid 4012) ===
  resident: 1 MiB   dirty: 512 KiB
  shared-resident: 0 B
  dirty: file-backed 0 B | anonymous 512 KiB
  resident: writable 512 KiB | executable 1 MiB
  ! 1 RWX region(s) (writable + executable — W^X violation):
      JIT region 400000000-400100000 rwx 
  top regions by dirty:
       512 KiB  JIT region             rwx 
           0 B  __TEXT                 r-x /bin/zsh
"
    );
}

// Go: TestRunVmregionsJSON.
#[test]
fn json() {
    let (code, out, _) = run_on(&vr_ctx(VR_CLI_OUT, "", 0), &["vmregions", "--json", "4012"]);
    assert_eq!(code, 0);
    assert!(out.contains("\"rwx_regions\": [") && out.contains("\"total_dirty_bytes\": 524288"), "{out}");
}

// Go: TestRunVmregionsPermission.
#[test]
fn permission() {
    let (code, _, err) = run_on(&vr_ctx("vmmap: Unable to access process. Not permitted.\n", "", 1), &["vmregions", "4012"]);
    assert_eq!(code, 1);
    assert_eq!(err, "vmregions: not permitted for PID 4012 — it likely belongs to another user; re-run as root (sudo)\n");
    let (_, _, err) = run_on(&vr_ctx("", "", 3), &["vmregions", "4012"]);
    assert_eq!(err, "vmregions failed for PID 4012: vmmap: exit status 3\n");
}

// Go: TestRunVmregionsArgValidation.
#[test]
fn arg_validation() {
    for args in [
        &["vmregions"][..],
        &["vmregions", "notapid"],
        &["vmregions", "0"],
        &["vmregions", "1", "2"],
        &["vmregions", "--top", "-1", "4012"],
    ] {
        assert_eq!(run_on(&vr_ctx(VR_CLI_OUT, "", 0), args).0, 2, "{args:?}");
    }
    assert_eq!(run_on(&vr_ctx("", "", 0), &["vmregions", "--top", "-1", "4012"]).2, "vmregions: --top must be >= 0\n");
}
