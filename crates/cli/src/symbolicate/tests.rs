use std::sync::Arc;

use spectra_base::proc::{FakeRunner, Output, match_exact};

use super::*;
use crate::api::FixedStdin;
use crate::web::tests::{MemFs, ctx_with, run_on};

fn ctx(atos_args: &[&str], out: &str, stdin: &str) -> Ctx {
    let runner = FakeRunner::new();
    runner.on(match_exact("atos", atos_args), Output { stdout: out.as_bytes().to_vec(), ..Output::default() });
    Ctx { stdin: Arc::new(FixedStdin(stdin.as_bytes().to_vec())), ..ctx_with(MemFs::default(), runner) }
}

// Go: TestRunSymbolicatePositional.
#[test]
fn positional() {
    let c = ctx(&["-o", "/App", "-l", "0x1000", "0x1010"], "main (in App) (main.c:10)\n", "");
    let (code, out, _) = run_on(&c, &["symbolicate", "-o", "/App", "-l", "0x1000", "0x1010"]);
    assert_eq!((code, out.as_str()), (0, "symbolicate /App @ 0x1000\n  0x1010  main  (main.c:10)\n"));
}

// Go: TestRunSymbolicateStdin.
#[test]
fn stdin_addresses() {
    let c = ctx(&["-o", "/App", "-l", "0x1000", "-arch", "arm64", "0x1010", "0x20"], "foo (in App)\n0x20\n", "  0x1010 \r\n\n0x20");
    let (code, out, _) = run_on(&c, &["symbolicate", "-o", "/App", "-l", "0x1000", "--arch", "arm64"]);
    assert_eq!((code, out.as_str()), (0, "symbolicate /App @ 0x1000 (arm64)\n  0x1010  foo\n  0x20  <unresolved>\n"));
}

// Go: TestRunSymbolicateRequiresFlags.
#[test]
fn requires_flags() {
    for args in [&["symbolicate", "0x1010"][..], &["symbolicate", "-o", "/App", "0x1010"], &["symbolicate", "-o", "/App", "-l", "0x1000"]] {
        assert_eq!(run_on(&ctx(&[], "", ""), args).0, 2, "{args:?}");
    }
    let (_, _, err) = run_on(&ctx(&[], "", ""), &["symbolicate", "-o", "/App", "-l", "0x1000"]);
    assert_eq!(err, "symbolicate: no addresses given (pass them as arguments or on stdin)\n");
    let (code, _, err) = run_on(&ctx(&[], "", ""), &["symbolicate", "-o", "/App", "-l", "zz", "0x1"]);
    assert_eq!((code, err.as_str()), (1, "symbolicate: invalid load address \"zz\" (want a hex value like 0x10a400000)\n"));
}

// Go: TestRunSymbolicateJSON.
#[test]
fn json() {
    let c = ctx(&["-o", "/App", "-l", "0x1000", "0x1010"], "main (in App) (main.c:10)\n", "");
    let (code, out, _) = run_on(&c, &["symbolicate", "--json", "-o", "/App", "-l", "0x1000", "0x1010"]);
    assert_eq!(code, 0);
    assert_eq!(
        out,
        "{\n  \"binary\": \"/App\",\n  \"load_address\": \"0x1000\",\n  \"frames\": [\n    {\n      \"address\": \"0x1010\",\n      \"symbol\": \"main\",\n      \"location\": \"main.c:10\",\n      \"raw\": \"main (in App) (main.c:10)\",\n      \"resolved\": true\n    }\n  ]\n}\n"
    );
}

#[test]
fn atos_failure() {
    let runner = FakeRunner::new();
    runner.on(
        match_exact("atos", &["-o", "/App", "-l", "0x1", "0x2"]),
        Output { stderr: b"atos: cannot load\n".to_vec(), exit_code: 1, ..Output::default() },
    );
    let (code, _, err) = run_on(&ctx_with(MemFs::default(), runner), &["symbolicate", "-o", "/App", "-l", "0x1", "0x2"]);
    assert_eq!((code, err.as_str()), (1, "symbolicate: atos failed: atos -o /App -l 0x1 0x2 exited 1: atos: cannot load\n"));
}

#[test]
fn long_stdin_lines_stop_the_scan() {
    let long = format!("0x1\n{}\n0x2\n", "a".repeat(64 * 1024));
    assert_eq!(read_addresses(&mut long.as_bytes()), ["0x1"]);
}
