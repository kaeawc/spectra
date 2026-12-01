use spectra_base::proc::{FakeRunner, match_prefix};

use super::*;
use crate::web::tests::{MemFs, ctx_with, run_on};

// Go: TestRunXattrInspectExitStatus.
#[test]
fn exit_status_follows_file_errors() {
    let ctx = || {
        let runner = FakeRunner::new();
        runner.on_stdout(match_prefix("xattr", &[]), "");
        ctx_with(MemFs::new(&[("/bin/ls", b"x")]), runner)
    };
    for (args, want) in [
        (&["xattr-inspect", "/bin/ls"][..], 0),
        (&["xattr-inspect", "/nonexistent"], 1),
        (&["xattr-inspect", "--json", "/nonexistent"], 1),
        (&["xattr-inspect", "/bin/ls", "/nonexistent"], 1),
    ] {
        let (code, out, _) = run_on(&ctx(), args);
        assert_eq!(code, want, "{args:?}: {out}");
    }
    let (_, out, _) = run_on(&ctx(), &["xattr-inspect", "/nonexistent"]);
    assert!(out.contains("error: scan /nonexistent: stat /nonexistent: no such file or directory"), "{out}");
}

#[test]
fn directories_expand_to_regular_files_in_walk_order() {
    let mut fs = MemFs::new(&[("/d/b", b""), ("/d/a/z", b""), ("/d/a/y", b"")]);
    fs.dirs.push("/d/empty".into());
    assert_eq!(files(&fs, "/d").expect("walk"), ["/d/a/y", "/d/a/z", "/d/b"]);
    assert_eq!(files(&fs, "/d/b").expect("file"), ["/d/b"]);
    assert_eq!(files(&fs, "/missing").expect_err("missing"), "stat /missing: no such file or directory");
}

#[test]
fn xattr_failures_read_as_go() {
    let runner = FakeRunner::new();
    runner.on(match_prefix("xattr", &[]), spectra_base::proc::Output { stdout: Vec::new(), stderr: Vec::new(), exit_code: 1 });
    let deps = CtxDeps { runner: &runner, fs: &MemFs::default() };
    assert_eq!(deps.run(&["/x"]), Err("exit status 1".into()));

    let killed = FakeRunner::new();
    killed.on(match_prefix("xattr", &[]), spectra_base::proc::Output { stdout: Vec::new(), stderr: Vec::new(), exit_code: -1 });
    let deps = CtxDeps { runner: &killed, fs: &MemFs::default() };
    assert_eq!(deps.run(&["/x"]), Err("signal: killed".into()));
}
