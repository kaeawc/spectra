use std::path::{Path, PathBuf};

use spectra_base::fs::{DirEntry, FileInfo, Fs};
use spectra_base::hostos::Kind;
use spectra_base::proc::{FakeRunner, Output, match_exact};

use super::*;
use crate::web::tests::{MemFs, ctx_with, run_on};

/// [`MemFs`] with the files in `exec` executable.
struct ExecFs {
    inner: MemFs,
    exec: Vec<&'static str>,
}

impl Fs for ExecFs {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        self.inner.read(path)
    }
    fn read_dir(&self, path: &Path) -> io::Result<Vec<DirEntry>> {
        self.inner.read_dir(path)
    }
    fn metadata(&self, path: &Path) -> io::Result<FileInfo> {
        let mut fi = self.inner.metadata(path)?;
        if self.exec.iter().any(|e| Path::new(e) == path) {
            fi.mode = 0o755;
        }
        Ok(fi)
    }
    fn symlink_metadata(&self, path: &Path) -> io::Result<FileInfo> {
        self.metadata(path)
    }
    fn read_link(&self, path: &Path) -> io::Result<PathBuf> {
        self.inner.read_link(path)
    }
}

/// A java executable on disk and a synthetic core that embeds its path plus a HotSpot marker
/// (Go's `jvmCoreFixture`).
fn jvm_core(runner: FakeRunner) -> Ctx {
    let fs = ExecFs {
        inner: MemFs::new(&[("/t/java", b"#!/bin/sh\n"), ("/t/java.core", b"HotSpot java.lang.Thread\x00/t/java\x00")]),
        exec: vec!["/t/java"],
    };
    Ctx { fs: std::sync::Arc::new(fs), ..ctx_with(MemFs::default(), runner) }
}

// Go: TestCoreRunExecutesJstack.
#[test]
fn run_executes_jstack() {
    let runner = FakeRunner::new();
    runner.on(
        match_exact("jhsdb", &["jstack", "--exe", "/t/java", "--core", "/t/java.core"]),
        Output { stdout: b"thread state output\n".to_vec(), ..Output::default() },
    );
    let (code, out, err) = run_on(&jvm_core(runner), &["core", "run", "jstack", "/t/java.core"]);
    assert_eq!((code, out.as_str(), err.as_str()), (0, "thread state output\n", ""));
}

#[test]
fn run_failures_read_as_go() {
    let runner = FakeRunner::new();
    runner.on(
        match_exact("jhsdb", &["jmap", "--histo", "--exe", "/t/java", "--core", "/t/java.core"]),
        Output { stderr: b"boom\n".to_vec(), exit_code: 3, ..Output::default() },
    );
    let (code, _, err) = run_on(&jvm_core(runner), &["core", "run", "jmap-histo", "/t/java.core"]);
    assert_eq!((code, err.as_str()), (1, "boom\njhsdb jmap-histo failed: jhsdb: exit status 3\n"));
}

// Go: TestCoreRunUnsupportedAction.
#[test]
fn run_unsupported_action() {
    let (code, _, err) = run_on(&jvm_core(FakeRunner::new()), &["core", "run", "jstat", "/t/java.core"]);
    assert_eq!((code, err.as_str()), (2, "unsupported action \"jstat\" (want jstack or jmap-histo)\n"));
}

// Go: TestCoreRunNoExecutable.
#[test]
fn run_without_executable() {
    let ctx = ctx_with(MemFs::new(&[("/t/core", b"HotSpot java.lang.Thread\x00/nope/java\x00")]), FakeRunner::new());
    let (code, _, err) = run_on(&ctx, &["core", "run", "jstack", "/t/core"]);
    assert_eq!((code, err.as_str()), (1, "no executable resolved from the core; pass --exe <path>\n"));
}

#[test]
fn inspect_text_and_usage() {
    let (code, out, _) = run_on(&jvm_core(FakeRunner::new()), &["core", "inspect", "/t/java.core"]);
    assert_eq!(code, 0);
    assert!(out.starts_with("core:          /t/java.core\nexecutable:    /t/java (auto-resolved from core image; override with --exe)\nformat:        unknown\nsize:          33 bytes\nruntime:       jvm\nanalyzers:     jvm-serviceability-agent\n"), "{out}");
    assert!(out.contains("\nSuggested commands:\n  jhsdb jstack --exe /t/java --core /t/java.core\n"), "{out}");
    assert!(out.contains("  jhsdb jmap --binaryheap --dumpfile <heap.hprof> --exe /t/java --core /t/java.core\n"));
    let ctx = Ctx { os: Kind::Linux, ..jvm_core(FakeRunner::new()) };
    assert_eq!(
        run_on(&ctx, &["core"]).2,
        "usage: spectra core inspect [--json] [--exe <path>] <core-file>\n       spectra core run [--exe <path>] <jstack|jmap-histo> <core-file>\n"
    );
    assert_eq!(run_on(&ctx, &["core", "inspect"]).0, 2);
    assert_eq!(run_on(&ctx, &["core", "run", "jstack"]).2, "usage: spectra core run [--exe <path>] <jstack|jmap-histo> <core-file>\n");
}

#[test]
fn shell_quoting() {
    assert_eq!(shell_quote("/a/b-c_d.e=f:g<h>"), "/a/b-c_d.e=f:g<h>");
    assert_eq!(shell_quote("/My Cores/core"), "\"/My Cores/core\"");
    assert_eq!(shell_quote(""), "");
}
