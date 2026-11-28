use super::*;
use crate::testfs::MemFs;

const JDK_JAVA: &str = "/Library/Java/JavaVirtualMachines/temurin.jdk/Contents/Home/bin/java";

fn inspector(fs: &MemFs) -> Inspector<'_> {
    Inspector { analyzers: vec![Box::new(JvmAnalyzer)], fs }
}

// Go: TestInspectorRunsSupportingAnalyzers.
#[test]
fn inspector_runs_supporting_analyzers() {
    let fs = MemFs::new();
    fs.file("/t/java.core", b"prefix HotSpot java.lang.Thread suffix".to_vec());
    let report = inspector(&fs).inspect("/t/java.core", JDK_JAVA).expect("inspect");
    assert_eq!(report.artifact.path, "/t/java.core");
    assert_eq!(report.runtime, "jvm");
    assert_eq!(report.commands.len(), 3);
    assert_eq!(report.commands[0].tool, "jhsdb");
    assert_eq!((report.artifact.format.as_str(), report.artifact.size_bytes), ("unknown", 38));
}

// Go: TestJVMAnalyzerNeedsExecutableForCommands.
#[test]
fn jvm_analyzer_needs_executable_for_commands() {
    let report = JvmAnalyzer.analyze(&Artifact { path: "/tmp/core".into(), ..Artifact::default() }, &[]).expect("analyze");
    assert!(report.commands.is_empty());
    assert_eq!(report.observations.len(), 2, "the executable-path observation");
}

// Go: TestJVMAnalyzerDoesNotOwnUnknownCore.
#[test]
fn jvm_analyzer_does_not_own_unknown_core() {
    assert!(!JvmAnalyzer.supports(&Artifact { path: "/tmp/core".into(), ..Artifact::default() }, b"plain native crash"));
    assert!(JvmAnalyzer.supports(&Artifact { executable_path: "/opt/JDK-21/bin/javaw".into(), ..Artifact::default() }, b""), "/jdk folds");
}

// Go: TestAbsolutePathTokens.
#[test]
fn absolute_path_tokens_table() {
    let probe = b"junk\x00/Library/Java/temurin.jdk/Contents/Home/bin/java\x00 more /usr/lib/system/libx.dylib\n/tmp/app";
    let got = absolute_path_tokens(probe);
    for want in ["/Library/Java/temurin.jdk/Contents/Home/bin/java", "/usr/lib/system/libx.dylib", "/tmp/app"] {
        assert!(got.iter().any(|g| g == want), "missing {want} in {got:?}");
    }
    assert!(absolute_path_tokens(b"/ x/y").is_empty(), "a lone slash and a relative path are not tokens");
}

// Go: TestResolveExecutableSkipsSharedLibsAndMissing.
#[test]
fn resolve_executable_skips_shared_libs_and_missing() {
    let fs = MemFs::new();
    let probe = b"/usr/lib/dyld\x00/opt/foo/libbar.dylib\x00/does/not/exist/java";
    assert_eq!(resolve_executable_from_probe(probe, &|p| stat_executable(&fs, p)), "");
}

// Go: TestResolveExecutablePicksOnDiskExecutable.
#[test]
fn resolve_executable_picks_on_disk_executable() {
    let fs = MemFs::new();
    fs.file_mode("/t/java", b"#!/bin/sh\n".to_vec(), 0o755).file("/t/lib.dylib", Vec::new()).file("/t/plain", Vec::new());
    let probe = b"/some/lib.dylib\x00/t/plain\x00/t/java\x00";
    assert_eq!(resolve_executable_from_probe(probe, &|p| stat_executable(&fs, p)), "/t/java");
}

// Go: TestInspectorAutoResolvesExecutable.
#[test]
fn inspector_auto_resolves_executable() {
    let fs = MemFs::new();
    fs.file_mode("/t/java", b"#!/bin/sh\n".to_vec(), 0o755).file("/t/java.core", b"HotSpot java.lang.Thread\x00/t/java\x00".to_vec());
    let report = inspector(&fs).inspect("/t/java.core", "").expect("inspect");
    assert_eq!(report.artifact.executable_path, "/t/java");
    assert!(report.artifact.executable_resolved);
    assert_eq!(report.commands.len(), 3);
}

// Go: TestInspectorKeepsExplicitExecutable.
#[test]
fn inspector_keeps_explicit_executable() {
    let fs = MemFs::new();
    fs.file("/t/core", b"HotSpot\x00/embedded/java\x00".to_vec());
    let report = inspector(&fs).inspect("/t/core", "/explicit/bin/java").expect("inspect");
    assert_eq!(report.artifact.executable_path, "/explicit/bin/java");
    assert!(!report.artifact.executable_resolved);
}

// Go: TestSelectCommand.
#[test]
fn select_commands() {
    let c = |args: &[&str]| Command { tool: "jhsdb".into(), args: args.iter().map(|s| (*s).to_string()).collect(), ..Command::default() };
    let report = Report {
        commands: vec![
            c(&["jstack", "--exe", "/j", "--core", "/c"]),
            c(&["jmap", "--histo", "--exe", "/j", "--core", "/c"]),
            c(&["jmap", "--binaryheap", "--dumpfile", "<heap.hprof>"]),
        ],
        ..Report::default()
    };
    assert_eq!(select_command(&report, "jstack").map(|c| c.args[0].as_str()), Some("jstack"));
    assert_eq!(select_command(&report, "jmap-histo").map(|c| c.args[1].as_str()), Some("--histo"));
    assert!(select_command(&report, "jstat").is_none());
    assert!(select_command(&Report::default(), "jstack").is_none());
}

#[test]
fn describe_errors_and_formats() {
    let fs = MemFs::new();
    fs.dir("/t/dir").file("/t/empty", Vec::new()).file("/t/elf", b"\x7fELF....".to_vec());
    let i = inspector(&fs);
    assert_eq!(i.inspect("/t/none", "").expect_err("missing"), "stat core file: stat /t/none: no such file or directory");
    assert_eq!(i.inspect("/t/dir", "").expect_err("dir"), "core file \"/t/dir\" is a directory");
    assert_eq!(i.inspect("/t/empty", "").expect_err("empty"), "read core probe: EOF");
    assert_eq!(i.inspect("/t/elf", "").expect("elf").artifact.format, "elf");
    let mut core = Vec::new();
    for v in [0xfeed_facfu32, 12 | 0x0100_0000, 0, MACHO_TYPE_CORE, 0, 0, 0, 0] {
        core.extend_from_slice(&v.to_le_bytes());
    }
    fs.file("/t/macho.core", core.clone());
    let a = i.inspect("/t/macho.core", "").expect("core").artifact;
    assert_eq!((a.format.as_str(), a.architecture.as_str()), ("mach-o-core", "CpuArm64"));
    core[12..16].copy_from_slice(&9u32.to_le_bytes());
    fs.file("/t/macho.other", core);
    assert_eq!(i.inspect("/t/macho.other", "").expect("other").artifact.format, "mach-o-9");
    let json = String::from_utf8(gojson::to_vec(&Report::default()).expect("json")).expect("utf8");
    assert_eq!(json, r#"{"artifact":{"path":""}}"#);
}
