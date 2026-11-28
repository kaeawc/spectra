//! Go's `TestCollectVMMemoryDiagnosticsCapturesSectionsAndErrors`,
//! `TestVMMemoryDiagnosticsAllFailed` and `TestJMXCommandsFakeRunner`.

use super::*;
use crate::testrun::{Answer, FnRunner, exit, fail, ok};

fn sections(_: &str, args: &[String]) -> Answer {
    match args[1].as_str() {
        "GC.heap_info" => ok("garbage-first heap total 2048K, used 1024K\n"),
        "VM.metaspace" => ok("Usage:\n  Non-Class:  12.00 MB used.\n"),
        "VM.native_memory" => fail("native memory tracking is not enabled"),
        "VM.classloader_stats" => ok("ClassLoader Parent CLD* Classes ChunkSz BlockSz Type\n"),
        "Compiler.codecache" => ok("CodeCache: size=245760Kb used=12800Kb max_used=13000Kb free=232960Kb\n"),
        "Compiler.CodeHeap_Analytics" => ok("CodeHeap committed size 4096K\n"),
        other => fail(format!("unexpected jcmd args: {other}")),
    }
}

#[test]
fn collect_captures_sections_and_errors() {
    let run = FnRunner::new(sections);
    let got = collect_vm_memory_diagnostics(42, &run);
    assert_eq!(got.pid, 42);
    assert_eq!(got.heap_info.output, "garbage-first heap total 2048K, used 1024K");
    assert!(!got.metaspace.output.is_empty() && !got.code_cache.output.is_empty());
    assert_eq!(got.native_memory.error, "native memory tracking is not enabled");
    assert_eq!(got.native_memory.command, ["jcmd", "42", "VM.native_memory", "summary"]);
    assert!(!got.all_failed());
}

#[test]
fn all_failed_only_when_every_section_failed() {
    let unreachable = FnRunner::new(|_, _| exit(1, "999999:\ncom.sun.tools.attach.AttachNotSupportedException: pid: 999999\n"));
    let got = collect_vm_memory_diagnostics(999_999, &unreachable);
    assert!(got.all_failed(), "{got:?}");
    assert_eq!(got.heap_info.error, "exit status 1");
    let nmt_off = FnRunner::new(|_, a: &[String]| if a[1] == "VM.native_memory" { fail("not enabled") } else { ok("ok\n") });
    assert!(!collect_vm_memory_diagnostics(42, &nmt_off).all_failed());
}

#[test]
fn json_always_prints_code_heap_in_go_order() {
    let d = VmMemoryDiagnostics { pid: 7, ..VmMemoryDiagnostics::default() };
    let got = String::from_utf8(spectra_base::gojson::to_vec(&d).expect("json")).expect("utf8");
    assert_eq!(
        got,
        r#"{"pid":7,"heap_info":{"command":[]},"metaspace":{"command":[]},"native_memory":{"command":[]},"classloader_stats":{"command":[]},"code_cache":{"command":[]},"code_heap":{"command":[]}}"#
    );
}

#[test]
fn jmx_commands_run_jcmd() {
    let run = FnRunner::new(|_, _| ok("local connector address: service:jmx:local:///jndi/rmi://127.0.0.1/stub\n"));
    jmx_status(42, &run).expect("status");
    jmx_start_local(42, &run).expect("start");
    assert_eq!(run.calls(), vec![vec!["jcmd", "42", "ManagementAgent.status"], vec!["jcmd", "42", "ManagementAgent.start_local"]]);
}
