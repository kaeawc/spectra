//! Go's `jvm_vm_memory_test.go`, and the gc-stats and explain text.

use std::sync::Arc;

use spectra_base::proc::{FakeRunner, Output, match_prefix};

use super::*;

fn ctx_with(runner: FakeRunner) -> Ctx {
    Ctx { runner: Arc::new(runner), ..Ctx::system("test") }
}

fn run_vm_memory_with(ctx: &Ctx, args: &[&str]) -> (i32, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut cli = Cli::new(ctx, false, &mut out, &mut err);
    let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
    let code = run_vm_memory(&mut cli, &args);
    (code, String::from_utf8_lossy(&out).into_owned(), String::from_utf8_lossy(&err).into_owned())
}

#[test]
fn vm_memory_exits_1_only_when_every_section_failed() {
    let unreachable = FakeRunner::new();
    unreachable.on(match_prefix("jcmd", &[]), Output { exit_code: 1, ..Output::default() });
    let ctx = ctx_with(unreachable);
    for args in [&["999999"][..], &["--json", "999999"]] {
        let (code, _, err) = run_vm_memory_with(&ctx, args);
        assert_eq!(code, 1, "{args:?}");
        assert_eq!(err, "jvm vm-memory: no diagnostics collected for PID 999999\n");
    }
    let nmt_off = FakeRunner::new();
    nmt_off.on(match_prefix("jcmd", &["42", "VM.native_memory"]), Output { exit_code: 1, ..Output::default() });
    nmt_off.on(match_prefix("jcmd", &[]), Output { stdout: b"garbage-first heap\n".to_vec(), ..Output::default() });
    let ctx = ctx_with(nmt_off);
    for args in [&["42"][..], &["--json", "42"]] {
        let (code, out, _) = run_vm_memory_with(&ctx, args);
        assert_eq!(code, 0, "{args:?}");
        assert!(out.contains("garbage-first heap"), "{out}");
    }
}

#[test]
fn vm_memory_text_marks_errors_and_empty_sections() {
    let d = VmMemoryDiagnostics {
        pid: 7,
        heap_info: DiagnosticSection {
            command: vec!["jcmd".into(), "7".into(), "GC.heap_info".into()],
            output: "heap".into(),
            ..Default::default()
        },
        metaspace: DiagnosticSection { command: vec!["jcmd".into()], error: "exit status 1".into(), ..Default::default() },
        ..VmMemoryDiagnostics::default()
    };
    let mut out = Vec::new();
    write_vm_memory(&mut out, &d).expect("write");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.starts_with("VM memory diagnostics for PID 7\n\nHeap\nCommand  jcmd 7 GC.heap_info\nheap\n\nMetaspace\nCommand  jcmd\nError    exit status 1\n"), "{text}");
    assert!(text.ends_with("\nCode heap\nCommand  \n(no output)\n"), "{text}");
}

#[test]
fn gc_stats_text_rounds_as_go() {
    let s = GcStats {
        ygc: 3,
        ygct: 0.0425,
        fgc: 1,
        fgct: 1.0005,
        gct: 1.043,
        eu: 12288.5,
        ec: 49152.0,
        ou: 0.5,
        oc: 1.5,
        ..GcStats::default()
    };
    let mut out = Vec::new();
    write_gc_stats(&mut out, 9, &s).expect("write");
    assert_eq!(
        String::from_utf8(out).expect("utf8"),
        "GC stats for PID 9\n  Young GC:  3 events, 0.043s total\n  Full GC:   1 events, 1.000s total\n  Total GC:  1.043s\n  Eden:      12288 KiB used / 49152 KiB capacity\n  Old:       0 KiB used / 2 KiB capacity\n  Metaspace: 0 KiB used / 0 KiB capacity\n"
    );
}
