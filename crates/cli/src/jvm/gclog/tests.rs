//! Go's `jvm_gclog_test.go`.

use super::super::heap::tests::{Files, ctx_with, run_jvm};
use super::*;

#[test]
fn gc_log_summary_renders() {
    let log = "[0.1s][info][gc] GC(0) Pause Young (G1 Evacuation Pause) 25M->5M(256M) 4.0ms\n[1.0s][info][gc] GC(1) Pause Full (System.gc()) 100M->40M(256M) 45.0ms\n";
    let ctx = ctx_with(Files::new(&[("/l/gc.log", log.as_bytes())]));
    let summary = parse(&ctx, &Options { path: "/l/gc.log".into() }).expect("parse");
    assert_eq!((summary.pauses, summary.full_gc_count), (2, 1));
    let mut out = Vec::new();
    write_summary(&mut out, "/l/gc.log", &summary).expect("write");
    assert_eq!(
        String::from_utf8(out).expect("utf8"),
        "GC log /l/gc.log — 2 pauses, 49.0ms total, 45.0ms max, 24.50ms avg
  Young/Mixed: 1   Full: 1   System.gc(): 1   evacuation failures: 0
  Longest: GC(1) Pause Full (System.gc()) 45.000ms
  Causes:
       1  (G1 Evacuation Pause)
       1  (System.gc())
"
    );
    let (code, _, err) = run_jvm(&ctx, &["gc-log", "/l/nope.log"]);
    assert_eq!((code, err.as_str()), (1, "reading \"/l/nope.log\": open /l/nope.log: no such file or directory\n"));
    let (code, _, err) = run_jvm(&ctx, &["gc-log"]);
    assert_eq!((code, err.as_str()), (2, "usage: spectra jvm gc-log [--json] <file>\n"));
}
