//! Go's `gclog_test.go`.

use super::*;
use crate::testfs::MapFs;

const SAMPLE: &str = "[0.100s][info][gc] GC(0) Pause Young (Normal) (G1 Evacuation Pause) 25M->5M(256M) 4.123ms
[0.050s][info][gc,start] GC(0) Pause Young (Normal)
[0.100s][info][gc,phases] GC(0)   Evacuate Collection Set: 3.0ms
[0.200s][info][gc] GC(1) Pause Young (Concurrent Start) (G1 Humongous Allocation) 60M->30M(256M) 6.500ms
[1.000s][info][gc] GC(2) Pause Full (System.gc()) 100M->40M(256M) 45.678ms
[2.000s][info][gc] GC(3) Pause Young (Allocation Failure) 200M->190M(256M) 12.000ms to-space exhausted
random unrelated line
";

fn approx(a: f64, b: f64) -> bool {
    (a - b).abs() < 0.001
}

#[test]
fn parse_gc_log() {
    let s = parse(SAMPLE.as_bytes());
    assert_eq!(s.pauses, 4);
    assert_eq!((s.young_gc_count, s.full_gc_count), (3, 1));
    assert_eq!(s.system_gc_count, 1);
    assert_eq!(s.evacuation_failures, 1);
    assert!(approx(s.total_pause_ms, 68.301), "{}", s.total_pause_ms);
    assert!(approx(s.max_pause_ms, 45.678));
    assert!(approx(s.avg_pause_ms, 68.301 / 4.0));
    let lp = s.longest_pause.as_ref().expect("longest");
    assert_eq!((lp.kind.as_str(), lp.id), ("Full", 2));
    assert_eq!(s.causes.get("(System.gc())"), Some(&1));
}

#[test]
fn parse_pause_detail() {
    let s = parse("[info][gc] GC(0) Pause Young (Normal) (G1 Evacuation Pause) 25M->5M(256M) 4.123ms\n".as_bytes());
    let p = s.longest_pause.expect("a pause");
    assert_eq!((p.before_mb, p.after_mb, p.heap_mb), (25, 5, 256));
    assert_eq!(p.cause, "(Normal) (G1 Evacuation Pause)");
}

#[test]
fn parse_heap_units() {
    let s = parse("[info][gc] GC(0) Pause Full (System.gc()) 2G->512M(4G) 100.0ms\n".as_bytes());
    let p = s.longest_pause.expect("pause");
    assert_eq!((p.before_mb, p.heap_mb), (2048, 4096));
    let k = parse("GC(1) Pause Young 2048K->1024K(4096K) 1.0ms\n".as_bytes()).longest_pause.expect("pause");
    assert_eq!((k.before_mb, k.after_mb, k.heap_mb), (2, 1, 4));
    let b = parse("GC(1) Pause Young 2097152B->1048576B(4194304B) 1.0ms\n".as_bytes()).longest_pause.expect("pause");
    assert_eq!((b.before_mb, b.after_mb, b.heap_mb), (2, 1, 4));
}

#[test]
fn parse_empty() {
    let s = parse("no gc lines here\n".as_bytes());
    assert_eq!(s.pauses, 0);
    assert!(s.longest_pause.is_none());
    assert_eq!(s.avg_pause_ms, 0.0);
}

#[test]
fn parse_edge_lines() {
    // No duration: not a completed pause. No heap transition: the cause runs to the line end.
    let s = parse("GC(4) Pause Remark\nGC(5) Pause Weird 7.5ms\r\nGC(99999999999999999999) Pause Cleanup 1ms\n".as_bytes());
    assert_eq!(s.pauses, 2);
    let lp = s.longest_pause.expect("pause");
    assert_eq!((lp.id, lp.kind.as_str(), lp.cause.as_str()), (5, "Other", "7.5ms"));
    assert_eq!(s.causes.get("1ms"), Some(&1));
    // A line of 1 MiB or more stops the scan, as Go's bufio.Scanner does.
    let mut long = "GC(1) Pause Young 1.0ms\n".to_string();
    long.push_str(&"x".repeat(MAX_LINE));
    long.push_str("\nGC(2) Pause Young 2.0ms\n");
    assert_eq!(parse(long.as_bytes()).pauses, 1);
    let mut fits = "x".repeat(MAX_LINE - 1);
    fits.push_str("\nGC(2) Pause Young 2.0ms");
    assert_eq!(parse(fits.as_bytes()).pauses, 1);
}

#[test]
fn parse_file_tail_whole_file() {
    let fs = MapFs::new([("/gc.log", SAMPLE.as_bytes())]);
    let s = parse_file_tail(&fs, "/gc.log", 1 << 20).expect("tail");
    assert_eq!((s.pauses, s.full_gc_count), (4, 1));
}

#[test]
fn parse_file_tail_drops_partial_first_line() {
    let last = "[3.000s][info][gc] GC(9) Pause Young (Normal) (G1 Evacuation Pause) 20M->4M(256M) 2.000ms\n";
    let body = format!("[1.000s][info][gc] GC(2) Pause Full (System.gc()) 100M->40M(256M) 45.678ms\n{last}");
    let fs = MapFs::new([("/gc.log", body.as_bytes())]);
    let s = parse_file_tail(&fs, "/gc.log", last.len() as i64 + 10).expect("tail");
    assert_eq!((s.pauses, s.full_gc_count), (1, 0));
    assert_eq!(s.longest_pause.expect("pause").id, 9);
    // A tail inside the last line is a single partial line.
    assert_eq!(parse_file_tail(&fs, "/gc.log", 10).expect("tail").pauses, 0);
}

#[test]
fn parse_file_tail_missing_and_dir() {
    let fs = MapFs::new([("/logs/gc.log", SAMPLE.as_bytes())]);
    let err = parse_file_tail(&fs, "/nope.log", 0).expect_err("missing");
    assert_eq!(err, "open gc log: open /nope.log: no such file or directory");
    assert_eq!(parse_file_tail(&fs, "/logs", 0).expect("dir"), Summary::default());
    assert_eq!(parse_file(&fs, "/nope.log").expect_err("missing"), "open /nope.log: no such file or directory");
    assert_eq!(parse_file(&fs, "/logs/gc.log").expect("file").pauses, 4);
    // A directory opens; its read error ends the scan, as Go's does.
    assert_eq!(parse_file(&fs, "/logs").expect("dir").pauses, 0);
}

#[test]
fn merge_summaries() {
    let a = parse(SAMPLE.as_bytes());
    let b = parse("[info][gc] GC(0) Pause Full (Allocation Failure) 200M->180M(256M) 900.0ms\n".as_bytes());
    let m = merge(&a, &b);
    assert_eq!((m.pauses, m.full_gc_count, m.evacuation_failures, m.system_gc_count), (5, 2, 1, 1));
    assert!(approx(m.total_pause_ms, 968.301) && approx(m.max_pause_ms, 900.0) && approx(m.avg_pause_ms, 968.301 / 5.0));
    assert_eq!(m.longest_pause.as_ref().map(|p| p.pause_ms), Some(900.0));
    assert_eq!(m.causes.get("(Allocation Failure)"), Some(&2));
    assert_eq!((a.pauses, a.causes.get("(Allocation Failure)")), (4, Some(&1)));
}

#[test]
fn summary_json_matches_go() {
    let s = parse("GC(1) Pause Full (System.gc()) 100M->40M(256M) 45.0ms\n".as_bytes());
    let got = String::from_utf8(spectra_base::gojson::to_vec(&s).expect("json")).expect("utf8");
    assert_eq!(
        got,
        r#"{"pauses":1,"total_pause_ms":45,"max_pause_ms":45,"avg_pause_ms":45,"full_gc_count":1,"young_gc_count":0,"system_gc_count":1,"system_full_gc_count":1,"evacuation_failures":0,"causes":{"(System.gc())":1},"longest_pause":{"id":1,"kind":"Full","cause":"(System.gc())","pause_ms":45,"before_mb":100,"after_mb":40,"heap_mb":256}}"#
    );
}
