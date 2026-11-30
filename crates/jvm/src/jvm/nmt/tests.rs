//! Go's `nmt_test.go`, `nmt_detail_test.go`, `nmt_diff_test.go` and the NMT half of
//! `reads_test.go`.

use spectra_base::proc::{FakeRunner, Output};

use super::*;
use crate::jvm::reads::{self, NmtRead};

const SAMPLE: &str = "Native Memory Tracking:

Total: reserved=6685554KB, committed=397490KB

-                 Java Heap (reserved=4194304KB, committed=262144KB)
                            (mmap: reserved=4194304KB, committed=262144KB)

-                     Class (reserved=1048576KB, committed=81920KB)
                            (classes #12345)

-                    Thread (reserved=52428KB, committed=52428KB)
                            (thread #51)

-                      Code (reserved=249936KB, committed=45000KB)

-                        GC (reserved=204800KB, committed=30000KB)

-                  Internal (reserved=1024KB, committed=1024KB)
";

const DETAIL_JDK17: &str = include_str!("../../../testdata/nmt_detail_jdk17.txt");
const DETAIL_JDK21: &str = include_str!("../../../testdata/nmt_detail_jdk21.txt");
const SUMMARY_DIFF_JDK17: &str = include_str!("../../../testdata/nmt_summary_diff_jdk17.txt");

#[test]
fn parse_nmt_summary() {
    let b = parse_summary(SAMPLE);
    assert!(b.enabled);
    assert_eq!((b.total_reserved_kib, b.total_committed_kib), (6685554, 397490));
    assert_eq!(b.categories.len(), 6);
    assert_eq!(
        (b.categories[0].name.as_str(), b.categories[0].committed_kib, b.categories[0].reserved_kib),
        ("Java Heap", 262144, 4194304)
    );
    assert_eq!((b.categories[1].name.as_str(), b.categories[1].committed_kib), ("Class", 81920));
    let last = b.categories.last().expect("last");
    assert_eq!((last.name.as_str(), last.committed_kib), ("Internal", 1024));
}

#[test]
fn parse_nmt_summary_disabled() {
    for input in ["", "Native memory tracking is not enabled\n"] {
        let b = parse_summary(input);
        assert!(!b.enabled && b.categories.is_empty(), "{input:?}");
    }
}

#[test]
fn parse_nmt_detail_jdk17() {
    let d = parse_detail(DETAIL_JDK17);
    assert!(d.summary.enabled);
    assert_eq!((d.summary.total_committed_kib, d.summary.categories.len()), (340142, 9));
    assert_eq!(d.sites.len(), 5);
    let top = &d.sites[0];
    assert_eq!((top.kind.as_str(), top.category.as_str(), top.reserved_kib, top.committed_kib), (SITE_MMAP, "Java Heap", 4194304, 262144));
    assert_eq!(top.frames.len(), 4);
    assert_eq!(top.frames[1], "Universe::reserve_heap(unsigned long, unsigned long)+0x83");
    let unsafe_site = &d.sites[1];
    assert_eq!(
        (unsafe_site.kind.as_str(), unsafe_site.category.as_str(), unsafe_site.committed_kib, unsafe_site.count),
        (SITE_MALLOC, "Other", 24576, 6)
    );
    assert_eq!(unsafe_site.frames, ["Unsafe_AllocateMemory0+0x84", UNKNOWN_FRAME]);
    let last = d.sites.last().expect("last");
    assert_eq!((last.category.as_str(), last.committed_kib, last.frames.len()), ("Thread", 12, 3));
}

#[test]
fn unsymbolized_frames_match_across_runs() {
    let capture = |addr: &str, kib: i64| {
        format!(
            "Native Memory Tracking:\n\nTotal: reserved=10KB, committed=10KB\n\nDetails:\n\n[{addr}] Foo::alloc()+0x10\n[{addr}]\n                             (malloc={kib}KB type=Other #1)\n\n"
        )
    };
    let before = parse_detail(&capture("0x00007f0000001000", 10));
    let after = parse_detail(&capture("0x00007f9999002000", 30));
    assert_eq!(before.sites[0].frames, ["Foo::alloc()+0x10", UNKNOWN_FRAME]);
    let deltas = diff_call_sites(&before.sites, &after.sites);
    assert_eq!(deltas.len(), 1);
    assert_eq!(deltas[0].delta_committed_kib, 20);
}

#[test]
fn parse_nmt_detail_jdk17_regions() {
    let d = parse_detail(DETAIL_JDK17);
    assert_eq!(d.regions.len(), 3);
    let heap = &d.regions[0];
    assert_eq!(
        (heap.category.as_str(), heap.start.as_str(), heap.reserved_kib, heap.committed_kib),
        ("Java Heap", "0x0000000700000000", 4194304, 262144)
    );
    assert_eq!((heap.frames.len(), heap.committed.len(), heap.committed[0].frames.len()), (4, 1, 4));
    assert_eq!(heap.committed[0].frames[0], "G1PageBasedVirtualSpace::commit(unsigned long, unsigned long)+0x14f");
    let stack = &d.regions[2];
    assert_eq!((stack.category.as_str(), stack.reserved_kib, stack.committed_kib, stack.frames.len()), ("Thread Stack", 132, 132, 2));
}

#[test]
fn parse_nmt_detail_jdk21() {
    let d = parse_detail(DETAIL_JDK21);
    assert_eq!((d.summary.total_reserved_kib, d.summary.categories.len()), (1772146, 9));
    assert_eq!(d.sites.len(), 3);
    assert_eq!((d.sites[1].category.as_str(), d.sites[1].committed_kib, d.sites[1].count), ("Internal", 32768, 4));
    assert_eq!(
        (d.sites[2].category.as_str(), d.sites[2].committed_kib, d.sites[2].count, d.sites[2].frames.len()),
        ("Compiler", 1024, 2, 3)
    );
    assert_eq!(d.regions.len(), 1);
    assert_eq!(d.regions[0].committed_kib, 65536);
}

#[test]
fn parse_nmt_detail_disabled() {
    let d = parse_detail("1234:\nNative memory tracking is not enabled\n");
    assert!(!d.summary.enabled && d.sites.is_empty() && d.regions.is_empty());
}

fn runner(out: &str) -> FakeRunner {
    let fake = FakeRunner::new();
    fake.on(Box::new(|_| true), Output { stdout: out.as_bytes().to_vec(), ..Output::default() });
    fake
}

#[test]
fn native_memory_runs_jcmd() {
    let fake = runner("ok");
    native_memory(42, "detail", &fake).expect("run");
    let calls = fake.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        (calls[0].name.as_str(), calls[0].args.clone()),
        ("jcmd", vec!["42".to_string(), "VM.native_memory".into(), "detail".into()])
    );
}

#[test]
fn diff_nmt_summaries() {
    let before = parse_summary(SAMPLE);
    let cat = |name: &str, reserved, committed| Category { name: name.into(), reserved_kib: reserved, committed_kib: committed };
    let after = Breakdown {
        enabled: true,
        total_reserved_kib: 6685554 + 70000,
        total_committed_kib: 397490 + 60000,
        categories: vec![
            cat("Java Heap", 4194304, 262144),
            cat("Thread", 102428, 102428),
            cat("Other", 20000, 20000),
            cat("Internal", 1024, 0),
        ],
    };
    let d = diff_summaries(&before, &after);
    assert_eq!((d.delta_reserved_kib, d.delta_committed_kib), (70000, 60000));
    assert_eq!(d.categories.len(), 7);
    let c = &d.categories;
    assert_eq!((c[0].name.as_str(), c[0].delta_committed_kib, c[0].before_committed_kib), ("Thread", 50000, 52428));
    assert_eq!((c[1].name.as_str(), c[1].before_committed_kib, c[1].delta_committed_kib), ("Other", 0, 20000));
    assert_eq!((c[2].name.as_str(), c[2].delta_committed_kib), ("Java Heap", 0));
    let last = c.last().expect("last");
    assert_eq!((last.name.as_str(), last.after_committed_kib, last.delta_committed_kib), ("Class", 0, -81920));
}

#[test]
fn diff_nmt_call_sites() {
    let site = |cat: &str, frame: &str, kib: i64| CallSite {
        kind: SITE_MALLOC.into(),
        category: cat.into(),
        frames: vec![frame.into()],
        reserved_kib: kib,
        committed_kib: kib,
        count: 0,
    };
    let before = [site("Other", "Unsafe_AllocateMemory0+0x84", 1024), site("Thread", "Thread::allocate", 12)];
    let after =
        [site("Other", "Unsafe_AllocateMemory0+0x84", 9216), site("Thread", "Thread::allocate", 12), site("Compiler", "Arena::grow", 512)];
    let got = diff_call_sites(&before, &after);
    assert_eq!(got.len(), 2, "unchanged site omitted");
    assert_eq!((got[0].category.as_str(), got[0].delta_committed_kib, got[0].before_committed_kib), ("Other", 8192, 1024));
    assert_eq!((got[1].category.as_str(), got[1].delta_committed_kib), ("Compiler", 512));
    let shared = [site("Other", "Shared::alloc", 10)];
    let both = [site("Other", "Shared::alloc", 10), site("Internal", "Shared::alloc", 40)];
    let got = diff_call_sites(&shared, &both);
    assert_eq!(got.len(), 1);
    assert_eq!((got[0].category.as_str(), got[0].delta_committed_kib), ("Internal", 40));
}

#[test]
fn parse_nmt_summary_diff() {
    let d = parse_summary_diff(SUMMARY_DIFF_JDK17).expect("diff");
    assert_eq!((d.delta_reserved_kib, d.delta_committed_kib, d.before_committed_kib), (34816, 4100, 340142));
    assert_eq!(d.categories.len(), 5);
    assert_eq!(
        (d.categories[0].name.as_str(), d.categories[0].delta_committed_kib, d.categories[0].before_reserved_kib),
        ("Thread", 2100, 25796)
    );
    let last = d.categories.last().expect("last");
    assert_eq!((last.name.as_str(), last.delta_committed_kib, last.before_committed_kib), ("Internal", -14, 543));
    assert_eq!(parse_summary_diff("1:\nNative memory tracking is not enabled\n"), Err(ERR_DISABLED));
    assert_eq!(parse_summary_diff("1:\nNo baseline for comparison\n"), Err(ERR_NO_BASELINE));
}

#[test]
fn read_nmt_errors_carry_cli_text() {
    let off = runner("42:\nNative memory tracking is not enabled\n");
    for mode in ["summary", "detail"] {
        let err = reads::read_nmt(42, mode, &off).expect_err(mode);
        assert!(err.starts_with(ERR_DISABLED) && err.contains("restart the JVM"), "{mode}: {err}");
    }
    let err = reads::read_nmt(42, "diff", &off).expect_err("diff");
    assert_eq!(err, "nmt diff: native memory tracking is not enabled (run `spectra jvm nmt baseline <pid>` first)");
    let failing = FakeRunner::new();
    failing.on(Box::new(|_| true), Output { exit_code: 1, ..Output::default() });
    let err = reads::read_nmt(42, "diff", &failing).expect_err("failing");
    assert_eq!(err, "nmt summary.diff failed for PID 42: jcmd VM.native_memory summary.diff: exit status 1");
    assert_eq!(reads::read_nmt(42, "baseline", &off).expect_err("baseline"), "unknown nmt mode \"baseline\"");
    let ok = reads::read_nmt(42, "", &runner(SAMPLE)).expect("summary");
    assert!(matches!(ok, NmtRead::Summary(b) if b.categories.len() == 6));
}

#[test]
fn nmt_json_keeps_go_nils() {
    let d = parse_detail("Native Memory Tracking:\n\nTotal: reserved=1KB, committed=1KB\n\nDetails:\n\n(malloc=4KB #2)\n");
    let json = String::from_utf8(spectra_base::gojson::to_vec(&d).expect("json")).expect("utf8");
    assert_eq!(
        json,
        r#"{"summary":{"enabled":true,"total_reserved_kib":1,"total_committed_kib":1},"sites":[{"kind":"malloc","frames":null,"reserved_kib":4,"committed_kib":4,"count":2}]}"#
    );
    let diff = parse_summary_diff("Native Memory Tracking:\n").expect("diff");
    let json = String::from_utf8(spectra_base::gojson::to_vec(&diff).expect("json")).expect("utf8");
    assert!(json.ends_with(r#""categories":null}"#), "{json}");
}

// Go's `nmt_sample_test.go`.

#[test]
fn nmt_enabled_in_args_last_occurrence_wins() {
    for (args, want) in [
        ("", false),
        ("-Xmx1g", false),
        ("-XX:NativeMemoryTracking=summary", true),
        ("-Xmx1g -XX:NativeMemoryTracking=detail", true),
        ("-XX:NativeMemoryTracking=off", false),
        ("-XX:NativeMemoryTracking=summary -XX:NativeMemoryTracking=off", false),
    ] {
        assert_eq!(enabled_in_args(args), want, "{args:?}");
    }
}

#[test]
fn collect_committed_reads_categories_with_a_bounded_summary_call() {
    let r = FakeRunner::new();
    r.on_stdout(spectra_base::proc::match_exact("jcmd", &["42", "VM.native_memory", "summary"]), SAMPLE);
    let cats = collect_committed(42, &r, None).expect("sampled").expect("categories");
    assert_eq!((cats["Thread"], cats["Java Heap"]), (52428, 262144));
}

#[test]
fn collect_committed_reports_a_disabled_target_and_a_failed_call() {
    let r = FakeRunner::new();
    r.on_stdout(
        spectra_base::proc::match_exact("jcmd", &["42", "VM.native_memory", "summary"]),
        "42:\nNative memory tracking is not enabled\n",
    );
    assert_eq!(collect_committed(42, &r, None), Err(ERR_DISABLED.to_string()));
    let r = FakeRunner::new();
    r.on_error(spectra_base::proc::match_exact("jcmd", &["42", "VM.native_memory", "summary"]), "attach failed");
    assert!(collect_committed(42, &r, None).expect_err("failed").starts_with("jcmd VM.native_memory summary: "));
}
