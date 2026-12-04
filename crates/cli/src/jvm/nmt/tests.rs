//! Go's `jvm_nmt_test.go`.

use std::sync::Arc;

use spectra_base::proc::{FakeRunner, Output, match_exact};

use super::super::heap::tests::{Files, ctx_with, run_jvm};
use super::*;

const SUMMARY_BEFORE: &str = "123:

Native Memory Tracking:

Total: reserved=1000KB, committed=500KB

-                 Java Heap (reserved=600KB, committed=300KB)
-                    Thread (reserved=300KB, committed=100KB)
-                     Other (reserved=100KB, committed=100KB)
";

const SUMMARY_AFTER: &str = "123:

Native Memory Tracking:

Total: reserved=1900KB, committed=1400KB

-                 Java Heap (reserved=600KB, committed=300KB)
-                    Thread (reserved=400KB, committed=200KB)
-                     Other (reserved=900KB, committed=900KB)
";

fn sites(kib: i64) -> String {
    format!(
        "\nVirtual memory map:\n\nDetails:\n\n[0x00007f0000000001] Foo::alloc()+0x10\n[0x00007f0000000002] Bar::run()+0x20\n                             (malloc={kib}KB type=Other #3)\n\n"
    )
}

fn nmt_ctx(mode: &str, out: &str, files: &[(&str, &str)]) -> Ctx {
    let fake = FakeRunner::new();
    fake.on(match_exact("jcmd", &["123", "VM.native_memory", mode]), Output { stdout: out.as_bytes().to_vec(), ..Output::default() });
    let files: Vec<(&str, &[u8])> = files.iter().map(|(p, c)| (*p, c.as_bytes())).collect();
    Ctx { runner: Arc::new(fake), ..ctx_with(Files::new(&files)) }
}

fn run_nmt(ctx: &Ctx, args: &[&str]) -> (i32, String, String) {
    let args: Vec<&str> = std::iter::once("nmt").chain(args.iter().copied()).collect();
    run_jvm(ctx, &args)
}

#[test]
fn summary() {
    let (code, out, _) = run_nmt(&nmt_ctx("summary", SUMMARY_AFTER, &[]), &["123"]);
    assert_eq!(code, 0);
    assert!(out.contains("committed 1400 KiB") && out.contains("Other"), "{out}");
}

#[test]
fn summary_disabled() {
    let (code, _, err) = run_nmt(&nmt_ctx("summary", "123:\nNative memory tracking is not enabled\n", &[]), &["123"]);
    assert_eq!(code, 1);
    assert!(err.contains("-XX:NativeMemoryTracking"), "{err}");
}

#[test]
fn detail_json_and_text() {
    let detail17 = include_str!("../../../../jvm/testdata/nmt_detail_jdk17.txt");
    let (code, out, _) = run_nmt(&nmt_ctx("detail", detail17, &[]), &["detail", "--json", "123"]);
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&out).expect("json");
    assert_eq!((v["sites"].as_array().map(Vec::len), v["regions"].as_array().map(Vec::len)), (Some(5), Some(3)));
    let detail21 = include_str!("../../../../jvm/testdata/nmt_detail_jdk21.txt");
    let (code, out, _) = run_nmt(&nmt_ctx("detail", detail21, &[]), &["detail", "--top", "2", "123"]);
    assert_eq!(code, 0);
    assert!(out.contains("Unsafe_AllocateMemory0+0x8c") && !out.contains("Arena::grow"), "top-2 call sites only:\n{out}");
}

#[test]
fn baseline_and_diff() {
    let (code, out, _) = run_nmt(&nmt_ctx("baseline", "123:\nBaseline taken\n", &[]), &["baseline", "123"]);
    assert_eq!((code, out.as_str()), (0, "NMT baseline recorded; run `spectra jvm nmt diff <pid>` later to see growth.\n"));
    let diff = include_str!("../../../../jvm/testdata/nmt_summary_diff_jdk17.txt");
    let (code, out, _) = run_nmt(&nmt_ctx("summary.diff", diff, &[]), &["diff", "--json", "123"]);
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&out).expect("json");
    assert_eq!((v["categories"][0]["name"].as_str(), v["delta_committed_kib"].as_i64()), (Some("Thread"), Some(4100)));
}

#[test]
fn diff_without_baseline() {
    let (code, _, err) = run_nmt(&nmt_ctx("summary.diff", "123:\nNo baseline for comparison\n", &[]), &["diff", "123"]);
    assert_eq!(code, 1);
    assert!(err.contains("nmt baseline"), "{err}");
}

#[test]
fn compare_files() {
    let ctx = nmt_ctx("summary", "", &[("/n/before.txt", SUMMARY_BEFORE), ("/n/after.txt", SUMMARY_AFTER)]);
    let (code, out, _) = run_nmt(&ctx, &["compare", "/n/before.txt", "/n/after.txt"]);
    assert_eq!(code, 0);
    let lines: Vec<&str> = out.split('\n').collect();
    assert!(lines[0].contains("committed +900 KiB"), "{}", lines[0]);
    assert!(lines[2].contains("Other") && lines[2].contains("+800"), "{out}");
    let report = compare(&ctx, &CompareOptions { before: "/n/before.txt".into(), after: "/n/after.txt".into() }).expect("compare");
    assert_eq!(report.summary.categories[0].name, "Other");
    assert!(report.sites.is_empty());
}

#[test]
fn compare_mixed_summary_and_detail_skips_sites() {
    let after = format!("{SUMMARY_AFTER}{}", sites(512));
    let ctx = nmt_ctx("summary", "", &[("/n/before.txt", SUMMARY_BEFORE), ("/n/after.txt", &after)]);
    let (code, out, _) = run_nmt(&ctx, &["compare", "/n/before.txt", "/n/after.txt"]);
    assert_eq!(code, 0);
    assert!(!out.contains("Call sites"), "{out}");
    let (_, json, _) = run_nmt(&ctx, &["compare", "--json", "/n/before.txt", "/n/after.txt"]);
    assert!(!json.contains("\"sites\""), "{json}");
}

#[test]
fn compare_detail_both_shows_sites() {
    let (before, after) = (format!("{SUMMARY_BEFORE}{}", sites(100)), format!("{SUMMARY_AFTER}{}", sites(612)));
    let ctx = nmt_ctx("summary", "", &[("/n/before.txt", &before), ("/n/after.txt", &after)]);
    let (code, out, _) = run_nmt(&ctx, &["compare", "/n/before.txt", "/n/after.txt"]);
    assert_eq!(code, 0);
    assert!(out.contains("Call sites by committed growth") && out.contains("+512 KiB"), "{out}");
}

#[test]
fn compare_rejects_non_nmt_summary_diff_and_missing_total() {
    let diff = "123:\n\nNative Memory Tracking:\n\nTotal: reserved=1900KB +900KB, committed=1400KB +900KB\n\n-                     Other (reserved=900KB +800KB, committed=900KB +800KB)\n";
    let ctx = nmt_ctx(
        "summary",
        "",
        &[
            ("/n/bad.txt", "not nmt output\n"),
            ("/n/ok.txt", SUMMARY_BEFORE),
            ("/n/diff.txt", diff),
            ("/n/nototal.txt", "123:\n\nNative Memory Tracking:\n\n-  Other (reserved=1KB, committed=1KB)\n"),
        ],
    );
    let (code, _, err) = run_nmt(&ctx, &["compare", "/n/bad.txt", "/n/bad.txt"]);
    assert_eq!((code, err.as_str()), (1, "\"/n/bad.txt\" is not a native memory tracking summary or detail capture\n"));
    let (code, _, err) = run_nmt(&ctx, &["compare", "/n/ok.txt", "/n/diff.txt"]);
    assert_eq!(code, 1);
    assert!(err.contains("summary.diff"), "{err}");
    let (code, _, err) = run_nmt(&ctx, &["compare", "/n/nototal.txt", "/n/nototal.txt"]);
    assert_eq!(code, 1);
    assert!(err.contains("Total"), "{err}");
}

#[test]
fn usage_and_errors() {
    let ctx = nmt_ctx("summary", "", &[]);
    let (code, _, err) = run_nmt(&ctx, &[]);
    assert_eq!(code, 2);
    assert!(err.starts_with("usage:"), "{err}");
    assert_eq!(run_nmt(&ctx, &["detail", "abc"]).0, 2);
    let failing = FakeRunner::new();
    failing.on_error(Box::new(|_| true), "boom");
    let ctx = Ctx { runner: Arc::new(failing), ..ctx };
    let (code, _, err) = run_nmt(&ctx, &["123"]);
    assert_eq!(code, 1);
    assert!(err.contains("boom"), "{err}");
}
