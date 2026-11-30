use spectra_base::hostos::Kind;
use spectra_base::proc::FakeRunner;
use spectra_macos::crashready::{Check, STATUS_CRITICAL, STATUS_OK, STATUS_WARN};

use super::*;
use crate::web::tests::{MemFs, ctx_with, run_on};

fn ips_report(app: &str, when: &str, exc: &str) -> String {
    format!(
        "{{\"app_name\":\"{app}\",\"timestamp\":\"{when}\",\"bug_type\":\"309\",\"incident_id\":\"INC-{app}\",\"name\":\"{app}\"}}\n{{\"procName\":\"{app}\",\"pid\":1,\"exception\":{{\"type\":\"{exc}\",\"signal\":\"SIGSEGV\"}},\"termination\":{{\"indicator\":\"x\"}},\"faultingThread\":0,\"threads\":[{{\"triggered\":true,\"frames\":[]}}],\"usedImages\":[]}}"
    )
}

fn mem_resource_ips(app: &str, when: &str) -> String {
    format!(
        "{{\"app_name\":\"{app}\",\"timestamp\":\"{when}\",\"bug_type\":\"309\",\"name\":\"{app}\"}}\n{{\"procName\":\"{app}\",\"pid\":1,\"exception\":{{\"type\":\"EXC_RESOURCE\",\"subtype\":\"MEMORY (Limit 1500 MB Observed 1620 MB)\"}},\"termination\":{{\"namespace\":\"RESOURCE\",\"indicator\":\"MEMORY\"}},\"faultingThread\":0,\"threads\":[{{\"triggered\":true,\"frames\":[]}}],\"usedImages\":[]}}"
    )
}

const INSPECT_SAMPLE_IPS: &str = r#"{"app_name":"MyApp","app_version":"2.1","bug_type":"309","os_version":"macOS 15.6.1","incident_id":"ABC-123","name":"MyApp"}
{"procName":"MyApp","pid":4012,"exception":{"type":"EXC_BAD_ACCESS","signal":"SIGSEGV","codes":"0x1, 0x0"},"termination":{"namespace":"SIGNAL","indicator":"Segmentation fault: 11"},"faultingThread":0,"threads":[{"queue":"com.apple.main-thread","triggered":true,"frames":[{"imageIndex":0,"imageOffset":1000,"symbol":"main","symbolLocation":42}]}],"usedImages":[{"name":"MyApp","arch":"arm64"}]}"#;

const RESOURCE_SAMPLE_IPS: &str = r#"{"app_name":"Helper","bug_type":"309","name":"Helper"}
{"procName":"Helper","pid":900,"exception":{"type":"EXC_RESOURCE","subtype":"CPU (Limit 80% Was 95% over 60s)"},"termination":{"namespace":"RESOURCE","indicator":"CPU"},"faultingThread":0,"threads":[{"queue":"worker","triggered":true,"frames":[{"imageIndex":0,"imageOffset":10,"symbol":"busyLoop","symbolLocation":3}]}],"usedImages":[{"name":"Helper"}]}"#;

const FRAMES_IPS: &[u8] = include_bytes!("../../../../internal/crashreport/testdata/frames.ips");

fn on(os: Kind, files: &[(&str, &[u8])], args: &[&str]) -> (i32, String, String) {
    let ctx = Ctx { os, ..ctx_with(MemFs::new(files), FakeRunner::new()) };
    run_on(&ctx, args)
}

// Go: TestRunCrashMacOnlyPartsUnsupportedOnLinux.
#[test]
fn mac_only_parts_unsupported_on_linux() {
    for args in [&["crash"][..], &["crash", "readiness"], &["crash", "list"], &["crash", "signatures"], &["crash", "oom"]] {
        let (code, _, err) = on(Kind::Linux, &[], args);
        assert_eq!(code, 1, "{args:?}");
        assert!(err.contains("unsupported on host OS (linux)"), "{args:?}: {err}");
    }
    let (_, _, err) = on(Kind::Linux, &[], &["crash", "list"]);
    assert_eq!(
        err,
        "spectra crash list: macOS DiagnosticReports: unsupported on host OS (linux); pass --dir with a directory of .ips reports\n"
    );
    let report = ips_report("App", "2026-08-05 10:00:00.00 -0500", "EXC_BAD_ACCESS");
    let (code, out, err) = on(Kind::Linux, &[("/d/a.ips", report.as_bytes())], &["crash", "list", "--dir", "/d"]);
    assert!(code == 0 && out.contains("App"), "list --dir: {code} {out} {err}");
}

// Go: TestRunCrashUnknownSubcommand.
#[test]
fn unknown_subcommand() {
    let (code, _, err) = on(Kind::Darwin, &[], &["crash", "bogus"]);
    assert_eq!(code, 2);
    assert_eq!(err, "unknown crash subcommand \"bogus\" (want: readiness, inspect, resource, list, signatures, state, oom)\n");
}

#[test]
fn state_reads_the_report_first() {
    let (code, out, err) = on(Kind::Darwin, &[], &["crash", "state", "/no/such/x.ips"]);
    assert_eq!((code, out.as_str()), (1, ""));
    assert_eq!(err, "read /no/such/x.ips: open /no/such/x.ips: no such file or directory\n");
}

// Go: TestCrashStatusLabel.
#[test]
fn status_labels() {
    assert_eq!((status_label(STATUS_OK), status_label(STATUS_WARN), status_label(STATUS_CRITICAL)), ("ok", "warn", "CRIT"));
}

fn chk(name: &str, status: &'static str, detail: &str, fix: &str) -> Check {
    Check { name: name.into(), status, detail: detail.into(), fix: fix.into() }
}

// Go: TestRenderCrashReadiness and TestRenderCrashReadinessCritical.
#[test]
fn render_readiness() {
    let r = crashready::Report {
        app: "MyApp".into(),
        checks: vec![
            chk("kern.coredump", STATUS_WARN, "disabled", "sudo sysctl kern.coredump=1"),
            chk("app: MyApp", STATUS_OK, "debuggable", ""),
        ],
    };
    let mut out = Vec::new();
    write_readiness(&mut out, &r).expect("write");
    let s = String::from_utf8(out).expect("utf8");
    assert!(s.starts_with("Post-mortem readiness — MyApp\n-------------------------------\n[warn] kern.coredump\n"), "{s}");
    for want in ["fix: sudo sysctl", "ready:"] {
        assert!(s.contains(want), "{s}");
    }
    let mut out = Vec::new();
    write_readiness(&mut out, &crashready::Report { app: String::new(), checks: vec![chk("/cores", STATUS_CRITICAL, "unwritable", "")] })
        .expect("write");
    assert!(String::from_utf8(out).expect("utf8").contains("NOT ready"));
}

// Go: TestCrashInspectRejectsExtraPaths, TestCrashResourceRejectsExtraPaths, the read failures.
#[test]
fn argument_validation() {
    for sub in ["inspect", "resource"] {
        assert_eq!(on(Kind::Darwin, &[], &["crash", sub, "a.ips", "b.ips"]).0, 2, "{sub}");
        let (code, _, err) = on(Kind::Darwin, &[], &["crash", sub, "/missing.ips"]);
        assert_eq!((code, err.as_str()), (1, "read /missing.ips: open /missing.ips: no such file or directory\n"), "{sub}");
    }
    // Go: TestCrashInspectNoPath.
    let (code, _, err) = on(Kind::Darwin, &[], &["crash", "inspect"]);
    assert_eq!(code, 2);
    assert!(err.starts_with("usage: spectra crash inspect [--json] [--all] [--source-lines] <report.ips>\n"), "{err}");
}

// Go: TestCrashInspectRenders and TestCrashInspectJSON.
#[test]
fn inspect_renders_text_and_json() {
    let files = [("/r/MyApp.ips", INSPECT_SAMPLE_IPS.as_bytes())];
    let (code, out, _) = on(Kind::Darwin, &files, &["crash", "inspect", "/r/MyApp.ips"]);
    assert_eq!(code, 0);
    assert_eq!(
        out,
        "MyApp 2.1  [crash]\n  os:        macOS 15.6.1\n  exception: EXC_BAD_ACCESS (SIGSEGV) — invalid memory access (segmentation fault / bad pointer)\n  reason:    Segmentation fault: 11\n  codes:     0x1, 0x0\n\nThread 0 (com.apple.main-thread)  <-- crashed\n   0  MyApp`main + 42\n"
    );
    let (code, out, _) = on(Kind::Darwin, &files, &["crash", "inspect", "--json", "/r/MyApp.ips"]);
    assert_eq!(code, 0);
    assert!(out.contains(r#""exception": "EXC_BAD_ACCESS (SIGSEGV)""#), "{out}");
}

// Go: TestCrashInspectJSONImagesOnDisk and TestCrashInspectJSONDefaultHasNoSourceLines.
#[test]
fn inspect_json_checks_images_on_disk_without_source_lines() {
    let (code, out, _) = on(Kind::Darwin, &[("/r/frames.ips", FRAMES_IPS)], &["crash", "inspect", "--json", "/r/frames.ips"]);
    assert_eq!(code, 0, "an unmatched subprocess call would fail the fake runner, but nothing runs");
    assert!(out.contains(r#""name": "MyApp","#) && out.contains(r#""image_on_disk": "missing""#), "{out}");
    assert!(out.contains(r#""image_on_disk": "shared_cache""#));
    for k in [r#""resolved_by""#, r#""source_lines_unsupported""#, r#""file""#, r#""line""#] {
        assert!(!out.contains(k), "default JSON contains {k}");
    }
}

// Go: TestCrashInspectSourceLinesUnsupported.
#[test]
fn inspect_source_lines_unsupported_off_macos() {
    let files = [("/r/frames.ips", FRAMES_IPS)];
    let (code, out, _) = on(Kind::Linux, &files, &["crash", "inspect", "--json", "--source-lines", "/r/frames.ips"]);
    assert_eq!(code, 0);
    assert!(out.contains(r#""error": "unsupported_platform""#) && out.contains(r#""os": "linux""#), "{out}");
    assert!(!out.contains(r#""resolved_by": "binary""#) && out.contains(r#""resolved_by": "none""#));
    let (code, out, err) = on(Kind::Linux, &files, &["crash", "inspect", "--source-lines", "/r/frames.ips"]);
    assert_eq!(code, 0);
    assert_eq!(
        err,
        "spectra crash inspect: --source-lines skipped: crash source lines (atos, dSYM lookup): unsupported on host OS (linux)\n"
    );
    assert!(out.contains("crashed"));
}

// Go: TestFrameSource.
#[test]
fn frame_sources() {
    let d = |file: &str, line: i64, column: i64| crashreport::FrameDetail { file: file.into(), line, column, ..Default::default() };
    let th = crashreport::Thread {
        frames: vec!["a".into(), "b".into(), "c".into()],
        frame_details: vec![d("/src/main.swift", 42, 0), d("/src/a.swift", 3, 7), d("", 9, 0)],
        ..Default::default()
    };
    for (i, want) in ["  at /src/main.swift:42", "  at /src/a.swift:3:7", "", ""].iter().enumerate() {
        assert_eq!(frame_source(&th, i), *want, "{i}");
    }
}

// Go: TestCrashInspectLegacy.
#[test]
fn inspect_legacy() {
    let (code, _, err) =
        on(Kind::Darwin, &[("/r/old.crash", b"Process: Foo [1]\nIdentifier: com.example.foo\n")], &["crash", "inspect", "/r/old.crash"]);
    assert_eq!(code, 1);
    assert_eq!(err, "/r/old.crash is a legacy plain-text crash report; spectra decodes modern .ips JSON reports.\n");
}

// Go: TestCrashResourceRenders and TestCrashResourceNonResource.
#[test]
fn resource_renders() {
    let (code, out, _) = on(Kind::Darwin, &[("/r/Helper.ips", RESOURCE_SAMPLE_IPS.as_bytes())], &["crash", "resource", "/r/Helper.ips"]);
    assert_eq!(code, 0);
    assert_eq!(
        out,
        "Helper — resource-limit kill: CPU\n  sustained CPU use tripped the OS CPU-time watchdog over a rolling window (a busy loop or runaway thread), not a fault\n  limit=80%  observed=95%  window=60s\n  detail: CPU (Limit 80% Was 95% over 60s)\n\noffending thread 0 (worker)\n   0  Helper`busyLoop + 3\n"
    );
    let (code, out, _) = on(Kind::Darwin, &[("/r/App.ips", INSPECT_SAMPLE_IPS.as_bytes())], &["crash", "resource", "/r/App.ips"]);
    assert_eq!(code, 0);
    assert_eq!(
        out,
        "MyApp is not a resource-limit kill (exception EXC_BAD_ACCESS (SIGSEGV)).\nUse `spectra crash inspect` for a full decode.\n"
    );
}

// Go: TestRunCrashListNewestFirst, TestRunCrashListShowsFileAndIncident, TestRunCrashListJSON,
// TestRunCrashListEmpty, TestRunCrashListRejectsPositional.
#[test]
fn list_renders() {
    let old = ips_report("OldApp", "2026-01-09 21:20:32.00 -0600", "EXC_BAD_ACCESS");
    let new = ips_report("NewApp", "2026-08-05 10:00:00.00 -0500", "EXC_BREAKPOINT");
    let files = [("/reports/old.ips", old.as_bytes()), ("/reports/new.ips", new.as_bytes()), ("/reports/junk.ips", b"junk")];
    let (code, out, _) = on(Kind::Darwin, &files, &["crash", "list", "--dir", "/reports"]);
    assert_eq!(code, 0);
    assert_eq!(
        out,
        "Crash reports (2 shown of 2, 1 skipped):\n  2026-08-05 10:00  NewApp                       crash    EXC_BREAKPOINT (SIGSEGV)\n      incident INC-NewApp · /reports/new.ips\n  2026-01-09 21:20  OldApp                       crash    EXC_BAD_ACCESS (SIGSEGV)\n      incident INC-OldApp · /reports/old.ips\n"
    );
    let (_, out, _) = on(Kind::Darwin, &files, &["crash", "list", "--json", "--limit", "1", "--dir", "/reports"]);
    assert!(out.starts_with("[\n  {\n    \"time\": \"2026-08-05 10:00:00.00 -0500\",\n    \"process\": \"NewApp\","), "{out}");
    let (code, out, _) = on(Kind::Darwin, &[], &["crash", "list", "--dir", "/none"]);
    assert_eq!((code, out.as_str()), (0, "No crash reports found (0 skipped).\n"));
    let (_, out, _) = on(Kind::Darwin, &[], &["crash", "list", "--json", "--dir", "/none"]);
    assert_eq!(out, "[]\n");
    assert_eq!(on(Kind::Darwin, &[], &["crash", "list", "extra"]).0, 2);
}

#[test]
fn darwin_without_home_asks_for_a_directory() {
    let (code, _, err) = on(Kind::Darwin, &[], &["crash", "oom"]);
    assert_eq!((code, err.as_str()), (1, "spectra crash oom: cannot resolve the home directory; pass --dir\n"));
}

// Go: TestRunCrashOOMRenders, TestRunCrashOOMNone, TestRunCrashOOMRejectsPositional.
#[test]
fn oom_renders() {
    let mem = mem_resource_ips("Hungry", "2026-08-05 10:00:00.00 -0500");
    let seg = ips_report("Fine", "2026-08-05 09:00:00.00 -0500", "EXC_BAD_ACCESS");
    let (code, out, _) =
        on(Kind::Darwin, &[("/r/mem.ips", mem.as_bytes()), ("/r/seg.ips", seg.as_bytes())], &["crash", "oom", "--dir", "/r"]);
    assert_eq!(code, 0);
    assert_eq!(
        out,
        "Memory / OOM kills (1 of 2 report(s)):\n  2026-08-05 10:00  Hungry                   resident memory crossed a high-watermark limit (limit 1500, observed 1620)\n        /r/mem.ips\n"
    );
    let (_, out, _) = on(Kind::Darwin, &[("/r/seg.ips", seg.as_bytes())], &["crash", "oom", "--dir", "/r"]);
    assert_eq!(out, "No memory/OOM kills among 1 report(s).\n");
    let (_, out, _) = on(Kind::Darwin, &[("/r/seg.ips", seg.as_bytes())], &["crash", "oom", "--json", "--dir", "/r"]);
    assert_eq!(out, "null\n", "Go's nil slice");
    assert_eq!(on(Kind::Darwin, &[], &["crash", "oom", "extra"]).0, 2);
}

// Go: TestRunCrashSignaturesRenders, TestRunCrashSignaturesEmpty, TestRunCrashSignaturesRejectsPositional.
#[test]
fn signatures_render() {
    let a = ips_report("MyApp", "2026-08-01 10:00:00.00 -0500", "EXC_BAD_ACCESS");
    let b = ips_report("MyApp", "2026-08-05 10:00:00.00 -0500", "EXC_BAD_ACCESS");
    let (code, out, _) =
        on(Kind::Darwin, &[("/r/a.ips", a.as_bytes()), ("/r/b.ips", b.as_bytes())], &["crash", "signatures", "--dir", "/r"]);
    assert_eq!(code, 0);
    assert_eq!(
        out,
        "Crash signatures (1 distinct, 2 report(s)):\n  [2×] MyApp  EXC_BAD_ACCESS (SIGSEGV)  (no frame)\n        first 2026-08-01 10:00 · last 2026-08-05 10:00 · e.g. /r/b.ips\n"
    );
    let (_, out, _) = on(Kind::Darwin, &[], &["crash", "signatures", "--dir", "/r"]);
    assert_eq!(out, "No crash reports found.\n");
    assert_eq!(on(Kind::Darwin, &[], &["crash", "signatures", "extra"]).0, 2);
}

/// A context over two reports, whose daemon call is cancelled or not.
fn swept_ctx(cancelled: bool) -> Ctx {
    let (a, b) = (
        ips_report("One", "2026-08-05 10:00:00.00 -0500", "EXC_BAD_ACCESS"),
        ips_report("Two", "2026-08-05 11:00:00.00 -0500", "EXC_BAD_ACCESS"),
    );
    let token = spectra_base::proc::CancelToken::new();
    if cancelled {
        token.cancel();
    }
    Ctx { cancel: Some(token), ..ctx_with(MemFs::new(&[("/r/a.ips", a.as_bytes()), ("/r/b.ips", b.as_bytes())]), FakeRunner::new()) }
}

#[test]
fn a_sweep_stops_once_its_call_is_cancelled() {
    let opts = SweepOptions { dir: "/r".into(), limit: 0 };
    let live = collect_list(&swept_ctx(false), &opts).expect("a live call sweeps");
    assert_eq!(live.total, 2);
    assert_eq!(collect_list(&swept_ctx(true), &opts).expect_err("cancelled"), "list reports: context canceled");
    assert_eq!(collect_signatures(&swept_ctx(true), &opts).expect_err("cancelled"), "list reports: context canceled");
    assert_eq!(collect_oom(&swept_ctx(true), &opts).expect_err("cancelled"), "list reports: context canceled");
}

#[test]
fn an_inspect_stops_before_reading_the_images_once_its_call_is_cancelled() {
    let opts = InspectOptions { path: "/r/a.ips".into(), source_lines: false };
    assert_eq!(collect_inspect(&swept_ctx(false), &opts).expect("a live call inspects").process, "One");
    assert_eq!(collect_inspect(&swept_ctx(true), &opts).expect_err("cancelled"), "context canceled");
}
