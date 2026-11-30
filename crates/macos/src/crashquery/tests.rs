use std::io;

use super::*;
use crate::crashreport::{ResourceKill, Thread};
use crate::testfs::MemFs;

fn ips_report(app: &str, when: &str, exc: &str) -> String {
    format!(
        "{{\"app_name\":\"{app}\",\"timestamp\":\"{when}\",\"bug_type\":\"309\",\"incident_id\":\"INC-{app}\",\"name\":\"{app}\"}}\n{{\"procName\":\"{app}\",\"pid\":1,\"exception\":{{\"type\":\"{exc}\",\"signal\":\"SIGSEGV\"}},\"termination\":{{\"indicator\":\"x\"}},\"faultingThread\":0,\"threads\":[{{\"triggered\":true,\"frames\":[]}}],\"usedImages\":[]}}"
    )
}

fn not_found() -> io::Error {
    io::Error::from_raw_os_error(2)
}

// Go: TestSweepSkipsUnparseable.
#[test]
fn sweep_skips_unparseable() {
    let read = |f: &str| match f {
        "good.ips" => Ok(ips_report("Good", "2026-08-05 10:00:00.00 -0500", "EXC_BAD_ACCESS").into_bytes()),
        "legacy.crash" => Ok(b"Process: Old [1]\n".to_vec()),
        _ => Err(not_found()),
    };
    let files: Vec<String> = ["good.ips", "legacy.crash", "missing.ips"].iter().map(|s| (*s).to_string()).collect();
    let (swept, skipped) = sweep(&files, &read);
    assert_eq!(swept.len(), 1);
    assert_eq!(swept[0].report.process, "Good");
    assert_eq!(skipped, 2, "legacy + missing");
}

fn rep(process: &str, exc: &str, when: &str, frame: &str, incident: &str) -> Swept {
    let report = Report {
        process: process.into(),
        exception: exc.into(),
        time: when.into(),
        incident_id: incident.into(),
        threads: vec![Thread { triggered: true, frames: vec![frame.into()], ..Thread::default() }],
        ..Report::default()
    };
    Swept { file: format!("/r/{incident}.ips"), report }
}

// Go: TestAggregateSignaturesCollapsesRepeats.
#[test]
fn aggregate_signatures_collapses_repeats() {
    let swept = [
        rep("MyApp", "EXC_BAD_ACCESS", "2026-08-01 09:00:00.00 -0500", "MyApp`flush + 1", "a"),
        rep("MyApp", "EXC_BAD_ACCESS", "2026-08-05 15:00:00.00 -0500", "MyApp`flush + 1", "b"),
        rep("MyApp", "EXC_BAD_ACCESS", "2026-08-03 12:00:00.00 -0500", "MyApp`flush + 1", "c"),
        rep("Other", "EXC_CRASH", "2026-08-02 10:00:00.00 -0500", "Other`boom + 9", "d"),
    ];
    let sigs = aggregate_signatures(&swept);
    assert_eq!(sigs.len(), 2);
    let top = &sigs[0];
    assert_eq!((top.count, top.process.as_str()), (3, "MyApp"));
    assert!(top.first.starts_with("2026-08-01") && top.last.starts_with("2026-08-05"), "{top:?}");
    assert_eq!(top.incident, "b", "the last-seen sample is the most recent");
}

// Go: TestAggregateSignaturesNoFrameBucket.
#[test]
fn aggregate_signatures_no_frame_bucket() {
    let r = Report { process: "P".into(), exception: "EXC_CRASH".into(), time: "2026-08-01 09:00:00.00 -0500".into(), ..Report::default() };
    let sigs = aggregate_signatures(&[Swept { file: "/r/x.ips".into(), report: r }]);
    assert_eq!(sigs.len(), 1);
    assert_eq!(sigs[0].top_frame, "(no frame)");
}

#[test]
fn unparsed_time_keeps_the_first_sample() {
    let swept = [rep("P", "E", "never", "f", "a"), rep("P", "E", "later", "f", "b")];
    let sigs = aggregate_signatures(&swept);
    assert_eq!((sigs[0].count, sigs[0].incident.as_str(), sigs[0].first.as_str()), (2, "a", ""));
}

// Go: TestClassifyMemoryKill.
#[test]
fn classify_memory_kills() {
    let resource = |flavor: &str| {
        Some(ResourceKill {
            flavor: flavor.into(),
            explanation: "resident memory crossed a high-watermark limit".into(),
            limit: "1500MB".into(),
            observed: "1620MB".into(),
            ..ResourceKill::default()
        })
    };
    let mem = Report { process: "Hungry".into(), resource: resource("MEMORY"), ..Report::default() };
    let k = classify_memory_kill(&mem).expect("memory kill");
    assert_eq!((k.process.as_str(), k.limit.as_str()), ("Hungry", "1500MB"));
    let seg = Report { process: "App".into(), exception: "EXC_BAD_ACCESS".into(), ..Report::default() };
    assert!(classify_memory_kill(&seg).is_none(), "a segfault is not an OOM kill");
    let cpu = Report { process: "Busy".into(), resource: resource("CPU"), ..Report::default() };
    assert!(classify_memory_kill(&cpu).is_none(), "a CPU EXC_RESOURCE is not an OOM kill");
    let jet = Report { process: "Jetted".into(), bug_type: "298".into(), ..Report::default() };
    assert!(classify_memory_kill(&jet).expect("jetsam").reason.contains("jetsam"));
}

// Go: TestCollectMemoryKillsSortsAndFilters.
#[test]
fn collect_memory_kills_sorts_and_filters() {
    let mem = || Some(ResourceKill { flavor: "MEMORY".into(), explanation: "mem".into(), ..ResourceKill::default() });
    let swept = [
        Swept {
            file: "/r/a.ips".into(),
            report: Report { process: "A".into(), time: "2026-08-01 10:00:00.00 -0500".into(), resource: mem(), ..Report::default() },
        },
        Swept {
            file: "/r/seg.ips".into(),
            report: Report {
                process: "Seg".into(),
                time: "2026-08-02 10:00:00.00 -0500".into(),
                exception: "EXC_BAD_ACCESS".into(),
                ..Report::default()
            },
        },
        Swept {
            file: "/r/b.ips".into(),
            report: Report { process: "B".into(), time: "2026-08-05 10:00:00.00 -0500".into(), resource: mem(), ..Report::default() },
        },
    ];
    let kills = collect_memory_kills(&swept);
    assert_eq!(kills.len(), 2);
    assert_eq!(kills[0].process, "B", "newest first");
}

// Go: TestFindIPSFilesWalksRetiredAndDotfiles.
#[test]
fn find_ips_files_walks_retired_and_dotfiles() {
    let fs = MemFs::new();
    fs.file("/d/App-2026.ips", b"{}".to_vec())
        .file("/d/.hidden-2026.ips", b"{}".to_vec())
        .file("/d/Retired/Old-2026.ips", b"{}".to_vec())
        .file("/d/power.diag", b"{}".to_vec());
    let got = find_ips_files(&fs, "/d");
    assert_eq!(got, ["/d/.hidden-2026.ips", "/d/App-2026.ips", "/d/Retired/Old-2026.ips"]);
    // A root that is a report itself is walked as one file; a symlinked root is not followed.
    fs.link("/link", "/d");
    assert!(find_ips_files(&fs, "/link").is_empty());
    assert_eq!(find_ips_files(&fs, "/d/App-2026.ips"), ["/d/App-2026.ips"]);
}

// Go: TestFindIPSFilesMissingDir.
#[test]
fn find_ips_files_missing_dir() {
    assert!(find_ips_files(&MemFs::new(), "/does-not-exist").is_empty());
    let fs = MemFs::new();
    fs.denied("/d/locked").file("/d/a.ips", b"{}".to_vec());
    assert_eq!(find_ips_files(&fs, "/d"), ["/d/a.ips"], "an unreadable subdirectory is skipped");
}

// Go: TestDefaultDir.
#[test]
fn default_dirs() {
    assert_eq!(default_dir(Kind::Darwin, "/Users/me"), "/Users/me/Library/Logs/DiagnosticReports");
    assert_eq!(default_dir(Kind::Linux, "/home/me"), "");
    assert_eq!(default_dir(Kind::Darwin, ""), "");
}

// Go: TestLoadErrors.
#[test]
fn load_errors() {
    let read = |p: &str| if p == "/r/old.crash" { Ok(b"Process: Old [1]\n".to_vec()) } else { Err(not_found()) };
    assert_eq!(
        load("/r/old.crash", &read).expect_err("legacy"),
        "/r/old.crash is a legacy plain-text crash report; spectra decodes modern .ips JSON reports."
    );
    assert_eq!(load("/r/none.ips", &read).expect_err("missing"), "read /r/none.ips: open /r/none.ips: no such file or directory");
    let dir = |_: &str| Err(io::Error::from_raw_os_error(EISDIR));
    assert_eq!(load("/r", &dir).expect_err("dir"), "read /r: read /r: is a directory");
    let bad = |_: &str| Ok(b"{}\n[".to_vec());
    assert_eq!(load("/r/x.ips", &bad).expect_err("bad"), "parse /r/x.ips: parse body: unexpected end of JSON input");
}

#[test]
fn list_sorts_newest_first_and_limits() {
    let fs = MemFs::new();
    fs.file("/d/a.ips", ips_report("Old", "2026-01-09 21:20:32.00 -0600", "EXC_BAD_ACCESS").into_bytes())
        .file("/d/b.ips", ips_report("New", "2026-08-05 10:00:00.00 -0500", "EXC_BREAKPOINT").into_bytes())
        .file("/d/c.ips", b"not json".to_vec());
    let src = DirSource { fs: &fs, dir: "/d".into() };
    let res = list(&src, 25).expect("list");
    assert_eq!((res.total, res.skipped), (2, 1));
    assert_eq!(res.summaries.iter().map(|s| s.process.as_str()).collect::<Vec<_>>(), ["New", "Old"]);
    assert_eq!(list(&src, 1).expect("list").summaries.len(), 1);
    assert_eq!(list(&src, -1).expect("list").summaries.len(), 2);
}

// Go's `Sweep` returns the context's error between files.
#[test]
fn a_sweep_stops_between_files_once_cancelled() {
    let read = |_: &str| Ok(ips_report("App", "2026-08-05 10:00:00.00 -0500", "EXC_BAD_ACCESS").into_bytes());
    let files: Vec<String> = ["a.ips", "b.ips", "c.ips"].iter().map(|s| (*s).to_string()).collect();
    let seen = std::cell::Cell::new(0);
    let canceled = || {
        seen.set(seen.get() + 1);
        seen.get() > 2
    };
    assert_eq!(sweep_until(&files, &read, &canceled).expect_err("cancelled"), "context canceled");
    assert_eq!(sweep_until(&files, &read, &|| false).expect("runs to the end").0.len(), 3);
}

#[test]
fn the_walk_stops_once_cancelled() {
    let fs = MemFs::new();
    fs.file("/r/a.ips", "x");
    fs.file("/r/b.ips", "x");
    assert_eq!(find_ips_files_until(&fs, "/r", &|| false).len(), 2);
    assert!(find_ips_files_until(&fs, "/r", &|| true).is_empty());
}
