use std::sync::{Arc, Mutex};

use spectra_base::clock::FakeClock;
use spectra_base::proc::{FakeRunner, Output, match_exact, match_prefix};

use super::*;
use crate::testfs::MemFs;

/// Go's `cmd/spectra/testdata/sample_report.txt`, recorded from the Go build (removed).
const SAMPLE_REPORT: &str = include_str!("../../testdata/nativeprofile/sample_report.txt");
const TEMP: &str = "/tmp/spectra-1.sample.txt";

fn fixture(fs: MemFs) -> FixtureFiles {
    FixtureFiles {
        reads: Box::new(fs),
        temp: TEMP.into(),
        create_error: None,
        write_errors: BTreeMap::new(),
        log: Arc::new(Mutex::new(Vec::new())),
    }
}

fn clock() -> FakeClock {
    FakeClock::new("2026-11-23T15:00:00Z".parse().expect("time"))
}

#[test]
fn go_lossy_replaces_each_invalid_byte() {
    assert_eq!(go_lossy(b"ok \xe2\x80 x"), "ok \u{fffd}\u{fffd} x");
    assert_eq!(go_lossy("日本".as_bytes()), "日本");
    assert_eq!(go_lossy(b"\xff"), "\u{fffd}");
}

// Go: TestSampleJSONShape (cmd/spectra), the report-building half.
#[test]
fn build_sample_report_shape() {
    let res = SampleResult {
        pid: 412,
        taken_at: GoTime::utc("2023-11-14T22:13:20Z".parse().expect("time")),
        duration_ms: 2000,
        interval_ms: 10,
        output: SAMPLE_REPORT.as_bytes().to_vec(),
    };
    let rep = build_sample_report(&res);
    assert_eq!((rep.pid, rep.process.as_str(), rep.duration_ms, rep.interval_ms), (412, "Finder", 2000, 10));
    assert_eq!((rep.total_samples, rep.stack_count, rep.stacks.len()), (130, 4, 4));
    let top = &rep.stacks[0];
    assert_eq!((top.count, top.frames.last().map(String::as_str), top.percent), (70, Some("mach_msg2_trap"), 53.85));
    assert!(rep.main_thread.found, "{:?}", rep.main_thread);
}

#[test]
fn build_sample_report_caps_stacks_and_keeps_the_count() {
    let mut report = String::from("Call graph:\n    600 Thread_1\n");
    for i in 0..60 {
        report.push_str(&format!("      10 leaf{i:02}  (in App) + 1  [0x{i:x}]\n"));
    }
    let rep = build_sample_report(&SampleResult { output: report.into_bytes(), ..SampleResult::default() });
    assert_eq!((rep.stack_count, rep.stacks.len(), rep.total_samples), (60, SAMPLE_TOP_STACKS, 600));
    assert_eq!(rep.stacks[0].percent, 1.67);
    assert!(rep.process.is_empty() && !rep.main_thread.found);
    let empty = build_sample_report(&SampleResult::default());
    assert_eq!((empty.stacks.len(), empty.total_samples), (0, 0));
    assert!(String::from_utf8(gojson::to_vec(&empty).expect("json")).expect("utf8").contains(r#""stacks":[]"#));
}

#[test]
fn sample_captures_through_the_temp_file_and_removes_it() {
    let fs = MemFs::new();
    fs.file(TEMP, SAMPLE_REPORT);
    let files = fixture(fs);
    let runner = FakeRunner::new();
    runner.on_stdout(match_exact("sample", &["412", "2", "5", "-file", TEMP]), "Sampling process 412 for 2 seconds\n");
    let clock = clock();
    let seams = Seams { os: Kind::Darwin, runner: &runner, clock: &clock, files: &files };
    let opts = SampleOptions { pid: 412, duration: seconds(2), interval_ms: 5, ..SampleOptions::default() };
    let (res, rep) = sample(&seams, opts).expect("sample");
    assert_eq!(res.output, SAMPLE_REPORT.as_bytes());
    assert_eq!((res.duration_ms, res.interval_ms, rep.process.as_str()), (2000, 5, "Finder"));
    assert_eq!(res.taken_at, GoTime::utc(clock.now()));
    let ops: Vec<(String, String)> = files.ops().into_iter().map(|o| (o.op, o.path)).collect();
    assert_eq!(ops, [("create_temp".to_string(), TEMP.to_string()), ("remove".into(), TEMP.into())]);
}

#[test]
fn sample_keeps_raw_bytes_and_defaults_like_go() {
    let fs = MemFs::new();
    fs.file(TEMP, b"Call graph:\n    1 Thread_1 \xff\n".to_vec());
    let files = fixture(fs);
    let runner = FakeRunner::new();
    // A zero duration and interval become one second and 10 ms.
    runner.on_stdout(match_exact("sample", &["7", "1", "10", "-file", TEMP]), "");
    let clock = clock();
    let seams = Seams { os: Kind::Darwin, runner: &runner, clock: &clock, files: &files };
    let res = capture_sample(&seams, SampleOptions { pid: 7, ..SampleOptions::default() }).expect("capture");
    assert_eq!(res.output, b"Call graph:\n    1 Thread_1 \xff\n");
    assert_eq!((res.duration_ms, res.interval_ms), (1000, 10));
}

#[test]
fn sample_errors_are_go_texts() {
    let clock = clock();
    let runner = FakeRunner::new();
    runner.on(
        match_prefix("sample", &["9"]),
        Output { exit_code: 255, stderr: b"sample cannot examine process 9".to_vec(), ..Output::default() },
    );
    runner.on_error(match_prefix("sample", &["8"]), "exec: \"sample\": executable file not found in $PATH");
    runner.on_stdout(match_prefix("sample", &["6"]), "");
    let files = fixture(MemFs::new());
    let seams = Seams { os: Kind::Darwin, runner: &runner, clock: &clock, files: &files };
    let opts = |pid| SampleOptions { pid, duration: seconds(1), interval_ms: 10, ..SampleOptions::default() };
    assert_eq!(sample(&seams, opts(9)).expect_err("error"), "sample failed for PID 9: sample pid 9: exit status 255");
    assert_eq!(
        sample(&seams, opts(8)).expect_err("error"),
        "sample failed for PID 8: sample pid 8: exec: \"sample\": executable file not found in $PATH"
    );
    assert_eq!(
        sample(&seams, opts(6)).expect_err("error"),
        format!("sample failed for PID 6: sample pid 6: read sample report: open {TEMP}: no such file or directory")
    );
    let failing =
        FixtureFiles { create_error: Some("createtemp /tmp/spectra-*.sample.txt: permission denied".into()), ..fixture(MemFs::new()) };
    let seams = Seams { files: &failing, ..seams };
    assert_eq!(
        host_sample_capture(&seams, 5, 1).expect_err("error"),
        "sample pid 5: sample report file: createtemp /tmp/spectra-*.sample.txt: permission denied"
    );
    assert!(failing.ops().is_empty(), "nothing ran: {:?}", failing.ops());
}

#[test]
fn capture_spindump_runs_absolute_tools_and_reads_root_answers() {
    let runner = FakeRunner::new();
    runner.on(
        match_exact(SPINDUMP_BIN, &["1", "2", "-stdout"]),
        Output { stdout: b"report ".to_vec(), stderr: b"tail".to_vec(), ..Output::default() },
    );
    runner.on_stdout(match_exact(SUDO_BIN, &[SPINDUMP_BIN, "2", "3", "-stdout"]), "sudo report");
    runner.on(
        match_exact(SPINDUMP_BIN, &["3", "2", "-stdout"]),
        Output { stderr: b"spindump must be run as root\n".to_vec(), exit_code: 1, ..Output::default() },
    );
    runner.on_stdout(match_exact(SPINDUMP_BIN, &["4", "2", "-stdout"]), "note: must be run as root\n");
    runner.on(match_exact(SPINDUMP_BIN, &["5", "2", "-stdout"]), Output { exit_code: 2, ..Output::default() });
    runner.on_error(match_exact(SPINDUMP_BIN, &["6", "2", "-stdout"]), "spindump: must be run as root");
    runner.on_error(match_exact(SPINDUMP_BIN, &["7", "2", "-stdout"]), "fork/exec /usr/sbin/spindump: no such file or directory");
    assert_eq!(capture_spindump(&runner, 1, 2, false).expect("capture"), b"report tail");
    assert_eq!(capture_spindump(&runner, 2, 3, true).expect("sudo"), b"sudo report");
    let root = "spindump requires root — re-run with --sudo (or as root)";
    for pid in [3, 4, 6] {
        assert_eq!(capture_spindump(&runner, pid, 2, false).expect_err("error"), root, "pid {pid}");
    }
    assert_eq!(capture_spindump(&runner, 5, 2, false).expect_err("error"), "spindump capture failed: exit status 2");
    assert_eq!(
        capture_spindump(&runner, 7, 2, false).expect_err("error"),
        "spindump capture failed: fork/exec /usr/sbin/spindump: no such file or directory"
    );
}

#[test]
fn spindump_reads_input_or_captures() {
    let fs = MemFs::new();
    fs.file("/r/report.txt", "Duration: 2.0s\n\nProcess: Foo [4012]\n  100  Thread_1\n    100  main + 1 (Foo + 1) [0x1]\n");
    let runner = FakeRunner::new();
    let opts = SpindumpOptions { input: "/r/report.txt".into(), ..SpindumpOptions::default() };
    let (raw, rep) = spindump(&fs, &runner, &opts).expect("input");
    assert!(raw.starts_with(b"Duration"));
    assert_eq!(rep.duration, "2.0s");
    assert!(runner.calls().is_empty());
    let missing = SpindumpOptions { input: "/r/none.txt".into(), ..SpindumpOptions::default() };
    assert_eq!(
        spindump(&fs, &runner, &missing).expect_err("error"),
        "spindump: read /r/none.txt: open /r/none.txt: no such file or directory"
    );
}

const FG_SAMPLE: &str = "Call graph:
    100 Thread_1   main-thread
      100 start  (in dyld) + 1  [0x1]
        100 main  (in App) + 2  [0x2]
          100 work  (in App) + 3  [0x3]
";

// Go: TestRunFlamegraphCapture / TestRunFlamegraphInput / TestRunFlamegraphCaptureError /
// TestRunFlamegraphNoStacks (cmd/spectra), the library half.
#[test]
fn flamegraph_writes_the_svg_to_its_default_path() {
    let fs = MemFs::new();
    fs.file("/s.txt", FG_SAMPLE);
    let files = fixture(MemFs::new());
    let capture = |pid: i64, secs: i64| -> Result<Vec<u8>, String> {
        assert_eq!((pid, secs), (4012, 2));
        Ok(FG_SAMPLE.as_bytes().to_vec())
    };
    let rep = flamegraph(&fs, &files, &capture, &FlamegraphOptions { pid: 4012, duration_sec: 2, ..FlamegraphOptions::default() })
        .expect("capture");
    assert_eq!((rep.svg.as_str(), rep.stack_count), ("4012.flamegraph.svg", 1));
    let written = &files.ops()[0];
    assert_eq!((written.op.as_str(), written.path.as_str(), written.mode.as_str()), ("write", "4012.flamegraph.svg", "0644"));
    assert!(written.data.starts_with("<svg") && written.data.contains("flamegraph: pid 4012 (2s)") && written.data.contains("work"));

    let rep =
        flamegraph(&fs, &files, &capture, &FlamegraphOptions { input: "/s.txt".into(), ..FlamegraphOptions::default() }).expect("input");
    assert_eq!(rep.svg, "/s.txt.flamegraph.svg");
    let rep = flamegraph(
        &fs,
        &files,
        &capture,
        &FlamegraphOptions { input: "/s.txt".into(), out: "/g.svg".into(), ..FlamegraphOptions::default() },
    )
    .expect("out");
    assert_eq!(rep.svg, "/g.svg");
}

#[test]
fn flamegraph_errors_are_go_texts() {
    let fs = MemFs::new();
    fs.file("/empty.txt", "no call graph here\n");
    let mut files = fixture(MemFs::new());
    let failing = |_: i64, _: i64| -> Result<Vec<u8>, String> { Err("sample pid 9: exit status 1".into()) };
    let none = |_: i64, _: i64| -> Result<Vec<u8>, String> { Ok(b"no call graph here\n".to_vec()) };
    let opts = FlamegraphOptions { pid: 9, duration_sec: 2, ..FlamegraphOptions::default() };
    assert_eq!(
        flamegraph(&fs, &files, &failing, &opts).expect_err("error"),
        "flamegraph: capture failed for PID 9: sample pid 9: exit status 1"
    );
    assert_eq!(
        flamegraph(&fs, &files, &none, &opts).expect_err("error"),
        "flamegraph: no stacks found in the sample (was it a Call graph report?)"
    );
    let missing = FlamegraphOptions { input: "/none".into(), ..FlamegraphOptions::default() };
    assert_eq!(
        flamegraph(&fs, &files, &none, &missing).expect_err("error"),
        "flamegraph: read /none: open /none: no such file or directory"
    );
    let ok = |_: i64, _: i64| -> Result<Vec<u8>, String> { Ok(FG_SAMPLE.as_bytes().to_vec()) };
    files.write_errors.insert("/ro/g.svg".into(), "open /ro/g.svg: permission denied".into());
    let denied = FlamegraphOptions { out: "/ro/g.svg".into(), ..opts };
    assert_eq!(flamegraph(&fs, &files, &ok, &denied).expect_err("error"), "flamegraph: write /ro/g.svg: open /ro/g.svg: permission denied");
    assert_eq!(files.ops().last().map(|o| o.error.as_str()), Some("open /ro/g.svg: permission denied"));
}

#[test]
fn file_ops_hex_encode_non_utf8_writes() {
    let op = FileOp::write("/x", b"ok\xe2\x80", 0o600, "");
    assert_eq!((op.data.as_str(), op.data_hex.as_str(), op.mode.as_str()), ("", "6f6be280", "0600"));
    assert_eq!(FileOp::write("/x", b"text", 0o644, "").data, "text");
}

#[test]
fn host_files_create_read_write_and_remove() {
    let dir = std::env::temp_dir().join(format!("spectra-nativeprofile-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let env = spectra_base::env::MapEnv::new([("TMPDIR", format!("{}/", dir.display()))]);
    let files = HostFiles { env: Arc::new(env) };
    let path = files.create_temp("spectra-*.sample.txt").expect("temp");
    assert!(path.starts_with(&format!("{}/spectra-", dir.display())) && path.ends_with(".sample.txt"), "{path}");
    assert_eq!(files.read_report(&path).expect("read"), b"");
    files.write_file(&path, b"report", 0o600).expect("write");
    assert_eq!(files.read_report(&path).expect("read"), b"report");
    files.remove(&path).expect("remove");
    assert_eq!(files.read_report(&path).expect_err("error"), format!("open {path}: no such file or directory"));
    assert_eq!(files.remove(&path).expect_err("error"), format!("remove {path}: no such file or directory"));
    let missing_dir = format!("{}/none/x.svg", dir.display());
    assert_eq!(files.write_file(&missing_dir, b"x", 0o644).expect_err("error"), format!("open {missing_dir}: no such file or directory"));
    let bad = HostFiles { env: Arc::new(spectra_base::env::MapEnv::new([("TMPDIR", format!("{}/none", dir.display()))])) };
    assert_eq!(
        bad.create_temp("spectra-*.sample.txt").expect_err("error"),
        format!("createtemp {}/none/spectra-*.sample.txt: no such file or directory", dir.display())
    );
    std::fs::remove_dir(&dir).expect("cleanup");
}

/// A tool that outlives the capture's deadline.
struct Slow;

impl Runner for Slow {
    fn run(&self, cmd: &Cmd) -> Result<spectra_base::proc::Output, RunError> {
        Err(RunError::TimedOut { cmd: cmd.display(), after: Duration::from_secs(6) })
    }
}

#[test]
fn a_sample_past_its_deadline_is_killed_as_go_reports_it() {
    let clock = clock();
    let files = fixture(MemFs::new());
    let seams = Seams { os: Kind::Darwin, runner: &Slow, clock: &clock, files: &files };
    assert_eq!(host_sample_capture(&seams, 61, 1).expect_err("error"), "sample pid 61: signal: killed");
}
