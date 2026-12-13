//! Ports of `internal/services/services_test.go`, plus the walk and value rules `list` relies on.

use spectra_base::proc::{FakeRunner, Output, match_exact};

use super::*;
use crate::testfs::MemFs;

const LAUNCHCTL_LIST_FIXTURE: &str =
    "PID\tStatus\tLabel\n-\t0\tcom.apple.backupd-auto\n123\t0\tcom.example.running\n-\t-9\tcom.example.exited\n";

fn now() -> Timestamp {
    Timestamp::from_second(100).expect("time")
}

// Go: TestParseLaunchctlList.
#[test]
fn parse_launchctl_list_reads_rows() {
    let jobs = parse_launchctl_list(LAUNCHCTL_LIST_FIXTURE.as_bytes());
    assert_eq!(jobs.len(), 3);
    assert_eq!((jobs[0].label.as_str(), jobs[0].pid, jobs[0].last_exit_status), ("com.apple.backupd-auto", 0, 0));
    assert_eq!(jobs[1].pid, 123);
    assert_eq!(jobs[2].last_exit_status, -9);
    assert_eq!(jobs[0].domain, "loaded");
}

#[test]
fn launchctl_ints_clamp_like_parse_int() {
    assert_eq!(parse_launchctl_int("-"), 0);
    assert_eq!(parse_launchctl_int("x1"), 0);
    assert_eq!(parse_launchctl_int("99999999999"), i32::MAX);
    assert_eq!(parse_launchctl_int("-99999999999999999999"), i32::MIN);
    assert_eq!(parse_launchctl_int("+7"), 7);
}

// Go: TestListMergesLaunchctlAndPlists.
#[test]
fn list_merges_launchctl_and_plists() {
    let fs = MemFs::new();
    fs.file(
        "/d/com.apple.backupd-auto.plist",
        r#"<?xml version="1.0"?><plist version="1.0"><dict>
<key>Label</key><string>com.apple.backupd-auto</string>
<key>Program</key><string>/System/Library/CoreServices/backupd.bundle/Contents/Resources/backupd-helper</string>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><false/>
<key>StartInterval</key><integer>3600</integer>
<key>WatchPaths</key><array><string>/Volumes</string></array>
</dict></plist>"#,
    );
    let runner = FakeRunner::new();
    runner.on_stdout(match_exact("/bin/launchctl", &["list"]), LAUNCHCTL_LIST_FIXTURE);
    let tz = TimeZone::UTC;
    let deps = Deps { fs: &fs, runner: &runner, tz: &tz, now: now() };
    let inv = list(&deps, &Options { domain: "system".into(), plist_dirs: vec!["/d".into()], os: Kind::Darwin, ..Options::default() });
    assert_eq!(inv.jobs().len(), 1, "{:?}", inv.jobs);
    let job = &inv.jobs()[0];
    assert_eq!(job.label, "com.apple.backupd-auto");
    assert!(!job.plist_path.is_empty() && !job.plist_mtime.is_zero(), "{job:?}");
    assert!(job.run_at_load && job.start_interval == 3600 && job.watch_paths.len() == 1, "{job:?}");
    assert_eq!(inv.collected_at, GoTime::utc(now()));
}

// Go: TestJobFromPlistParsesKeepAliveDict.
#[test]
fn job_from_plist_parses_keep_alive_dict() {
    let mut root = BTreeMap::new();
    root.insert("Label".to_string(), Value::String("com.example.agent".into()));
    root.insert("KeepAlive".to_string(), Value::Dict([("SuccessfulExit".to_string(), Value::Bool(false))].into_iter().collect()));
    root.insert("ProgramArguments".to_string(), Value::Array(vec![Value::String("/usr/bin/true".into()), Value::String("--flag".into())]));
    let job = job_from_plist(&root, "/tmp/com.example.agent.plist", "user", GoTime::utc(now()));
    assert!(job.keep_alive);
    assert_eq!(job.program_arguments, vec!["/usr/bin/true", "--flag"]);
}

// Go: TestIsLoadedWithRunner.
#[test]
fn is_loaded_with_runner_prints_the_domain_service() {
    let runner = FakeRunner::new();
    runner.on(
        match_exact("/bin/launchctl", &["print", "system/com.apple.backupd-auto"]),
        Output { stdout: b"service".to_vec(), ..Output::default() },
    );
    assert!(is_loaded_with_runner(&runner, "system", "com.apple.backupd-auto"));
    let calls = runner.calls();
    assert_eq!(calls[0].name, "/bin/launchctl");
    assert_eq!(calls[0].args, vec!["print", "system/com.apple.backupd-auto"]);
    assert!(!is_loaded_with_runner(&runner, "system", ""));
    assert!(!is_loaded_with_runner(&runner, "user", "gui/501/x"), "an unanswered print is not loaded");
    assert_eq!(runner.calls().last().map(|c| c.args.clone()), Some(vec!["print".to_string(), "gui/501/x".to_string()]));
}

#[test]
fn walk_stops_at_the_first_unreadable_directory_and_skips_symlinks() {
    let fs = MemFs::new();
    let plist = |label: &str| format!("<plist><dict><key>Label</key><string>{label}</string></dict></plist>");
    fs.file("/d/a/one.plist", plist("one"));
    fs.denied("/d/b");
    fs.file("/d/c/three.plist", plist("three"));
    fs.link("/d/link.plist", "/d/a/one.plist");
    fs.file("/e/z.plist", plist("z"));
    fs.file("/e/notes.txt", "x");
    let runner = FakeRunner::new();
    let tz = TimeZone::UTC;
    let deps = Deps { fs: &fs, runner: &runner, tz: &tz, now: now() };
    let inv = list(
        &deps,
        &Options {
            domain: "all".into(),
            plist_dirs: vec!["/d".into(), "/missing".into(), "/e".into()],
            os: Kind::Darwin,
            ..Options::default()
        },
    );
    let labels: Vec<&str> = inv.jobs().iter().map(|j| j.label.as_str()).collect();
    // /d/b fails to list, so /d/c is never reached; the symlinked plist is still read.
    assert_eq!(labels, vec!["one", "z"]);
}

#[test]
fn filter_keeps_matching_jobs() {
    let jobs = vec![
        LaunchJob { label: "com.Example.A".into(), pid: 3, ..LaunchJob::default() },
        LaunchJob { label: "com.other".into(), on_demand: true, ..LaunchJob::default() },
    ];
    assert_eq!(Filter::default().apply(jobs.clone()).len(), 2);
    assert_eq!(Filter { label: "EXAMPLE".into(), ..Filter::default() }.apply(jobs.clone())[0].label, "com.Example.A");
    assert_eq!(Filter { running: true, ..Filter::default() }.apply(jobs.clone()).len(), 1);
    assert_eq!(Filter { on_demand: true, ..Filter::default() }.apply(jobs)[0].label, "com.other");
    assert!(valid_domain("") && valid_domain("all") && !valid_domain("gui"));
}

#[test]
fn plist_values_follow_go_conversions() {
    let mut root = BTreeMap::new();
    root.insert("Label".to_string(), Value::Int(5));
    root.insert("StartInterval".to_string(), Value::String("600".into()));
    root.insert("StartCalendarInterval".to_string(), Value::Dict([("Minute".to_string(), Value::Int(30))].into_iter().collect()));
    root.insert("WatchPaths".to_string(), Value::String("/etc/x".into()));
    let job = job_from_plist(&root, "/p", "system", GoTime::zero());
    assert_eq!((job.label.as_str(), job.start_interval, job.start_calendar.as_str()), ("5", 600, r#"{"Minute":30}"#));
    assert_eq!(job.watch_paths, vec!["/etc/x"]);
    root.insert("StartInterval".to_string(), Value::Float(2.5));
    assert_eq!(job_from_plist(&root, "/p", "system", GoTime::zero()).start_interval, 0);
    assert_eq!(gopath_ext("/a.b/c"), "");
    assert_eq!(gopath_ext("/a/c.plist"), ".plist");
}
