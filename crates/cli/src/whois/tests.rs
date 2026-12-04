use std::sync::{Arc, Mutex};

use spectra_base::proc::{Cmd, Output, RunError, Runner};
use spectra_host::process::{FixedProcesses, PS_COLUMNS};
use spectra_macos::xpcattr::{Client, ProcRef, SOURCE_SAMPLE};

use super::*;
use crate::web::tests::{MemFs, run_on};

/// Go's `whoisFixture`.
fn fixture() -> Attribution {
    Attribution {
        pid: 17874,
        name: "OSLogService".into(),
        source: SOURCE_SAMPLE.into(),
        clients: vec![Client {
            pid: 17649,
            name: "Runner".into(),
            weight: 800,
            share: 0.8,
            command_line: "/x/Runner".into(),
            chain: vec![ProcRef { pid: 17491, name: "xcodebuild".into() }],
            launcher: Some(ProcRef { pid: 17491, name: "xcodebuild".into() }),
        }],
    }
}

// Go: TestRunWhoisHuman.
#[test]
fn write_whois_human() {
    let mut out = Vec::new();
    write_whois(&mut out, &fixture()).expect("write");
    let s = String::from_utf8(out).expect("utf8");
    for want in ["OSLogService (17874) busy, driven by Runner (17649), launched by xcodebuild (17491)", "80.0%", "<- xcodebuild (17491)"] {
        assert!(s.contains(want), "missing {want:?} in {s}");
    }
}

// Go: TestRunWhoisNoClients.
#[test]
fn write_whois_no_clients() {
    let mut out = Vec::new();
    write_whois(&mut out, &Attribution { pid: 5, ..Attribution::default() }).expect("write");
    assert!(String::from_utf8(out).expect("utf8").starts_with("No XPC/Mach clients found for pid 5"));
}

/// Answers `ps` with an empty table and `sample` with `sample`, recording each command.
struct Recording {
    sample: Result<Output, String>,
    seen: Mutex<Vec<Cmd>>,
}

impl Runner for Recording {
    fn run(&self, cmd: &Cmd) -> Result<Output, RunError> {
        self.seen.lock().expect("lock").push(cmd.clone());
        if cmd.name == "ps" {
            return Ok(Output::default());
        }
        self.sample.clone().map_err(|m| RunError::Spawn { cmd: cmd.display(), source: std::io::Error::other(m) })
    }
}

fn ctx(sample: Result<Output, String>) -> (Ctx, Arc<Recording>) {
    let r = Arc::new(Recording { sample, seen: Mutex::new(Vec::new()) });
    let ctx = Ctx {
        os: spectra_base::hostos::Kind::Darwin,
        env: Arc::new(spectra_base::env::MapEnv::default()),
        fs: Arc::new(MemFs::default()),
        runner: r.clone(),
        processes: Arc::new(FixedProcesses::default()),
        // A stopped clock, so the whole timeout budget is what `sample` gets.
        clock: Arc::new(spectra_base::clock::FakeClock::new(jiff::Timestamp::UNIX_EPOCH)),
        ..Ctx::system("test")
    };
    (ctx, r)
}

// Go: TestRunWhoisJSONAndErrors.
#[test]
fn run_whois_json_and_errors() {
    let sample = b"Process:  svc [1]\n    9 Thread_1   DispatchQueue_3: com.apple.NSXPCConnection.user.anonymous.42  (serial)\n";
    let (c, _) = ctx(Ok(Output { stdout: sample.to_vec(), ..Output::default() }));
    let (code, out, _) = run_on(&c, &["whois", "--json", "1"]);
    assert_eq!(code, 0);
    assert!(out.contains(r#""source": "sample""#), "{out}");
    assert_eq!(run_on(&c, &["whois"]).0, 2);
    let (code, _, err) = run_on(&c, &["whois", "abc"]);
    assert_eq!((code, err.as_str()), (2, "invalid PID \"abc\"\n"));
    let (c, _) = ctx(Err("boom".into()));
    let (code, _, err) = run_on(&c, &["whois", "5"]);
    assert_eq!((code, err.as_str()), (1, "whois: sample pid 5: boom\n"));
}

// Go: TestRunWhoisSetsDeadline.
#[test]
fn run_whois_sets_deadline() {
    let (c, r) = ctx(Ok(Output::default()));
    run_on(&c, &["whois", "--duration", "5s", "9"]);
    let seen = r.seen.lock().expect("lock");
    let sample = seen.iter().find(|c| c.name == "/usr/bin/sample").expect("sample ran");
    assert_eq!(sample.timeout, Some(Duration::from_secs(20)));
    assert!(seen.iter().any(|c| c.name == "ps" && c.args.iter().any(|a| a == PS_COLUMNS)));
}
