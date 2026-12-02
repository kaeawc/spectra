//! Ports of Go's `spawns_test.go` (`cmd/spectra`): the command over scripted process tables.

use std::cell::Cell;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use spectra_base::clock::{Clock, FakeClock, FakeSleeper};
use spectra_base::gojson::GoTime;
use spectra_host::process::Info;

use super::*;

fn t0() -> GoTime {
    GoTime::utc("2026-01-01T12:00:00Z".parse::<Timestamp>().expect("ts"))
}

fn at(secs: i64) -> GoTime {
    GoTime::utc(t0().instant + SignedDuration::from_secs(secs))
}

fn proc(pid: i64, ppid: i64, command: &str, start: GoTime) -> Info {
    Info { pid, ppid, command: command.into(), start_time: start, ..Info::default() }
}

fn table(with_child: bool) -> Vec<Info> {
    let mut ps = vec![proc(1, 0, "launchd", at(-3600)), proc(100, 1, "zsh", at(-60))];
    if with_child {
        ps.push(proc(200, 100, "make", at(0)));
    }
    ps
}

struct Run {
    code: i32,
    out: String,
    err: String,
}

/// Runs the command over `tables` (cycled), moving the clock a second per collection.
fn run_tables(args: &[&str], tables: Vec<Vec<Info>>) -> Run {
    let clock = Arc::new(FakeClock::new(t0().instant));
    let n = Cell::new(0usize);
    let collect = || {
        clock.advance(std::time::Duration::from_secs(1));
        let i = n.get();
        n.set(i + 1);
        tables[i % tables.len()].clone()
    };
    let interrupted = || false;
    let ctx = Ctx {
        clock: Arc::clone(&clock) as Arc<dyn Clock>,
        sleeper: Arc::new(FakeSleeper::new()),
        tz: jiff::tz::TimeZone::UTC,
        ..Ctx::system("test")
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = {
        let mut cli = Cli::new(&ctx, false, &mut out, &mut err);
        let hooks = Hooks { collect: &collect, interrupted: &interrupted, ctx: &ctx, self_pid: 0 };
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        run_with(&mut cli, &args, &hooks)
    };
    Run { code, out: String::from_utf8(out).expect("utf8"), err: String::from_utf8(err).expect("utf8") }
}

// Go: TestRunSpawnsTextAndJSON.
#[test]
fn text_and_json() {
    let tables = || vec![table(false), table(true), table(false)];
    let r = run_tables(&["--interval", "1s", "--duration", "3s"], tables());
    assert_eq!(r.code, 0, "stderr={:?}", r.err);
    for want in ["START", "EXIT", "make", "zsh < launchd", "Summary: 1 started, 1 exited", "polling misses"] {
        assert!(r.out.contains(want), "text output missing {want:?}:\n{}", r.out);
    }

    let r = run_tables(&["--interval", "1s", "--duration", "3s", "--json"], tables());
    assert_eq!(r.code, 0);
    let lines: Vec<&str> = r.out.trim().split('\n').collect();
    assert_eq!(lines.len(), 3, "2 events + summary:\n{}", r.out);
    let parsed: Vec<serde_json::Value> = lines.iter().map(|l| serde_json::from_str(l).expect("json line")).collect();
    assert!(parsed[2]["type"] == "summary" && parsed[2]["starts"] == 1, "summary line = {}", parsed[2]);
}

// Go: TestRunSpawnsUnknownPID.
#[test]
fn unknown_pid() {
    let r = run_tables(&["--pid", "4242", "--duration", "1h"], vec![vec![proc(1, 0, "launchd", t0())]]);
    assert!(r.code == 1 && r.err.contains("4242 not found"), "exit = {} stderr={:?}", r.code, r.err);
}

// Go: TestRunSpawnsArgValidation.
#[test]
fn arg_validation() {
    for args in [&["--interval", "0"][..], &["--duration", "-1s"], &["--pid", "-2"], &["extra"], &["--interval", "5s", "--duration", "1s"]]
    {
        assert_eq!(run_tables(args, vec![vec![]]).code, 2, "args {args:?}");
    }
}

#[test]
fn event_and_summary_formatting() {
    let e = Event {
        kind: KIND_EXIT,
        time: t0(),
        pid: 7,
        ppid: 1,
        command: "sh".into(),
        chain: vec![],
        lifetime: 1_250_000_000,
        lifetime_err: 0,
    };
    assert_eq!(format_event(&e), "12:00:00.000 EXIT  pid=7 ppid=1 sh  (parents: -)  lived ~1.2s");
    assert_eq!(cut_title("Spawns per parent", 10, 12), "Spawns per parent (top 10 of 12 distinct)");
    assert_eq!(cut_title("Spawns per parent", 3, 3), "Spawns per parent");
}

// ---- --eslogger: the helper's bounded Endpoint Security window ----

fn run_es(args: &[&str], helper: spectra_host::helperclient::RecordedHelper) -> (Run, Vec<(String, serde_json::Value)>) {
    let helper = Arc::new(helper);
    let ctx = Ctx { helper: Arc::clone(&helper) as Arc<dyn spectra_host::helperclient::HelperSource>, ..Ctx::system("test") };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = {
        let mut cli = Cli::new(&ctx, false, &mut out, &mut err);
        let collect = Vec::new;
        let interrupted = || false;
        let hooks = Hooks { collect: &collect, interrupted: &interrupted, ctx: &ctx, self_pid: 0 };
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        run_with(&mut cli, &args, &hooks)
    };
    let run = Run { code, out: String::from_utf8(out).expect("utf8"), err: String::from_utf8(err).expect("utf8") };
    (run, helper.sent())
}

fn answer(result: &str) -> spectra_host::helperclient::RecordedHelper {
    spectra_host::helperclient::RecordedHelper::new(vec![spectra_host::helperclient::Exchange {
        method: "helper.eslogger.sample".into(),
        result: Some(result.into()),
        ..Default::default()
    }])
}

const SAMPLE: &str = r#"{"duration_ms":2000,"max_events":1000,"stop_reason":"duration","events":[
{"type":"exec","time":"2026-12-01T10:00:00Z","seq":1,"pid":100,"ppid":1,"uid":501,"path":"/usr/bin/true","args":["true","-x"]},
{"type":"fork","time":"2026-12-01T10:00:01Z","seq":2,"pid":100,"ppid":1,"uid":501,"path":"/bin/zsh","child_pid":101},
{"type":"exit","time":"2026-12-01T10:00:02Z","seq":3,"pid":101,"ppid":100,"uid":501,"path":"/bin/zsh","status":0}],
"unparsed":0,"oversize":0}"#;

#[test]
fn eslogger_asks_the_helper_for_one_bounded_window() {
    let (r, sent) = run_es(&["--eslogger", "--duration", "2s"], answer(SAMPLE));
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(sent, [("helper.eslogger.sample".to_string(), serde_json::json!({"duration_ms": 2000}))]);
    assert_eq!(
        r.out,
        "2026-12-01T10:00:00Z EXEC  pid=100 ppid=1 true -x\n\
         2026-12-01T10:00:01Z FORK  pid=100 child=101 /bin/zsh\n\
         2026-12-01T10:00:02Z EXIT  pid=101 status=0 /bin/zsh\n\
         \n3 events from eslogger (stopped: duration); 0 unparsed, 0 oversize lines skipped\n"
    );
}

#[test]
fn eslogger_json_is_one_object_per_event_and_a_summary() {
    let (r, _) = run_es(&["--eslogger", "--json", "--duration", "2s"], answer(SAMPLE));
    assert_eq!(r.code, 0, "{}", r.err);
    let lines: Vec<serde_json::Value> = r.out.lines().map(|l| serde_json::from_str(l).expect("json line")).collect();
    assert_eq!(lines.len(), 4);
    assert_eq!(lines[0]["type"], "exec");
    assert_eq!(lines[0]["args"], serde_json::json!(["true", "-x"]));
    assert_eq!(lines[3], serde_json::json!({"source":"eslogger","events":3,"stop_reason":"duration","unparsed":0,"oversize":0}));
}

#[test]
fn eslogger_without_the_helper_says_how_to_install_it() {
    let helper = spectra_host::helperclient::RecordedHelper::new(vec![spectra_host::helperclient::Exchange {
        method: "helper.eslogger.sample".into(),
        error: Some(spectra_host::helperclient::ExchangeError { kind: "unavailable".into(), ..Default::default() }),
        ..Default::default()
    }]);
    let (r, _) = run_es(&["--eslogger"], helper);
    assert_eq!(r.code, 1);
    assert_eq!(r.err, "spawns: --eslogger needs the privileged helper (sudo spectra install-helper)\n");
}

#[test]
fn eslogger_refuses_a_pid_or_a_window_over_the_helper_cap() {
    for args in [&["--eslogger", "--pid", "5"][..], &["--eslogger", "--duration", "61s"][..]] {
        let (r, sent) = run_es(args, answer(SAMPLE));
        assert_eq!(r.code, 2, "{args:?}");
        assert_eq!(r.err, "spawns: --eslogger takes no --pid and a --duration of at most 60s\n");
        assert!(sent.is_empty(), "the helper was called for {args:?}");
    }
}
