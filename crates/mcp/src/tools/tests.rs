//! Per-tool deadlines and cancellation over the registry every tool is served from: a call that
//! runs past its deadline or is cancelled stops the commands and sleeps under it.

use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use spectra_base::clock::{Clock, FakeClock, FakeSleeper, Sleeper};
use spectra_base::hostos::Kind;
use spectra_base::proc::{CancelToken, Cmd, FakeRunner, Output, RunError, Runner, match_prefix};
use spectra_cli::api::Ctx;

use super::*;
use crate::ctx::{CallCtx, Cancel, lock, with_deadline};
use crate::result::ToolResult;

/// Blocks every command until its cancel token fires (for at most ten seconds), then fails it as
/// the OS runner fails a child it killed, recording the kill.
#[derive(Default)]
pub(crate) struct BlockingRunner {
    started: Mutex<Option<mpsc::Sender<String>>>,
    killed: Mutex<Vec<String>>,
}

impl BlockingRunner {
    /// A runner and the receiver that hears each command as it starts.
    pub(crate) fn new() -> (Arc<BlockingRunner>, mpsc::Receiver<String>) {
        let (tx, rx) = mpsc::channel();
        (Arc::new(BlockingRunner { started: Mutex::new(Some(tx)), killed: Mutex::default() }), rx)
    }

    pub(crate) fn killed(&self) -> Vec<String> {
        lock(&self.killed).clone()
    }
}

impl Runner for BlockingRunner {
    fn run(&self, cmd: &Cmd) -> Result<Output, RunError> {
        if let Some(tx) = lock(&self.started).as_ref() {
            let _ = tx.send(cmd.display());
        }
        let pause = Cancel::new();
        for _ in 0..2000 {
            if cmd.cancel.as_ref().is_some_and(CancelToken::is_cancelled) {
                lock(&self.killed).push(cmd.display());
                return Err(RunError::Cancelled { cmd: cmd.display() });
            }
            pause.wait_timeout(Duration::from_millis(5));
        }
        Ok(Output::default())
    }
}

pub(crate) fn fake_clock() -> Arc<FakeClock> {
    Arc::new(FakeClock::new("2026-12-08T12:00:00Z".parse().expect("time")))
}

/// The seams of a Linux host with `runner`, `sleeper` and `clock`.
pub(crate) fn ctx(runner: Arc<dyn Runner>, sleeper: Arc<dyn Sleeper>, clock: Arc<FakeClock>) -> Ctx {
    Ctx { os: Kind::Linux, runner, sleeper, clock, ..Ctx::system("dev") }
}

fn raw(s: &str) -> Box<RawValue> {
    RawValue::from_string(s.to_string()).expect("json")
}

/// Runs `tool` on its own thread; the result arrives on the receiver.
fn spawn_call(reg: &Registry, call: &CallCtx, tool: &str, args: &str) -> mpsc::Receiver<ToolResult> {
    let (handler, call, args) = (reg.handler(tool), call.clone(), raw(args));
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(handler(&call, Some(&args)));
    });
    rx
}

#[test]
fn deadlines_are_gos_and_default_to_five_minutes() {
    let secs = |tool: &str, args: Option<&str>| deadline(tool, args.map(raw).as_deref()).expect("a deadline").as_secs();
    assert_eq!(secs("load", None), 60);
    for tool in ["orphans", "lineage", "devices", "owner"] {
        assert_eq!(secs(tool, None), 30, "{tool}");
    }
    assert_eq!(secs("spawns", None), 25, "the default 10s trace plus 15s");
    assert_eq!(secs("spawns", Some(r#"{"duration_seconds":30}"#)), 45);
    assert_eq!(secs("spawns", Some(r#"{"duration_seconds":0}"#)), 25, "invalid arguments fail at once");
    for tool in ["jvm", "process", "snapshot", "db", "idle"] {
        assert_eq!(secs(tool, None), 300, "{tool}");
    }
    assert_eq!(secs("jvm", Some(r#"{"operation":"thread_dump","pid":1}"#)), 300);
}

#[test]
fn explain_is_bounded_by_its_samples_and_interval_plus_five_minutes() {
    let mins = |args: &str| deadline("jvm", Some(&raw(args))).expect("a deadline").as_secs() / 60;
    assert_eq!(mins(r#"{"operation":"explain","pid":1,"samples":6,"interval_millis":60000}"#), 6 + 5);
    assert_eq!(mins(r#"{"operation":"explain","pid":1}"#), 5, "no samples sleep no interval");
    let unset = deadline("jvm", Some(&raw(r#"{"operation":"explain","pid":1,"samples":10}"#))).expect("a deadline");
    assert_eq!(unset, Duration::from_secs(10 + 300), "a second apart when the interval is not positive");
    let huge = deadline(
        "jvm",
        Some(&raw(r#"{"operation":"explain","pid":1,"samples":9223372036854775807,"interval_millis":9223372036854775807}"#)),
    );
    assert!(huge.expect("a deadline") >= Duration::from_secs(300), "saturates instead of overflowing");
}

#[test]
fn a_heap_parse_has_no_deadline_but_other_heap_operations_do() {
    let args = r#"{"operation":"heap_leak_suspects","dest":"/x.hprof","confirm_sensitive":true}"#;
    assert_eq!(deadline("jvm", Some(&raw(args))), None);
    for op in ["heap_dump", "heap_histogram"] {
        assert_eq!(deadline("jvm", Some(&raw(&format!(r#"{{"operation":"{op}","pid":1}}"#)))), Some(DEFAULT_DEADLINE), "{op}");
    }
}

#[test]
fn explain_outlives_the_default_deadline_and_ends_at_its_own() {
    let (runner, started) = BlockingRunner::new();
    let clock = fake_clock();
    let reg = registry(ctx(runner.clone(), Arc::new(FakeSleeper::new()), clock.clone()));
    let done = spawn_call(&reg, &CallCtx::default(), "jvm", r#"{"operation":"explain","pid":42,"samples":6,"interval_millis":60000}"#);
    started.recv_timeout(Duration::from_secs(10)).expect("a JDK command started");

    clock.advance(DEFAULT_DEADLINE + Duration::from_secs(1));
    assert!(done.recv_timeout(Duration::from_millis(200)).is_err(), "explain was cut off at the default five minutes");
    clock.advance(Duration::from_secs(6 * 60));
    let res = done.recv_timeout(Duration::from_secs(5)).expect("an answer past 6 + 5 minutes");
    assert_eq!((res.is_error, res.text().as_str()), (true, "jvm: context deadline exceeded"));
}

#[test]
fn a_call_without_a_deadline_runs_until_cancelled() {
    let clock: Arc<dyn Clock> = fake_clock();
    let call = CallCtx::default();
    let (tx, rx) = mpsc::channel();
    let (c, cl) = (call.clone(), Arc::clone(&clock));
    std::thread::spawn(move || {
        let r = with_deadline(&c, &cl, None, |child| {
            let _ = tx.send(());
            child.cancel.wait_timeout(Duration::from_secs(10));
            child.is_cancelled()
        });
        let _ = tx.send(());
        r
    });
    rx.recv_timeout(Duration::from_secs(5)).expect("started");
    assert!(rx.recv_timeout(Duration::from_millis(100)).is_err(), "no watcher ends it");
    call.cancel.cancel();
    rx.recv_timeout(Duration::from_secs(5)).expect("ends with the client's cancel");
}

#[test]
fn a_panicking_handler_still_stops_and_joins_the_watcher() {
    let clock = fake_clock();
    let dyn_clock: Arc<dyn Clock> = clock.clone();
    let call = CallCtx::default();
    let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        with_deadline(&call, &dyn_clock, Some(Duration::from_secs(60)), |_| -> () { panic!("handler failed") })
    }));
    assert!(out.is_err());
    drop(dyn_clock);
    assert_eq!(Arc::strong_count(&clock), 1, "the watcher thread was joined and released its clock");
}

#[test]
fn a_call_past_its_deadline_answers_and_kills_its_command() {
    let (runner, started) = BlockingRunner::new();
    let clock = fake_clock();
    let reg = registry(ctx(runner.clone(), Arc::new(FakeSleeper::new()), clock.clone()));
    let done = spawn_call(&reg, &CallCtx::default(), "jvm", r#"{"operation":"thread_dump","pid":42}"#);
    assert_eq!(started.recv_timeout(Duration::from_secs(10)).expect("jcmd started"), "jcmd 42 Thread.print");

    clock.advance(DEFAULT_DEADLINE - Duration::from_secs(1));
    assert!(done.recv_timeout(Duration::from_millis(100)).is_err(), "answered before its deadline");
    clock.advance(Duration::from_secs(2));
    let res = done.recv_timeout(Duration::from_secs(5)).expect("an answer soon after the deadline");
    assert!(res.is_error);
    assert_eq!(res.text(), "jvm: context deadline exceeded");
    assert_eq!(runner.killed(), ["jcmd 42 Thread.print"]);
}

#[test]
fn a_named_deadline_bounds_its_tool() {
    let (runner, started) = BlockingRunner::new();
    let clock = fake_clock();
    let reg = registry(Ctx { os: Kind::Darwin, ..ctx(runner.clone(), Arc::new(FakeSleeper::new()), clock.clone()) });
    let done = spawn_call(&reg, &CallCtx::default(), "lineage", r#"{"pid":7}"#);
    let cmd = started.recv_timeout(Duration::from_secs(10)).expect("the process listing started");
    clock.advance(Duration::from_secs(29));
    assert!(done.recv_timeout(Duration::from_millis(100)).is_err(), "answered before its 30s");
    clock.advance(Duration::from_secs(2));
    assert_eq!(done.recv_timeout(Duration::from_secs(5)).expect("answer").text(), "lineage: context deadline exceeded");
    assert_eq!(runner.killed(), [cmd]);
}

#[test]
fn a_cancelled_call_kills_its_command() {
    let (runner, started) = BlockingRunner::new();
    let reg = registry(ctx(runner.clone(), Arc::new(FakeSleeper::new()), fake_clock()));
    let call = CallCtx::default();
    let done = spawn_call(&reg, &call, "jvm", r#"{"operation":"gc_stats","pid":9}"#);
    let cmd = started.recv_timeout(Duration::from_secs(10)).expect("jstat started");
    call.cancel.cancel();
    done.recv_timeout(Duration::from_secs(5)).expect("an answer soon after the cancel");
    assert_eq!(runner.killed(), [cmd]);
}

/// Sleeps for real in each slice it is asked for, cancelling `call` once it has slept `after`.
struct CancellingSleeper {
    call: Cancel,
    after: Duration,
    slept: Mutex<Duration>,
}

impl Sleeper for CancellingSleeper {
    fn sleep(&self, d: Duration) {
        let total = {
            let mut s = lock(&self.slept);
            *s += d;
            *s
        };
        if total >= self.after {
            self.call.cancel();
        }
        Cancel::new().wait_timeout(d);
    }
}

#[test]
fn a_cancelled_call_ends_the_sleep_between_explain_samples() {
    let jdk = FakeRunner::new();
    jdk.on_stdout(match_prefix("jcmd", &[]), "42:\nok\n");
    let call = CallCtx::default();
    let sleeper = Arc::new(CancellingSleeper { call: call.cancel.clone(), after: Duration::from_millis(60), slept: Mutex::default() });
    let reg = registry(ctx(Arc::new(jdk), sleeper.clone(), fake_clock()));
    let done = spawn_call(&reg, &call, "jvm", r#"{"operation":"explain","pid":42,"samples":3,"interval_millis":60000}"#);
    done.recv_timeout(Duration::from_secs(10)).expect("an answer soon after the cancel");
    let slept = *lock(&sleeper.slept);
    assert!(slept >= Duration::from_millis(60) && slept < Duration::from_secs(1), "slept {slept:?} of two 60s intervals");
}

#[test]
fn a_fast_call_answers_as_it_did_without_a_deadline() {
    let jdk = || {
        let r = FakeRunner::new();
        r.on_stdout(match_prefix("jcmd", &["42", "Thread.print"]), "42:\n\"main\" #1\n");
        r
    };
    let clock = fake_clock();
    let args = r#"{"operation":"thread_dump","pid":42}"#;
    let bounded = registry(ctx(Arc::new(jdk()), Arc::new(FakeSleeper::new()), clock.clone()));
    let got = (bounded.handler("jvm"))(&CallCtx::default(), Some(&raw(args)));
    let mut bare = Registry::new();
    let deps = Deps::new(ctx(Arc::new(jdk()), Arc::new(FakeSleeper::new()), clock));
    jvm::register(&mut bare, &deps);
    let want = (bare.handler("jvm"))(&CallCtx::default(), Some(&raw(args)));
    assert!(!got.is_error, "{}", got.text());
    assert_eq!(got.text(), want.text());
}
