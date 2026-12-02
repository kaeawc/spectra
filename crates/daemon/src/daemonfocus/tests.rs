use super::*;
use crate::hostwatch::FixedSys;
use crate::testutil::{RunningServer, ShortDir};
use spectra_base::clock::FakeClock;
use spectra_base::logger::{Capture, Level};
use spectra_base::proc::{Cmd, Output, RunError};

fn at(secs: i64) -> GoTime {
    GoTime::utc(jiff::Timestamp::from_second(secs).expect("ts"))
}

fn row(pid: i64, start_sec: i64) -> SysProc {
    SysProc { pid, ppid: 1, uid: 501, comm: format!("p{pid}"), start_sec, start_usec: 0, known: true }
}

fn app(pid: i64) -> FocusedApp {
    FocusedApp { pid, bundle_id: format!("com.example.{pid}"), name: format!("App{pid}"), path: String::new() }
}

fn stamps(r: &Recorded) -> Vec<(i64, i64, i64)> {
    r.processes.iter().map(|s| (s.pid, s.start_time.instant.as_second(), s.last_focused_at.instant.as_second())).collect()
}

#[test]
fn an_activation_stamps_the_new_app_and_the_one_it_replaces() {
    let t = Tracker::default();
    let procs = [row(10, 1), row(20, 2)];
    t.activated(app(10), &procs, at(100));
    t.activated(app(20), &procs, at(150));
    let r = t.answer(at(200));
    assert_eq!(r.focused, Some(app(20)));
    // 10 was focused until 150; 20 is focused now.
    assert_eq!(stamps(&r), vec![(10, 1, 150), (20, 2, 200)]);
}

#[test]
fn refocusing_overwrites_the_stamp_rather_than_keeping_history() {
    let t = Tracker::default();
    let procs = [row(10, 1), row(20, 2)];
    for (pid, when) in [(10, 100), (20, 110), (10, 120), (20, 130)] {
        t.activated(app(pid), &procs, at(when));
    }
    assert_eq!(t.len(), 2);
    assert_eq!(stamps(&t.answer(at(140))), vec![(10, 1, 130), (20, 2, 140)]);
}

#[test]
fn an_app_whose_start_time_is_unknown_is_focused_but_not_stamped() {
    let t = Tracker::default();
    t.activated(app(10), &[row(20, 2)], at(100));
    let r = t.answer(at(200));
    assert_eq!(r.focused, Some(app(10)));
    assert!(r.processes.is_empty());
}

#[test]
fn exited_and_reused_pids_lose_their_stamps() {
    let t = Tracker::default();
    t.activated(app(10), &[row(10, 1), row(20, 2)], at(100));
    t.activated(app(20), &[row(10, 1), row(20, 2)], at(110));
    // 10 exited; 20 exited and its pid was reused by a process started later.
    t.prune(&[row(20, 500)]);
    let r = t.answer(at(120));
    assert!(t.is_empty());
    assert_eq!(r.focused, None);
}

/// One scripted answer: output, or a failure to start.
type Answer = Result<Output, String>;

/// Answers `lsappinfo` calls from per-command queues: each call takes the next answer for its
/// arguments, and the last one repeats. An unscripted command fails to start.
#[derive(Default)]
struct SeqRunner {
    answers: Mutex<BTreeMap<Vec<String>, Vec<Answer>>>,
    calls: Mutex<Vec<Vec<String>>>,
}

impl SeqRunner {
    fn on(&self, args: &[&str], answers: Vec<Answer>) {
        let key = args.iter().map(|a| a.to_string()).collect();
        self.answers.lock().expect("answers").insert(key, answers);
    }

    fn calls(&self) -> Vec<Vec<String>> {
        self.calls.lock().expect("calls").clone()
    }
}

impl Runner for SeqRunner {
    fn run(&self, cmd: &Cmd) -> Result<Output, RunError> {
        assert_eq!(cmd.name, lsappinfo::PROGRAM);
        assert!(cmd.timeout.is_some_and(|t| t <= Duration::from_secs(1)), "unbounded {cmd:?}");
        self.calls.lock().expect("calls").push(cmd.args.clone());
        let mut answers = self.answers.lock().expect("answers");
        let queue = answers.get_mut(&cmd.args).filter(|q| !q.is_empty());
        let answer = match queue {
            Some(q) if q.len() > 1 => q.remove(0),
            Some(q) => q[0].clone(),
            None => Err("not scripted".to_string()),
        };
        answer.map_err(|m| RunError::Spawn { cmd: cmd.display(), source: std::io::Error::other(m) })
    }
}

fn out(stdout: &str) -> Answer {
    Ok(Output { stdout: stdout.as_bytes().to_vec(), ..Output::default() })
}

fn asn(pid: i64) -> String {
    format!("ASN:0x0-0x{pid:x}0:")
}

/// `lsappinfo` describing apps `pids` by their ASNs, and `front` answering `fronts` in turn.
fn lsappinfo_with(fronts: Vec<Answer>, pids: &[i64]) -> SeqRunner {
    let r = SeqRunner::default();
    r.on(&["front"], fronts);
    for &pid in pids {
        let a = asn(pid);
        r.on(&["info", "-only", "pid", &a], vec![out(&format!("\"pid\"={pid}\n"))]);
        r.on(&["info", "-only", "bundlepath", &a], vec![out("\"LSBundlePath\"=[ NULL ]\n")]);
        r.on(&["info", "-only", "executablepath", &a], vec![out("\"LSExecutablePath\"=[ NULL ]\n")]);
        r.on(&["info", "-only", "bundleid", &a], vec![out(&format!("\"CFBundleIdentifier\"=\"com.example.{pid}\"\n"))]);
        r.on(&["info", "-only", "name", &a], vec![out(&format!("\"LSDisplayName\"=\"App{pid}\"\n"))]);
    }
    r
}

fn fronts(pids: &[i64]) -> Vec<Answer> {
    pids.iter().map(|&p| out(&format!("{}\n", asn(p)))).collect()
}

/// A service on `runner`, its clock (starting at 1000 s) and its log.
fn service(os: Kind, runner: Arc<SeqRunner>, procs: Vec<SysProc>) -> (Arc<Service>, Arc<FakeClock>, Arc<Capture>) {
    let clock = Arc::new(FakeClock::new(jiff::Timestamp::from_second(1000).expect("ts")));
    let logged = Arc::new(Capture::new(Level::Debug));
    let svc = Service::new(Options {
        os,
        sys: Arc::new(FixedSys { darwin_processes: Some(procs), ..FixedSys::default() }),
        clock: clock.clone(),
        watcher: Arc::new(LsappinfoWatcher::new(runner)),
        logger: logged.clone(),
        tick: Duration::from_millis(1),
    });
    (svc, clock, logged)
}

/// Ticks once per second of the fake clock, starting at 1000 s.
fn ticks(svc: &Service, clock: &FakeClock, n: usize) {
    for _ in 0..n {
        svc.tick();
        clock.advance(Duration::from_secs(1));
    }
}

#[test]
fn a_sequence_of_front_apps_becomes_activations() {
    let runner = Arc::new(lsappinfo_with(fronts(&[10, 10, 20, 20, 10]), &[10, 20]));
    let (svc, clock, logged) = service(Kind::Darwin, Arc::clone(&runner), vec![row(10, 1), row(20, 2)]);
    ticks(&svc, &clock, 5);
    let r = svc.tracker().answer(at(2000));
    assert_eq!(r.focused, Some(app(10)));
    // 20 came to the front at 1002 and left at 1004; 10 is in front now.
    assert_eq!(stamps(&r), vec![(10, 1, 2000), (20, 2, 1004)]);
    assert!(logged.records().is_empty());
    // Each app is described once per stint in front; the other ticks only ask `front`.
    let pid_reads = runner.calls().iter().filter(|c| c.get(2).is_some_and(|k| k == "pid")).count();
    assert_eq!(pid_reads, 3);
}

#[test]
fn a_missing_lsappinfo_records_nothing_logs_once_and_is_not_asked_again() {
    let runner = Arc::new(lsappinfo_with(vec![Err("No such file or directory".into())], &[]));
    let (svc, clock, logged) = service(Kind::Darwin, Arc::clone(&runner), vec![row(10, 1)]);
    ticks(&svc, &clock, 5);
    assert_eq!(svc.tracker().answer(at(2000)), Recorded::default());
    assert_eq!(runner.calls().len(), 1);
    assert_eq!(logged.records().len(), 1);
}

#[test]
fn a_failing_lsappinfo_records_nothing_and_logs_once() {
    let no_gui = Ok(Output { stderr: b"no session".to_vec(), exit_code: 1, ..Output::default() });
    let runner = Arc::new(lsappinfo_with(vec![no_gui], &[]));
    let (svc, clock, logged) = service(Kind::Darwin, Arc::clone(&runner), vec![row(10, 1)]);
    ticks(&svc, &clock, 4);
    assert_eq!(svc.tracker().answer(at(2000)), Recorded::default());
    // Still asked each tick (a GUI session may come back), but logged only once.
    assert_eq!(runner.calls().len(), 4);
    assert_eq!(logged.records().len(), 1);
}

#[test]
fn garbled_output_ends_the_focus_rather_than_restamping_a_stale_app() {
    let mut seq = fronts(&[10]);
    seq.push(out("garbage that is no ASN\n"));
    let runner = Arc::new(lsappinfo_with(seq, &[10]));
    let (svc, clock, logged) = service(Kind::Darwin, runner, vec![row(10, 1)]);
    ticks(&svc, &clock, 3);
    let r = svc.tracker().answer(at(2000));
    assert_eq!(r.focused, None);
    // 10 was last seen in front at the tick at 1001.
    assert_eq!(stamps(&r), vec![(10, 1, 1001)]);
    assert_eq!(logged.records().len(), 1);
}

#[test]
fn a_garbled_pid_is_no_front_app() {
    let runner = SeqRunner::default();
    runner.on(&["front"], fronts(&[10]));
    runner.on(&["info", "-only", "pid", &asn(10)], vec![out("\"pid\"=not-a-pid\n")]);
    let (svc, clock, _) = service(Kind::Darwin, Arc::new(runner), vec![row(10, 1)]);
    ticks(&svc, &clock, 2);
    assert_eq!(svc.tracker().answer(at(2000)), Recorded::default());
}

#[test]
fn run_samples_until_stopped() {
    let runner = Arc::new(lsappinfo_with(fronts(&[10]), &[10]));
    let (svc, _, _) = service(Kind::Darwin, Arc::clone(&runner), vec![row(10, 1)]);
    let stop = Stop::new();
    let thread = {
        let (svc, stop) = (Arc::clone(&svc), stop.clone());
        std::thread::spawn(move || svc.run(&stop))
    };
    while runner.calls().iter().filter(|c| c[0] == "front").count() < 3 {
        std::thread::yield_now();
    }
    stop.stop();
    thread.join().expect("join");
    assert_eq!(svc.tracker().answer(at(2000)).focused, Some(app(10)));
}

#[test]
fn linux_runs_no_sampler() {
    let runner = Arc::new(lsappinfo_with(fronts(&[10]), &[10]));
    let (svc, _, _) = service(Kind::Linux, Arc::clone(&runner), vec![row(10, 1)]);
    svc.run(&Stop::new());
    assert_eq!(svc.tracker().answer(at(2000)), Recorded::default());
    assert!(runner.calls().is_empty());
}

#[test]
fn process_focus_answers_over_the_socket() {
    let (svc, _, _) = service(Kind::Darwin, Arc::new(SeqRunner::default()), vec![row(10, 1)]);
    svc.activate(app(10));
    let dir = ShortDir::new();
    let server = Server::new(RunningServer::options(&dir));
    svc.register(&server);
    let running = RunningServer::start(dir, &server);
    let raw = running.client().call_raw(METHOD_PROCESS_FOCUS, None, Duration::from_secs(5)).expect("call").expect("result");
    assert_eq!(
        raw.get(),
        r#"{"focused":{"pid":10,"bundle_id":"com.example.10","name":"App10"},"processes":[{"pid":10,"start_time":"1970-01-01T00:00:01Z","last_focused_at":"1970-01-01T00:16:40Z"}]}"#
    );
}
