use super::*;
use crate::hostwatch::FixedSys;
use crate::testutil::{RunningServer, ShortDir};
use spectra_base::clock::FakeClock;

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

/// Fronts successive `frontmost` calls (the last repeats) and delivers `activations`, one per turn.
struct FakeWatcher {
    fronts: Mutex<Vec<Option<FocusedApp>>>,
    activations: Vec<FocusedApp>,
}

impl FakeWatcher {
    fn new(fronts: Vec<Option<FocusedApp>>, activations: Vec<FocusedApp>) -> FakeWatcher {
        FakeWatcher { fronts: Mutex::new(fronts), activations }
    }
}

impl Watcher for FakeWatcher {
    fn frontmost(&self) -> Option<FocusedApp> {
        let mut f = self.fronts.lock().expect("fronts");
        if f.len() > 1 { f.remove(0) } else { f.first().cloned().flatten() }
    }

    fn run(&self, on_activate: Arc<dyn Fn(FocusedApp) + Send + Sync>, _tick: Duration, stop: &Stop, on_tick: &mut dyn FnMut()) {
        for a in &self.activations {
            on_activate(a.clone());
            on_tick();
        }
        stop.stop();
    }
}

fn service(os: Kind, watcher: FakeWatcher, procs: Vec<SysProc>) -> Arc<Service> {
    Service::new(Options {
        os,
        sys: Arc::new(FixedSys { darwin_processes: Some(procs), ..FixedSys::default() }),
        clock: Arc::new(FakeClock::new(jiff::Timestamp::from_second(1000).expect("ts"))),
        watcher: Arc::new(watcher),
        logger: spectra_base::logger::discard(),
        tick: Duration::ZERO,
    })
}

#[test]
fn a_stale_polled_front_app_never_overrides_the_activations() {
    let watcher = FakeWatcher::new(vec![Some(app(30))], vec![app(10), app(20)]);
    let svc = service(Kind::Darwin, watcher, vec![row(10, 1), row(20, 2), row(30, 3)]);
    svc.run(&Stop::new());
    let r = svc.tracker().answer(at(2000));
    assert_eq!(r.focused, Some(app(20)));
    assert_eq!(stamps(&r), vec![(10, 1, 1000), (20, 2, 2000), (30, 3, 1000)]);
}

#[test]
fn a_change_in_the_polled_front_app_catches_up_with_a_missed_activation() {
    // Ticks: start (30), after the activation of 10 (30 again), then 40 (an activation missed).
    let watcher = FakeWatcher::new(vec![Some(app(30)), Some(app(30)), Some(app(40))], vec![app(10), app(10)]);
    let svc = service(Kind::Darwin, watcher, vec![row(10, 1), row(30, 3), row(40, 4)]);
    svc.run(&Stop::new());
    let r = svc.tracker().answer(at(2000));
    assert_eq!(r.focused, Some(app(40)));
    assert_eq!(stamps(&r), vec![(10, 1, 1000), (30, 3, 1000), (40, 4, 2000)]);
}

#[test]
fn linux_runs_no_observer() {
    let watcher = FakeWatcher::new(vec![Some(app(30))], vec![app(10)]);
    let svc = service(Kind::Linux, watcher, vec![row(10, 1)]);
    svc.run(&Stop::new());
    assert_eq!(svc.tracker().answer(at(2000)), Recorded::default());
}

#[test]
fn process_focus_answers_over_the_socket() {
    let watcher = FakeWatcher::new(vec![None], Vec::new());
    let svc = service(Kind::Darwin, watcher, vec![row(10, 1)]);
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
