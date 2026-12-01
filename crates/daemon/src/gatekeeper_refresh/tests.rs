use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use spectra_base::logger::discard;

use super::*;

/// A refresh that assesses an app once until `expire` and counts the runs per app.
#[derive(Default)]
struct Fake {
    fresh: Mutex<HashSet<String>>,
    runs: Mutex<HashMap<String, usize>>,
    on_run: Mutex<Option<Box<dyn Fn() + Send>>>,
}

impl Fake {
    fn refresh(&self, app: &str, token: &CancelToken) -> Refresh {
        if self.fresh.lock().expect("lock").contains(app) {
            return Refresh::default();
        }
        *self.runs.lock().expect("lock").entry(app.to_string()).or_default() += 1;
        if let Some(f) = &*self.on_run.lock().expect("lock") {
            f();
        }
        if token.is_cancelled() {
            return Refresh { assessed: true, err: "canceled".into(), ..Refresh::default() };
        }
        self.fresh.lock().expect("lock").insert(app.to_string());
        Refresh { assessed: true, status: "accepted".into(), ..Refresh::default() }
    }

    fn runs(&self, app: &str) -> usize {
        self.runs.lock().expect("lock").get(app).copied().unwrap_or(0)
    }
}

fn refresher(fake: &Arc<Fake>, apps: &[&str], wait: WaitFn) -> Refresher {
    let apps: Vec<String> = apps.iter().map(|a| (*a).to_string()).collect();
    let f = Arc::clone(fake);
    Refresher::new(Options {
        apps: Some(Arc::new(move || apps.clone())),
        refresh: Arc::new(move |app, token| f.refresh(app, token)),
        interval: Duration::ZERO,
        pause: Duration::ZERO,
        wait: Some(wait),
        logger: discard(),
    })
}

// Go: TestGatekeeperRefresherAssessesStaleAppsOnceSerially.
#[test]
fn a_pass_assesses_only_the_stale_apps_and_pauses_after_each_run() {
    let fake = Arc::new(Fake::default());
    let pauses = Arc::new(Mutex::new(Vec::new()));
    let p = Arc::clone(&pauses);
    let apps = ["/Applications/A.app", "/Applications/B.app", "/Applications/C.app"];
    let r = refresher(
        &fake,
        &apps,
        Arc::new(move |_, d| {
            p.lock().expect("lock").push(d);
            true
        }),
    );
    let stop = Stop::new();
    assert_eq!(r.pass(&stop), 3);
    assert_eq!(r.pass(&stop), 0, "fresh apps are skipped");
    assert_eq!(*pauses.lock().expect("lock"), vec![DEFAULT_PAUSE; 3], "a pause after each spctl run, none after a skip");
    fake.fresh.lock().expect("lock").clear(); // the TTL passed
    assert_eq!(r.pass(&stop), 3);
    for app in apps {
        assert_eq!(fake.runs(app), 2, "{app}");
    }
}

// Go: TestGatekeeperRefresherStopsOnCancel.
#[test]
fn stopping_ends_the_loop_during_an_assessment_and_nothing_canceled_is_remembered() {
    let fake = Arc::new(Fake::default());
    let stop = Stop::new();
    let s = stop.clone();
    *fake.on_run.lock().expect("lock") = Some(Box::new(move || s.stop()));
    let apps = ["/Applications/A.app", "/Applications/B.app"];
    let r = Arc::new(refresher(&fake, &apps, Arc::new(|stop, _| !stop.is_stopped())));
    let (run, stopped) = (Arc::clone(&r), stop.clone());
    let done = std::thread::spawn(move || run.run(&stopped));
    assert!(crate::stop::join_within(done, Duration::from_secs(5)), "the refresher did not stop");
    assert_eq!((fake.runs(apps[0]), fake.runs(apps[1])), (1, 0), "only the first app, once");
    // The canceled assessment left nothing remembered: a new pass, with a live stop, runs both.
    *fake.on_run.lock().expect("lock") = None;
    assert_eq!(r.pass(&Stop::new()), 2);
}

#[test]
fn without_an_app_list_a_pass_does_nothing_and_the_loop_waits_the_interval() {
    let fake = Arc::new(Fake::default());
    let waits = Arc::new(AtomicUsize::new(0));
    let w = Arc::clone(&waits);
    let r = Refresher::new(Options {
        apps: None,
        refresh: Arc::new(move |app, token| fake.refresh(app, token)),
        interval: Duration::from_secs(7),
        pause: Duration::ZERO,
        wait: Some(Arc::new(move |_, d| {
            assert_eq!(d, Duration::from_secs(7));
            w.fetch_add(1, Ordering::SeqCst) < 2
        })),
        logger: discard(),
    });
    assert_eq!(r.pass(&Stop::new()), 0);
    r.run(&Stop::new());
    assert_eq!(waits.load(Ordering::SeqCst), 3, "a pass, then a wait, until the wait says stop");
}

#[test]
fn the_default_wait_returns_early_when_stopped() {
    let fake = Arc::new(Fake::default());
    let f = Arc::clone(&fake);
    let r = Refresher::new(Options {
        apps: None,
        refresh: Arc::new(move |app, token| f.refresh(app, token)),
        interval: Duration::from_secs(3600),
        pause: Duration::ZERO,
        wait: None,
        logger: discard(),
    });
    let stop = Stop::new();
    let (run, s) = (Arc::new(r), stop.clone());
    let r2 = Arc::clone(&run);
    let t = std::thread::spawn(move || r2.run(&s));
    stop.stop();
    assert!(crate::stop::join_within(t, Duration::from_secs(5)), "an hour's wait ignored the stop");
}
