//! Ported from `cmd/spectra/whatswrong_test.go`: daemon enrichment, its fallbacks and
//! `--no-daemon`, and the text rendering with a trend.

use std::sync::Arc;

use super::*;

#[derive(Clone)]
struct Watch {
    alerts: Vec<Alert>,
    samples: Vec<Sample>,
    fail: bool,
}

impl WatchClient for Watch {
    fn current(&self) -> Result<Vec<Alert>, String> {
        if self.fail { Err("failed".into()) } else { Ok(self.alerts.clone()) }
    }

    fn samples(&self, _: GoTime, _: i64) -> Result<Vec<Sample>, String> {
        Ok(self.samples.clone())
    }
}

/// [`FixedSource`] with a daemon.
struct WithDaemon(Option<Watch>);

impl Source for WithDaemon {
    fn load(&self, _: &Ctx) -> Load {
        Load { memory_pressure: "critical".into(), ..Load::default() }
    }

    fn power(&self, _: &Ctx) -> PowerState {
        PowerState::default()
    }

    fn procs(&self, _: &Ctx) -> Vec<ProcessInfo> {
        Vec::new()
    }

    fn cpus(&self) -> i64 {
        0
    }

    fn self_pid(&self) -> i64 {
        0
    }

    fn xpc(&self, _: &Ctx, _: i64, _: &[ProcessInfo]) -> Option<Result<Attribution, String>> {
        None
    }

    fn connect(&self, _: &Ctx) -> Option<Box<dyn WatchClient>> {
        self.0.clone().map(|w| Box::new(w) as Box<dyn WatchClient>)
    }
}

fn run_with(source: WithDaemon, args: &[&str]) -> String {
    let ctx = Ctx {
        clock: Arc::new(spectra_base::clock::FakeClock::new("2026-09-27T12:00:00Z".parse().expect("now"))),
        whatswrong: Arc::new(source),
        ..Ctx::system("test")
    };
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(run(&mut Cli::new(&ctx, false, &mut out, &mut err), &args), 0);
    String::from_utf8(out).expect("utf8")
}

fn watch() -> Watch {
    Watch {
        alerts: vec![
            Alert { title: "Memory pressure is critical".into(), severity: "critical".into(), ..Alert::default() },
            Alert { title: "High load".into(), severity: "warning".into(), detail: "busy".into(), ..Alert::default() },
        ],
        samples: vec![Sample { load1: 4.0, memory_pressure: "warn".into(), ..Sample::default() }],
        fail: false,
    }
}

#[test]
fn daemon_enrichment_and_fallback() {
    let out = run_with(WithDaemon(Some(watch())), &["--json"]);
    assert_eq!(out.matches("\"title\": \"Memory pressure is critical\"").count(), 2, "{out}");
    assert!(out.contains("\"daemon_alerts\"") && out.contains("\"fired_at\": \"0001-01-01T00:00:00Z\""), "{out}");
    assert!(out.contains("\"trend\": \"load 4.00/0.00/0.00; memory pressure elevated in the last 5 min\""), "{out}");
    let out = run_with(WithDaemon(None), &["--json"]);
    assert!(!out.contains("\"daemon_alerts\"") && !out.contains("\"trend\""), "{out}");
    let out = run_with(WithDaemon(Some(Watch { fail: true, ..watch() })), &["--json"]);
    assert!(!out.contains("\"daemon_alerts\""), "{out}");
    let out = run_with(WithDaemon(Some(watch())), &["--json", "--no-daemon"]);
    assert!(!out.contains("\"daemon_alerts\""), "{out}");
}

#[test]
fn renders_causes_and_trend() {
    let out = run_with(WithDaemon(Some(watch())), &[]);
    assert_eq!(
        out,
        "Why this Mac may be slow right now:\n1) [high] Memory pressure is critical\n     swap in use: 0 MB of 0 MB \u{2014} the machine is out of RAM headroom\n2) [medium] High load\n     busy\nTrend: load 4.00/0.00/0.00; memory pressure elevated in the last 5 min\n"
    );
}

// Go puts one DaemonTimeout context over the whole enrichment, not one per call.
#[test]
fn the_daemon_calls_share_one_budget() {
    let clock = std::sync::Arc::new(spectra_base::clock::FakeClock::new(jiff::Timestamp::UNIX_EPOCH));
    let budget = super::Budget { clock: clock.clone(), deadline: jiff::Timestamp::UNIX_EPOCH + super::DAEMON_TIMEOUT };
    assert_eq!(budget.left(), Ok(super::DAEMON_TIMEOUT));
    clock.advance(std::time::Duration::from_millis(600));
    assert_eq!(budget.left(), Ok(std::time::Duration::from_millis(400)));
    clock.advance(std::time::Duration::from_millis(400));
    assert_eq!(budget.left(), Err("context deadline exceeded".to_string()));
}
