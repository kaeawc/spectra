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
        os: spectra_base::hostos::Kind::Darwin,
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
        "Why this Mac may be slow right now:\n1) [high] Memory pressure is critical\n     swap in use: 0 MiB of 0 MiB \u{2014} the machine is out of RAM headroom\n2) [medium] High load\n     busy\nTrend: load 4.00/0.00/0.00; memory pressure elevated in the last 5 min\n"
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

/// Probes that each wait for the other two, and a load probe that panics after it has met them.
#[derive(Default)]
struct Rendezvous {
    arrived: std::sync::Mutex<usize>,
    all_here: std::sync::Condvar,
}

impl Rendezvous {
    /// Whether all three probes were running at once within a few seconds.
    fn meet(&self) -> bool {
        let mut arrived = self.arrived.lock().expect("lock");
        *arrived += 1;
        self.all_here.notify_all();
        let (arrived, wait) = self.all_here.wait_timeout_while(arrived, Duration::from_secs(5), |n| *n < 3).expect("lock");
        drop(arrived);
        !wait.timed_out()
    }
}

impl Source for Rendezvous {
    fn load(&self, _: &Ctx) -> Load {
        self.meet();
        panic!("load probe failed");
    }

    fn power(&self, _: &Ctx) -> PowerState {
        PowerState { thermal_pressure: if self.meet() { "together" } else { "alone" }.into(), ..PowerState::default() }
    }

    fn procs(&self, _: &Ctx) -> Vec<ProcessInfo> {
        let together = self.meet();
        vec![ProcessInfo { pid: 7, command: if together { "together" } else { "alone" }.into(), ..ProcessInfo::default() }]
    }

    fn cpus(&self) -> i64 {
        4
    }

    fn self_pid(&self) -> i64 {
        0
    }

    fn xpc(&self, _: &Ctx, _: i64, _: &[ProcessInfo]) -> Option<Result<Attribution, String>> {
        None
    }

    fn connect(&self, _: &Ctx) -> Option<Box<dyn WatchClient>> {
        None
    }
}

// Go: collectSignals runs the probes concurrently and recovers a panicking one.
#[test]
fn the_probes_run_at_once_and_a_panicking_one_leaves_its_zero_value() {
    let ctx = Ctx { whatswrong: Arc::new(Rendezvous::default()), ..Ctx::system("test") };
    let report = collect(&ctx, Options { no_daemon: true });
    assert_eq!(report.signals.load, Load { memory_pressure: "unknown".into(), ..Load::default() });
    assert_eq!(report.signals.power.thermal_pressure, "together");
    assert_eq!(report.signals.top_cpu.as_ref().map(|p| p.command.as_str()), Some("together"));
}

/// The commands a runner was asked to run, each with its timeout.
type Timeouts = Vec<(String, Option<Duration>)>;

/// Answers `sample` with no client after `sample_takes` on the fake clock, and `lsmp` with one
/// holder, recording each command's timeout.
struct SlowSample {
    clock: Arc<spectra_base::clock::FakeClock>,
    sample_takes: Duration,
    timeouts: std::sync::Mutex<Timeouts>,
}

impl Runner for SlowSample {
    fn run(&self, cmd: &Cmd) -> Result<Output, RunError> {
        self.timeouts.lock().expect("lock").push((cmd.name.clone(), cmd.timeout));
        if cmd.name == "/usr/bin/sample" {
            self.clock.advance(self.sample_takes);
            return Ok(Output { stdout: b"Process:  OSLogService [40]\n".to_vec(), ..Output::default() });
        }
        Ok(Output { stdout: b"  + send 0x1 <- 0x2 (41) Runner\n".to_vec(), ..Output::default() })
    }
}

fn attribute_after(sample_takes: Duration) -> (Result<Attribution, String>, Timeouts) {
    let clock = Arc::new(spectra_base::clock::FakeClock::new(jiff::Timestamp::UNIX_EPOCH));
    let runner = Arc::new(SlowSample { clock: clock.clone(), sample_takes, timeouts: std::sync::Mutex::new(Vec::new()) });
    let ctx = Ctx { os: Kind::Darwin, clock, ..Ctx::system("test") };
    let procs = [ProcessInfo { pid: 41, command: "Runner".into(), ..ProcessInfo::default() }];
    let got = xpc_attribute(&ctx, runner.clone(), 40, &procs);
    let timeouts = runner.timeouts.lock().expect("lock").clone();
    (got, timeouts)
}

// Go puts one 4 s context over the whole attribution, so lsmp gets what sample left.
#[test]
fn sample_and_lsmp_share_one_xpc_deadline() {
    let (got, timeouts) = attribute_after(Duration::from_secs(3));
    let secs = |s: u64| Some(Duration::from_secs(s));
    assert_eq!(timeouts, [("/usr/bin/sample".to_string(), secs(4)), ("/usr/bin/lsmp".to_string(), secs(1))]);
    assert_eq!(got.expect("attribution").clients.first().map(|c| c.pid), Some(41));

    // Past the deadline lsmp never starts; without --sudo its failure leaves the sample's answer.
    let (got, timeouts) = attribute_after(Duration::from_secs(4));
    assert_eq!(timeouts.len(), 1, "{timeouts:?}");
    let got = got.expect("attribution");
    assert!(got.clients.is_empty() && got.source == "sample", "{got:?}");
}
