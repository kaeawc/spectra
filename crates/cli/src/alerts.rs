//! `spectra alerts` (`cmd/spectra/alerts.go`): list, acknowledge, watch and summarize the alerts
//! of the running daemon's host monitoring. It never starts a daemon: it answers from one that is
//! already there, through [`spectra_daemon::watchclient`].

use std::io::{self, Write};
use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;
use serde::Serialize;
use spectra_base::goduration::{format_duration, round};
use spectra_base::gojson::{Encoder, GoDuration, GoTime};
use spectra_daemon::hostwatch::{Alert, Event, Sample, SpawnState};
use spectra_daemon::stop::Stop;
use spectra_daemon::watchclient::{self, WatchClient};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::FlagSet;

/// What `spectra alerts` prints when no daemon answers (Go's `daemonNotRunning`).
pub const DAEMON_NOT_RUNNING: &str =
    "spectra daemon is not running (start it with `spectra daemon start` or install it with `spectra daemon install`)";
/// What it prints when daemon access is turned off (Go's `daemonAccessDisabled`).
pub const DAEMON_ACCESS_DISABLED: &str =
    "daemon access is disabled (--no-daemon or SPECTRA_NO_DAEMON); `spectra alerts` requires the daemon";

const USAGE: &str = "usage: spectra alerts [--state firing|resolved|all] [--limit N] [--json] | ack <id> | watch [--samples] | health";

/// A connection to the daemon (Go's `alertClient`).
pub trait Client {
    fn check_version(&self, version: &str) -> Result<(), String>;
    /// The latest sample and the active alerts; `None` alerts are the daemon's `null`.
    fn current(&self) -> Result<(Sample, Option<Vec<Alert>>), String>;
    /// The stored alerts; `None` is the daemon's `null`, which Go prints as `null`.
    fn alerts(&self, state: &str, limit: i64) -> Result<Option<Vec<Alert>>, String>;
    fn ack(&self, id: &str) -> Result<Alert, String>;
    /// Delivers events (and samples, when asked) until `stop` rises or the connection fails.
    fn subscribe(
        &self,
        stop: &Stop,
        samples: bool,
        on_event: &mut dyn FnMut(Event),
        on_sample: &mut dyn FnMut(Sample),
    ) -> Result<(), String>;
}

/// Where the daemon connection comes from. The real one is [`HostAlerts`]; recorded cases replay
/// a fixed one.
pub trait Source: Send + Sync {
    /// A client when a daemon answers; `None` when none does.
    fn connect(&self, ctx: &Ctx) -> Option<Box<dyn Client>>;
}

/// The running daemon, found through `ctx.env` and `ctx.os` (Go's `watchclient.Connect`).
#[derive(Clone, Copy, Debug, Default)]
pub struct HostAlerts;

impl Source for HostAlerts {
    fn connect(&self, ctx: &Ctx) -> Option<Box<dyn Client>> {
        let paths = crate::daemon::daemon_paths(ctx, ctx.os.resolve()).ok()?;
        WatchClient::connect(Some(ctx.env.as_ref()), &paths).map(|c| Box::new(c) as Box<dyn Client>)
    }
}

impl Client for WatchClient {
    fn check_version(&self, version: &str) -> Result<(), String> {
        WatchClient::check_version(self, version, Duration::from_secs(1))
    }

    fn current(&self) -> Result<(Sample, Option<Vec<Alert>>), String> {
        WatchClient::current(self).map_err(|e| e.to_string())
    }

    fn alerts(&self, state: &str, limit: i64) -> Result<Option<Vec<Alert>>, String> {
        WatchClient::alerts(self, state, limit).map_err(|e| e.to_string())
    }

    fn ack(&self, id: &str) -> Result<Alert, String> {
        WatchClient::ack(self, id).map_err(|e| e.to_string())
    }

    fn subscribe(
        &self,
        stop: &Stop,
        samples: bool,
        on_event: &mut dyn FnMut(Event),
        on_sample: &mut dyn FnMut(Sample),
    ) -> Result<(), String> {
        WatchClient::subscribe(self, stop, samples, on_event, on_sample)
    }
}

/// What a recorded daemon answers to `spectra alerts` (the `daemon` of a contract case): the
/// reply of each method, or the error it fails with. A recorded case has no daemon when it is
/// `None` in [`FixedAlerts`].
#[derive(Clone, Debug, Default, serde::Deserialize)]
#[serde(default)]
pub struct FixedDaemon {
    pub version_error: String,
    pub current: Option<FixedCurrent>,
    pub current_error: String,
    pub alerts: Option<Vec<Alert>>,
    pub alerts_error: String,
    pub ack: Option<Alert>,
    pub ack_error: String,
    pub stream: Vec<FixedItem>,
    pub subscribe_error: String,
}

/// A recorded `watch.current` answer.
#[derive(Clone, Debug, Default, serde::Deserialize)]
#[serde(default)]
pub struct FixedCurrent {
    pub sample: Sample,
    pub active_alerts: Option<Vec<Alert>>,
}

/// One thing a recorded watch delivers.
#[derive(Clone, Debug, Default, serde::Deserialize)]
#[serde(default)]
pub struct FixedItem {
    pub event: Option<Event>,
    pub sample: Option<Sample>,
}

/// A recorded daemon, or none.
#[derive(Clone, Debug, Default)]
pub struct FixedAlerts(pub Option<FixedDaemon>);

impl Source for FixedAlerts {
    fn connect(&self, _: &Ctx) -> Option<Box<dyn Client>> {
        self.0.clone().map(|d| Box::new(d) as Box<dyn Client>)
    }
}

fn err_of(text: &str) -> Result<(), String> {
    if text.is_empty() { Ok(()) } else { Err(text.to_string()) }
}

impl Client for FixedDaemon {
    fn check_version(&self, _: &str) -> Result<(), String> {
        err_of(&self.version_error)
    }

    fn current(&self) -> Result<(Sample, Option<Vec<Alert>>), String> {
        err_of(&self.current_error)?;
        Ok(self.current.clone().map(|c| (c.sample, c.active_alerts)).unwrap_or_default())
    }

    fn alerts(&self, _: &str, _: i64) -> Result<Option<Vec<Alert>>, String> {
        err_of(&self.alerts_error)?;
        Ok(self.alerts.clone())
    }

    fn ack(&self, _: &str) -> Result<Alert, String> {
        err_of(&self.ack_error)?;
        Ok(self.ack.clone().unwrap_or_default())
    }

    fn subscribe(&self, _: &Stop, samples: bool, on_event: &mut dyn FnMut(Event), on_sample: &mut dyn FnMut(Sample)) -> Result<(), String> {
        for item in &self.stream {
            if let Some(e) = &item.event {
                on_event(e.clone());
            } else if let (Some(s), true) = (&item.sample, samples) {
                on_sample(s.clone());
            }
        }
        err_of(&self.subscribe_error)
    }
}

/// Which view of the alerts to take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    List,
    Ack,
    Watch,
    Health,
}

/// What [`crate::alerts::collect`] reads (the arguments of `spectra alerts`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    pub mode: Mode,
    /// `firing`, `resolved` or `all`.
    pub state: String,
    /// The alert to acknowledge.
    pub id: String,
    pub limit: i64,
    pub as_json: bool,
    pub samples: bool,
    pub no_daemon: bool,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            mode: Mode::List,
            state: "firing".into(),
            id: String::new(),
            limit: 100,
            as_json: false,
            samples: false,
            no_daemon: false,
        }
    }
}

/// Why [`crate::alerts::collect`] gave no report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// `--no-daemon` or `SPECTRA_NO_DAEMON`.
    Disabled,
    /// No daemon answered.
    NotRunning,
    /// The daemon's own error text.
    Daemon(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Disabled => f.write_str(DAEMON_ACCESS_DISABLED),
            Error::NotRunning => f.write_str(DAEMON_NOT_RUNNING),
            Error::Daemon(e) => f.write_str(e),
        }
    }
}

impl std::error::Error for Error {}

/// The daemon's host health (`spectra alerts health --json`): `sample` is `null` until its first
/// collection.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Health {
    pub sample: Option<Sample>,
    pub active_alerts: Option<Vec<Alert>>,
}

/// What `spectra alerts` answers for the list, ack and health modes.
#[derive(Clone, Debug, PartialEq)]
pub enum Report {
    /// The listed alerts, or the one acknowledged.
    Alerts(Option<Vec<Alert>>),
    Health(Box<Health>),
}

/// Whether the daemon may be used at all.
fn check_enabled(ctx: &Ctx, opts: &Options) -> Result<(), Error> {
    if opts.no_daemon || watchclient::disabled(ctx.env.as_ref()) { Err(Error::Disabled) } else { Ok(()) }
}

/// Connects, with the version warning printed through `warn` (Go prints it on stderr and goes on).
fn connect(ctx: &Ctx, warn: &mut dyn FnMut(&str)) -> Result<Box<dyn Client>, Error> {
    let client = ctx.alerts.connect(ctx).ok_or(Error::NotRunning)?;
    if let Err(e) = client.check_version(&ctx.version) {
        warn(&e);
    }
    Ok(client)
}

/// The list, ack or health view (Go's `runAlertMode` without printing). `warn` receives the
/// version-mismatch warning.
pub fn collect(ctx: &Ctx, opts: &Options, warn: &mut dyn FnMut(&str)) -> Result<Report, Error> {
    check_enabled(ctx, opts)?;
    let client = connect(ctx, warn)?;
    match opts.mode {
        Mode::List => client.alerts(&opts.state, opts.limit).map(Report::Alerts).map_err(Error::Daemon),
        Mode::Ack => client.ack(&opts.id).map(|a| Report::Alerts(Some(vec![a]))).map_err(Error::Daemon),
        Mode::Health => {
            let (sample, active_alerts) = client.current().map_err(Error::Daemon)?;
            Ok(Report::Health(Box::new(Health { sample: (!sample.at.is_zero()).then_some(sample), active_alerts })))
        }
        Mode::Watch => Err(Error::Daemon("watch streams; use watch()".to_string())),
    }
}

/// Streams alert events (and samples, when `opts.samples`) until Ctrl-C (Go's `watchAlerts`).
pub fn watch(
    ctx: &Ctx,
    opts: &Options,
    warn: &mut dyn FnMut(&str),
    on_event: &mut dyn FnMut(Event),
    on_sample: &mut dyn FnMut(Sample),
) -> Result<(), Error> {
    check_enabled(ctx, opts)?;
    let client = connect(ctx, warn)?;
    ctx.interrupt.catch();
    let stop = Stop::new();
    let bridge = {
        let (stop, interrupt) = (stop.clone(), Arc::clone(&ctx.interrupt));
        std::thread::spawn(move || {
            while !interrupt.raised() {
                if stop.wait_timeout(Duration::from_millis(50)) {
                    return;
                }
            }
            stop.stop();
        })
    };
    let res = client.subscribe(&stop, opts.samples, on_event, on_sample).map_err(Error::Daemon);
    stop.stop();
    let _ = bridge.join();
    res
}

/// Go's `parseAlertOptions`: `None` after printing the flag error or the usage line.
pub fn parse_options(args: &[String], stderr: &mut dyn Write) -> Option<Options> {
    let mut opt = Options::default();
    let mut args = args;
    if let Some(first) = args.first() {
        let mode = match first.as_str() {
            "ack" => Some(Mode::Ack),
            "watch" => Some(Mode::Watch),
            "health" => Some(Mode::Health),
            _ => None,
        };
        if let Some(m) = mode {
            opt.mode = m;
            args = &args[1..];
        }
    }
    let mut fs = FlagSet::new("alerts");
    let state = fs.string("state", "firing", "firing, resolved, or all");
    let limit = fs.int("limit", 100, "maximum alerts");
    let as_json = fs.bool("json", false, "output JSON");
    let samples = fs.bool("samples", false, "include host samples when watching");
    let no_daemon = fs.bool("no-daemon", false, "disable daemon access");
    // Allow flags after the ack id as well as before it.
    if opt.mode == Mode::Ack && args.first().is_some_and(|a| !a.starts_with('-')) {
        opt.id.clone_from(&args[0]);
        args = &args[1..];
    }
    if fs.parse(args, stderr).is_err() {
        return None;
    }
    opt.state = state.get();
    opt.limit = limit.get();
    opt.as_json = as_json.get();
    opt.samples = samples.get();
    opt.no_daemon = no_daemon.get();
    if opt.mode == Mode::Ack && opt.id.is_empty() && fs.narg() == 1 {
        opt.id = fs.arg(0).to_string();
    }
    if !valid_options(&opt, fs.args()) {
        let _ = writeln!(stderr, "{USAGE}");
        return None;
    }
    Some(opt)
}

fn valid_options(opt: &Options, rest: &[String]) -> bool {
    if !rest.is_empty() && (opt.mode != Mode::Ack || rest.len() != 1 || opt.id != rest[0]) {
        return false;
    }
    if opt.mode == Mode::Ack && opt.id.is_empty() {
        return false;
    }
    if !(1..=2000).contains(&opt.limit) {
        return false;
    }
    matches!(opt.state.as_str(), "firing" | "resolved" | "all")
}

/// The `alerts` command.
pub const COMMAND: Command = Command::new("alerts", 380, "List, acknowledge, watch, and summarize daemon alerts", run);

/// Go's `runAlerts`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let Some(mut opt) = parse_options(args, cli.stderr) else { return 2 };
    opt.no_daemon |= cli.no_daemon;
    let ctx = cli.ctx;
    let mut warnings = Vec::new();
    let result = if opt.mode == Mode::Watch {
        run_watch(cli, &opt, &mut warnings)
    } else {
        let res = collect(ctx, &opt, &mut |w| warnings.push(w.to_string()));
        for w in warnings.drain(..) {
            let _ = writeln!(cli.stderr, "warning: {w}");
        }
        res.and_then(|report| print_report(cli.stdout, &report, &opt, ctx.clock.now()).map_err(|e| Error::Daemon(e.to_string())))
    };
    match result {
        Ok(()) => 0,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            1
        }
    }
}

fn run_watch(cli: &mut Cli<'_>, opt: &Options, warnings: &mut Vec<String>) -> Result<(), Error> {
    let ctx = cli.ctx;
    let as_json = opt.as_json;
    let out = std::cell::RefCell::new(&mut *cli.stdout);
    let res = {
        let mut on_event = |e: Event| {
            let mut w = out.borrow_mut();
            if as_json {
                let _ = Encoder::default().encode(&mut **w, &e);
            } else {
                let _ = writeln!(w, "{} [{}] {}: {}", e.kind, e.alert.severity, e.alert.title, e.alert.detail);
            }
        };
        let mut on_sample = |s: Sample| {
            let mut w = out.borrow_mut();
            if as_json {
                let _ = Encoder::default().encode(&mut **w, &s);
            } else {
                let _ = writeln!(
                    w,
                    "sample {} load {:.2}/{:.2}/{:.2} memory {}",
                    rfc3339(&s.at),
                    s.load1,
                    s.load5,
                    s.load15,
                    s.memory_pressure
                );
            }
        };
        watch(ctx, opt, &mut |w| warnings.push(w.to_string()), &mut on_event, &mut on_sample)
    };
    for w in warnings.drain(..) {
        let _ = writeln!(cli.stderr, "warning: {w}");
    }
    res
}

fn print_report(out: &mut dyn Write, report: &Report, opt: &Options, now: Timestamp) -> io::Result<()> {
    match report {
        Report::Alerts(alerts) => print_alerts(out, alerts.as_deref(), opt.as_json, now),
        Report::Health(h) => print_health(out, h, opt.as_json),
    }
}

/// Go's `time.Format(time.RFC3339)`: whole seconds in the time's own zone.
fn rfc3339(t: &GoTime) -> String {
    let s = t.to_string();
    // RFC3339Nano trims zeros; RFC3339 has no fraction at all.
    match (s.find('.'), s.rfind(['Z', '+', '-'])) {
        (Some(dot), Some(zone)) if dot < zone => format!("{}{}", &s[..dot], &s[zone..]),
        _ => s,
    }
}

/// Go's `printAlerts`: JSON through `json.NewEncoder`, or the table `text/tabwriter` lays out.
pub fn print_alerts(out: &mut dyn Write, alerts: Option<&[Alert]>, as_json: bool, now: Timestamp) -> io::Result<()> {
    if as_json {
        return Encoder::default().encode(out, &alerts).map_err(io::Error::other);
    }
    let mut table = String::from("SEVERITY\tKEY\tTITLE\tDETAIL\tFIRED\tID\n");
    for a in alerts.unwrap_or_default() {
        let fired = if a.fired_at.is_zero() {
            "unknown".to_string()
        } else {
            let since = spectra_daemon::hostwatch::elapsed_nanos(now, a.fired_at.instant);
            format!("{} ago", format_duration(round(GoDuration(since), GoDuration(1_000_000_000))))
        };
        table.push_str(&format!("{}\t{}\t{}\t{}\t{}\t{}\n", a.severity, a.key, a.title, a.detail, fired, a.id));
    }
    out.write_all(crate::tabwriter::format(&table, 2).as_bytes())
}

/// Go's `printHealth`.
pub fn print_health(out: &mut dyn Write, h: &Health, as_json: bool) -> io::Result<()> {
    if as_json {
        return Encoder::default().encode(out, h).map_err(io::Error::other);
    }
    // The daemon has no sample until its first tick; a zero sample would read as 0 cores and no
    // memory pressure.
    let active = h.active_alerts.as_deref().unwrap_or_default();
    let Some(s) = &h.sample else {
        writeln!(out, "No host sample yet: the daemon has not finished its first collection. {} active alerts.", active.len())?;
        return writeln!(out, "Retry `spectra alerts health` in a few seconds, or run `spectra load` for a direct reading.");
    };
    write!(
        out,
        "Load: {:.2} / {:.2} / {:.2} across {} cores\nMemory: {}, swap {:.0} MiB, free {:.1}%\nDisk free: {:.1} GB\n",
        s.load1, s.load5, s.load15, s.ncpu, s.memory_pressure, s.swap_used_mb, s.mem_free_pct, s.data_free_gb
    )?;
    print_spawn_health(out, s.spawn.as_ref(), active)?;
    let mut kinds: Vec<(&String, f64)> = s.kinds.iter().flatten().map(|(k, v)| (k, v.cpu_pct)).collect();
    kinds.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    writeln!(out, "Top kinds by CPU:")?;
    for (kind, cpu) in kinds.iter().take(5) {
        writeln!(out, "  {kind} {cpu:.1}%")?;
    }
    writeln!(out, "Top processes:")?;
    for p in s.top_cpu.iter().flatten().take(5) {
        writeln!(out, "  {} (pid {}) {:.1}% CPU, {:.0} MiB RSS", p.name, p.pid, p.cpu_pct, p.rss_mb)?;
    }
    writeln!(out, "Active alerts: {}", active.len())?;
    for a in active {
        writeln!(out, "  [{}] {}: {}", a.severity, a.title, a.detail)?;
    }
    Ok(())
}

fn print_spawn_health(out: &mut dyn Write, p: Option<&SpawnState>, alerts: &[Alert]) -> io::Result<()> {
    let Some(p) = p else { return Ok(()) };
    let uid_usage = if p.uid_limit > 0 {
        format!("{}/{}, {}%", p.procs_uid, p.uid_limit, 100 * p.procs_uid / p.uid_limit)
    } else {
        format!("{}/unlimited", p.procs_uid)
    };
    writeln!(out, "Processes: {} total (uid {}: {}) \u{b7} spawn {:.0}/s", p.procs_total, p.uid, uid_usage, p.new_per_sec)?;
    if alerts.iter().any(|a| matches!(a.key.as_str(), "spawn.rate" | "procs.uid" | "procs.total")) {
        for parent in &p.top_parents {
            writeln!(out, "  parent {} (pid {}): {} children {}", parent.comm, parent.pid, parent.child_count, parent.argv)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
