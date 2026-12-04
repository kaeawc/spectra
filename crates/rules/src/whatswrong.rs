//! The ranked "why is this machine slow right now?" report (Go's `internal/whatswrong`), which
//! `spectra whatswrong` prints.
//!
//! [`collect`] reads its inputs through [`Deps`]: the load, power and process probes, the
//! optional XPC attribution of a busy service, and the optional daemon enrichment
//! ([`WatchClient`], over the client-side host-watch types in [`watch`]).

pub mod watch;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use spectra_base::gojson::{GoDuration, GoTime};
use spectra_base::hostos::Kind;
use spectra_host::process::Info as ProcessInfo;
use spectra_host::process::{self as family, Family, Member};
use spectra_host::sysinfo::power::PowerState;
use spectra_host::sysload::Load;
use spectra_macos::xpcattr::{self, Attribution};

use watch::{Alert, Sample};

#[cfg(test)]
mod tests;

/// One ranked finding (Go's `Cause`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Cause {
    /// high, medium or low.
    pub severity: String,
    pub title: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

fn cause(severity: &str, title: impl Into<String>, detail: impl Into<String>) -> Cause {
    Cause { severity: severity.into(), title: title.into(), detail: detail.into() }
}

/// The raw inputs the ranking reads (Go's `Signals`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Signals {
    pub load: Load,
    pub power: PowerState,
    pub procs: Vec<ProcessInfo>,
    /// For family ages.
    pub now: Option<Timestamp>,
    /// Logical CPUs; 0 if unknown.
    pub cores: i64,
}

/// The daemon's host-watch API as the enrichment uses it (Go's `WatchClient`).
pub trait WatchClient {
    /// The latest sample's active alerts (Go's `Current`, whose sample is unused here).
    fn current(&self) -> Result<Vec<Alert>, String>;
    /// Samples since `since`, at most `limit`.
    fn samples(&self, since: GoTime, limit: i64) -> Result<Vec<Sample>, String>;
}

/// Who drives the busy service `pid` (Go's `XPCAttributeFunc`).
pub type XpcAttributeFn<'a> = dyn Fn(i64, &[ProcessInfo]) -> Result<Attribution, String> + 'a;

/// Connects to the daemon's host-watch API; `None` when no daemon answers.
pub type ConnectFn<'a> = dyn Fn() -> Option<Box<dyn WatchClient + 'a>> + 'a;

/// The collection seams (Go's `Deps`). `connect` `None` disables daemon enrichment; `xpc`
/// `None` disables XPC attribution, which also runs only when `darwin` is set (Go's
/// `hostos.Current() == Darwin`).
pub struct Deps<'a> {
    pub load: &'a dyn Fn() -> Load,
    pub power: &'a dyn Fn() -> PowerState,
    pub procs: &'a dyn Fn() -> Vec<ProcessInfo>,
    pub connect: Option<&'a ConnectFn<'a>>,
    pub now: Timestamp,
    /// Logical CPUs; 0 is unknown.
    pub cpus: i64,
    /// The collecting process: its direct children (the concurrent probes) are dropped. 0 keeps
    /// every process.
    pub self_pid: i64,
    pub xpc: Option<&'a XpcAttributeFn<'a>>,
    pub darwin: bool,
}

/// The raw signals echoed so the ranking is auditable (Go's `ReportSignals`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReportSignals {
    pub load: Load,
    pub power: PowerState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top_cpu: Option<ProcessInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top_rss: Option<ProcessInfo>,
}

/// The `spectra whatswrong --json` object (Go's `Report`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    /// Always an array: a healthy machine has `[]`, never `null` (#1027). Older answers wrote
    /// `null`, which reads as empty.
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub causes: Vec<Cause>,
    #[serde(skip_serializing_if = "Vec::is_empty", deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub families: Vec<Family>,
    #[serde(skip_serializing_if = "Vec::is_empty", deserialize_with = "spectra_base::gojson::null_as_zero")]
    pub daemon_alerts: Vec<Alert>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub trend: String,
    pub signals: ReportSignals,
}

impl Report {
    pub fn causes(&self) -> &[Cause] {
        &self.causes
    }
}

/// Go's `Collect`.
pub fn collect(deps: &Deps<'_>) -> Report {
    let sig = collect_signals(deps);
    let causes = rank_causes(&sig);
    let causes = append_xpc_causes(causes, &sig.procs, deps);
    let (alerts, trend) = enrich(deps);
    let causes = merge_daemon_causes(causes, &alerts);
    Report {
        causes,
        families: reportable_families(&sig),
        daemon_alerts: alerts,
        trend,
        signals: ReportSignals {
            top_cpu: top_by_cpu(&sig.procs).cloned(),
            top_rss: top_by_rss(&sig.procs).cloned(),
            load: sig.load,
            power: sig.power,
        },
    }
}

fn collect_signals(deps: &Deps<'_>) -> Signals {
    let procs = (deps.procs)();
    let procs = if deps.self_pid > 0 { procs.into_iter().filter(|p| p.ppid != deps.self_pid).collect() } else { procs };
    Signals { load: (deps.load)(), power: (deps.power)(), procs, now: Some(deps.now), cores: deps.cpus }
}

/// Go's `enrich`: the daemon's active alerts and the last five minutes' trend; any failure
/// leaves both empty.
fn enrich(deps: &Deps<'_>) -> (Vec<Alert>, String) {
    let Some(connect) = deps.connect else { return (Vec::new(), String::new()) };
    let Some(client) = connect() else { return (Vec::new(), String::new()) };
    let Ok(alerts) = client.current() else { return (Vec::new(), String::new()) };
    let since = GoTime::utc(deps.now - jiff::SignedDuration::from_mins(5));
    match client.samples(since, 240) {
        Ok(samples) => (alerts, summarize_trend(&samples)),
        Err(_) => (Vec::new(), String::new()),
    }
}

/// Go's `mergeDaemonCauses`: alerts whose title no cause has yet, critical as high.
pub fn merge_daemon_causes(mut causes: Vec<Cause>, alerts: &[Alert]) -> Vec<Cause> {
    let mut seen: std::collections::HashSet<String> = causes.iter().map(|c| c.title.clone()).collect();
    for a in alerts {
        if !seen.insert(a.title.clone()) {
            continue;
        }
        let severity = if a.severity == "critical" { "high" } else { "medium" };
        causes.push(cause(severity, a.title.clone(), a.detail.clone()));
    }
    causes.sort_by_key(|c| severity_rank(&c.severity));
    causes
}

/// Go's `summarizeTrend`.
pub fn summarize_trend(samples: &[Sample]) -> String {
    let Some(mut latest) = samples.first() else { return String::new() };
    for s in samples {
        if s.at.instant > latest.at.instant {
            latest = s;
        }
    }
    let elevated = samples.iter().any(|s| s.memory_pressure == "warn" || s.memory_pressure == "critical");
    let pressure = if elevated { "elevated in the last 5 min" } else { "normal" };
    format!("load {:.2}/{:.2}/{:.2}; memory pressure {pressure}", latest.load1, latest.load5, latest.load15)
}

/// Go's `RankCauses`: most severe first.
pub fn rank_causes(s: &Signals) -> Vec<Cause> {
    let mut causes = Vec::new();
    append_memory_causes(&mut causes, &s.load);
    append_thermal_causes(&mut causes, &s.power);
    append_family_causes(&mut causes, &slow_families(&s.procs, s.now), s.cores);
    append_process_causes(&mut causes, &s.procs);
    causes.sort_by_key(|c| severity_rank(&c.severity));
    causes
}

fn append_memory_causes(causes: &mut Vec<Cause>, l: &Load) {
    match l.memory_pressure.as_str() {
        "critical" => causes.push(cause(
            "high",
            "Memory pressure is critical",
            format!("swap in use: {:.0} MiB of {:.0} MiB \u{2014} the machine is out of RAM headroom", l.swap_used_mb, l.swap_total_mb),
        )),
        "warn" => causes.push(cause("medium", "Memory pressure is elevated", format!("swap in use: {:.0} MiB", l.swap_used_mb))),
        _ if l.swap_used_mb >= 2048.0 => causes.push(cause(
            "medium",
            "Heavy swap usage",
            format!("{:.0} MiB swapped \u{2014} the machine is over-committed on RAM", l.swap_used_mb),
        )),
        _ => {}
    }
}

fn append_thermal_causes(causes: &mut Vec<Cause>, p: &PowerState) {
    if p.thermal_throttled {
        causes.push(cause(
            "high",
            "CPU is thermally throttled",
            format!("{}% of recent samples were speed-limited (thermal state: {})", p.percent_thermal_throttled, p.thermal_pressure),
        ));
    } else if p.thermal_pressure == "serious" || p.thermal_pressure == "critical" {
        causes.push(cause("medium", format!("Thermal pressure is {}", p.thermal_pressure), "the system may begin throttling"));
    }
}

fn append_process_causes(causes: &mut Vec<Cause>, procs: &[ProcessInfo]) {
    if let Some(p) = top_by_cpu(procs).filter(|p| p.cpu_pct >= 80.0) {
        causes.push(cause("medium", "A process is using heavy CPU", format!("{} (pid {}) at {:.0}% CPU", p.command, p.pid, p.cpu_pct)));
    }
    if let Some(p) = top_by_rss(procs).filter(|p| p.rss_kib >= 4 * 1024 * 1024) {
        causes.push(cause(
            "low",
            "A process is holding a lot of memory",
            format!("{} (pid {}) at {:.1} GiB RSS", p.command, p.pid, p.rss_kib as f64 / 1024.0 / 1024.0),
        ));
    }
}

fn top_by_cpu(procs: &[ProcessInfo]) -> Option<&ProcessInfo> {
    procs.iter().fold(None, |top: Option<&ProcessInfo>, p| if top.is_none_or(|t| p.cpu_pct > t.cpu_pct) { Some(p) } else { top })
}

fn top_by_rss(procs: &[ProcessInfo]) -> Option<&ProcessInfo> {
    procs.iter().fold(None, |top: Option<&ProcessInfo>, p| if top.is_none_or(|t| p.rss_kib > t.rss_kib) { Some(p) } else { top })
}

fn severity_rank(s: &str) -> u8 {
    match s {
        "high" => 0,
        "medium" => 1,
        _ => 2,
    }
}

/// Go's `Render`: the human-readable cause list. The heading names the host as a Mac only on
/// macOS.
pub fn render(w: &mut dyn std::io::Write, causes: &[Cause], os: Kind) -> std::io::Result<()> {
    if causes.is_empty() {
        return writeln!(w, "Nothing obviously wrong: memory, thermal, CPU, and swap all look nominal.");
    }
    let host = if os.resolve() == Kind::Darwin { "this Mac" } else { "this machine" };
    writeln!(w, "Why {host} may be slow right now:")?;
    for (i, c) in causes.iter().enumerate() {
        writeln!(w, "{}) [{}] {}", i + 1, c.severity, c.title)?;
        if !c.detail.is_empty() {
            writeln!(w, "     {}", c.detail)?;
        }
    }
    Ok(())
}

// ---- families (Go's family.go) -----------------------------------------------------------------

const FAMILY_CPU_THRESHOLD: f64 = 100.0;
const FAMILY_HIGH_CPU: f64 = 200.0;
const NOISY_FAMILY_RAW_CPU: f64 = 400.0;
const NOISY_FAMILY_MACHINE_PCT: f64 = 50.0;

/// Go's `slowFamilies`. Go's zero `now` is the zero time; a missing one is Unix 0 here, which
/// only shifts ages and Go always passes a clock.
fn slow_families(procs: &[ProcessInfo], now: Option<Timestamp>) -> Vec<Family> {
    family::group_families(procs, now.unwrap_or(Timestamp::UNIX_EPOCH), 0)
}

fn reportable_families(s: &Signals) -> Vec<Family> {
    slow_families(&s.procs, s.now).into_iter().filter(|f| f.kind != family::FAMILY_OTHER && f.members > 1).collect()
}

fn append_family_causes(causes: &mut Vec<Cause>, fams: &[Family], cores: i64) {
    for f in fams {
        if let Some(severity) = family_severity(f, cores) {
            causes.push(cause(severity, family_title(f, cores), family_detail(f)));
        }
    }
}

fn family_severity(f: &Family, cores: i64) -> Option<&'static str> {
    if f.kind == family::FAMILY_OTHER || f.members < 2 {
        return None;
    }
    if f.kind == family::FAMILY_SIMULATOR || f.kind == family::FAMILY_EMULATOR {
        return if f.cpu_pct >= FAMILY_HIGH_CPU {
            Some("high")
        } else if f.cpu_pct >= FAMILY_CPU_THRESHOLD {
            Some("medium")
        } else {
            None
        };
    }
    (f.cpu_pct >= NOISY_FAMILY_RAW_CPU || (cores > 0 && machine_pct(f, cores) >= NOISY_FAMILY_MACHINE_PCT)).then_some("medium")
}

fn machine_pct(f: &Family, cores: i64) -> f64 {
    f.cpu_pct / cores as f64
}

fn family_title(f: &Family, cores: i64) -> String {
    if cores > 0 {
        return format!("{} uses {:.0}% of machine CPU", f.name, machine_pct(f, cores));
    }
    format!("{} uses {:.0}% of total process CPU", f.name, f.share_pct)
}

fn family_detail(f: &Family) -> String {
    let mut b = format!("{:.0}% CPU ({:.1} cores busy) across {} processes", f.cpu_pct, f.cpu_pct / 100.0, f.members);
    if f.age.0 > 0 {
        b.push_str(&format!(", oldest member running for {}", format_age(f.age)));
    }
    if !f.heaviest.is_empty() {
        b.push_str("; heaviest: ");
        b.push_str(&format_members(&f.heaviest));
    }
    b
}

/// Go's `FormatMembers`.
pub fn format_members(ms: &[Member]) -> String {
    ms.iter().map(|m| format!("{} (pid {}, {:.0}%)", m.command, m.pid, m.cpu_pct)).collect::<Vec<_>>().join(", ")
}

/// Go's `formatAge`.
fn format_age(d: GoDuration) -> String {
    const S: i64 = 1_000_000_000;
    let (secs, mins, hours) = (d.0 / S, d.0 / (60 * S), d.0 / (3600 * S));
    if hours >= 24 {
        format!("{}d{}h", hours / 24, hours % 24)
    } else if hours >= 1 {
        format!("{hours}h{}m", mins % 60)
    } else if mins >= 1 {
        format!("{mins}m{}s", secs % 60)
    } else {
        format!("{secs}s")
    }
}

// ---- XPC attribution (Go's xpc.go) -------------------------------------------------------------

const XPC_BUSY_CPU_PCT: f64 = 80.0;

/// Go's `appendXPCCauses`: when the top process is a busy service, who is driving it.
fn append_xpc_causes(mut causes: Vec<Cause>, procs: &[ProcessInfo], deps: &Deps<'_>) -> Vec<Cause> {
    let Some(attribute) = deps.xpc.filter(|_| deps.darwin) else { return causes };
    let Some(top) = top_by_cpu(procs).filter(|t| t.cpu_pct >= XPC_BUSY_CPU_PCT && xpcattr::looks_like_service(t)) else {
        return causes;
    };
    let Ok(mut a) = attribute(top.pid, procs) else { return causes };
    if a.name.is_empty() {
        a.name = top.command.clone();
    }
    let summary = a.summary();
    if !summary.is_empty() {
        causes.push(cause("medium", "A busy service is being driven by another process", summary));
    }
    causes
}
