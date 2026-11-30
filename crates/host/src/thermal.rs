//! Whether the host is thermally throttled (Go's `internal/thermal`): macOS through
//! `pmset -g therm`, Linux through the `/sys` thermal, cpufreq and thermal_throttle interfaces.
//! Every filesystem read goes through the injected [`Fs`], so the Linux paths run against a
//! fixture tree on any host.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize};
use spectra_base::clock::{Clock, Sleeper};
use spectra_base::fs::Fs;
use spectra_base::gojson::{self, GoDuration};
use spectra_base::hostos::{Kind, Unsupported};
use spectra_base::proc::{self, Cmd, Runner};

use crate::goerr::parse_int;

/// The tri-state thermal outcome.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Verdict {
    #[default]
    Nominal,
    Warm,
    Throttled,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Nominal => "nominal",
            Verdict::Warm => "warm",
            Verdict::Throttled => "throttled",
        }
    }

    fn severity(self) -> u8 {
        match self {
            Verdict::Nominal => 0,
            Verdict::Warm => 1,
            Verdict::Throttled => 2,
        }
    }

    /// The exit code of `spectra thermal` for this verdict.
    pub fn exit_code(self) -> i32 {
        match self {
            Verdict::Nominal => EXIT_NOMINAL,
            Verdict::Warm => EXIT_WARM,
            Verdict::Throttled => EXIT_THROTTLED,
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Verdict {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

/// The verdict [`Verdict::as_str`] names; any other name fails, since a verdict this build
/// can't rank can't be told apart from a nominal one.
impl<'de> Deserialize<'de> for Verdict {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = std::borrow::Cow::<str>::deserialize(deserializer)?;
        [Verdict::Nominal, Verdict::Warm, Verdict::Throttled]
            .into_iter()
            .find(|v| v.as_str() == name)
            .ok_or_else(|| serde::de::Error::custom(format!("unknown thermal verdict {name:?}")))
    }
}

/// Exit codes of `spectra thermal`, keyed by verdict.
pub const EXIT_NOMINAL: i32 = 0;
pub const EXIT_WARM: i32 = 3;
pub const EXIT_THROTTLED: i32 = 4;

/// A zone this close below a passive/hot/critical trip is about to throttle, so it is worth
/// surfacing before the CPU actually slows.
pub const WARM_MARGIN_C: f64 = 5.0;
/// A `scaling_max_freq` below this share of `cpuinfo_max_freq` is a cap; it only counts as
/// throttling when a thermal zone is also warm, since `no_turbo` and power profiles cap a cold
/// machine too.
pub const FREQ_CAP_RATIO: f64 = 0.90;
/// Trips above this (and at or below 0) are firmware placeholders, not real thresholds.
pub const MAX_PLAUSIBLE_TRIP_C: f64 = 150.0;
/// The pmset limit value meaning "not limited".
pub const FULL_SPEED_PCT: i64 = 100;

/// The sampling period for `--watch`.
pub const DEFAULT_WATCH_INTERVAL: GoDuration = GoDuration(2_000_000_000);

const THERMAL_DIR: &str = "/sys/class/thermal";
const CPU_DIR: &str = "/sys/devices/system/cpu";
const NO_TURBO_PATH: &str = "/sys/devices/system/cpu/intel_pstate/no_turbo";

/// One piece of evidence and the verdict it supports.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Finding {
    pub verdict: Verdict,
    pub evidence: String,
}

/// The fields `pmset -g therm` printed. A `None` field was not printed and is unknown; it is
/// never assumed to be 100 (Apple silicon often prints only the warning lines).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Limits {
    #[serde(rename = "cpu_scheduler_limit", skip_serializing_if = "Option::is_none")]
    pub scheduler_limit: Option<i64>,
    #[serde(rename = "cpu_available_cpus", skip_serializing_if = "Option::is_none")]
    pub available_cpus: Option<i64>,
    #[serde(rename = "cpu_speed_limit", skip_serializing_if = "Option::is_none")]
    pub speed_limit: Option<i64>,
    #[serde(rename = "thermal_warning_level", skip_serializing_if = "Option::is_none")]
    pub thermal_warning: Option<i64>,
    #[serde(rename = "performance_warning_level", skip_serializing_if = "Option::is_none")]
    pub performance_warning: Option<i64>,
}

/// One trip point of a zone.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Trip {
    #[serde(rename = "type")]
    pub kind: String,
    pub temp_c: f64,
}

/// One `/sys/class/thermal/thermal_zone*`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Zone {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub temp_c: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub trips: Vec<Trip>,
}

/// One `/sys/class/thermal/cooling_device*`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Cooling {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub cur_state: i64,
    pub max_state: i64,
}

/// A CPU whose `scaling_max_freq` sits below its hardware maximum.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FreqCap {
    pub cpu: String,
    #[serde(rename = "scaling_max_khz")]
    pub scaling_khz: i64,
    #[serde(rename = "cpuinfo_max_khz")]
    pub max_khz: i64,
}

/// The result of one [`Collector::collect`]. It reads back from that JSON (the Go daemon's
/// `thermal.current` answers in it), with a missing field, or a nil list, at its zero value.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    pub os: String,
    pub verdict: Verdict,
    pub evidence: String,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub findings: Vec<Finding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limits: Option<Limits>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub zones: Vec<Zone>,
    #[serde(rename = "cooling_devices", skip_serializing_if = "gojson::is_empty")]
    pub cooling: Vec<Cooling>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub freq_caps: Vec<FreqCap>,
    #[serde(rename = "throttle_counts", skip_serializing_if = "gojson::is_empty")]
    pub counters: BTreeMap<String, i64>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub notes: Vec<String>,
}

impl Report {
    fn add(&mut self, verdict: Verdict, evidence: String) {
        self.findings.push(Finding { verdict, evidence });
    }

    /// Sets the verdict and evidence from the first finding of the worst severity.
    fn decide(&mut self, nominal_evidence: &str) {
        self.verdict = Verdict::Nominal;
        self.evidence = nominal_evidence.to_string();
        let mut best = 0;
        for f in &self.findings {
            if f.verdict.severity() > best {
                best = f.verdict.severity();
                self.verdict = f.verdict;
                self.evidence = f.evidence.clone();
            }
        }
    }
}

/// A `thermal_throttle` counter that grew during a watch.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CounterIncrease {
    pub path: String,
    pub from: i64,
    pub to: i64,
}

/// The outcome of [`Collector::watch`]: the worst sample, with any throttle counter increase
/// folded into the verdict.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WatchReport {
    #[serde(flatten)]
    pub report: Report,
    pub samples: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub counter_increases: Vec<CounterIncrease>,
}

/// Why a reading or a watch failed.
#[derive(Debug)]
pub enum Error {
    /// Neither macOS nor Linux.
    Unsupported(Unsupported),
    /// The text Go prints after `spectra thermal: `.
    Message(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Unsupported(u) => u.fmt(f),
            Error::Message(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for Error {}

/// Gathers thermal state for `os`, reading through the injected seams.
pub struct Collector<'a> {
    pub os: Kind,
    pub runner: &'a dyn Runner,
    pub fs: &'a dyn Fs,
    pub clock: &'a dyn Clock,
    /// Waits out a watch interval.
    pub sleeper: &'a dyn Sleeper,
    /// Go's `ctx.Err() != nil`: once it is true a watch ends and reports what it has.
    pub cancelled: &'a dyn Fn() -> bool,
}

impl Collector<'_> {
    /// Takes one reading.
    pub fn collect(&self) -> Result<Report, Error> {
        match self.os.resolve() {
            Kind::Darwin => self.collect_darwin(),
            Kind::Linux => Ok(self.collect_linux()),
            os => Err(Error::Unsupported(Unsupported::new("thermal inspection", os))),
        }
    }

    /// Samples every `interval` until `duration` has elapsed on the injected clock, returning
    /// the worst verdict seen and any throttle-counter increase.
    pub fn watch(&self, duration: GoDuration, interval: GoDuration) -> Result<WatchReport, Error> {
        if interval.0 <= 0 {
            // Unreachable from the CLI, which rejects a non-positive interval first; the interval
            // is shown in nanoseconds rather than as Go's `Duration.String`.
            return Err(Error::Message(format!("watch interval must be positive, got {}ns", interval.0)));
        }
        let first = self.collect()?;
        let mut worst = first.clone();
        let mut tracker = CounterTracker::new(&first.counters);
        let mut samples = 1;
        let start = self.clock.now().as_nanosecond();
        loop {
            let remaining = i128::from(duration.0) - (self.clock.now().as_nanosecond() - start);
            if remaining <= 0 || (self.cancelled)() {
                break;
            }
            // Cap the sleep so the final sample lands inside the requested window.
            let wait = remaining.min(i128::from(interval.0));
            self.sleeper.sleep(Duration::from_nanos(u64::try_from(wait).unwrap_or(u64::MAX)));
            if (self.cancelled)() {
                break;
            }
            let cur = self.collect()?;
            samples += 1;
            tracker.observe(&cur.counters);
            if cur.verdict.severity() > worst.verdict.severity() {
                worst = cur;
            }
        }
        let mut out = WatchReport { report: worst, samples, counter_increases: tracker.increases() };
        if let Some(inc) = out.counter_increases.first() {
            let ev = format!("{} rose {} -> {} during watch", inc.path, inc.from, inc.to);
            out.report.findings.insert(0, Finding { verdict: Verdict::Throttled, evidence: ev.clone() });
            out.report.verdict = Verdict::Throttled;
            out.report.evidence = ev;
        }
        Ok(out)
    }
}

// --- macOS -----------------------------------------------------------------

/// Go's `parsePmsetTherm`. The sysinfo power parser only exposes a bool or level and a
/// speed-limit sample list, so the full set of limit and warning fields is parsed here.
pub fn parse_pmset_therm(out: &str) -> Limits {
    let mut l = Limits::default();
    for raw in out.split('\n') {
        let trimmed = raw.trim();
        let line = trimmed.strip_prefix("Note:").unwrap_or(trimmed).trim();
        if line.len() >= 3 && line.is_char_boundary(3) && line[..3].eq_ignore_ascii_case("no ") {
            continue; // "No thermal warning level has been recorded"
        }
        if let Some((key, n)) = limit_field(line) {
            match key {
                "CPU_Scheduler_Limit" => l.scheduler_limit = Some(n),
                "CPU_Available_CPUs" => l.available_cpus = Some(n),
                _ => l.speed_limit = Some(n),
            }
        } else if let Some((thermal, n)) = level_field(line) {
            if thermal {
                l.thermal_warning = Some(n);
            } else {
                l.performance_warning = Some(n);
            }
        }
    }
    l
}

/// `^(CPU_Scheduler_Limit|CPU_Available_CPUs|CPU_Speed_Limit)\s*=\s*(\d+)`.
fn limit_field(line: &str) -> Option<(&'static str, i64)> {
    let key = ["CPU_Scheduler_Limit", "CPU_Available_CPUs", "CPU_Speed_Limit"].into_iter().find(|k| line.starts_with(k))?;
    let rest = line[key.len()..].trim_start().strip_prefix('=')?.trim_start();
    Some((key, leading_digits(rest)?))
}

/// `(?i)^(thermal|performance) warning level\D*(\d+)`: true for `thermal`.
fn level_field(line: &str) -> Option<(bool, i64)> {
    let lower = line.to_ascii_lowercase();
    let (thermal, rest) = if let Some(r) = lower.strip_prefix("thermal warning level") {
        (true, r)
    } else {
        (false, lower.strip_prefix("performance warning level")?)
    };
    // `\D*` backtracks to the first digit, so the match is the first run of digits after it.
    let rest = &rest[rest.find(|c: char| c.is_ascii_digit())?..];
    Some((thermal, leading_digits(rest)?))
}

/// The leading ASCII digits as Go's `strconv.Atoi` reads them, 0 when they overflow (the
/// regexp matched, so Go ignores the error).
fn leading_digits(s: &str) -> Option<i64> {
    let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    (end > 0).then(|| parse_int(&s[..end]).unwrap_or(0))
}

/// Go's text for a runner error: `os/exec`'s own when the program could not start (a recorded
/// failure replays its text as is), `proc.Output`'s for a non-zero exit.
fn go_run_error(name: &str, e: &proc::RunError) -> String {
    match e {
        proc::RunError::Spawn { source, .. } if source.kind() == std::io::ErrorKind::NotFound && !name.contains('/') => {
            format!("exec: {}: executable file not found in $PATH", crate::goerr::quote(name))
        }
        proc::RunError::Spawn { source, .. } if source.raw_os_error().is_some() => {
            format!("fork/exec {name}: {}", crate::goerr::errno_text(source))
        }
        proc::RunError::Spawn { source, .. } => source.to_string(),
        other => other.to_string(),
    }
}

impl Collector<'_> {
    fn collect_darwin(&self) -> Result<Report, Error> {
        let out = proc::output(self.runner, &Cmd::new("pmset", ["-g", "therm"]))
            .map_err(|e| Error::Message(format!("pmset -g therm: {}", go_run_error("pmset", &e))))?;
        let l = parse_pmset_therm(&String::from_utf8_lossy(&out));
        let mut r = Report { os: "darwin".to_string(), limits: Some(l), findings: Vec::new(), ..Report::default() };
        if let Some(v) = l.speed_limit.filter(|v| *v < FULL_SPEED_PCT) {
            r.add(Verdict::Throttled, format!("CPU_Speed_Limit {v}"));
        }
        if let Some(v) = l.scheduler_limit.filter(|v| *v < FULL_SPEED_PCT) {
            r.add(Verdict::Throttled, format!("CPU_Scheduler_Limit {v}"));
        }
        if let Some(v) = l.performance_warning.filter(|v| *v > 0) {
            r.add(Verdict::Throttled, format!("performance warning level {v}"));
        }
        if let Some(v) = l.thermal_warning.filter(|v| *v > 0) {
            r.add(Verdict::Warm, format!("thermal warning level {v}"));
        }
        if l.speed_limit.is_none() && l.scheduler_limit.is_none() {
            r.notes.push("pmset printed no CPU limit fields (common on Apple silicon); only warning levels were available".to_string());
        }
        r.decide("no CPU speed limit or thermal warning recorded");
        Ok(r)
    }
}

// --- Linux -----------------------------------------------------------------

fn read_trim(fs: &dyn Fs, p: &str) -> Option<String> {
    fs.read(Path::new(p)).ok().map(|b| String::from_utf8_lossy(&b).trim().to_string())
}

fn read_int(fs: &dyn Fs, p: &str) -> Option<i64> {
    parse_int(&read_trim(fs, p)?).ok()
}

/// Entries of `dir` whose name is `prefix` followed by digits only (`thermal_zone0`, `cpu12`;
/// not `cpufreq` or `cpuidle`), in numeric order.
fn dirs_with_prefix(fs: &dyn Fs, dir: &str, prefix: &str) -> Vec<String> {
    let Ok(entries) = fs.read_dir(Path::new(dir)) else { return Vec::new() };
    let mut names: Vec<(i64, String)> = entries
        .into_iter()
        .filter_map(|e| {
            let n = e.name.strip_prefix(prefix).filter(|n| !n.is_empty())?;
            parse_int(n).ok().map(|v| (v, e.name.clone()))
        })
        .collect();
    names.sort_by_key(|(n, _)| *n);
    names.into_iter().map(|(_, name)| name).collect()
}

impl Collector<'_> {
    fn collect_linux(&self) -> Report {
        let fs = self.fs;
        let mut r = Report { os: "linux".to_string(), findings: Vec::new(), ..Report::default() };
        let mut zone_hot = false;
        if fs.metadata(Path::new(THERMAL_DIR)).is_err() {
            r.notes.push("/sys/class/thermal is not present (container or VM); no thermal zones to read".to_string());
        } else {
            read_zones(fs, &mut r);
            zone_hot = !r.findings.is_empty();
            read_cooling(fs, &mut r);
        }
        read_freq_caps(fs, &mut r, zone_hot);
        r.counters = read_throttle_counts(fs);
        for (p, n) in &r.counters {
            if *n > 0 {
                r.notes.push(format!("{p} is {n} (cumulative since boot; use --watch to see whether it is rising)"));
            }
        }
        r.notes.sort();
        r.decide("no deciding thermal-throttling signal found (no thermal zone near a trip point, no throttle counter)");
        r
    }
}

fn read_zones(fs: &dyn Fs, r: &mut Report) {
    for name in dirs_with_prefix(fs, THERMAL_DIR, "thermal_zone") {
        let dir = format!("{THERMAL_DIR}/{name}");
        if read_trim(fs, &format!("{dir}/mode")).is_some_and(|m| m == "disabled") {
            continue;
        }
        let Some(milli) = read_int(fs, &format!("{dir}/temp")).filter(|m| *m > 0) else { continue };
        let kind = read_trim(fs, &format!("{dir}/type")).unwrap_or_default();
        let mut z = Zone { name, kind, temp_c: milli as f64 / 1000.0, trips: Vec::new() };
        for i in 0.. {
            let Some(tm) = read_int(fs, &format!("{dir}/trip_point_{i}_temp")) else { break };
            let tc = tm as f64 / 1000.0;
            if tc <= 0.0 || tc > MAX_PLAUSIBLE_TRIP_C {
                continue; // firmware placeholder (0, -274000)
            }
            let tt = read_trim(fs, &format!("{dir}/trip_point_{i}_type")).unwrap_or_default();
            z.trips.push(Trip { kind: tt, temp_c: tm as f64 / 1000.0 });
        }
        r.findings.extend(judge_zone(&z));
        r.zones.push(z);
    }
}

fn zone_label(z: &Zone) -> &str {
    if z.kind.is_empty() { &z.name } else { &z.kind }
}

fn judge_zone(z: &Zone) -> Vec<Finding> {
    let mut out = Vec::new();
    let label = zone_label(z);
    for t in &z.trips {
        match t.kind.as_str() {
            "passive" | "hot" | "critical" => {
                if z.temp_c >= t.temp_c {
                    out.push(Finding {
                        verdict: Verdict::Throttled,
                        evidence: format!("zone {label} {:.0}°C ≥ {} trip {:.0}°C", z.temp_c, t.kind, t.temp_c),
                    });
                } else if z.temp_c >= t.temp_c - WARM_MARGIN_C {
                    out.push(Finding {
                        verdict: Verdict::Warm,
                        evidence: format!(
                            "zone {label} {:.0}°C within {WARM_MARGIN_C:.0}°C of {} trip {:.0}°C",
                            z.temp_c, t.kind, t.temp_c
                        ),
                    });
                }
            }
            "active" if z.temp_c >= t.temp_c => {
                out.push(Finding {
                    verdict: Verdict::Warm,
                    evidence: format!("zone {label} {:.0}°C ≥ active trip {:.0}°C", z.temp_c, t.temp_c),
                });
            }
            _ => {}
        }
    }
    out
}

fn read_cooling(fs: &dyn Fs, r: &mut Report) {
    let mut notes = Vec::new();
    for name in dirs_with_prefix(fs, THERMAL_DIR, "cooling_device") {
        let dir = format!("{THERMAL_DIR}/{name}");
        let kind = read_trim(fs, &format!("{dir}/type")).unwrap_or_default();
        let Some(cur) = read_int(fs, &format!("{dir}/cur_state")) else { continue };
        let max = read_int(fs, &format!("{dir}/max_state")).unwrap_or(0);
        r.cooling.push(Cooling { name: name.clone(), kind: kind.clone(), cur_state: cur, max_state: max });
        if cur <= 0 {
            continue;
        }
        let desc = format!("cooling device {name} ({kind}) cur_state {cur}/{max}");
        // Processor and powerclamp devices cut CPU speed. Fans idle at low states and firmware
        // devices like intel_tcc_cooling hold a fixed offset, so neither decides the verdict
        // unless a fan is flat out.
        if kind == "Processor" || kind == "intel_powerclamp" {
            r.add(Verdict::Throttled, desc);
        } else if kind.to_lowercase().contains("fan") && max > 0 && cur == max {
            r.add(Verdict::Warm, format!("{desc} (fan at maximum)"));
        } else {
            notes.push(format!("{desc} (active, not a throttling signal)"));
        }
    }
    r.notes.extend(notes);
}

/// Records CPUs capped below [`FREQ_CAP_RATIO`]. A cap alone is only a note (`no_turbo` or a
/// power profile causes it on a cold machine); it becomes throttled evidence when a thermal
/// zone is already warm or worse.
fn read_freq_caps(fs: &dyn Fs, r: &mut Report, zone_hot: bool) {
    for name in dirs_with_prefix(fs, CPU_DIR, "cpu") {
        let dir = format!("{CPU_DIR}/{name}/cpufreq");
        let (scaling, hw) = (read_int(fs, &format!("{dir}/scaling_max_freq")), read_int(fs, &format!("{dir}/cpuinfo_max_freq")));
        let (Some(scaling), Some(hw)) = (scaling, hw) else { continue };
        if hw <= 0 || scaling as f64 >= FREQ_CAP_RATIO * hw as f64 {
            continue;
        }
        r.freq_caps.push(FreqCap { cpu: name.clone(), scaling_khz: scaling, max_khz: hw });
        if zone_hot {
            r.add(
                Verdict::Throttled,
                format!(
                    "{name} scaling_max_freq {scaling} kHz < {:.0}% of cpuinfo_max_freq {hw} kHz while a thermal zone is hot",
                    FREQ_CAP_RATIO * 100.0
                ),
            );
        }
    }
    if r.freq_caps.is_empty() || zone_hot {
        return;
    }
    let c = &r.freq_caps[0];
    let mut note = format!(
        "frequency capped at {}% ({} scaling_max_freq {} kHz of {} kHz) — may be a power profile",
        c.scaling_khz.wrapping_mul(100) / c.max_khz,
        c.cpu,
        c.scaling_khz,
        c.max_khz
    );
    if read_int(fs, NO_TURBO_PATH) == Some(1) {
        note.push_str("; intel_pstate no_turbo is 1");
    }
    r.notes.push(note);
}

fn read_throttle_counts(fs: &dyn Fs) -> BTreeMap<String, i64> {
    let mut out = BTreeMap::new();
    for name in dirs_with_prefix(fs, CPU_DIR, "cpu") {
        for f in ["core_throttle_count", "package_throttle_count"] {
            if let Some(n) = read_int(fs, &format!("{CPU_DIR}/{name}/thermal_throttle/{f}")) {
                out.insert(format!("{name}/thermal_throttle/{f}"), n);
            }
        }
    }
    out
}

/// Accumulates throttle-counter increases between consecutive readable observations, so a
/// counter that later becomes unreadable keeps the increase already seen.
struct CounterTracker {
    prev: BTreeMap<String, i64>,
    inc: BTreeMap<String, CounterIncrease>,
}

impl CounterTracker {
    fn new(first: &BTreeMap<String, i64>) -> CounterTracker {
        let mut t = CounterTracker { prev: BTreeMap::new(), inc: BTreeMap::new() };
        t.observe(first);
        t
    }

    fn observe(&mut self, cur: &BTreeMap<String, i64>) {
        for (p, &n) in cur {
            if let Some(&from) = self.prev.get(p).filter(|&&from| n > from) {
                self.inc.entry(p.clone()).or_insert_with(|| CounterIncrease { path: p.clone(), from, to: 0 }).to = n;
            }
            self.prev.insert(p.clone(), n);
        }
    }

    /// In path order.
    fn increases(&self) -> Vec<CounterIncrease> {
        self.inc.values().cloned().collect()
    }
}

#[cfg(test)]
mod tests;
