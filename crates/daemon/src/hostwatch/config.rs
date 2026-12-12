//! The host-watch thresholds and `watch.yml` (Go's `config.go`): defaults, strict loading and the
//! clamping of invalid values back to them.

use std::time::Duration;

use spectra_base::fs::Fs;
use spectra_base::gojson::GoDuration;

use super::yaml::{self, Kind, Node};
use spectra_base::goduration::{format_duration, parse_duration};

const SECOND: i64 = 1_000_000_000;
const MINUTE: i64 = 60 * SECOND;
const HOUR: i64 = 60 * MINUTE;

const MIN_JVM_HISTORY_INTERVAL: i64 = MINUTE;
const MAX_JVM_HISTORY_INTERVAL: i64 = HOUR;
const MIN_JVM_HISTORY_TIMEOUT: i64 = SECOND;

/// The minimum sustained window in base watch intervals: four samples even when self-guard backoff
/// stretches the tick to 4x.
const SUSTAINED_WINDOW_INTERVALS: i64 = 16;

#[derive(Clone, Debug, PartialEq)]
pub struct LoadConfig {
    pub warn_multiple: f64,
    pub critical_multiple: f64,
    pub sustain: i64,
    pub trend_minutes: i64,
    pub trend_slope_multiple: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MemoryConfig {
    pub warn_sustain: i64,
    pub swap_growth_mb: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct LimitsConfig {
    pub warn_pct: f64,
    pub critical_pct: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DiskConfig {
    pub warn_gb: f64,
    pub critical_gb: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ThermalConfig {
    pub sustain: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct KindsConfig {
    pub cpu_pct: f64,
    pub cpu_sustain: i64,
    pub count_sustain: i64,
    pub gradle: i64,
    pub simulator: i64,
    pub qemu: i64,
    pub agents: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SpawnConfig {
    pub interval: GoDuration,
    pub rate_warn: f64,
    pub rate_critical: f64,
    pub uid_warn_pct: f64,
    pub uid_critical_pct: f64,
    pub total_warn_pct: f64,
    pub total_critical_pct: f64,
    /// Whether the probe reads per-process details (argv and cwd of new parents, argv of top
    /// parents). Not in Go.
    pub details: bool,
}

/// Tunes the sustained per-process CPU detector (Go's `SustainedConfig`).
#[derive(Clone, Debug, PartialEq)]
pub struct SustainedConfig {
    pub cpu_pct: f64,
    pub window: GoDuration,
    pub min_fraction: f64,
    /// Case-insensitive process-name patterns (`path.Match` syntax) for expected long-running
    /// work that must not alert.
    pub allowlist: Vec<String>,
    /// The base watch sampling interval and the observation gap treated as a suspend (sized for
    /// worst-case backoff). Both are set by the service, not YAML.
    pub interval: GoDuration,
    pub max_gap: GoDuration,
}

/// Tunes the opt-in background JVM history sampler. Off by default: sampling attaches jcmd/jstat
/// to every JVM of the user, which an operator should choose.
#[derive(Clone, Debug, PartialEq)]
pub struct JvmHistoryConfig {
    pub enabled: bool,
    /// The time between samples. Minutes-scale: the NMT growth rule needs 4 samples spanning 15
    /// minutes, so 5m builds that in 15 minutes.
    pub interval: GoDuration,
    /// The hard budget for one sampling pass; children are killed when it expires.
    pub timeout: GoDuration,
}

/// The host-watch thresholds (Go's `Config`).
#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    pub load: LoadConfig,
    pub memory: MemoryConfig,
    pub limits: LimitsConfig,
    pub disk: DiskConfig,
    pub thermal: ThermalConfig,
    pub kinds: KindsConfig,
    pub spawn: SpawnConfig,
    pub sustained: SustainedConfig,
    pub jvm_history: JvmHistoryConfig,
}

impl Default for JvmHistoryConfig {
    fn default() -> Self {
        JvmHistoryConfig { enabled: false, interval: GoDuration(5 * MINUTE), timeout: GoDuration(30 * SECOND) }
    }
}

impl JvmHistoryConfig {
    /// Clamps out-of-range values to defaults and reports each problem. The timeout must fit
    /// inside the interval so passes never overlap.
    fn validate(&mut self) -> Vec<String> {
        let d = JvmHistoryConfig::default();
        let mut problems = Vec::new();
        if self.interval.0 < MIN_JVM_HISTORY_INTERVAL || self.interval.0 > MAX_JVM_HISTORY_INTERVAL {
            problems.push(format!(
                "jvm_history.interval must be between {} and {}",
                format_duration(GoDuration(MIN_JVM_HISTORY_INTERVAL)),
                format_duration(GoDuration(MAX_JVM_HISTORY_INTERVAL))
            ));
            self.interval = d.interval;
        }
        if self.timeout.0 < MIN_JVM_HISTORY_TIMEOUT || self.timeout.0 > self.interval.0 {
            problems.push(format!(
                "jvm_history.timeout must be between {} and the interval ({})",
                format_duration(GoDuration(MIN_JVM_HISTORY_TIMEOUT)),
                format_duration(self.interval)
            ));
            self.timeout = GoDuration(d.timeout.0.min(self.interval.0));
        }
        problems
    }
}

impl Default for SustainedConfig {
    fn default() -> Self {
        SustainedConfig {
            cpu_pct: 50.0,
            window: GoDuration(15 * MINUTE),
            min_fraction: 0.9,
            allowlist: Vec::new(),
            interval: GoDuration(0),
            max_gap: GoDuration(0),
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            load: LoadConfig { warn_multiple: 1.5, critical_multiple: 3.0, sustain: 2, trend_minutes: 5, trend_slope_multiple: 0.5 },
            memory: MemoryConfig { warn_sustain: 2, swap_growth_mb: 1024.0 },
            limits: LimitsConfig { warn_pct: 70.0, critical_pct: 90.0 },
            disk: DiskConfig { warn_gb: 20.0, critical_gb: 5.0 },
            thermal: ThermalConfig { sustain: 2 },
            kinds: KindsConfig { cpu_pct: 600.0, cpu_sustain: 3, count_sustain: 2, gradle: 3, simulator: 3, qemu: 2, agents: 8 },
            spawn: SpawnConfig {
                interval: GoDuration(5 * SECOND),
                rate_warn: 40.0,
                rate_critical: 120.0,
                uid_warn_pct: 40.0,
                uid_critical_pct: 70.0,
                total_warn_pct: 50.0,
                total_critical_pct: 80.0,
                details: true,
            },
            sustained: SustainedConfig::default(),
            jvm_history: JvmHistoryConfig::default(),
        }
    }
}

impl Config {
    /// Widens the sustained window if it cannot hold enough samples at `interval` (Go's
    /// `ValidateWatchInterval`); the error says what was changed.
    pub fn validate_watch_interval(&mut self, interval: Duration) -> Result<(), String> {
        let interval = GoDuration::from_std(interval);
        let min_window = GoDuration(SUSTAINED_WINDOW_INTERVALS.saturating_mul(interval.0));
        if self.sustained.window.0 >= min_window.0 {
            return Ok(());
        }
        let got = self.sustained.window;
        self.sustained.window = min_window;
        Err(format!(
            "sustained.window {} must be at least {SUSTAINED_WINDOW_INTERVALS} times the watch interval ({}); using {}",
            format_duration(got),
            format_duration(interval),
            format_duration(min_window)
        ))
    }
}

/// Reads `path` into a [`Config`] over the defaults (Go's `LoadConfig`). A missing file gives the
/// defaults. A file that does not decode, or cannot be read, gives the defaults and the error; a
/// file with invalid values keeps its valid ones, resets the invalid ones and reports each.
pub fn load_config(fs: &dyn Fs, path: &str) -> (Config, Option<String>) {
    let data = match fs.read(std::path::Path::new(path)) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (Config::default(), None),
        Err(e) => return (Config::default(), Some(format!("watch config: {}", spectra_host::goerr::path_error("open", path, &e)))),
    };
    let mut c = Config::default();
    if let Err(e) = decode(&String::from_utf8_lossy(&data), &mut c) {
        return (Config::default(), Some(format!("watch config: {e}")));
    }
    validate(c)
}

/// Go's `!(v > 0)`, which a NaN satisfies too.
fn not_positive(v: f64) -> bool {
    v.is_nan() || v <= 0.0
}

fn validate(mut c: Config) -> (Config, Option<String>) {
    let d = Config::default();
    let mut problems: Vec<String> = Vec::new();
    let mut positive_f = |name: &str, v: &mut f64, fallback: f64| {
        if not_positive(*v) {
            problems.push(format!("{name} must be positive"));
            *v = fallback;
        }
    };
    positive_f("load.warn_multiple", &mut c.load.warn_multiple, d.load.warn_multiple);
    positive_f("load.critical_multiple", &mut c.load.critical_multiple, d.load.critical_multiple);
    positive_f("load.trend_slope_multiple", &mut c.load.trend_slope_multiple, d.load.trend_slope_multiple);
    positive_f("memory.swap_growth_mb", &mut c.memory.swap_growth_mb, d.memory.swap_growth_mb);
    positive_f("limits.warn_pct", &mut c.limits.warn_pct, d.limits.warn_pct);
    positive_f("limits.critical_pct", &mut c.limits.critical_pct, d.limits.critical_pct);
    positive_f("disk.warn_gb", &mut c.disk.warn_gb, d.disk.warn_gb);
    positive_f("disk.critical_gb", &mut c.disk.critical_gb, d.disk.critical_gb);
    positive_f("kinds.cpu_pct", &mut c.kinds.cpu_pct, d.kinds.cpu_pct);
    positive_f("spawn.rate_warn", &mut c.spawn.rate_warn, d.spawn.rate_warn);
    positive_f("spawn.rate_critical", &mut c.spawn.rate_critical, d.spawn.rate_critical);
    positive_f("spawn.uid_warn_pct", &mut c.spawn.uid_warn_pct, d.spawn.uid_warn_pct);
    positive_f("spawn.uid_critical_pct", &mut c.spawn.uid_critical_pct, d.spawn.uid_critical_pct);
    positive_f("spawn.total_warn_pct", &mut c.spawn.total_warn_pct, d.spawn.total_warn_pct);
    positive_f("spawn.total_critical_pct", &mut c.spawn.total_critical_pct, d.spawn.total_critical_pct);
    let mut positive_i = |name: &str, v: &mut i64, fallback: i64| {
        if *v <= 0 {
            problems.push(format!("{name} must be positive"));
            *v = fallback;
        }
    };
    positive_i("load.sustain", &mut c.load.sustain, d.load.sustain);
    positive_i("load.trend_minutes", &mut c.load.trend_minutes, d.load.trend_minutes);
    positive_i("memory.warn_sustain", &mut c.memory.warn_sustain, d.memory.warn_sustain);
    positive_i("thermal.sustain", &mut c.thermal.sustain, d.thermal.sustain);
    positive_i("kinds.cpu_sustain", &mut c.kinds.cpu_sustain, d.kinds.cpu_sustain);
    positive_i("kinds.count_sustain", &mut c.kinds.count_sustain, d.kinds.count_sustain);
    positive_i("kinds.gradle", &mut c.kinds.gradle, d.kinds.gradle);
    positive_i("kinds.simulator", &mut c.kinds.simulator, d.kinds.simulator);
    positive_i("kinds.qemu", &mut c.kinds.qemu, d.kinds.qemu);
    positive_i("kinds.agents", &mut c.kinds.agents, d.kinds.agents);
    if c.spawn.interval.0 < SECOND {
        problems.push("spawn.interval must be at least 1s".to_string());
        c.spawn.interval = d.spawn.interval;
    }
    problems.extend(validate_sustained(&mut c.sustained));
    problems.extend(c.jvm_history.validate());
    let s = &mut c.spawn;
    for (name, warn, critical) in [
        ("rate", s.rate_warn, &mut s.rate_critical),
        ("uid_pct", s.uid_warn_pct, &mut s.uid_critical_pct),
        ("total_pct", s.total_warn_pct, &mut s.total_critical_pct),
    ] {
        if *critical < warn {
            problems.push(format!("spawn.{name} critical threshold must be at least warning"));
            *critical = warn;
        }
    }
    let err = (!problems.is_empty()).then(|| problems.join("\n"));
    (c, err)
}

fn validate_sustained(s: &mut SustainedConfig) -> Vec<String> {
    let d = SustainedConfig::default();
    let mut problems = Vec::new();
    if not_positive(s.cpu_pct) {
        problems.push("sustained.cpu_pct must be positive".to_string());
        s.cpu_pct = d.cpu_pct;
    }
    if s.window.0 < MINUTE {
        problems.push("sustained.window must be at least 1m".to_string());
        s.window = d.window;
    }
    if !(s.min_fraction > 0.5 && s.min_fraction <= 1.0) {
        problems.push("sustained.min_fraction must be above 0.5 and at most 1".to_string());
        s.min_fraction = d.min_fraction;
    }
    problems
}

/// What a decode of `watch.yml` collects: yaml.v3 keeps going after a type error and reports them
/// all.
struct Decoder {
    errs: Vec<String>,
}

fn decode(text: &str, c: &mut Config) -> Result<(), String> {
    let root = yaml::parse(text)?.ok_or_else(|| "EOF".to_string())?;
    let mut d = Decoder { errs: Vec::new() };
    d.config(&root, c);
    if d.errs.is_empty() { Ok(()) } else { Err(format!("yaml: unmarshal errors:\n  {}", d.errs.join("\n  "))) }
}

impl Decoder {
    /// Calls `field` for each key of the mapping `n`, reporting unknown and repeated keys; a null
    /// node leaves the target alone, anything but a mapping is a type error naming `target`.
    fn map(&mut self, n: &Node, target: &str, mut field: impl FnMut(&mut Decoder, &str, &Node) -> bool) {
        if n.is_null() {
            return;
        }
        let Kind::Map(pairs) = &n.kind else {
            self.errs.push(format!("line {}: cannot unmarshal {} into {target}", n.line, kind_name(n)));
            return;
        };
        let mut seen: Vec<&str> = Vec::new();
        for (k, v) in pairs {
            let Some(key) = k.scalar() else {
                self.errs.push(format!("line {}: cannot unmarshal {} into string", k.line, kind_name(k)));
                continue;
            };
            if seen.contains(&key) {
                self.errs.push(format!("line {}: mapping key {key:?} already defined", k.line));
                continue;
            }
            seen.push(key);
            if !field(self, key, v) {
                self.errs.push(format!("line {}: field {key} not found in type {target}", k.line));
            }
        }
    }

    fn float(&mut self, n: &Node, out: &mut f64) {
        if n.is_null() {
            return;
        }
        match n.scalar().and_then(|v| parse_float(v, matches!(&n.kind, Kind::Scalar(_, true)))) {
            Some(v) => *out = v,
            None => self.type_error(n, "float64"),
        }
    }

    fn int(&mut self, n: &Node, out: &mut i64) {
        if n.is_null() {
            return;
        }
        let v = n.scalar().and_then(|v| parse_float(v, matches!(&n.kind, Kind::Scalar(_, true))));
        // yaml.v3 accepts a float for an integer field when it fits, truncating.
        match v {
            Some(v) if v.is_finite() && v.abs() < 9.2e18 => *out = v as i64,
            _ => self.type_error(n, "int"),
        }
    }

    fn boolean(&mut self, n: &Node, out: &mut bool) {
        if n.is_null() {
            return;
        }
        let v = match n.scalar() {
            Some("true" | "True" | "TRUE" | "y" | "Y" | "yes" | "Yes" | "YES" | "on" | "On" | "ON") => Some(true),
            Some("false" | "False" | "FALSE" | "n" | "N" | "no" | "No" | "NO" | "off" | "Off" | "OFF") => Some(false),
            _ => None,
        };
        match v {
            Some(v) => *out = v,
            None => self.type_error(n, "bool"),
        }
    }

    fn duration(&mut self, n: &Node, out: &mut GoDuration) {
        if n.is_null() {
            return;
        }
        let Some(text) = n.scalar() else { return self.type_error(n, "time.Duration") };
        // A plain integer is nanoseconds; anything else goes through `ParseDuration`.
        let plain = matches!(&n.kind, Kind::Scalar(_, true));
        if plain && let Ok(ns) = text.parse::<i64>() {
            *out = GoDuration(ns);
            return;
        }
        match parse_duration(text) {
            Ok(d) => *out = d,
            Err(e) => self.errs.push(format!("line {}: {e}", n.line)),
        }
    }

    fn strings(&mut self, n: &Node, out: &mut Vec<String>) {
        if n.is_null() {
            return;
        }
        let Kind::Seq(items) = &n.kind else { return self.type_error(n, "[]string") };
        let mut v = Vec::with_capacity(items.len());
        for item in items {
            match &item.kind {
                Kind::Scalar(s, _) => v.push(if item.is_null() { String::new() } else { s.clone() }),
                _ => self.type_error(item, "string"),
            }
        }
        *out = v;
    }

    fn type_error(&mut self, n: &Node, target: &str) {
        let value = n.scalar().map(|v| format!(" `{v}`")).unwrap_or_default();
        self.errs.push(format!("line {}: cannot unmarshal {}{value} into {target}", n.line, kind_name(n)));
    }

    fn config(&mut self, n: &Node, c: &mut Config) {
        self.map(n, "hostwatch.Config", |d, key, v| {
            match key {
                "load" => d.load(v, &mut c.load),
                "memory" => d.memory(v, &mut c.memory),
                "limits" => d.limits(v, &mut c.limits),
                "disk" => d.disk(v, &mut c.disk),
                "thermal" => d.thermal(v, &mut c.thermal),
                "kinds" => d.kinds(v, &mut c.kinds),
                "spawn" => d.spawn(v, &mut c.spawn),
                "sustained" => d.sustained(v, &mut c.sustained),
                "jvm_history" => d.jvm_history(v, &mut c.jvm_history),
                _ => return false,
            }
            true
        });
    }

    fn load(&mut self, n: &Node, c: &mut LoadConfig) {
        self.map(n, "struct", |d, key, v| {
            match key {
                "warn_multiple" => d.float(v, &mut c.warn_multiple),
                "critical_multiple" => d.float(v, &mut c.critical_multiple),
                "sustain" => d.int(v, &mut c.sustain),
                "trend_minutes" => d.int(v, &mut c.trend_minutes),
                "trend_slope_multiple" => d.float(v, &mut c.trend_slope_multiple),
                _ => return false,
            }
            true
        });
    }

    fn memory(&mut self, n: &Node, c: &mut MemoryConfig) {
        self.map(n, "struct", |d, key, v| {
            match key {
                "warn_sustain" => d.int(v, &mut c.warn_sustain),
                "swap_growth_mb" => d.float(v, &mut c.swap_growth_mb),
                _ => return false,
            }
            true
        });
    }

    fn limits(&mut self, n: &Node, c: &mut LimitsConfig) {
        self.map(n, "struct", |d, key, v| {
            match key {
                "warn_pct" => d.float(v, &mut c.warn_pct),
                "critical_pct" => d.float(v, &mut c.critical_pct),
                _ => return false,
            }
            true
        });
    }

    fn disk(&mut self, n: &Node, c: &mut DiskConfig) {
        self.map(n, "struct", |d, key, v| {
            match key {
                "warn_gb" => d.float(v, &mut c.warn_gb),
                "critical_gb" => d.float(v, &mut c.critical_gb),
                _ => return false,
            }
            true
        });
    }

    fn thermal(&mut self, n: &Node, c: &mut ThermalConfig) {
        self.map(n, "struct", |d, key, v| {
            if key == "sustain" {
                d.int(v, &mut c.sustain);
            }
            key == "sustain"
        });
    }

    fn kinds(&mut self, n: &Node, c: &mut KindsConfig) {
        self.map(n, "struct", |d, key, v| {
            match key {
                "cpu_pct" => d.float(v, &mut c.cpu_pct),
                "cpu_sustain" => d.int(v, &mut c.cpu_sustain),
                "count_sustain" => d.int(v, &mut c.count_sustain),
                "gradle" => d.int(v, &mut c.gradle),
                "simulator" => d.int(v, &mut c.simulator),
                "qemu" => d.int(v, &mut c.qemu),
                "agents" => d.int(v, &mut c.agents),
                _ => return false,
            }
            true
        });
    }

    fn spawn(&mut self, n: &Node, c: &mut SpawnConfig) {
        self.map(n, "struct", |d, key, v| {
            match key {
                "interval" => d.duration(v, &mut c.interval),
                "rate_warn" => d.float(v, &mut c.rate_warn),
                "rate_critical" => d.float(v, &mut c.rate_critical),
                "uid_warn_pct" => d.float(v, &mut c.uid_warn_pct),
                "uid_critical_pct" => d.float(v, &mut c.uid_critical_pct),
                "total_warn_pct" => d.float(v, &mut c.total_warn_pct),
                "total_critical_pct" => d.float(v, &mut c.total_critical_pct),
                "details" => d.boolean(v, &mut c.details),
                _ => return false,
            }
            true
        });
    }

    fn sustained(&mut self, n: &Node, c: &mut SustainedConfig) {
        self.map(n, "hostwatch.SustainedConfig", |d, key, v| {
            match key {
                "cpu_pct" => d.float(v, &mut c.cpu_pct),
                "window" => d.duration(v, &mut c.window),
                "min_fraction" => d.float(v, &mut c.min_fraction),
                "allowlist" => d.strings(v, &mut c.allowlist),
                _ => return false,
            }
            true
        });
    }

    fn jvm_history(&mut self, n: &Node, c: &mut JvmHistoryConfig) {
        self.map(n, "hostwatch.JVMHistoryConfig", |d, key, v| {
            match key {
                "enabled" => d.boolean(v, &mut c.enabled),
                "interval" => d.duration(v, &mut c.interval),
                "timeout" => d.duration(v, &mut c.timeout),
                _ => return false,
            }
            true
        });
    }
}

fn kind_name(n: &Node) -> &'static str {
    match &n.kind {
        Kind::Scalar(..) => "!!str",
        Kind::Seq(_) => "!!seq",
        Kind::Map(_) => "!!map",
    }
}

/// A YAML number (or `.inf`/`.nan` word) as a float; only plain scalars are numbers.
fn parse_float(v: &str, plain: bool) -> Option<f64> {
    if !plain {
        return None;
    }
    let t = v.replace('_', "");
    match t.as_str() {
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" => return Some(f64::INFINITY),
        "-.inf" | "-.Inf" | "-.INF" => return Some(f64::NEG_INFINITY),
        ".nan" | ".NaN" | ".NAN" => return Some(f64::NAN),
        _ => {}
    }
    let digits = t.strip_prefix(['+', '-']).unwrap_or(&t);
    if !digits.bytes().next().is_some_and(|c| c.is_ascii_digit() || c == b'.') {
        return None;
    }
    t.parse::<f64>().ok()
}
