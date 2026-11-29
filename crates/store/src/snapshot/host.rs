//! Host identity and capacity facts (Go's `host.go`, `host_darwin.go` and `host_other.go`).

use std::path::Path;
use std::time::Duration;

use jiff::Timestamp;
use jiff::tz::TimeZone;
use spectra_base::clock::Clock;
use spectra_base::fs::Fs;
use spectra_base::gojson::{GoDuration, GoTime};
use spectra_base::hostos::Kind;
use spectra_base::proc::{self, Cmd, Runner};
use spectra_host::memstate::MemoryState;
use spectra_macos::timemachine::TimeMachineState;

use super::{Hardware, HostFacts, HostInfo, LoadAverages};

mod parse;

pub use parse::{
    human_bytes, human_duration, parse_boot_uuid, parse_memory_bytes, parse_os_release, parse_proc_cpu_info, parse_proc_meminfo,
    parse_proc_uptime, parse_processor_counts, parse_recent_reboots,
};

/// The host facts Go reads through syscalls rather than tools or files: `os.Hostname`,
/// `kern.boottime` and `vm.loadavg`. Recorded cases replay a [`FixedHost`].
pub trait HostSource: Send + Sync {
    /// Go's `os.Hostname`.
    fn hostname(&self) -> Result<String, String>;
    /// Go's `collectBootTime`: `kern.boottime` on macOS; the zero time elsewhere.
    fn boot_time(&self) -> Result<GoTime, String>;
    /// Go's `collectLoadAverages`: `vm.loadavg` on macOS, stamped `at`; zero elsewhere.
    fn load_averages(&self, at: GoTime) -> Result<LoadAverages, String>;
}

/// Fixed answers for [`HostSource`].
#[derive(Clone, Debug)]
pub struct FixedHost {
    pub hostname: Result<String, String>,
    pub boot_time: Result<GoTime, String>,
    /// Stamped with the `at` each call passes, as Go's collector does.
    pub load_averages: Result<LoadAverages, String>,
}

impl HostSource for FixedHost {
    fn hostname(&self) -> Result<String, String> {
        self.hostname.clone()
    }

    fn boot_time(&self) -> Result<GoTime, String> {
        self.boot_time.clone()
    }

    fn load_averages(&self, at: GoTime) -> Result<LoadAverages, String> {
        self.load_averages.clone().map(|l| LoadAverages { at, ..l })
    }
}

/// The running machine.
#[derive(Clone, Copy, Debug, Default)]
pub struct LiveHost;

impl HostSource for LiveHost {
    #[cfg(target_os = "macos")]
    fn hostname(&self) -> Result<String, String> {
        spectra_sys::darwin::sysctl_string("kern.hostname").map_err(|e| format!("hostname: {e}"))
    }

    #[cfg(not(target_os = "macos"))]
    fn hostname(&self) -> Result<String, String> {
        use spectra_base::fs::{Fs, OsFs};
        let raw = OsFs.read_to_string(std::path::Path::new("/proc/sys/kernel/hostname")).map_err(|e| format!("hostname: {e}"))?;
        Ok(raw.trim_end_matches('\n').to_string())
    }

    #[cfg(target_os = "macos")]
    fn boot_time(&self) -> Result<GoTime, String> {
        // struct timeval { time_t tv_sec; suseconds_t tv_usec; }
        let raw = spectra_sys::darwin::sysctl_raw("kern.boottime").map_err(|e| e.to_string())?;
        let sec = raw.get(0..8).and_then(|b| b.try_into().ok()).map(i64::from_le_bytes).ok_or("kern.boottime: short sysctl payload")?;
        let usec = raw.get(8..12).and_then(|b| b.try_into().ok()).map(i32::from_le_bytes).ok_or("kern.boottime: short sysctl payload")?;
        let instant = jiff::Timestamp::new(sec, usec.saturating_mul(1000)).map_err(|e| e.to_string())?;
        Ok(GoTime::utc(instant))
    }

    #[cfg(not(target_os = "macos"))]
    fn boot_time(&self) -> Result<GoTime, String> {
        Ok(GoTime::zero())
    }

    #[cfg(target_os = "macos")]
    fn load_averages(&self, at: GoTime) -> Result<LoadAverages, String> {
        // struct loadavg { fixpt_t ldavg[3]; long fscale; }
        let raw = spectra_sys::darwin::sysctl_raw("vm.loadavg").map_err(|e| e.to_string())?;
        if raw.len() < 24 {
            return Err("vm.loadavg: short sysctl payload".to_string());
        }
        let u32_at = |i: usize| raw.get(i..i + 4).and_then(|b| b.try_into().ok()).map(u32::from_le_bytes).unwrap_or(0);
        let fscale = raw.get(16..24).and_then(|b| b.try_into().ok()).map(u64::from_le_bytes).unwrap_or(0);
        if fscale == 0 {
            return Err("vm.loadavg: zero scale".to_string());
        }
        #[allow(clippy::cast_precision_loss)]
        let scale = fscale as f64;
        Ok(LoadAverages {
            one_minute: f64::from(u32_at(0)) / scale,
            five_minute: f64::from(u32_at(4)) / scale,
            fifteen_minute: f64::from(u32_at(8)) / scale,
            at,
        })
    }

    #[cfg(not(target_os = "macos"))]
    fn load_averages(&self, _at: GoTime) -> Result<LoadAverages, String> {
        Ok(LoadAverages::default())
    }
}

/// What the host collector reads (Go's `HostCollectOptions`, resolved).
pub struct HostSeams<'a> {
    /// [`Kind::Unknown`] means the host.
    pub os: Kind,
    /// Go's `runtime.GOARCH` (`arm64`, `amd64`).
    pub arch: &'a str,
    /// `uname`, `sw_vers`, `sysctl`, `system_profiler`, `log`, `last` and `ioreg`.
    pub runner: &'a dyn Runner,
    /// `/etc/os-release`, `/proc` and the machine-id files on Linux.
    pub fs: &'a dyn Fs,
    pub clock: &'a dyn Clock,
    /// Go's `time.Local`: boot and reboot times, and the load-average stamp, are shown in it.
    pub tz: &'a TimeZone,
    pub host: &'a dyn HostSource,
    /// Go's `memstate.Collect`.
    pub memory: &'a (dyn Fn() -> Result<MemoryState, String> + Sync),
    /// Go's `timemachine.Collect` (macOS only).
    pub time_machine: &'a (dyn Fn() -> Result<TimeMachineState, String> + Sync),
}

impl HostSeams<'_> {
    /// Go's `CommandRunner.Run`: stdout trimmed, an error for a failed or non-zero run.
    fn run(&self, name: &str, args: &[&str]) -> Option<String> {
        let out = proc::output(self.runner, &Cmd::new(name, args.iter().copied()).timeout(Duration::from_secs(10))).ok()?;
        Some(String::from_utf8_lossy(&out).trim().to_string())
    }

    /// `instant` shown in `time.Local`, as Go's `time.Unix` and `time.Now` values are.
    fn local(&self, instant: Timestamp) -> GoTime {
        GoTime { instant, offset: self.tz.to_offset(instant) }
    }

    fn now(&self) -> GoTime {
        self.local(self.clock.now())
    }
}

/// Go's `LiveHostCollector.CollectHost`.
pub fn collect_host(s: &HostSeams<'_>, spectra_version: &str) -> HostInfo {
    match s.os.resolve() {
        Kind::Linux => collect_host_linux(s, spectra_version),
        Kind::Darwin => collect_host_darwin(s, spectra_version),
        Kind::Unknown => collect_host_minimal(s, spectra_version),
    }
}

fn collect_host_darwin(s: &HostSeams<'_>, spectra_version: &str) -> HostInfo {
    let facts = collect_host_facts(s);
    let mut h = HostInfo {
        hostname: facts.hostname.clone(),
        machine_uuid: facts.hardware.hardware_uuid.clone(),
        os_name: facts.os_product_name.clone(),
        os_version: facts.os_product_version.clone(),
        os_build: facts.os_build_version.clone(),
        cpu_brand: facts.hardware.chip.clone(),
        cpu_cores: facts.hardware.cpu_cores,
        ram_bytes: facts.hardware.memory_bytes,
        architecture: facts.architecture.clone(),
        uptime_seconds: facts.uptime.0 / 1_000_000_000,
        spectra_version: spectra_version.to_string(),
        ..HostInfo::default()
    };
    if h.os_name.is_empty() {
        h.os_name = "macOS".to_string();
    }
    if h.architecture.is_empty() {
        h.architecture = s.arch.to_string();
    }
    fill_darwin_fallbacks(s, &mut h);
    h.memory = (s.memory)().unwrap_or_default();
    h.time_machine = (s.time_machine)().ok();
    h.facts = facts;
    h
}

/// The `sysctl` and `ioreg` reads Go makes when `system_profiler` left a field empty.
fn fill_darwin_fallbacks(s: &HostSeams<'_>, h: &mut HostInfo) {
    if h.cpu_brand.is_empty()
        && let Some(v) = s.run("sysctl", &["-n", "machdep.cpu.brand_string"])
    {
        h.cpu_brand = v;
    }
    if h.cpu_cores == 0
        && let Some(n) = s.run("sysctl", &["-n", "hw.ncpu"]).and_then(|v| v.parse().ok())
    {
        h.cpu_cores = n;
    }
    if h.ram_bytes == 0
        && let Some(n) = s.run("sysctl", &["-n", "hw.memsize"]).and_then(|v| v.parse().ok())
    {
        h.ram_bytes = n;
    }
    if h.uptime_seconds == 0 {
        let uptime = read_uptime(s);
        if uptime > 0 {
            h.uptime_seconds = uptime;
        }
    }
    if h.machine_uuid.is_empty() {
        h.machine_uuid = read_machine_uuid(s);
    }
}

/// Go's `collectHostMinimal`: the stdlib-derived fields for an OS without a backend.
fn collect_host_minimal(s: &HostSeams<'_>, spectra_version: &str) -> HostInfo {
    HostInfo {
        os_name: std::env::consts::OS.to_string(),
        architecture: s.arch.to_string(),
        spectra_version: spectra_version.to_string(),
        hostname: s.host.hostname().unwrap_or_default(),
        ..HostInfo::default()
    }
}

fn read_file(fs: &dyn Fs, path: &str) -> Option<Vec<u8>> {
    fs.read(Path::new(path)).ok()
}

/// Go's `collectHostLinux`: `/etc/os-release` and `/proc`, each best-effort.
fn collect_host_linux(s: &HostSeams<'_>, spectra_version: &str) -> HostInfo {
    let mut h = HostInfo {
        os_name: "Linux".to_string(),
        architecture: s.arch.to_string(),
        spectra_version: spectra_version.to_string(),
        hostname: s.host.hostname().unwrap_or_default(),
        ..HostInfo::default()
    };
    if let Some(b) = read_file(s.fs, "/etc/os-release") {
        let (name, version, build) = parse_os_release(&b);
        if !name.is_empty() {
            (h.os_name, h.os_version, h.os_build) = (name, version, build);
        }
    }
    if let Some(b) = read_file(s.fs, "/proc/cpuinfo") {
        let (brand, cores) = parse_proc_cpu_info(&b);
        if !brand.is_empty() || cores > 0 {
            (h.cpu_brand, h.cpu_cores) = (brand, cores);
        }
    }
    if let Some(ram) = read_file(s.fs, "/proc/meminfo").map(|b| parse_proc_meminfo(&b)).filter(|r| *r > 0) {
        h.ram_bytes = ram;
    }
    if let Some(up) = read_file(s.fs, "/proc/uptime").map(|b| parse_proc_uptime(&b)).filter(|u| *u > 0) {
        h.uptime_seconds = up;
    }
    let id = read_machine_id(s.fs);
    if !id.is_empty() {
        h.machine_uuid = id;
    }
    h.memory = (s.memory)().unwrap_or_default();
    h.facts = HostFacts {
        hostname: h.hostname.clone(),
        architecture: h.architecture.clone(),
        os_product_name: h.os_name.clone(),
        os_product_version: h.os_version.clone(),
        os_build_version: h.os_build.clone(),
        hardware: Hardware {
            chip: h.cpu_brand.clone(),
            cpu_cores: h.cpu_cores,
            memory_bytes: h.ram_bytes,
            hardware_uuid: h.machine_uuid.clone(),
            ..Hardware::default()
        },
        uptime: GoDuration(h.uptime_seconds.saturating_mul(1_000_000_000)),
        ..HostFacts::default()
    };
    h
}

/// Go's `readMachineID`: `/etc/machine-id`, then the D-Bus one.
fn read_machine_id(fs: &dyn Fs) -> String {
    ["/etc/machine-id", "/var/lib/dbus/machine-id"]
        .iter()
        .filter_map(|p| read_file(fs, p))
        .map(|b| String::from_utf8_lossy(&b).trim().to_string())
        .find(|id| !id.is_empty())
        .unwrap_or_default()
}

/// Go's `collectHostFacts` (macOS).
fn collect_host_facts(s: &HostSeams<'_>) -> HostFacts {
    let now = s.now();
    let mut facts = HostFacts { os_product_name: "macOS".to_string(), architecture: s.arch.to_string(), ..HostFacts::default() };
    if let Ok(name) = s.host.hostname() {
        facts.hostname = name;
    }
    populate_host_fact_strings(s, &mut facts);
    facts.hardware = collect_hardware(s);
    populate_hardware_fallbacks(s, &mut facts.hardware);
    populate_boot_facts(s, &mut facts, now);
    if let Ok(loads) = s.host.load_averages(now) {
        facts.load_averages = loads;
    }
    facts.recent_reboots = s.run("last", &["reboot"]).map(|out| parse_recent_reboots(&out, now, s.tz)).unwrap_or_default();
    facts
}

fn populate_host_fact_strings(s: &HostSeams<'_>, facts: &mut HostFacts) {
    let fields: [(&str, &str, &mut String); 5] = [
        ("uname", "-v", &mut facts.kernel_version),
        ("uname", "-m", &mut facts.architecture),
        ("sw_vers", "-productName", &mut facts.os_product_name),
        ("sw_vers", "-productVersion", &mut facts.os_product_version),
        ("sw_vers", "-buildVersion", &mut facts.os_build_version),
    ];
    for (name, arg, dst) in fields {
        if let Some(v) = s.run(name, &[arg]) {
            *dst = v;
        }
    }
}

fn populate_hardware_fallbacks(s: &HostSeams<'_>, hw: &mut Hardware) {
    if hw.cpu_cores == 0
        && let Some(v) = s.run("sysctl", &["-n", "hw.ncpu"])
    {
        hw.cpu_cores = v.parse().unwrap_or(0);
    }
    if hw.memory_bytes == 0
        && let Some(v) = s.run("sysctl", &["-n", "hw.memsize"])
    {
        hw.memory_bytes = v.parse().unwrap_or(0);
    }
}

fn populate_boot_facts(s: &HostSeams<'_>, facts: &mut HostFacts, now: GoTime) {
    facts.boot_time = match s.host.boot_time() {
        Ok(boot) if !boot.is_zero() => s.local(boot.instant),
        _ => read_boot_time_from_sysctl(s),
    };
    if !facts.boot_time.is_zero() && now.instant > facts.boot_time.instant {
        let nanos = now.instant.as_nanosecond() - facts.boot_time.instant.as_nanosecond();
        facts.uptime = GoDuration(i64::try_from(round_to_second(nanos)).unwrap_or(i64::MAX));
    }
    let uuid = read_boot_uuid(s);
    if !uuid.is_empty() {
        facts.boot_uuid = uuid;
    }
}

/// Go's `Duration.Round(time.Second)` for a positive duration: halves away from zero.
fn round_to_second(nanos: i128) -> i128 {
    const SEC: i128 = 1_000_000_000;
    let r = nanos % SEC;
    if r + r < SEC { nanos - r } else { nanos + SEC - r }
}

/// Go's `collectHardware`: `system_profiler -xml SPHardwareDataType`.
fn collect_hardware(s: &HostSeams<'_>) -> Hardware {
    let Some(out) = s.run("system_profiler", &["-xml", "SPHardwareDataType"]) else { return Hardware::default() };
    let Some(item) = system_profiler_hardware_item(&out) else { return Hardware::default() };
    let text = |k: &str| match item.get(k) {
        Some(spectra_base::plist::Value::String(v)) => v.trim().to_string(),
        _ => String::new(),
    };
    let (cpu_cores, performance_cores, efficiency_cores) = parse_processor_counts(&text("number_processors"));
    Hardware {
        model_name: text("machine_name"),
        model_identifier: text("machine_model"),
        chip: text("chip_type"),
        serial_number: text("serial_number"),
        hardware_uuid: text("platform_UUID"),
        cpu_cores,
        performance_cores,
        efficiency_cores,
        memory_bytes: parse_memory_bytes(&text("physical_memory")),
    }
}

fn system_profiler_hardware_item(out: &str) -> Option<std::collections::BTreeMap<String, spectra_base::plist::Value>> {
    use spectra_base::plist::Value;
    let Ok(Value::Array(root)) = spectra_base::plist::decode(out.as_bytes()) else { return None };
    let Some(Value::Dict(first)) = root.into_iter().next() else { return None };
    let Some(Value::Array(items)) = first.get("_items").cloned() else { return None };
    match items.into_iter().next()? {
        Value::Dict(item) => Some(item),
        _ => Some(std::collections::BTreeMap::new()),
    }
}

/// Go's `readBootTimeFromSysctl`: `sec = N` out of `sysctl -n kern.boottime`, in `time.Local`.
fn read_boot_time_from_sysctl(s: &HostSeams<'_>) -> GoTime {
    let Some(out) = s.run("sysctl", &["-n", "kern.boottime"]) else { return GoTime::zero() };
    match parse::sysctl_boot_seconds(&out).and_then(|secs| Timestamp::from_second(secs).ok()) {
        Some(t) => s.local(t),
        None => GoTime::zero(),
    }
}

/// Go's `readBootUUID`: `kern.bootsessionuuid`, else the last boot's unified-log line.
fn read_boot_uuid(s: &HostSeams<'_>) -> String {
    if let Some(out) = s.run("sysctl", &["-n", "kern.bootsessionuuid"]) {
        let uuid = out.trim().to_string();
        if !uuid.is_empty() {
            return uuid;
        }
    }
    let args = ["show", "--predicate", r#"eventMessage CONTAINS "=== system boot""#, "--last", "7d", "--style", "ndjson"];
    s.run("log", &args).map(|out| parse_boot_uuid(&out)).unwrap_or_default()
}

/// Go's `readUptime`: seconds since `kern.boottime`.
fn read_uptime(s: &HostSeams<'_>) -> i64 {
    let boot = read_boot_time_from_sysctl(s);
    if boot.is_zero() {
        return 0;
    }
    let current = s.clock.now().as_second();
    let boot = boot.instant.as_second();
    if current < boot { 0 } else { current - boot }
}

/// Go's `readMachineUUID`: `IOPlatformUUID` out of `ioreg`.
fn read_machine_uuid(s: &HostSeams<'_>) -> String {
    s.run("ioreg", &["-d2", "-c", "IOPlatformExpertDevice"]).and_then(|out| parse::ioreg_platform_uuid(&out)).unwrap_or_default()
}

impl HostInfo {
    /// Go's `HostInfo.String`: the brief summary the CLI prints.
    pub fn summary(&self) -> String {
        use std::fmt::Write;
        let mut b = String::new();
        let _ = writeln!(b, "host:           {}", self.hostname);
        if !self.machine_uuid.is_empty() {
            let _ = writeln!(b, "machine-uuid:   {}", self.machine_uuid);
        }
        let _ = write!(b, "os:             {} {}", self.os_name, self.os_version);
        if !self.os_build.is_empty() {
            let _ = write!(b, " ({})", self.os_build);
        }
        b.push('\n');
        if !self.cpu_brand.is_empty() {
            let _ = writeln!(b, "cpu:            {} ({} cores, {})", self.cpu_brand, self.cpu_cores, self.architecture);
        }
        if self.ram_bytes > 0 {
            let _ = writeln!(b, "ram:            {}", human_bytes(self.ram_bytes));
        }
        if self.uptime_seconds > 0 {
            let _ = writeln!(b, "uptime:         {}", human_duration(self.uptime_seconds));
        }
        if !self.spectra_version.is_empty() {
            let _ = writeln!(b, "spectra:        {}", self.spectra_version);
        }
        b
    }
}

#[cfg(test)]
mod tests;
