//! The mobile devices an agent's work may be using (Go's `internal/devices`): Android devices
//! and emulators adb can reach (local, USB, or remote through `adb connect`), booted iOS
//! simulators (macOS), and emulator and simulator processes on this host, attributed to the
//! `--root` they started under.
//!
//! It never leaves a process behind: `adb devices` starts an adb server when none is running,
//! and that server outlives the call, so adb is asked only when a server is already up (or the
//! caller opts in with `start_adb`).

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use serde::Serialize;
use spectra_base::env::Env;
use spectra_base::fs::{FileType, Fs};
use spectra_base::gojson::{self, GoTime};
use spectra_base::gojsondecode::{self, Value};
use spectra_base::hostos::{Kind, Unsupported};
use spectra_base::proc::{Cmd, RunError, Runner};

use crate::hostload::{self, DEFAULT_BOOT_WINDOW, Devices, Root};
use crate::pressure::gopath;
use crate::process::Info;

/// How long `adb devices -l` and `simctl list` may run.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);

/// How long each `adb emu avd name` fallback may run: a hung emulator's console would otherwise
/// hold up the whole report.
const AVD_QUERY_TIMEOUT: Duration = Duration::from_secs(2);

pub const STATUS_OK: &str = "ok";
/// The tool is not installed.
pub const STATUS_NOT_FOUND: &str = "not_found";
/// adb only: not asked, to avoid starting a server.
pub const STATUS_SERVER_NOT_RUNNING: &str = "server_not_running";
/// Not on this OS.
pub const STATUS_UNSUPPORTED: &str = "unsupported";
pub const STATUS_ERROR: &str = "error";

/// The report's schema (the protocol's `SchemaRef`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Schema {
    pub name: String,
    pub version: i64,
}

/// The `spectra devices --json` result (schema `spectra.devices`).
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Report {
    pub schema: Schema,
    pub os: String,
    pub android: AndroidReport,
    pub ios_simulators: SimulatorReport,
    pub processes: Devices,
    pub limitations: Vec<String>,
}

/// What adb sees.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct AndroidReport {
    pub status: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub adb: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub message: String,
    pub devices: Vec<AndroidDevice>,
}

/// One `adb devices -l` row.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct AndroidDevice {
    pub serial: String,
    /// adb's: device (ready), offline, unauthorized, recovery, ...
    pub state: String,
    /// An `emulator-<port>` serial.
    pub emulator: bool,
    /// A host:port or mDNS serial reached over the network (`adb connect`).
    pub remote: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub model: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub product: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub device: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub transport_id: String,
    /// The emulator's AVD name, when known.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub avd: String,
}

/// What `xcrun simctl` sees.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SimulatorReport {
    pub status: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub message: String,
    pub booted: Vec<Simulator>,
    /// Every simulator in any state, present only when asked for (Go's `omitzero` nil slice).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub all: Option<Vec<Simulator>>,
}

/// One iOS, tvOS, watchOS or visionOS simulator.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Simulator {
    pub udid: String,
    pub name: String,
    pub runtime: String,
    pub state: String,
}

/// What `collect` reads the host through (Go's `Options` seams).
pub struct Deps<'a> {
    /// [`Kind::Unknown`] means the host.
    pub os: Kind,
    pub runner: &'a dyn Runner,
    pub procs: &'a dyn Fn() -> Vec<Info>,
    pub cwds: &'a dyn Fn(&[i64]) -> BTreeMap<i64, String>,
    /// Go's `exec.LookPath`.
    pub look_path: &'a dyn Fn(&str) -> Option<String>,
    /// Go's `os.Getenv`.
    pub getenv: &'a dyn Fn(&str) -> String,
    /// Whether `path` exists (following symlinks) and is not a directory.
    pub is_file: &'a dyn Fn(&str) -> bool,
    /// Now, in the zone process start times are shown in.
    pub now: GoTime,
    /// The `spectra.devices` schema version the report carries.
    pub schema_version: i64,
}

/// What to collect (Go's `Options` flags).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub roots: Vec<Root>,
    /// Ask adb even when no adb server runs, which starts one that keeps running.
    pub start_adb: bool,
    /// Also list simulators that are not booted.
    pub all_simulators: bool,
}

const LIMITATIONS: [&str; 2] = [
    "Android devices come from adb, which is asked only when an adb server is already running (or with --start-adb): asking starts a server that outlives Spectra.",
    "A device that adb or simctl lists may belong to another user or session; processes attribute local emulators and simulators to a --root only through their working directory or parent chain.",
];

/// Go's `Collect`: every source. A source that fails or does not apply says so in its status;
/// collection itself does not fail.
pub fn collect(d: &Deps<'_>, opts: &Options) -> Report {
    let os = d.os.resolve();
    let procs = (d.procs)();
    let pids: Vec<i64> = procs.iter().map(|p| p.pid).collect();
    let android = collect_android(d, opts, &procs);
    let ios_simulators = collect_simulators(d, os, opts);
    let processes = hostload::collect_devices(&procs, &(d.cwds)(&pids), &opts.roots, d.now, DEFAULT_BOOT_WINDOW);
    Report {
        schema: Schema { name: "spectra.devices".to_string(), version: d.schema_version },
        os: os.to_string(),
        android,
        ios_simulators,
        processes,
        limitations: LIMITATIONS.iter().map(|s| (*s).to_string()).collect(),
    }
}

/// Go's error text for a command that could not run or exited non-zero.
fn run_error(res: Result<spectra_base::proc::Output, RunError>) -> Result<Vec<u8>, String> {
    match res {
        Ok(out) if out.exit_code == 0 => Ok(out.stdout),
        Ok(out) => Err(format!("exit {}: {}", out.exit_code, String::from_utf8_lossy(&out.stderr).trim())),
        Err(RunError::Spawn { source, .. }) => Err(source.to_string()),
        Err(e) => Err(e.to_string()),
    }
}

fn collect_android(d: &Deps<'_>, opts: &Options, procs: &[Info]) -> AndroidReport {
    let mut r = AndroidReport::default();
    let Some(adb) = find_adb(d) else {
        r.status = STATUS_NOT_FOUND.into();
        r.message = "adb not found on PATH or under $ANDROID_HOME/platform-tools or $ANDROID_SDK_ROOT/platform-tools".into();
        return r;
    };
    r.adb.clone_from(&adb);
    if !opts.start_adb && !adb_server_reachable(d, procs) {
        r.status = STATUS_SERVER_NOT_RUNNING.into();
        r.message = "no adb server is running, so no device is attached through it; pass --start-adb to start one and ask".into();
        return r;
    }
    match run_error(d.runner.run(&Cmd::new(adb.as_str(), ["devices", "-l"]).timeout(COMMAND_TIMEOUT))) {
        Err(e) => {
            r.status = STATUS_ERROR.into();
            r.message = format!("adb devices -l: {e}");
        }
        Ok(out) => {
            r.status = STATUS_OK.into();
            r.devices = parse_adb_devices(&String::from_utf8_lossy(&out));
            resolve_avds(d, &adb, &mut r.devices, procs);
        }
    }
    r
}

/// Go's `resolveAVDs`: each emulator's AVD from the emulator process whose console port matches
/// its serial, asking the emulator console through adb only for serials no process explains.
fn resolve_avds(d: &Deps<'_>, adb: &str, devs: &mut [AndroidDevice], procs: &[Info]) {
    let by_port = emulator_avds_by_port(procs);
    for dev in devs {
        let Some(port) = emulator_console_port(&dev.serial) else { continue };
        dev.avd = match by_port.get(&port) {
            Some(avd) if !avd.is_empty() => avd.clone(),
            _ => query_avd_name(d, adb, &dev.serial),
        };
    }
}

/// Go's `EmulatorConsolePort`: the console port of an `emulator-<port>` serial.
pub fn emulator_console_port(serial: &str) -> Option<i64> {
    let rest = serial.strip_prefix("emulator-")?;
    crate::goerr::parse_int(rest).ok().filter(|&p| p > 0)
}

/// Go's `EmulatorAVDsByPort`: console ports to AVD names, from emulator command lines that carry
/// both ("-port N" / "-port=N" or "-ports N,M", console first; "-avd NAME" or "@NAME").
pub fn emulator_avds_by_port(procs: &[Info]) -> BTreeMap<i64, String> {
    let mut out = BTreeMap::new();
    for p in procs {
        let avd = hostload::avd_name(&p.full_command_line);
        if avd.is_empty() {
            continue;
        }
        if let Some(port) = console_port_arg(&p.full_command_line) {
            out.insert(port, avd);
        }
    }
    out
}

fn console_port_arg(cmdline: &str) -> Option<i64> {
    let f: Vec<&str> = cmdline.split_whitespace().collect();
    for (i, tok) in f.iter().enumerate() {
        let v = if (*tok == "-port" || *tok == "-ports") && i + 1 < f.len() {
            f[i + 1]
        } else if let Some(v) = tok.strip_prefix("-port=") {
            v
        } else if let Some(v) = tok.strip_prefix("-ports=") {
            v
        } else {
            continue;
        };
        let v = v.split(',').next().unwrap_or_default();
        if let Ok(port) = crate::goerr::parse_int(v)
            && port > 0
        {
            return Some(port);
        }
    }
    None
}

fn query_avd_name(d: &Deps<'_>, adb: &str, serial: &str) -> String {
    match d.runner.run(&Cmd::new(adb, ["-s", serial, "emu", "avd", "name"]).timeout(AVD_QUERY_TIMEOUT)) {
        Ok(out) if out.exit_code == 0 => parse_emu_avd_name(&String::from_utf8_lossy(&out.stdout)),
        _ => String::new(),
    }
}

/// Go's `ParseEmuAVDName`: `adb emu avd name` prints the name, then the console's "OK". A "KO"
/// reply, an error or an empty answer is "".
pub fn parse_emu_avd_name(out: &str) -> String {
    for line in out.split_inclusive('\n') {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line == "OK" || line.starts_with("KO") || line.starts_with("error") {
            return String::new();
        }
        return line.to_string();
    }
    String::new()
}

/// Go's `findADB`: on PATH, else under `$ANDROID_HOME` or `$ANDROID_SDK_ROOT`'s platform-tools.
fn find_adb(d: &Deps<'_>) -> Option<String> {
    if let Some(p) = (d.look_path)("adb") {
        return Some(p);
    }
    for env in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
        let home = (d.getenv)(env);
        if !home.is_empty() {
            let p = gopath::join(&[&home, "platform-tools", "adb"]);
            if (d.is_file)(&p) {
                return Some(p);
            }
        }
    }
    None
}

/// Go's `adbServerReachable`: a local adb server process, or an environment pointing adb at a
/// server elsewhere.
fn adb_server_reachable(d: &Deps<'_>, procs: &[Info]) -> bool {
    if !(d.getenv)("ADB_SERVER_SOCKET").is_empty() || !(d.getenv)("ANDROID_ADB_SERVER_ADDRESS").is_empty() {
        return true;
    }
    procs.iter().any(|p| gopath::base(&p.command) == "adb" && p.full_command_line.contains("server"))
}

/// Go's `ParseADBDevices`: `adb devices -l`.
pub fn parse_adb_devices(out: &str) -> Vec<AndroidDevice> {
    let mut devs = Vec::new();
    for line in out.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('*') || line.starts_with("List of devices") {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 2 {
            continue;
        }
        let mut d = AndroidDevice { serial: f[0].to_string(), state: f[1].to_string(), ..AndroidDevice::default() };
        d.emulator = d.serial.starts_with("emulator-");
        d.remote = !d.emulator && (d.serial.contains(':') || d.serial.contains("._adb-tls-"));
        for kv in &f[2..] {
            let Some((k, v)) = kv.split_once(':') else { continue };
            match k {
                "model" => d.model = v.to_string(),
                "product" => d.product = v.to_string(),
                "device" => d.device = v.to_string(),
                "transport_id" => d.transport_id = v.to_string(),
                _ => {}
            }
        }
        devs.push(d);
    }
    devs
}

fn collect_simulators(d: &Deps<'_>, os: Kind, opts: &Options) -> SimulatorReport {
    let mut r = SimulatorReport { all: opts.all_simulators.then(Vec::new), ..SimulatorReport::default() };
    if os != Kind::Darwin {
        r.status = STATUS_UNSUPPORTED.into();
        r.message = Unsupported::new("iOS simulators (xcrun simctl)", os).to_string();
        return r;
    }
    let Some(xcrun) = (d.look_path)("xcrun") else {
        r.status = STATUS_NOT_FOUND.into();
        r.message = "xcrun not found; install the Xcode command line tools".into();
        return r;
    };
    let args: &[&str] =
        if opts.all_simulators { &["simctl", "list", "devices", "--json"] } else { &["simctl", "list", "devices", "booted", "--json"] };
    let res = run_error(d.runner.run(&Cmd::new(xcrun.as_str(), args.iter().copied()).timeout(COMMAND_TIMEOUT)))
        .and_then(|out| parse_simctl(&out));
    match res {
        Err(e) => {
            // simctl fails without a full Xcode (only the command line tools).
            r.status = STATUS_ERROR.into();
            r.message = format!("xcrun {}: {e}", args[..args.len() - 1].join(" "));
        }
        Ok(all) => {
            r.status = STATUS_OK.into();
            r.booted = booted_only(&all);
            if opts.all_simulators {
                r.all = Some(all);
            }
        }
    }
    r
}

/// Go's `ParseSimctlBooted`.
pub fn parse_simctl_booted(data: &[u8]) -> Result<Vec<Simulator>, String> {
    parse_simctl(data).map(|all| booted_only(&all))
}

fn booted_only(sims: &[Simulator]) -> Vec<Simulator> {
    sims.iter().filter(|s| s.state == "Booted").cloned().collect()
}

/// Go's anonymous `struct { UDID, Name, State string }` that `ParseSimctl` decodes a device into.
#[derive(Default)]
struct SimctlDevice {
    udid: String,
    name: String,
    state: String,
}

/// `reflect.Type.String()` of `ParseSimctl`'s device struct, as Go's type errors print it.
const SIMCTL_DEVICE_TYPE: &str = r#"struct { UDID string "json:\"udid\""; Name string "json:\"name\""; State string "json:\"state\"" }"#;

/// Go's `json.Unmarshal` into `ParseSimctl`'s anonymous document struct: the first type error,
/// in Go's text (an anonymous struct has no name, so a field reads `.devices.udid`).
#[derive(Default)]
struct SimctlDecoder {
    first_error: Option<String>,
}

impl SimctlDecoder {
    fn type_error(&mut self, value: &str, field: Option<&str>, go_type: &str) {
        if self.first_error.is_none() {
            self.first_error = Some(gojsondecode::unmarshal_type_error(value, go_type, field.map(|f| ("", f))));
        }
    }

    fn doc(&mut self, v: &Value<'_>) -> Option<BTreeMap<String, Vec<SimctlDevice>>> {
        let mut devices = None;
        match v {
            Value::Object(kv) => {
                for (k, val) in kv {
                    if gojsondecode::match_field(k, &["devices"]).is_some() {
                        self.devices(val, &mut devices);
                    }
                }
            }
            Value::Null => {}
            other => self.type_error(
                other.kind(),
                None,
                &format!(r#"struct {{ Devices map[string][]{SIMCTL_DEVICE_TYPE} "json:\"devices\"" }}"#),
            ),
        }
        devices
    }

    /// A Go map field: an object adds its keys to the map (each value decoded from zero), `null`
    /// sets it to nil.
    fn devices(&mut self, v: &Value<'_>, dst: &mut Option<BTreeMap<String, Vec<SimctlDevice>>>) {
        match v {
            Value::Object(kv) => {
                let map = dst.get_or_insert_with(BTreeMap::new);
                for (runtime, list) in kv {
                    map.insert(runtime.clone(), self.list(list));
                }
            }
            Value::Null => *dst = None,
            other => self.type_error(other.kind(), Some("devices"), &format!("map[string][]{SIMCTL_DEVICE_TYPE}")),
        }
    }

    fn list(&mut self, v: &Value<'_>) -> Vec<SimctlDevice> {
        match v {
            Value::Array(items) => items.iter().map(|item| self.device(item)).collect(),
            Value::Null => Vec::new(),
            other => {
                self.type_error(other.kind(), Some("devices"), &format!("[]{SIMCTL_DEVICE_TYPE}"));
                Vec::new()
            }
        }
    }

    fn device(&mut self, v: &Value<'_>) -> SimctlDevice {
        let mut d = SimctlDevice::default();
        match v {
            Value::Object(kv) => {
                for (k, val) in kv {
                    let Some(name) = gojsondecode::match_field(k, &["udid", "name", "state"]) else { continue };
                    let dst = match name {
                        "udid" => &mut d.udid,
                        "name" => &mut d.name,
                        _ => &mut d.state,
                    };
                    match val {
                        Value::String(s) => dst.clone_from(s),
                        Value::Null => {}
                        other => self.type_error(other.kind(), Some(&format!("devices.{name}")), "string"),
                    }
                }
            }
            Value::Null => {}
            other => self.type_error(other.kind(), Some("devices"), SIMCTL_DEVICE_TYPE),
        }
        d
    }
}

/// Go's `ParseSimctl`: `xcrun simctl list devices [booted] --json` into every simulator listed,
/// in any state, sorted by UDID. Errors carry Go's `encoding/json` text.
pub fn parse_simctl(data: &[u8]) -> Result<Vec<Simulator>, String> {
    let devices = gojsondecode::decode(data, |v| {
        let mut d = SimctlDecoder::default();
        let devices = d.doc(&v);
        d.first_error.map_or(Ok(devices), Err)
    })
    .map_err(|e| format!("parse simctl JSON: {e}"))?;
    let mut sims = Vec::new();
    for (runtime, list) in devices.unwrap_or_default() {
        for d in list {
            sims.push(Simulator { udid: d.udid, name: d.name, runtime: runtime_name(&runtime), state: d.state });
        }
    }
    sims.sort_by(|a, b| a.udid.cmp(&b.udid));
    Ok(sims)
}

/// Go's `runtimeName`: `com.apple.CoreSimulator.SimRuntime.iOS-17-2` is "iOS 17.2".
pub fn runtime_name(id: &str) -> String {
    let id = id.strip_prefix("com.apple.CoreSimulator.SimRuntime.").unwrap_or(id);
    match id.split_once('-') {
        Some((platform, version)) => format!("{platform} {}", version.replace('-', ".")),
        None => id.to_string(),
    }
}

/// Go's `exec.LookPath` on Unix over the seams: `file` itself when it has a slash, else the first
/// executable `<dir>/<file>` along `$PATH` (an empty entry is the working directory, whose
/// relative answer Go refuses with `ErrDot`).
pub fn look_path(fs: &dyn Fs, env: &dyn Env, file: &str) -> Option<String> {
    let executable = |p: &str| fs.metadata(Path::new(p)).is_ok_and(|m| m.file_type != FileType::Dir && m.mode & 0o111 != 0);
    if file.contains('/') {
        return executable(file).then(|| file.to_string());
    }
    let path = env.var("PATH").unwrap_or_default();
    if path.is_empty() {
        return None;
    }
    for dir in path.split(':') {
        let dir = if dir.is_empty() { "." } else { dir };
        let p = gopath::join(&[dir, file]);
        if executable(&p) {
            return p.starts_with('/').then_some(p);
        }
    }
    None
}

#[cfg(test)]
mod tests;
