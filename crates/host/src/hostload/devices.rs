//! Booted simulators and running emulators (Go's `devices.go`): one per CoreSimulator device,
//! one per Android emulator instance, each with the `--root` that started it.

use std::collections::{BTreeMap, HashMap};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use spectra_base::gojson::{self, GoDuration, GoTime};

use super::analyze::{Root, match_root, proc_cpu};
use super::ci::{ancestors_of, start_of};
use crate::pressure::gopath;
use crate::process::{self, FAMILY_SIMULATOR, Family, Info, duration_seconds, sub_nanos};

/// How far back a device start counts as a recent boot: five minutes.
pub const DEFAULT_BOOT_WINDOW: GoDuration = GoDuration(5 * 60 * 1_000_000_000);

pub const DEVICE_SIMULATOR: &str = "simulator";
pub const DEVICE_EMULATOR: &str = "emulator";

/// One booted simulator or running emulator instance.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Device {
    pub kind: String,
    /// The simulator UDID, the emulator's AVD name, or a pid label when neither is known.
    pub id: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub udid: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub avd: String,
    pub pid: i64,
    pub members: i64,
    pub cpu_pct: f64,
    pub rss_kib: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<GoTime>,
    pub age_seconds: i64,
    #[serde(rename = "booted_recently")]
    pub recent: bool,
    /// The `--root` a member's cwd or parent chain lies under, if any.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub root: String,
}

/// The devices one `--root` started.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RootDevices {
    pub root: String,
    pub booted: i64,
    pub booted_recently: i64,
}

/// Booted simulators and running emulators.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Devices {
    pub simulators: i64,
    pub emulators: i64,
    pub booted: i64,
    pub booted_recently: i64,
    pub boot_window_seconds: i64,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub by_root: Vec<RootDevices>,
    #[serde(deserialize_with = "gojson::null_as_zero")]
    pub list: Vec<Device>,
}

struct DeviceScan<'a> {
    by_pid: HashMap<i64, &'a Info>,
    cwds: &'a BTreeMap<i64, String>,
    roots: &'a [Root],
    now: GoTime,
    window: GoDuration,
}

/// Go's `CollectDevices`: counts booted simulators (one per CoreSimulator device, by UDID, from
/// the process families) and emulator instances (one per qemu process, or per emulator launcher
/// with no qemu below it). A device is a recent boot when its earliest process started within
/// `window` of `now`.
pub fn collect_devices(procs: &[Info], cwds: &BTreeMap<i64, String>, roots: &[Root], now: GoTime, window: GoDuration) -> Devices {
    let window = if window.0 <= 0 { DEFAULT_BOOT_WINDOW } else { window };
    let s = DeviceScan { by_pid: procs.iter().map(|p| (p.pid, p)).collect(), cwds, roots, now, window };
    let mut list = s.simulators(procs);
    list.extend(s.emulators(procs));
    let mut d = Devices { boot_window_seconds: duration_seconds(window.0) as i64, ..Devices::default() };
    let mut per_root: HashMap<String, RootDevices> = HashMap::new();
    for dev in &list {
        d.booted += 1;
        if dev.kind == DEVICE_SIMULATOR {
            d.simulators += 1;
        } else {
            d.emulators += 1;
        }
        if dev.recent {
            d.booted_recently += 1;
        }
        if !dev.root.is_empty() {
            let rd = per_root.entry(dev.root.clone()).or_insert_with(|| RootDevices { root: dev.root.clone(), ..RootDevices::default() });
            rd.booted += 1;
            if dev.recent {
                rd.booted_recently += 1;
            }
        }
    }
    for r in roots {
        // A root typed twice is listed once.
        if let Some(rd) = per_root.remove(&r.path) {
            d.by_root.push(rd);
        }
    }
    d.list = list;
    d
}

impl DeviceScan<'_> {
    fn simulators(&self, procs: &[Info]) -> Vec<Device> {
        let mut out: Vec<Device> = process::group_families(procs, self.now.instant, procs.len() + 1)
            .iter()
            .filter(|f| f.kind == FAMILY_SIMULATOR)
            .map(|f| {
                let pids: Vec<i64> = f.heaviest.iter().map(|m| m.pid).collect();
                let mut dev = Device {
                    kind: DEVICE_SIMULATOR.to_string(),
                    udid: f.udid.clone(),
                    id: f.udid.clone(),
                    pid: sim_primary(f),
                    members: f.members,
                    cpu_pct: f.cpu_pct,
                    rss_kib: f.rss_kib,
                    root: self.root_of(&pids),
                    ..Device::default()
                };
                if dev.id.is_empty() {
                    dev.id = format!("launchd_sim pid {}", dev.pid);
                }
                self.stamp(&mut dev, f.started_at);
                dev
            })
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// Whether `p` is an Android emulator's qemu. Any `qemu-system-*` also backs colima, lima,
    /// podman machine and libvirt, so it counts only with an emulator launcher ancestor, an AVD
    /// name, or the SDK's emulator/qemu path.
    fn is_qemu(&self, p: &Info) -> bool {
        if !gopath::base(&p.command).to_lowercase().starts_with("qemu-system-") {
            return false;
        }
        if !avd_name(&p.full_command_line).is_empty()
            || p.executable_path.contains("/emulator/qemu/")
            || p.full_command_line.contains("/emulator/qemu/")
        {
            return true;
        }
        ancestors_of(p, &self.by_pid).into_iter().any(is_emulator_launcher)
    }

    fn emulators(&self, procs: &[Info]) -> Vec<Device> {
        let mut launchers_with_qemu: HashMap<i64, bool> = HashMap::new();
        for p in procs.iter().filter(|p| self.is_qemu(p)) {
            for a in ancestors_of(p, &self.by_pid) {
                launchers_with_qemu.insert(a.pid, true);
            }
        }
        let mut out: Vec<Device> = procs
            .iter()
            .filter(|p| {
                self.is_qemu(p) || (is_emulator_launcher(p) && !launchers_with_qemu.contains_key(&p.pid) && !self.under_emulator(p))
            })
            .map(|p| self.emulator(p))
            .collect();
        out.sort_by_key(|d| d.pid);
        out
    }

    fn under_emulator(&self, p: &Info) -> bool {
        ancestors_of(p, &self.by_pid).into_iter().any(|a| is_emulator_launcher(a) || self.is_qemu(a))
    }

    /// Sums the instance with its emulator launcher ancestors and takes the AVD name from the
    /// nearest command line that names one.
    fn emulator(&self, p: &Info) -> Device {
        let mut dev = Device {
            kind: DEVICE_EMULATOR.to_string(),
            pid: p.pid,
            members: 1,
            cpu_pct: proc_cpu(p),
            rss_kib: p.rss_kib,
            avd: avd_name(&p.full_command_line),
            ..Device::default()
        };
        let mut earliest = self.start_at(p);
        for a in ancestors_of(p, &self.by_pid) {
            if !is_emulator_launcher(a) {
                continue;
            }
            dev.members += 1;
            dev.cpu_pct += proc_cpu(a);
            dev.rss_kib = dev.rss_kib.wrapping_add(a.rss_kib);
            if dev.avd.is_empty() {
                dev.avd = avd_name(&a.full_command_line);
            }
            let st = self.start_at(a);
            if !st.is_zero() && (earliest.is_zero() || st.instant < earliest.instant) {
                earliest = st;
            }
        }
        dev.id = dev.avd.clone();
        if dev.id.is_empty() {
            dev.id = format!("{} pid {}", gopath::base(&p.command), p.pid);
        }
        dev.root = self.root_of(&[p.pid]);
        if !earliest.is_zero() {
            self.stamp(&mut dev, Some(earliest));
        }
        dev
    }

    fn stamp(&self, dev: &mut Device, started: Option<GoTime>) {
        let Some(st) = started.filter(|s| !s.is_zero()) else { return };
        dev.started_at = Some(st);
        let age = sub_nanos(self.now.instant.as_nanosecond(), st.instant.as_nanosecond());
        if age > 0 {
            dev.age_seconds = duration_seconds(age) as i64;
        }
        dev.recent = !self.now.is_zero() && age <= self.window.0;
    }

    /// The first `--root` that any pid's cwd, or a cwd up its parent chain, lies under.
    fn root_of(&self, pids: &[i64]) -> String {
        if self.roots.is_empty() {
            return String::new();
        }
        for pid in pids {
            let Some(&p) = self.by_pid.get(pid) else { continue };
            for cur in std::iter::once(p).chain(ancestors_of(p, &self.by_pid)) {
                let r = match_root(self.cwds.get(&cur.pid).map_or("", String::as_str), self.roots);
                if !r.is_empty() {
                    return r;
                }
            }
        }
        String::new()
    }

    /// [`start_of`], falling back to now minus the elapsed time.
    fn start_at(&self, p: &Info) -> GoTime {
        let st = start_of(p);
        if !st.is_zero() {
            return st;
        }
        if p.elapsed.0 > 0 && !self.now.is_zero() {
            let ns = self.now.instant.as_nanosecond() - i128::from(p.elapsed.0);
            if let Ok(instant) = Timestamp::from_nanosecond(ns) {
                return GoTime { instant, offset: self.now.offset };
            }
        }
        GoTime::zero()
    }
}

/// The device's `launchd_sim`, else its lowest pid.
fn sim_primary(f: &Family) -> i64 {
    let mut best = 0;
    for m in &f.heaviest {
        if gopath::base(&m.command).eq_ignore_ascii_case("launchd_sim") {
            return m.pid;
        }
        if best == 0 || m.pid < best {
            best = m.pid;
        }
    }
    best
}

fn is_emulator_launcher(p: &Info) -> bool {
    gopath::base(&p.command).to_lowercase() == "emulator"
}

/// Go's `AVDName`: the AVD an emulator command line boots: `-avd NAME`, `-avd=NAME` or `@NAME`.
pub fn avd_name(cmdline: &str) -> String {
    let f: Vec<&str> = cmdline.split_whitespace().collect();
    for (i, tok) in f.iter().enumerate() {
        if *tok == "-avd" && i + 1 < f.len() {
            return f[i + 1].to_string();
        }
        if let Some(name) = tok.strip_prefix("-avd=") {
            return name.to_string();
        }
        if i > 0 && tok.len() > 1 && tok.starts_with('@') {
            return tok[1..].to_string();
        }
    }
    String::new()
}
