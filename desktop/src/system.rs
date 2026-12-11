//! The whole machine at a glance: memory, thermal state, power, load, disks and network, each
//! read from Spectra on its own schedule off the UI thread, with recent history for the charts.
//!
//! Each reading comes from the daemon when it answers it, else from the command layer
//! in-process ([`spectra_cli::api`]) on the reading thread, never from a `spectra` process. Both
//! give the command's typed report ([`MemoryState`], [`Thermal`], [`Load`], [`Power`],
//! [`Storage`], [`Network`]); the daemon's JSON reads into it with a missing field at zero. A
//! failed reading keeps the last good one and says so; one Spectra can't take on this system
//! hides its part.

use std::collections::{HashSet, VecDeque};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use serde_json::Value;
use spectra_base::fs::Fs;
use spectra_base::hostos::Kind as HostOs;
use spectra_cli::Ctx;
use spectra_host::hostcpu::{self, HostCpu};
use spectra_host::memstate::{MemoryState, PressureLevel};
use spectra_host::thermal::Verdict;
use spectra_host::{netstate, storagestate};

use crate::app::{App, fmt_ago};
use crate::direct;
use crate::procs::run_failure;
use crate::run::{Ended, Output, RunError, ask_daemon};

/// How long the memory, thermal and load readings rest between rounds.
pub const FAST: Duration = Duration::from_secs(5);
/// How long the power, network and disk readings rest between rounds.
pub const SLOW: Duration = Duration::from_secs(30);
/// Readings kept for the charts: six minutes at one every 5 s.
pub const SYSTEM_HISTORY: usize = 72;
/// How long one fast reading may take. Load lists every process, about 2 s on a busy machine.
const FAST_DEADLINE: Duration = Duration::from_secs(20);
/// How long one slow reading may take. Power samples for a second; disks run `df` and `mount`.
const SLOW_DEADLINE: Duration = Duration::from_secs(60);
/// Slow rounds the disk reading sits out after one that ran out of time: about five minutes.
const STORAGE_BACKOFF: u32 = 9;
/// Slow rounds the disk reading sits out after one that landed: free space barely moves, and one
/// reading can take most of a minute, so it's read about every five minutes.
const STORAGE_REST: u32 = 9;
/// The most a reading may print.
const MAX_OUTPUT: usize = 8 << 20;
/// `spectra storage` also sizes the home folder's Library, which can take many minutes. Only the
/// volumes are shown here, so it runs with an empty home and the sizing finds nothing to walk.
const EMPTY_HOME: &str = "/var/empty";

/// One of Spectra's machine-wide readings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Memory,
    Thermal,
    Load,
    Power,
    Storage,
    Network,
}

impl Kind {
    /// The Spectra command, as `spectra <command>`.
    pub fn command(self) -> &'static str {
        match self {
            Kind::Memory => "memory",
            Kind::Thermal => "thermal",
            Kind::Load => "load",
            Kind::Power => "power",
            Kind::Storage => "storage",
            Kind::Network => "network",
        }
    }

    /// The CLI call the reading stands for, which the daemon routes it by.
    fn args(self) -> Vec<&'static str> {
        match self {
            Kind::Load => vec!["load", "--json", "--top", "1"],
            k => vec![k.command(), "--json"],
        }
    }
}

/// Why a reading has no numbers.
#[derive(Clone, Debug, PartialEq)]
pub enum Fail {
    /// Spectra doesn't read this here (memory on Linux, or an older Spectra without the command).
    Unsupported(String),
    Failed(String),
}

impl Fail {
    pub fn why(&self) -> &str {
        match self {
            Fail::Unsupported(w) | Fail::Failed(w) => w,
        }
    }
}

/// The kernel's memory pressure level.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Pressure {
    Normal,
    Warning,
    Critical,
    #[default]
    Unknown,
}

impl Pressure {
    fn of(level: PressureLevel) -> Pressure {
        match level {
            PressureLevel::Normal => Pressure::Normal,
            PressureLevel::Warning => Pressure::Warning,
            PressureLevel::Critical => Pressure::Critical,
            PressureLevel::Unset | PressureLevel::Unknown => Pressure::Unknown,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Pressure::Normal => "Normal",
            Pressure::Warning => "Warning",
            Pressure::Critical => "Critical",
            Pressure::Unknown => "Unknown",
        }
    }
}

/// What the pages read off one memory reading. A [`MemoryState`] is in bytes; its counters are
/// totals since boot, and `anonymous` is the memory apps allocated themselves.
pub trait MemoryFigures {
    fn pressure(&self) -> Pressure;
    /// `pressure_free_percent`: the share free for new work (`kern.memorystatus_level` on macOS,
    /// MemAvailable on Linux). `None` for a reading with no memory size, which has no share.
    fn free_pct(&self) -> Option<f64>;
    /// What's in use: wired, app memory and the compressor, never more than there is.
    fn used(&self) -> f64;
}

impl MemoryFigures for MemoryState {
    fn pressure(&self) -> Pressure {
        Pressure::of(self.pressure_level)
    }

    fn free_pct(&self) -> Option<f64> {
        (self.physical_bytes > 0).then_some(self.pressure_free_percent)
    }

    fn used(&self) -> f64 {
        let used = self
            .wired
            .saturating_add(self.anonymous)
            .saturating_add(self.compressor_occupied);
        if self.physical_bytes > 0 {
            used.min(self.physical_bytes) as f64
        } else {
            used as f64
        }
    }
}

/// The thermal verdict `spectra thermal` gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThermalState {
    Nominal,
    Warm,
    Throttled,
}

impl ThermalState {
    pub fn label(self) -> &'static str {
        match self {
            ThermalState::Nominal => "Nominal",
            ThermalState::Warm => "Warm",
            ThermalState::Throttled => "Throttled",
        }
    }
}

/// `spectra thermal`: the worst sample's verdict, evidence and limits.
pub type Thermal = spectra_cli::thermal::Report;
/// `spectra load --top 1`; the page reads its 1-minute load and CPU count.
pub type Load = spectra_cli::load::Report;
/// `spectra power`: the battery, and the thermal pressure macOS reports with it.
pub type Power = spectra_cli::power::Report;
/// `spectra storage`, read with an empty home so only the volumes are measured.
pub type Storage = storagestate::State;
pub type Volume = storagestate::Volume;
/// `spectra network`.
pub type Network = netstate::State;

/// What the pages read off a thermal reading.
pub trait ThermalFigures {
    fn state(&self) -> ThermalState;
    /// Spectra's own words on what it saw.
    fn evidence(&self) -> &str;
    /// The CPU speed limit, in percent, when the system reports one.
    fn speed_limit(&self) -> Option<f64>;
}

impl ThermalFigures for Thermal {
    fn state(&self) -> ThermalState {
        match self.report.verdict {
            Verdict::Nominal => ThermalState::Nominal,
            Verdict::Warm => ThermalState::Warm,
            Verdict::Throttled => ThermalState::Throttled,
        }
    }

    fn evidence(&self) -> &str {
        &self.report.evidence
    }

    fn speed_limit(&self) -> Option<f64> {
        self.report
            .limits
            .and_then(|l| l.speed_limit)
            .map(|pct| pct as f64)
    }
}

/// What the pages read off a power reading. Spectra leaves out what it couldn't read, and a
/// figure it read as 0, so those are `None` here.
pub trait PowerFigures {
    /// The battery's charge in percent; `None` without a battery, or when it read 0.
    fn charge(&self) -> Option<f64>;
    fn on_battery(&self) -> bool;
    fn thermal_pressure(&self) -> Option<&str>;
    fn throttled(&self) -> bool;
    fn speed_limit(&self) -> Option<f64>;
}

impl PowerFigures for Power {
    fn charge(&self) -> Option<f64> {
        self.battery
            .as_ref()
            .filter(|b| b.pct > 0)
            .map(|b| b.pct as f64)
    }

    fn on_battery(&self) -> bool {
        self.battery.as_ref().is_some_and(|b| b.on_battery)
    }

    fn thermal_pressure(&self) -> Option<&str> {
        self.thermal
            .as_ref()
            .map(|t| t.pressure.as_str())
            .filter(|p| !p.is_empty())
    }

    fn throttled(&self) -> bool {
        self.thermal.as_ref().is_some_and(|t| t.throttled)
    }

    fn speed_limit(&self) -> Option<f64> {
        self.thermal
            .as_ref()
            .filter(|t| t.cpu_speed_limit_pct > 0)
            .map(|t| t.cpu_speed_limit_pct as f64)
    }
}

/// What the pages read off one volume.
pub trait VolumeFigures {
    /// Bytes in use, and still available, as `df` counts them.
    fn used(&self) -> f64;
    fn avail(&self) -> f64;
    /// How full it is, as `df` counts it: used against used plus what's still available. APFS
    /// volumes share their container, so the total says little on its own.
    fn used_pct(&self) -> f64;
    /// What a person calls it: the startup disk, an external disk's name, or where it's mounted.
    fn label(&self) -> String;
    /// Whether a person keeps files on it. macOS mounts many read-only system and simulator
    /// images (full by design); Linux mounts memory-backed file systems. Neither is listed.
    fn is_storage(&self) -> bool;
}

impl VolumeFigures for Volume {
    fn used(&self) -> f64 {
        self.used_bytes as f64
    }

    fn avail(&self) -> f64 {
        self.avail_bytes as f64
    }

    fn used_pct(&self) -> f64 {
        let room = self.used_bytes.saturating_add(self.avail_bytes);
        if room > 0 {
            self.used_bytes as f64 / room as f64 * 100.0
        } else {
            0.0
        }
    }

    fn label(&self) -> String {
        match self.mount_point.as_str() {
            "/System/Volumes/Data" => "Startup disk".to_owned(),
            "/" => "Root".to_owned(),
            m => match m.strip_prefix("/Volumes/") {
                Some(name) if !name.contains('/') => name.to_owned(),
                _ => m.to_owned(),
            },
        }
    }

    fn is_storage(&self) -> bool {
        const PSEUDO: [&str; 12] = [
            "tmpfs", "devtmpfs", "devfs", "squashfs", "overlay", "efivarfs", "proc", "sysfs",
            "autofs", "nullfs", "ramfs", "cgroup2",
        ];
        const HIDDEN: [&str; 6] = [
            "/System/Volumes/",
            "/private/var/",
            "/Library/Developer/",
            "/dev",
            "/run",
            "/snap/",
        ];
        let m = self.mount_point.as_str();
        if m.is_empty()
            || self.read_only
            || self.total_bytes < 1024 * 1024 * 1024
            || PSEUDO.contains(&self.fs_type.as_str())
        {
            return false;
        }
        m == "/System/Volumes/Data"
            || !HIDDEN.iter().any(|h| m.starts_with(h)) && !m.contains("/mounts/")
    }
}

/// One listening socket, or several on one port held by one process (IPv4 and IPv6 of the same
/// port are one row): the Network page's view of [`netstate::ListeningPort`]s.
#[derive(Clone, Debug, PartialEq)]
pub struct Port {
    pub port: u32,
    pub proto: String,
    pub addrs: Vec<String>,
    pub pid: Option<u32>,
    pub command: String,
    pub user: String,
}

/// What the pages read off a network reading.
pub trait NetworkFigures {
    /// The listening ports by port, then protocol, then pid, one row per process and protocol.
    fn ports(&self) -> Vec<Port>;
    /// The system proxies that are set, as `HTTPS proxy.example:8443`.
    fn proxies(&self) -> Vec<String>;
}

impl NetworkFigures for Network {
    fn ports(&self) -> Vec<Port> {
        let mut ports: Vec<Port> = Vec::new();
        for p in &self.listening_ports {
            let Some(port) = u32::try_from(p.port).ok().filter(|n| *n > 0) else {
                continue;
            };
            let pid = u32::try_from(p.pid).ok().filter(|n| *n > 0);
            let addr = &p.local_addr;
            if let Some(same) = ports
                .iter_mut()
                .find(|q| q.port == port && q.proto == p.proto && q.pid == pid)
            {
                if !addr.is_empty() && !same.addrs.contains(addr) {
                    same.addrs.push(addr.clone());
                }
                continue;
            }
            ports.push(Port {
                port,
                proto: p.proto.clone(),
                addrs: if addr.is_empty() {
                    Vec::new()
                } else {
                    vec![addr.clone()]
                },
                pid,
                command: p.command.clone(),
                user: p.user.clone(),
            });
        }
        ports.sort_by(|a, b| {
            a.port
                .cmp(&b.port)
                .then_with(|| a.proto.cmp(&b.proto))
                .then(a.pid.cmp(&b.pid))
        });
        ports
    }

    fn proxies(&self) -> Vec<String> {
        let p = &self.proxy;
        [("HTTP", &p.http), ("HTTPS", &p.https), ("SOCKS", &p.socks)]
            .iter()
            .filter_map(|(label, at)| {
                let at = at.trim();
                (!at.is_empty()).then(|| format!("{label} {at}"))
            })
            .collect()
    }
}

/// One landed reading. A few a round cross the channel, so the reports aren't boxed.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq)]
pub enum Reading {
    Memory(Result<MemoryState, Fail>),
    Thermal(Result<Thermal, Fail>),
    Load(Result<Load, Fail>),
    Power(Result<Power, Fail>),
    Storage(Result<Storage, Fail>),
    Network(Result<Network, Fail>),
}

/// Bytes as `512 MB`, `86.8 GB` or `1.8 TB`.
pub fn fmt_size(bytes: f64) -> String {
    let tib = 1024.0_f64.powi(4);
    if bytes >= tib * 0.9995 {
        format!("{:.1} TB", bytes / tib)
    } else {
        crate::procs::fmt_mem(bytes / 1024.0)
    }
}

/// The reading's JSON object, or why it isn't one.
fn object(json: &str, kind: Kind) -> Result<Value, Fail> {
    let v: Value = serde_json::from_str(json.trim()).map_err(|e| {
        Fail::Failed(format!(
            "Couldn't read Spectra's {} output: {e}",
            kind.command()
        ))
    })?;
    if v.is_object() {
        Ok(v)
    } else {
        Err(Fail::Failed(format!(
            "Spectra's {} output wasn't an object",
            kind.command()
        )))
    }
}

/// The reading's JSON (`spectra <kind> --json`'s shape) as its typed value. A field Spectra
/// leaves out reads as zero; one of the wrong type fails the reading.
fn typed<T: DeserializeOwned>(v: Value, kind: Kind) -> Result<T, Fail> {
    T::deserialize(v).map_err(|e| {
        Fail::Failed(format!(
            "Couldn't read Spectra's {} output: {e}",
            kind.command()
        ))
    })
}

/// The daemon's `memory.current` answer (`spectra memory --json`'s shape) as the typed sample.
pub fn parse_memory(json: &str) -> Result<MemoryState, Fail> {
    usable(typed(object(json, Kind::Memory)?, Kind::Memory)?)
}

/// A reading with neither a memory size nor a pressure level is no reading.
fn usable(m: MemoryState) -> Result<MemoryState, Fail> {
    if m.physical_bytes == 0 && m.pressure() == Pressure::Unknown {
        return Err(Fail::Failed("Spectra's memory reading was empty".into()));
    }
    Ok(m)
}

/// The daemon's `thermal.current` answer. A verdict this build doesn't know fails the reading.
pub fn parse_thermal(json: &str) -> Result<Thermal, Fail> {
    typed(object(json, Kind::Thermal)?, Kind::Thermal)
}

/// The load the daemon's host sample holds, as `spectra load --json` prints it.
pub fn parse_load(json: &str) -> Result<Load, Fail> {
    let v = object(json, Kind::Load)?;
    if v.get("load1").is_none_or(Value::is_null) {
        return Err(Fail::Failed(
            "Spectra's load reading had no 1-minute load".into(),
        ));
    }
    typed(v, Kind::Load)
}

/// The daemon's `power.current` answer.
pub fn parse_power(json: &str) -> Result<Power, Fail> {
    typed(object(json, Kind::Power)?, Kind::Power)
}

/// `spectra storage --json`: every volume Spectra lists, in its order; [`VolumeFigures::is_storage`]
/// picks the ones to show.
pub fn parse_storage(json: &str) -> Result<Storage, Fail> {
    typed(object(json, Kind::Storage)?, Kind::Storage)
}

/// The daemon's `network.current` answer.
pub fn parse_network(json: &str) -> Result<Network, Fail> {
    typed(object(json, Kind::Network)?, Kind::Network)
}

/// What a run that didn't print a reading means. Spectra says when it can't read something on
/// this system; an older Spectra without the command treats it as a path to inspect.
pub fn classify(bin: &str, kind: Kind, code: Option<i32>, stderr: &str) -> Fail {
    let stderr = stderr.trim();
    let cmd = kind.command();
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("not supported") || lower.contains("unsupported") {
        return Fail::Unsupported(format!("Spectra can't read {cmd} on this system."));
    }
    // A tool Spectra reads through isn't installed here (`pmset` on Linux).
    if lower.contains("executable file not found") {
        return Fail::Unsupported(format!("Spectra can't read {cmd} on this system."));
    }
    if stderr.contains(&format!("stat {cmd}:")) || lower.contains("unknown command") {
        return Fail::Unsupported(format!("This Spectra has no `spectra {cmd}`."));
    }
    match stderr.lines().next() {
        Some(first) => Fail::Failed(format!("{bin} {cmd} failed: {first}")),
        None => Fail::Failed(match code {
            Some(c) => format!("{bin} {cmd} exited with status {c} and printed nothing"),
            None => format!("{bin} {cmd} was stopped by a signal"),
        }),
    }
}

fn parse(kind: Kind, out: Result<String, Fail>) -> Reading {
    match kind {
        Kind::Memory => Reading::Memory(out.and_then(|j| parse_memory(&j))),
        Kind::Thermal => Reading::Thermal(out.and_then(|j| parse_thermal(&j))),
        Kind::Load => Reading::Load(out.and_then(|j| parse_load(&j))),
        Kind::Power => Reading::Power(out.and_then(|j| parse_power(&j))),
        Kind::Storage => Reading::Storage(out.and_then(|j| parse_storage(&j))),
        Kind::Network => Reading::Network(out.and_then(|j| parse_network(&j))),
    }
}

/// Takes one `kind` reading with a deadline: from the daemon when it answers the reading, else
/// from the command layer in `ctx`, in-process on this thread. The flag says whether it ran out
/// of time.
pub fn fetch(ctx: &Ctx, bin: &str, kind: Kind, deadline: Duration) -> (Reading, bool) {
    fetch_until(ctx, bin, kind, deadline, &CANCEL)
}

/// Set when the app quits: every reading in flight is stopped, and the reading threads end.
pub static CANCEL: AtomicBool = AtomicBool::new(false);
/// Set while the window is hidden: the reading threads wait instead of starting a round.
pub static PAUSED: AtomicBool = AtomicBool::new(false);

/// [`fetch`], also stopping the reading once `cancel` is set. `bin` is never run: it names
/// Spectra in what a failed reading says, as it did when each reading ran it.
pub fn fetch_until(
    ctx: &Ctx,
    bin: &str,
    kind: Kind,
    deadline: Duration,
    cancel: &AtomicBool,
) -> (Reading, bool) {
    let start = Instant::now();
    // The daemon routes a reading by the CLI call it stands for.
    let mut cmd = Command::new(bin);
    cmd.args(kind.args());
    if let Some(run) = ask_daemon(&cmd, deadline, MAX_OUTPUT, cancel) {
        let (out, timed_out) = printed(bin, kind, run);
        return (parse(kind, out), timed_out);
    }
    let left = deadline.saturating_sub(start.elapsed());
    let call = if left.is_zero() {
        Err(Ended::Failed(RunError::Timeout(deadline)))
    } else {
        direct::call(ctx, left, cancel, |ctx| in_process(ctx, bin, kind))
    };
    match call {
        Ok(reading) => (reading, false),
        Err(ended) => {
            // Out of time counts the whole deadline, the daemon's wait included.
            let ended = match ended {
                Ended::Failed(RunError::Timeout(_)) => Ended::Failed(RunError::Timeout(deadline)),
                e => e,
            };
            let (out, timed_out) = printed(bin, kind, Err(ended));
            (parse(kind, out), timed_out)
        }
    }
}

/// What the daemon answered for the reading, or why there's no reading; the flag says whether it
/// ran out of time.
fn printed(bin: &str, kind: Kind, run: Result<Output, Ended>) -> (Result<String, Fail>, bool) {
    match run {
        Err(Ended::Cancelled) => (
            Err(Fail::Failed(format!(
                "{bin} {} was stopped",
                kind.command()
            ))),
            false,
        ),
        Err(Ended::Failed(e)) => {
            let timed_out = matches!(e, RunError::Timeout(_));
            (Err(Fail::Failed(run_failure(bin, e))), timed_out)
        }
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
            if out.status.success() && !stdout.trim().is_empty() {
                (Ok(stdout), false)
            } else {
                let stderr = String::from_utf8_lossy(&out.stderr);
                (Err(classify(bin, kind, out.status.code(), &stderr)), false)
            }
        }
    }
}

/// One `kind` reading from [`spectra_cli::api`], as `spectra <kind> --json` would have printed
/// it. Its errors are what that command prints, so they read as the command's failures did.
fn in_process(ctx: &Ctx, bin: &str, kind: Kind) -> Reading {
    let failed = |e: &dyn std::fmt::Display| classify(bin, kind, Some(1), &e.to_string());
    match kind {
        Kind::Memory => Reading::Memory(
            spectra_cli::memory::collect(ctx, &spectra_cli::memory::Options::default())
                .map_err(|e| failed(&e))
                .and_then(usable),
        ),
        Kind::Thermal => Reading::Thermal(
            spectra_cli::thermal::collect(ctx, &spectra_cli::thermal::Options::default())
                .map_err(|e| failed(&e)),
        ),
        Kind::Load => Reading::Load(
            spectra_cli::load::collect(
                ctx,
                &spectra_cli::load::Options {
                    top: 1,
                    ..spectra_cli::load::Options::default()
                },
            )
            .map_err(|e| failed(&e)),
        ),
        Kind::Power => Reading::Power(
            spectra_cli::power::report(ctx, spectra_cli::power::Options::default())
                .map_err(|e| failed(&e)),
        ),
        Kind::Storage => Reading::Storage(Ok(spectra_cli::storage::collect(
            &direct::with_home(ctx, EMPTY_HOME),
            &spectra_cli::storage::Options::default(),
        ))),
        Kind::Network => Reading::Network(Ok(spectra_cli::network::collect(ctx))),
    }
}

/// Starts the two reading threads: memory, thermal and load every `FAST`; power, network and
/// disks every `SLOW`. Each round starts only after the last landed. They stop once the app
/// stops listening.
pub fn spawn(ctx: Arc<Ctx>, tx: Sender<Reading>, wake: rune::Waker) {
    let bin = std::env::var("SPECTRA_BIN").unwrap_or_else(|_| "spectra".into());
    start(ctx, tx, wake, bin, &|name, job| {
        std::thread::Builder::new()
            .name(name.into())
            .spawn(job)
            .map(|_| ())
    });
}

type Spawner = dyn Fn(&str, Box<dyn FnOnce() + Send>) -> std::io::Result<()>;

/// [`spawn`], with the way a thread starts handed in. A thread that can't start leaves an error
/// on each of its readings, so the page says why instead of reading "Reading…" forever.
fn start(ctx: Arc<Ctx>, tx: Sender<Reading>, wake: rune::Waker, bin: String, spawner: &Spawner) {
    let rounds: [(&str, &[Kind], Duration, Duration); 2] = [
        (
            "spectra-system-fast",
            &[Kind::Memory, Kind::Thermal, Kind::Load],
            FAST,
            FAST_DEADLINE,
        ),
        (
            "spectra-system-slow",
            &[Kind::Power, Kind::Network, Kind::Storage],
            SLOW,
            SLOW_DEADLINE,
        ),
    ];
    for (name, kinds, rest, deadline) in rounds {
        let (job_tx, job_wake, bin, ctx) = (tx.clone(), wake.clone(), bin.clone(), ctx.clone());
        let job = move || {
            let (tx, wake) = (job_tx, job_wake);
            let mut skip_storage = 0;
            loop {
                while PAUSED.load(Ordering::SeqCst) && !CANCEL.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(500));
                }
                for &kind in kinds {
                    if CANCEL.load(Ordering::SeqCst) {
                        return;
                    }
                    if kind == Kind::Storage && skip_storage > 0 {
                        skip_storage -= 1;
                        continue;
                    }
                    let (reading, timed_out) = fetch(&ctx, &bin, kind, deadline);
                    if kind == Kind::Storage {
                        skip_storage = if timed_out {
                            STORAGE_BACKOFF
                        } else {
                            STORAGE_REST
                        };
                    }
                    if tx.send(reading).is_err() {
                        return;
                    }
                    wake();
                }
                std::thread::sleep(rest);
            }
        };
        if let Err(e) = spawner(name, Box::new(job)) {
            for &kind in kinds {
                let why = Fail::Failed(format!(
                    "Couldn't start a thread to read {}: {e}.",
                    kind.command()
                ));
                let _ = tx.send(parse(kind, Err(why)));
            }
            wake();
        }
    }
}

/// One reading's latest good value, when it landed, and what went wrong since.
#[derive(Clone, Debug)]
pub struct Section<T> {
    pub last: Option<T>,
    /// The window clock when the last good reading landed.
    pub updated: Option<f64>,
    pub error: Option<Fail>,
    /// How often it's read, for telling when its numbers are getting old.
    pub every: Duration,
}

impl<T> Section<T> {
    fn new(every: Duration) -> Section<T> {
        Section {
            last: None,
            updated: None,
            error: None,
            every,
        }
    }

    /// Takes a reading; a failure keeps the last good one. True when it was good.
    pub fn land(&mut self, r: Result<T, Fail>, now: f64) -> bool {
        match r {
            Ok(v) => {
                self.last = Some(v);
                self.updated = Some(now);
                self.error = None;
                true
            }
            Err(e) => {
                self.error = Some(e);
                false
            }
        }
    }

    /// Whether Spectra doesn't read this here: the part is hidden rather than left blank.
    pub fn unsupported(&self) -> bool {
        self.last.is_none() && matches!(self.error, Some(Fail::Unsupported(_)))
    }

    /// Whether the numbers can't be trusted as current: the last reading failed, or the last
    /// good one is older than three rounds.
    pub fn stale(&self, now: f64) -> bool {
        match self.updated {
            None => true,
            Some(at) => self.error.is_some() || now - at > 3.0 * (self.every.as_secs_f64() + 2.0),
        }
    }

    /// Whether no reading, good or bad, has landed yet.
    pub fn waiting(&self) -> bool {
        self.last.is_none() && self.error.is_none()
    }

    /// When the numbers are from, once that's worth saying: the last reading failed, or none
    /// has landed for three rounds.
    pub fn status(&self, now: f64) -> Option<String> {
        let ago = now - self.updated?;
        let when = format!("Updated {} ago", fmt_ago(ago));
        match &self.error {
            Some(e) => Some(format!(
                "{when} · last reading failed: {}",
                e.why().trim_end_matches('.')
            )),
            None if ago > 3.0 * (self.every.as_secs_f64() + 2.0) => Some(when),
            None => None,
        }
    }
}

/// One memory reading, for the charts.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct MemPoint {
    pub free_pct: f64,
    pub compressed: f64,
    pub swap_used: f64,
    /// Totals since boot; [`counter_deltas`] turns them into per-reading counts.
    pub swap_ins: f64,
    pub swap_outs: f64,
    pub compressions: f64,
}

/// CPU in use and the 1-minute load, read together every `FAST`.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct CpuPoint {
    /// CPU in use in percent of one core, so 100 per busy core: host-wide busy time
    /// ([`HostCpu`]) times the cores where Spectra reads it, else the sum over every process
    /// from the process feed. Both on one scale, so a switch between them draws no step. None
    /// when there was neither.
    pub cpu: Option<f64>,
    pub load1: f64,
    /// The window clock when it landed: readings rest while the window is hidden and can fail,
    /// so they aren't always `FAST` apart.
    pub at: f64,
}

/// What changed between consecutive readings of a counter. A counter that went backwards (the
/// machine restarted, or Spectra's source reset) counts as nothing rather than negative.
pub fn counter_deltas(values: &[f64]) -> Vec<f64> {
    values.windows(2).map(|w| (w[1] - w[0]).max(0.0)).collect()
}

/// Load per core above this means more threads want to run, or are blocked, than there are cores.
pub const LOAD_PER_CORE_HIGH: f64 = 1.0;
/// With high load, idle above this share means the threads are waiting in the kernel.
pub const IDLE_WAITING: f64 = 0.20;
/// Idle under this share is the only time the CPU counts as starved.
pub const IDLE_STARVED: f64 = 0.05;

/// The "CPU in use" tile's value and caption: host-wide busy time where Spectra reads it, else
/// the sum over processes (`proc_sum`, in percent of one core), saying which.
pub fn cpu_in_use(
    host: Option<HostCpu>,
    proc_sum: Option<f64>,
    cores: usize,
) -> Option<(String, String)> {
    if let Some(h) = host {
        return Some((
            format!("{:.0}%", h.busy() * 100.0),
            format!("of all {cores} cores, host-wide"),
        ));
    }
    let cpu = proc_sum?;
    Some((
        format!("{cpu:.0}%"),
        format!(
            "about {:.1} of {cores} cores, summed over processes",
            cpu / 100.0
        ),
    ))
}

/// User, system and idle as one line, for a caption.
pub fn cpu_split(h: HostCpu) -> String {
    format!(
        "user {:.0}% · system {:.0}% · idle {:.0}%",
        h.user * 100.0,
        h.system * 100.0,
        h.idle * 100.0
    )
}

/// The load tile's caption. Load counts threads running, ready to run and blocked in the
/// kernel, so it reads as a shortage of CPU only when the cores have almost no idle time.
pub fn load_caption(load1: f64, cores: usize, host: Option<HostCpu>) -> String {
    let per_core = load1 / cores.max(1) as f64;
    match host {
        Some(h) if per_core > LOAD_PER_CORE_HIGH && h.idle < IDLE_STARVED => {
            "CPU-starved: more threads ready than cores, almost no idle".into()
        }
        Some(h) if per_core > LOAD_PER_CORE_HIGH && h.idle > IDLE_WAITING => format!(
            "threads waiting in the kernel (I/O or locks), not short of CPU: {:.0}% idle",
            h.idle * 100.0
        ),
        _ => format!("threads running or waiting, across {cores} cores"),
    }
}

/// Normal memory readings in a row before a pressure finding clears.
pub const CALM_READINGS: u32 = 3;
/// A full volume's finding clears once it is below this many percent.
pub const VOLUME_CLEAR: f64 = 88.0;
/// A volume is full from this many percent.
pub const VOLUME_WARN: f64 = 90.0;

/// Readings swap growth is judged over: a minute at one every 5 s.
pub const SWAP_WINDOW: usize = 13;
/// The least swap must grow over `SWAP_WINDOW` to count as growing.
pub const SWAP_GROWTH: f64 = 64.0 * 1024.0 * 1024.0;

/// Bytes of swap gained over the last `SWAP_WINDOW` readings, when it is in use and grew by at
/// least `SWAP_GROWTH`.
pub fn swap_growth(history: &VecDeque<MemPoint>) -> Option<f64> {
    if history.len() < SWAP_WINDOW {
        return None;
    }
    let first = history[history.len() - SWAP_WINDOW].swap_used;
    let last = history.back()?.swap_used;
    (last > 0.0 && last - first >= SWAP_GROWTH).then_some(last - first)
}

/// Every machine-wide reading and its history.
pub struct System {
    pub memory: Section<MemoryState>,
    pub thermal: Section<Thermal>,
    pub load: Section<Load>,
    pub power: Section<Power>,
    pub storage: Section<Storage>,
    pub network: Section<Network>,
    pub mem_history: VecDeque<MemPoint>,
    pub cpu_history: VecDeque<CpuPoint>,
    /// Host-wide CPU over the last window, where this OS has a backend.
    pub host_cpu: Option<HostCpu>,
    host_ticks: hostcpu::Sampler,
    /// Where each load reading samples host-wide CPU from; unset, it never does.
    host_source: Option<(HostOs, Arc<dyn Fs>)>,
    /// The memory pressure a finding is showing, and the Normal readings in a row since.
    pub held_pressure: Option<Pressure>,
    pub calm_readings: u32,
    /// Mounts a finding is showing as full.
    pub full_mounts: HashSet<String>,
    pub rx: Option<Receiver<Reading>>,
    pub tx: Option<Sender<Reading>>,
}

impl Default for System {
    fn default() -> System {
        System::new()
    }
}

fn push<T>(h: &mut VecDeque<T>, v: T) {
    h.push_back(v);
    if h.len() > SYSTEM_HISTORY {
        h.pop_front();
    }
}

impl System {
    pub fn new() -> System {
        let (tx, rx) = channel();
        System {
            memory: Section::new(FAST),
            thermal: Section::new(FAST),
            load: Section::new(FAST),
            power: Section::new(SLOW),
            storage: Section::new(SLOW),
            network: Section::new(SLOW),
            mem_history: VecDeque::new(),
            cpu_history: VecDeque::new(),
            host_cpu: None,
            host_ticks: hostcpu::Sampler::default(),
            host_source: None,
            held_pressure: None,
            calm_readings: 0,
            full_mounts: HashSet::new(),
            rx: Some(rx),
            tx: Some(tx),
        }
    }

    /// From here on each load reading also reads host-wide CPU through `fs`, over the window
    /// since the one before. Takes the first sample now, so the first load reading has a window.
    pub fn watch_host_cpu(&mut self, os: HostOs, fs: Arc<dyn Fs>) {
        self.host_source = Some((os, fs));
        self.sample_host_cpu();
    }

    fn sample_host_cpu(&mut self) {
        if let Some((os, fs)) = &self.host_source {
            self.host_cpu = self.host_ticks.sample(*os, &**fs);
        }
    }

    /// Lands a reading at window time `now`; `cpu` is the CPU in use the process feed last saw,
    /// or `None` when there is no process feed. The host-wide reading, when there is one, wins.
    pub fn land(&mut self, r: Reading, now: f64, cpu: impl Into<Option<f64>>) {
        if matches!(r, Reading::Load(_)) {
            self.sample_host_cpu();
        }
        let proc_sum = cpu.into();
        match r {
            Reading::Memory(m) => {
                if self.memory.land(m, now)
                    && let Some(m) = &self.memory.last
                {
                    let point = MemPoint {
                        free_pct: m.free_pct().unwrap_or(0.0),
                        compressed: m.compressor_occupied as f64,
                        swap_used: m.swap.used_bytes as f64,
                        swap_ins: m.swap_ins as f64,
                        swap_outs: m.swap_outs as f64,
                        compressions: m.compressions as f64,
                    };
                    push(&mut self.mem_history, point);
                    self.track_pressure(m.pressure());
                }
            }
            Reading::Load(l) => {
                if self.load.land(l, now)
                    && let Some(l) = &self.load.last
                {
                    push(
                        &mut self.cpu_history,
                        CpuPoint {
                            cpu: self
                                .host_cpu
                                .map(|h| h.busy() * 100.0 * l.cpus.max(1) as f64)
                                .or(proc_sum),
                            load1: l.load1,
                            at: now,
                        },
                    );
                }
            }
            Reading::Thermal(t) => {
                self.thermal.land(t, now);
            }
            Reading::Power(p) => {
                self.power.land(p, now);
            }
            Reading::Storage(s) => {
                if self.storage.land(s, now) {
                    self.track_full();
                }
            }
            Reading::Network(n) => {
                self.network.land(n, now);
            }
        }
    }

    /// A pressure finding appears on Warning or Critical and clears after `CALM_READINGS`
    /// Normal readings in a row, so one calm reading doesn't make it flicker.
    fn track_pressure(&mut self, now: Pressure) {
        match now {
            Pressure::Warning | Pressure::Critical => {
                self.held_pressure = Some(now);
                self.calm_readings = 0;
            }
            Pressure::Normal if self.held_pressure.is_some() => {
                self.calm_readings += 1;
                if self.calm_readings >= CALM_READINGS {
                    self.held_pressure = None;
                    self.calm_readings = 0;
                }
            }
            _ => {}
        }
    }

    /// A volume is full above `VOLUME_WARN` percent and stops being full below `VOLUME_CLEAR`.
    fn track_full(&mut self) {
        let mut keep = HashSet::new();
        for v in self.volumes() {
            let used = v.used_pct();
            if used >= VOLUME_WARN
                || (used >= VOLUME_CLEAR && self.full_mounts.contains(&v.mount_point))
            {
                keep.insert(v.mount_point.clone());
            }
        }
        self.full_mounts = keep;
    }

    /// Swap-ins, swap-outs and compressions between the last two memory readings.
    pub fn per_reading(&self) -> Option<(f64, f64, f64)> {
        let n = self.mem_history.len();
        if n < 2 {
            return None;
        }
        let (a, b) = (self.mem_history[n - 2], self.mem_history[n - 1]);
        let d = |x: f64, y: f64| (y - x).max(0.0);
        Some((
            d(a.swap_ins, b.swap_ins),
            d(a.swap_outs, b.swap_outs),
            d(a.compressions, b.compressions),
        ))
    }

    /// The volumes a person keeps files on.
    pub fn volumes(&self) -> Vec<&Volume> {
        self.storage
            .last
            .iter()
            .flat_map(|s| &s.volumes)
            .filter(|v| v.is_storage())
            .collect()
    }

    /// The thermal state from `spectra thermal`, or from what `spectra power` reported when
    /// the thermal reading has none.
    pub fn thermal_state(&self) -> Option<ThermalState> {
        if let Some(t) = &self.thermal.last {
            return Some(t.state());
        }
        let p = self.power.last.as_ref()?;
        if p.throttled() {
            return Some(ThermalState::Throttled);
        }
        p.thermal_pressure().map(|_| ThermalState::Nominal)
    }

    /// The CPU speed limit, from either reading.
    pub fn speed_limit(&self) -> Option<f64> {
        self.thermal
            .last
            .as_ref()
            .and_then(ThermalFigures::speed_limit)
            .or_else(|| self.power.last.as_ref().and_then(PowerFigures::speed_limit))
    }

    /// Every part's status line, to tell when one changes.
    pub fn statuses(&self, now: f64) -> [Option<String>; 6] {
        [
            self.memory.status(now),
            self.thermal.status(now),
            self.load.status(now),
            self.power.status(now),
            self.storage.status(now),
            self.network.status(now),
        ]
    }
}

impl App {
    /// Lands one machine-wide reading and refreshes the findings.
    pub fn land_reading(&mut self, r: Reading) {
        self.system
            .land(r, self.now, self.has_processes().then_some(self.stats.cpu));
        self.refresh_findings();
    }

    /// Lands what the reading threads sent. True when anything landed.
    pub fn land_system(&mut self) -> bool {
        let mut landed = Vec::new();
        while let Some(r) = self.system.rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
            landed.push(r);
        }
        let any = !landed.is_empty();
        for r in landed {
            self.system
                .land(r, self.now, self.has_processes().then_some(self.stats.cpu));
        }
        if any {
            self.refresh_findings();
        }
        any
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use spectra_base::fs::{DirEntry, FileInfo, Fs};
    use spectra_base::hostos::Kind as HostKind;
    use spectra_base::proc::{
        Cmd, FakeRunner, OsRunner, Output as ProcOutput, RunError as ProcError, Runner, match_exact,
    };
    use spectra_host::memstate::{DarwinSample, DarwinVmCounts, FixedMemory, SwapUsage};

    /// The command layer on this machine's seams.
    fn ctx() -> Ctx {
        Ctx {
            kernel: Arc::new(spectra_sys::kernel::NoKernel),
            ..Ctx::system("test")
        }
    }

    /// Trimmed from `spectra memory --json` on a 128 GB Mac.
    pub const MEMORY: &str = r#"{
      "physical_bytes": 137438953472, "page_size_bytes": 16384, "wired": 12144508928,
      "active": 60461907968, "inactive": 59522465792, "speculative": 1153499136,
      "free": 2456305664, "purgeable": 1186545664, "file_backed": 48307650560,
      "anonymous": 72830222336, "compressor_occupied": 1876557824,
      "compressor_stored": 3895721984, "compressor_ratio": 2.0759935740727804,
      "swap": {"total_bytes": 0, "used_bytes": 0, "free_bytes": 0, "encrypted": true},
      "pressure_level": "Normal", "pressure_free_percent": 2.626478672027588,
      "compressions": 536130, "decompressions": 272671, "swap_ins": 0, "swap_outs": 0,
      "collected_at": "2026-11-21T22:11:01.019903Z"
    }"#;

    /// Trimmed from `spectra thermal --json` (exit 0).
    pub const THERMAL: &str = r#"{"os": "darwin", "verdict": "nominal",
      "evidence": "no CPU speed limit or thermal warning recorded", "findings": [], "limits": {},
      "notes": ["pmset printed no CPU limit fields (common on Apple silicon)"], "samples": 1}"#;

    /// Trimmed from `spectra power --json`: no `thermal` block, a battery at 27%.
    pub const POWER: &str = r#"{"interval_ms": 1000, "mode": "baseline",
      "sampled_at": "2026-11-21T17:11:03.937323-05:00", "battery": {"on_battery": true, "pct": 27},
      "assertions": [{"type": "PreventUserIdleSystemSleep", "pid": 22266, "name": "caffeinate command-line tool"}],
      "processes": [{"pid": 547, "command": "mds_stores", "impact": {"total": 55.3}, "source": "top"}]}"#;

    /// Trimmed from `spectra load --json` (exit 3, hold).
    pub const LOAD: &str = r#"{"verdict": "hold", "reason": "1-minute load 50.40 is at or above the limit 24.00 (1.5 x 16 CPUs)",
      "exit_code": 3, "load1": 50.4, "load_limit": 24, "cpus": 16, "available_gb": 58.6,
      "top_cpu": [{"pid": 12105, "command": "storagestate.test", "cpu_pct": 575.6, "rss_kib": 35696}],
      "process_count": 2342}"#;

    /// Trimmed from `spectra storage --json`: the sealed system, the data volume, a simulator
    /// image, an unmounted share and a system helper volume.
    pub const STORAGE: &str = r#"{"volumes": [
      {"device": "/dev/disk3s1s1", "mount_point": "/", "fs_type": "apfs", "read_only": true,
       "total_bytes": 1995218165760, "used_bytes": 16610639872, "avail_bytes": 190168330240},
      {"device": "/dev/disk3s4", "mount_point": "/System/Volumes/Update", "fs_type": "apfs",
       "total_bytes": 1995218165760, "used_bytes": 1032736768, "avail_bytes": 190168330240},
      {"device": "/dev/disk3s5", "mount_point": "/System/Volumes/Data", "fs_type": "apfs",
       "total_bytes": 1995218165760, "used_bytes": 1768009695232, "avail_bytes": 190168330240},
      {"device": "/dev/disk5s1", "mount_point": "/Library/Developer/CoreSimulator/Volumes/iOS_23F77",
       "fs_type": "apfs", "read_only": true, "total_bytes": 24167579648, "used_bytes": 23519797248,
       "avail_bytes": 588173312},
      {"mount_point": "/Volumes/Rex", "total_bytes": 0, "used_bytes": 0, "avail_bytes": 0},
      {"device": "/dev/disk8s1", "mount_point": "/Volumes/Backup", "fs_type": "apfs",
       "total_bytes": 4000000000000, "used_bytes": 1000000000000, "avail_bytes": 3000000000000}
    ], "user_library_bytes": 0, "app_caches_bytes": 0}"#;

    /// Trimmed from `spectra network --json`: IPv4 and IPv6 of one port, two ports of one pid.
    pub const NETWORK: &str = r#"{"default_route_iface": "en0", "default_route_gw": "172.20.0.1",
      "dns_servers": ["172.20.0.1"], "proxy": {},
      "listening_ports": [
        {"port": 7000, "proto": "tcp", "local_addr": "*", "pid": 683, "command": "ControlCe", "user": "me"},
        {"port": 5000, "proto": "tcp", "local_addr": "*", "pid": 683, "command": "ControlCe", "user": "me"},
        {"port": 5583, "proto": "tcp", "local_addr": "127.0.0.1", "pid": 7498, "command": "qemu-syst", "user": "me"},
        {"port": 5583, "proto": "tcp", "local_addr": "[::1]", "pid": 7498, "command": "qemu-syst", "user": "me"},
        {"port": 0, "proto": "udp"}
      ],
      "established_connections_count": 143, "vpn_active": false}"#;

    #[test]
    fn parses_memory() {
        let m = parse_memory(MEMORY).unwrap();
        assert_eq!(m.pressure(), Pressure::Normal);
        assert_eq!(m.physical_bytes, 137_438_953_472);
        assert_eq!(
            m.anonymous, 72_830_222_336,
            "anonymous memory is app memory"
        );
        assert_eq!(m.compressor_occupied, 1_876_557_824);
        assert!((m.compressor_ratio - 2.076).abs() < 1e-3);
        assert_eq!((m.swap.used_bytes, m.swap.total_bytes), (0, 0));
        assert!((m.free_pct().unwrap() - 2.626).abs() < 1e-3);
        assert_eq!(m.compressions, 536_130);
        assert_eq!(
            m.used(),
            12_144_508_928.0 + 72_830_222_336.0 + 1_876_557_824.0
        );
    }

    #[test]
    fn memory_parses_tolerantly() {
        let m = parse_memory(r#"{"physical_bytes": 1024, "pressure_level": "Critical"}"#).unwrap();
        assert_eq!(
            (m.physical_bytes, m.pressure(), m.free_pct()),
            (1024, Pressure::Critical, Some(0.0)),
            "missing fields read as zero"
        );
        let level = parse_memory(r#"{"pressure_level": "Warning", "new_field": [1]}"#).unwrap();
        assert_eq!(
            (level.pressure(), level.free_pct()),
            (Pressure::Warning, None)
        );
        assert_eq!(
            parse_memory(r#"{"physical_bytes": 1, "pressure_level": "Elevated"}"#)
                .unwrap()
                .pressure(),
            Pressure::Unknown,
            "a level this build doesn't know"
        );
        assert!(
            matches!(parse_memory("{}"), Err(Fail::Failed(_))),
            "an empty reading is no reading"
        );
        assert!(matches!(parse_memory("[1]"), Err(Fail::Failed(_))));
        assert!(matches!(parse_memory("not json"), Err(Fail::Failed(_))));
        assert!(
            matches!(
                parse_memory(r#"{"physical_bytes": "1024"}"#),
                Err(Fail::Failed(_))
            ),
            "a field of the wrong type"
        );
    }

    #[test]
    fn memory_is_read_in_process_through_the_command_layer() {
        let sample = DarwinSample {
            page_size_bytes: 16384,
            physical_bytes: 32 << 30,
            swap: SwapUsage {
                total_bytes: 2 << 30,
                used_bytes: 1 << 30,
                ..SwapUsage::default()
            },
            vm: DarwinVmCounts {
                wire: 1000,
                internal: 5000,
                compressor: 200,
                swapins: 7,
                ..DarwinVmCounts::default()
            },
            pressure_level: Some(2),
            memorystatus_level: Some(37),
        };
        let fixed = |darwin| Ctx {
            os: spectra_base::hostos::Kind::Darwin,
            memory: Arc::new(FixedMemory {
                darwin,
                page_size: 16384,
            }),
            ..ctx()
        };
        // No `spectra` to run: the reading never starts a process.
        let bin = "/nonexistent/spectra";
        let (r, timed_out) = fetch(
            &fixed(Some(sample)),
            bin,
            Kind::Memory,
            Duration::from_secs(10),
        );
        let Reading::Memory(Ok(m)) = r else {
            panic!("{r:?}")
        };
        assert!(!timed_out);
        assert_eq!(
            (m.pressure(), m.free_pct()),
            (Pressure::Warning, Some(37.0))
        );
        assert_eq!(m.used(), (6200 * 16384) as f64);
        assert_eq!((m.swap.used_bytes, m.swap_ins), (1 << 30, 7));

        let (r, _) = fetch(&fixed(None), bin, Kind::Memory, Duration::from_secs(10));
        assert_eq!(
            r,
            Reading::Memory(Err(Fail::Unsupported(
                "Spectra can't read memory on this system.".into()
            )))
        );
        let (r, timed_out) = fetch_until(
            &fixed(Some(sample)),
            bin,
            Kind::Memory,
            Duration::from_secs(10),
            &AtomicBool::new(true),
        );
        assert!(!timed_out);
        assert!(
            matches!(r, Reading::Memory(Err(Fail::Failed(ref w))) if w.contains("stopped")),
            "{r:?}"
        );
    }

    #[test]
    fn parses_thermal_load_and_power() {
        let t = parse_thermal(THERMAL).unwrap();
        assert_eq!((t.state(), t.speed_limit()), (ThermalState::Nominal, None));
        assert!(t.evidence().starts_with("no CPU speed limit"));
        let hot = parse_thermal(r#"{"verdict": "throttled", "limits": {"cpu_speed_limit": 62}}"#)
            .unwrap();
        assert_eq!(
            (hot.state(), hot.speed_limit()),
            (ThermalState::Throttled, Some(62.0))
        );
        assert!(
            matches!(
                parse_thermal(r#"{"verdict": "melting"}"#),
                Err(Fail::Failed(_))
            ),
            "a verdict this build can't rank"
        );
        assert!(
            parse_thermal(r#"{"verdict": "warm", "findings": null}"#).is_ok(),
            "Go writes no findings as null"
        );

        let l = parse_load(LOAD).unwrap();
        assert_eq!((l.load1, l.cpus, l.top_cpu.len()), (50.4, 16, 1));
        assert_eq!(l.available_gb, Some(58.6));
        assert!(
            parse_load(r#"{"cpus": 4}"#).is_err(),
            "a load reading needs its load"
        );

        let p = parse_power(POWER).unwrap();
        assert_eq!((p.charge(), p.on_battery()), (Some(27.0), true));
        assert_eq!(
            (p.thermal_pressure(), p.throttled(), p.speed_limit()),
            (None, false, None)
        );
        assert_eq!(p.assertions[0].pid, 22266);
        let linux = parse_power(r#"{"interval_ms": 1000, "mode": "baseline"}"#).unwrap();
        assert_eq!(linux.battery, None, "no battery is no battery, not 0%");
        assert_eq!(linux.charge(), None);
        let hot = parse_power(
            r#"{"thermal": {"pressure": "serious", "throttled": true, "cpu_speed_limit_pct": 70}}"#,
        )
        .unwrap();
        assert_eq!(
            (hot.thermal_pressure(), hot.throttled(), hot.speed_limit()),
            (Some("serious"), true, Some(70.0))
        );
    }

    #[test]
    fn storage_lists_only_volumes_people_keep_files_on() {
        let all = parse_storage(STORAGE).unwrap().volumes;
        assert_eq!(all.len(), 6);
        let shown: Vec<String> = all
            .iter()
            .filter(|v| v.is_storage())
            .map(VolumeFigures::label)
            .collect();
        assert_eq!(shown, ["Startup disk", "Backup"]);
        let data = &all[2];
        assert!(
            (data.used_pct() - 90.29).abs() < 0.01,
            "used against used plus available: {}",
            data.used_pct()
        );
        let linux = Volume {
            mount_point: "/".into(),
            device: "/dev/sda1".into(),
            fs_type: "ext4".into(),
            total_bytes: 500_000_000_000,
            used_bytes: 100_000_000_000,
            avail_bytes: 400_000_000_000,
            ..Volume::default()
        };
        assert!(linux.is_storage());
        assert!(
            !Volume {
                fs_type: "tmpfs".into(),
                mount_point: "/tmp".into(),
                ..linux.clone()
            }
            .is_storage()
        );
        assert!(
            !Volume {
                mount_point: "/run/user/1000".into(),
                ..linux.clone()
            }
            .is_storage()
        );
        assert_eq!(linux.label(), "Root");
        assert!(
            parse_storage(r#"{"user_library_bytes": 0}"#)
                .unwrap()
                .volumes
                .is_empty(),
            "no volumes is an empty list"
        );
    }

    #[test]
    fn network_merges_one_port_on_both_address_families() {
        let n = parse_network(NETWORK).unwrap();
        assert_eq!(
            (
                n.default_route_iface.as_str(),
                n.default_route_gw.as_str(),
                n.established_connections_count,
                n.vpn_active
            ),
            ("en0", "172.20.0.1", 143, false)
        );
        assert_eq!(n.dns_servers, ["172.20.0.1"]);
        let all = n.ports();
        let ports: Vec<(u32, Option<u32>, usize)> =
            all.iter().map(|p| (p.port, p.pid, p.addrs.len())).collect();
        assert_eq!(
            ports,
            [
                (5000, Some(683), 1),
                (5583, Some(7498), 2),
                (7000, Some(683), 1)
            ],
            "sorted, merged, port 0 skipped"
        );
        assert_eq!(all[1].addrs, ["127.0.0.1", "[::1]"]);
        let bare = parse_network("{}").unwrap();
        assert!(bare.ports().is_empty() && bare.dns_servers.is_empty());
        assert!(
            matches!(
                parse_network(r#"{"listening_ports": ["not an object"]}"#),
                Err(Fail::Failed(_))
            ),
            "a listing of the wrong shape"
        );
    }

    #[test]
    fn counters_turn_into_per_reading_deltas_and_a_reset_counts_as_nothing() {
        assert_eq!(
            counter_deltas(&[10.0, 15.0, 15.0, 40.0, 3.0, 5.0]),
            [5.0, 0.0, 25.0, 0.0, 2.0]
        );
        assert!(counter_deltas(&[1.0]).is_empty());

        let mut s = System::new();
        let mem = |swap_ins: u64, compressions: u64| MemoryState {
            physical_bytes: 1,
            pressure_level: PressureLevel::Normal,
            swap_ins,
            swap_outs: swap_ins / 2,
            compressions,
            ..MemoryState::default()
        };
        assert_eq!(s.per_reading(), None);
        s.land(Reading::Memory(Ok(mem(100, 1000))), 0.0, 0.0);
        s.land(Reading::Memory(Ok(mem(130, 1600))), 5.0, 0.0);
        assert_eq!(s.per_reading(), Some((30.0, 15.0, 600.0)));
        s.land(Reading::Memory(Ok(mem(4, 20))), 10.0, 0.0);
        assert_eq!(s.per_reading(), Some((0.0, 0.0, 0.0)), "the counters reset");
    }

    #[test]
    fn a_failed_reading_keeps_the_last_good_one_and_says_so() {
        let mut s = System::new();
        s.land(Reading::Memory(parse_memory(MEMORY)), 100.0, 0.0);
        assert_eq!(s.memory.status(102.0), None, "fresh");
        s.land(
            Reading::Memory(Err(Fail::Failed("spectra memory failed: boom.".into()))),
            105.0,
            0.0,
        );
        assert!(s.memory.last.is_some(), "the last good reading stays");
        assert_eq!(
            s.mem_history.len(),
            1,
            "a failure adds nothing to the chart"
        );
        assert_eq!(
            s.memory.status(112.0).as_deref(),
            Some("Updated 12 s ago · last reading failed: spectra memory failed: boom")
        );
        s.land(Reading::Memory(parse_memory(MEMORY)), 115.0, 0.0);
        assert_eq!(s.memory.status(116.0), None, "a good reading clears it");
        assert_eq!(
            s.memory.status(160.0).as_deref(),
            Some("Updated 45 s ago"),
            "a hung reading leaves it old"
        );

        let mut never = System::new();
        never.land(
            Reading::Storage(Err(Fail::Failed("took too long".into()))),
            0.0,
            0.0,
        );
        assert_eq!(
            never.storage.status(5.0),
            None,
            "nothing landed yet: the page says why instead"
        );
        assert!(!never.storage.unsupported() && !never.storage.waiting());
    }

    #[test]
    fn what_spectra_cant_read_here_is_unsupported_not_failed() {
        let f = classify(
            "spectra",
            Kind::Memory,
            Some(1),
            "memory state collection not supported\n",
        );
        assert!(matches!(f, Fail::Unsupported(_)));
        let old = classify(
            "spectra",
            Kind::Thermal,
            Some(1),
            "thermal: stat thermal: no such file or directory\n",
        );
        assert!(
            matches!(old, Fail::Unsupported(_)),
            "an older Spectra takes the command for a path"
        );
        let f = classify(
            "spectra",
            Kind::Power,
            Some(1),
            "pmset: exit status 1\nmore",
        );
        assert_eq!(
            f,
            Fail::Failed("spectra power failed: pmset: exit status 1".into())
        );
        assert_eq!(
            classify("spectra", Kind::Network, Some(2), ""),
            Fail::Failed("spectra network exited with status 2 and printed nothing".into())
        );

        let mut s = System::new();
        s.land(Reading::Memory(Err(f.clone())), 0.0, 0.0);
        assert!(!s.memory.unsupported());
        s.land(
            Reading::Memory(Err(Fail::Unsupported("no".into()))),
            0.0,
            0.0,
        );
        assert!(s.memory.unsupported());
    }

    #[test]
    fn swap_counts_as_growing_only_in_use_and_rising_over_a_minute() {
        let gib = 1024.0 * 1024.0 * 1024.0;
        let h = |used: &[f64]| {
            used.iter()
                .map(|u| MemPoint {
                    swap_used: *u,
                    ..MemPoint::default()
                })
                .collect::<VecDeque<_>>()
        };
        assert_eq!(swap_growth(&h(&[gib; 5])), None, "too few readings");
        let flat = h(&[gib; SWAP_WINDOW]);
        assert_eq!(swap_growth(&flat), None, "in use but steady");
        let mut rising: Vec<f64> = (0..SWAP_WINDOW)
            .map(|i| gib + i as f64 * 16.0 * 1024.0 * 1024.0)
            .collect();
        assert_eq!(swap_growth(&h(&rising)), Some(192.0 * 1024.0 * 1024.0));
        rising.insert(0, 0.0);
        assert!(
            swap_growth(&h(&rising)).is_some(),
            "judged over the last minute only"
        );
        assert_eq!(swap_growth(&h(&[0.0; SWAP_WINDOW])), None);
    }

    /// A command layer behaving as `os`, its commands answered by `runner` and its files read
    /// through `fs`.
    fn fixed(os: HostKind, runner: Arc<dyn Runner>, fs: Arc<dyn Fs>) -> Ctx {
        Ctx {
            os,
            runner,
            fs,
            ..ctx()
        }
    }

    /// Answers every command by running a five-second sleep, under the command's cancel token.
    struct Hangs;

    impl Runner for Hangs {
        fn run(&self, cmd: &Cmd) -> Result<ProcOutput, ProcError> {
            OsRunner.run(&Cmd {
                cancel: cmd.cancel.clone(),
                ..Cmd::new("/bin/sleep", ["5"])
            })
        }
    }

    /// Finds nothing, and remembers every path it was asked for.
    #[derive(Default)]
    struct Seen(std::sync::Mutex<Vec<std::path::PathBuf>>);

    impl Seen {
        fn none(&self, path: &std::path::Path) -> std::io::Error {
            self.0.lock().unwrap().push(path.to_owned());
            std::io::Error::from(std::io::ErrorKind::NotFound)
        }

        fn paths(&self) -> Vec<std::path::PathBuf> {
            self.0.lock().unwrap().clone()
        }
    }

    impl Fs for Seen {
        fn read(&self, path: &std::path::Path) -> std::io::Result<Vec<u8>> {
            Err(self.none(path))
        }
        fn read_dir(&self, path: &std::path::Path) -> std::io::Result<Vec<DirEntry>> {
            Err(self.none(path))
        }
        fn metadata(&self, path: &std::path::Path) -> std::io::Result<FileInfo> {
            Err(self.none(path))
        }
        fn symlink_metadata(&self, path: &std::path::Path) -> std::io::Result<FileInfo> {
            Err(self.none(path))
        }
        fn read_link(&self, path: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
            Err(self.none(path))
        }
    }

    /// No `spectra` to run: a reading never starts one.
    const NO_BIN: &str = "/nonexistent/spectra";
    const TEN: Duration = Duration::from_secs(10);

    #[test]
    fn system_readings_are_taken_in_process_through_the_command_layer() {
        let pmset = |out: &str| {
            let r = FakeRunner::new();
            r.on_stdout(match_exact("pmset", &["-g", "therm"]), out.to_owned());
            Arc::new(r)
        };
        let darwin = |r: Arc<FakeRunner>| fixed(HostKind::Darwin, r, Arc::new(Seen::default()));
        let (r, timed_out) = fetch(
            &darwin(pmset("CPU_Speed_Limit = 55\n")),
            NO_BIN,
            Kind::Thermal,
            TEN,
        );
        assert!(!timed_out);
        let Reading::Thermal(Ok(t)) = r else {
            panic!("{r:?}")
        };
        assert_eq!(
            (t.state(), t.speed_limit()),
            (ThermalState::Throttled, Some(55.0))
        );
        assert_eq!(t.evidence(), "CPU_Speed_Limit 55");
        let (r, _) = fetch(&darwin(pmset("")), NO_BIN, Kind::Thermal, TEN);
        assert!(
            matches!(&r, Reading::Thermal(Ok(t)) if t.state() == ThermalState::Nominal),
            "{r:?}"
        );
        // `pmset` failing reads as `spectra thermal` failing did.
        let (r, _) = fetch(
            &darwin(Arc::new(FakeRunner::new())),
            NO_BIN,
            Kind::Thermal,
            TEN,
        );
        assert!(
            matches!(&r, Reading::Thermal(Err(Fail::Failed(w))) if w.starts_with(&format!("{NO_BIN} thermal failed: pmset -g therm"))),
            "{r:?}"
        );

        let df = FakeRunner::new();
        df.on_stdout(
            match_exact("df", &["-Pk"]),
            "Filesystem 1024-blocks Used Available Capacity Mounted on\n\
             /dev/disk3s5 1948455240 1726572 185711260 90% /System/Volumes/Data\n",
        );
        let seen = Arc::new(Seen::default());
        let disks = fixed(HostKind::Darwin, Arc::new(df), seen.clone());
        let (r, _) = fetch(&disks, NO_BIN, Kind::Storage, TEN);
        let Reading::Storage(Ok(s)) = r else {
            panic!("{r:?}")
        };
        let v = &s.volumes;
        assert_eq!(
            (v.len(), v[0].mount_point.as_str(), v[0].label()),
            (1, "/System/Volumes/Data", "Startup disk".to_owned())
        );
        assert_eq!(v[0].avail(), 185_711_260.0 * 1024.0);
        let home: Vec<_> = seen
            .paths()
            .into_iter()
            .filter(|p| p.starts_with("/Users") || p.starts_with("/home"))
            .collect();
        assert!(
            home.is_empty(),
            "so Spectra doesn't size the Library folder: {home:?}"
        );
        assert!(
            seen.paths().iter().any(|p| p.starts_with(EMPTY_HOME)),
            "{:?}",
            seen.paths()
        );

        // Linux reads no battery or power state: an empty network reading is still a reading.
        let linux = fixed(
            HostKind::Linux,
            Arc::new(FakeRunner::new()),
            Arc::new(Seen::default()),
        );
        let (r, _) = fetch(&linux, NO_BIN, Kind::Network, TEN);
        assert!(
            matches!(&r, Reading::Network(Ok(n)) if n.ports().is_empty()),
            "{r:?}"
        );
    }

    #[test]
    fn a_reading_that_hangs_is_stopped_at_its_deadline() {
        let hang = fixed(HostKind::Darwin, Arc::new(Hangs), Arc::new(Seen::default()));
        let start = Instant::now();
        let (r, timed_out) = fetch(&hang, NO_BIN, Kind::Thermal, Duration::from_millis(200));
        assert!(timed_out);
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "the command was killed"
        );
        assert!(
            matches!(&r, Reading::Thermal(Err(Fail::Failed(w))) if w.contains("took longer")),
            "{r:?}"
        );
    }

    /// The live host, every machine-wide reading: `cargo test -- --ignored`.
    #[test]
    #[ignore]
    fn reads_every_live_system_feed() {
        for kind in [
            Kind::Memory,
            Kind::Thermal,
            Kind::Load,
            Kind::Power,
            Kind::Network,
            Kind::Storage,
        ] {
            let (r, _) = fetch(&ctx(), "spectra", kind, Duration::from_secs(120));
            println!("{kind:?}: {r:?}");
            let failed = match &r {
                Reading::Memory(r) => r.as_ref().err().cloned(),
                Reading::Thermal(r) => r.as_ref().err().cloned(),
                Reading::Load(r) => r.as_ref().err().cloned(),
                Reading::Power(r) => r.as_ref().err().cloned(),
                Reading::Storage(r) => r.as_ref().err().cloned(),
                Reading::Network(r) => r.as_ref().err().cloned(),
            };
            assert!(
                !matches!(failed, Some(Fail::Failed(_))),
                "{kind:?} failed: {failed:?}"
            );
        }
    }

    #[test]
    fn setting_the_flag_stops_a_long_reading_promptly() {
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = cancel.clone();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            flag.store(true, Ordering::SeqCst);
        });
        let start = std::time::Instant::now();
        let hang = fixed(HostKind::Darwin, Arc::new(Hangs), Arc::new(Seen::default()));
        let (r, timed_out) = fetch_until(
            &hang,
            NO_BIN,
            Kind::Thermal,
            Duration::from_secs(20),
            &cancel,
        );
        t.join().unwrap();
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "took {:?}",
            start.elapsed()
        );
        assert!(!timed_out);
        assert!(
            matches!(r, Reading::Thermal(Err(Fail::Failed(ref w))) if w.contains("stopped")),
            "{r:?}"
        );
    }

    #[test]
    fn a_thread_that_cant_start_leaves_an_error_on_every_section() {
        let (tx, rx) = channel();
        let wake: rune::Waker = std::sync::Arc::new(|| {});
        start(Arc::new(ctx()), tx, wake, "spectra".into(), &|_, _| {
            Err(std::io::Error::other("out of threads"))
        });
        let mut s = System::new();
        let mut n = 0;
        while let Ok(r) = rx.try_recv() {
            s.land(r, 0.0, None);
            n += 1;
        }
        assert_eq!(n, 6);
        for why in [
            s.memory.error.as_ref(),
            s.thermal.error.as_ref(),
            s.load.error.as_ref(),
            s.power.error.as_ref(),
            s.storage.error.as_ref(),
            s.network.error.as_ref(),
        ] {
            assert!(
                why.is_some_and(|w| w.why().contains("out of threads")),
                "{why:?}"
            );
        }
        assert!(!s.memory.waiting());
    }

    #[test]
    fn no_cpu_point_without_the_process_feed() {
        let mut s = System::new();
        let load = |v| {
            Reading::Load(Ok(Load {
                load1: v,
                cpus: 8,
                ..Load::default()
            }))
        };
        s.land(load(1.0), 0.0, None);
        s.land(load(2.0), 5.0, 40.0);
        let cpus: Vec<_> = s.cpu_history.iter().map(|p| p.cpu).collect();
        assert_eq!(cpus, [None, Some(40.0)]);
    }

    /// A `/proc/stat` whose aggregate line is `cpu`, changed with [`ProcStat::set`].
    #[derive(Default)]
    struct ProcStat(std::sync::Mutex<String>);

    impl ProcStat {
        fn set(&self, cpu: &str) {
            *self.0.lock().unwrap() =
                format!("cpu  {cpu}\ncpu0 0 0 0 0 0 0 0 0\nbtime 1600000000\n");
        }
    }

    impl Fs for ProcStat {
        fn read(&self, path: &std::path::Path) -> std::io::Result<Vec<u8>> {
            if path == std::path::Path::new("/proc/stat") {
                return Ok(self.0.lock().unwrap().clone().into_bytes());
            }
            Err(std::io::Error::from(std::io::ErrorKind::NotFound))
        }
        fn read_dir(&self, _: &std::path::Path) -> std::io::Result<Vec<DirEntry>> {
            Err(std::io::Error::from(std::io::ErrorKind::NotFound))
        }
        fn metadata(&self, _: &std::path::Path) -> std::io::Result<FileInfo> {
            Err(std::io::Error::from(std::io::ErrorKind::NotFound))
        }
        fn symlink_metadata(&self, _: &std::path::Path) -> std::io::Result<FileInfo> {
            Err(std::io::Error::from(std::io::ErrorKind::NotFound))
        }
        fn read_link(&self, _: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
            Err(std::io::Error::from(std::io::ErrorKind::NotFound))
        }
    }

    fn load_of(load1: f64, cpus: i64) -> Reading {
        Reading::Load(Ok(Load {
            load1,
            cpus,
            ..Load::default()
        }))
    }

    /// Two `/proc/stat` samples 1000 ticks apart with `idle` of them idle (`iowait` of those
    /// waiting on I/O), landed with a load reading.
    fn linux_window(idle: u64, iowait: u64, load1: f64) -> System {
        let mut s = System::new();
        let stat = Arc::new(ProcStat::default());
        stat.set("0 0 0 0 0 0 0 0");
        s.watch_host_cpu(HostKind::Linux, stat.clone());
        let busy = 1000 - idle;
        let (user, system) = (busy * 3 / 4, busy - busy * 3 / 4);
        stat.set(&format!(
            "{user} 0 {system} {} {iowait} 0 0 0",
            idle - iowait
        ));
        s.land(load_of(load1, 8), 5.0, 700.0);
        s
    }

    #[test]
    fn host_wide_cpu_wins_over_the_process_sum() {
        let s = linux_window(600, 0, 2.0);
        let h = s.host_cpu.expect("a Linux window");
        assert!((h.busy() - 0.4).abs() < 1e-9, "{h:?}");
        assert_eq!(
            s.cpu_history.back().and_then(|p| p.cpu),
            Some(320.0),
            "40% of 8 cores, on the process sum's scale"
        );
        let (value, note) = cpu_in_use(s.host_cpu, Some(700.0), 8).unwrap();
        assert_eq!(value, "40%");
        assert!(note.contains("host-wide"), "{note}");
        assert_eq!(cpu_split(h), "user 30% · system 10% · idle 60%");
    }

    #[test]
    fn high_load_with_high_idle_is_waiting_in_the_kernel() {
        let s = linux_window(700, 500, 24.0);
        let caption = load_caption(24.0, 8, s.host_cpu);
        assert!(
            caption.contains("waiting in the kernel (I/O or locks)"),
            "{caption}"
        );
        assert!(!caption.contains("starved"), "{caption}");
        assert!(!caption.contains("per core"), "{caption}");
    }

    #[test]
    fn high_load_with_low_idle_is_cpu_starved() {
        let s = linux_window(20, 0, 24.0);
        let caption = load_caption(24.0, 8, s.host_cpu);
        assert!(caption.starts_with("CPU-starved"), "{caption}");
    }

    #[test]
    fn load_captions_stay_neutral_otherwise() {
        // High load with idle between the two bounds, low load with no idle, and no host reading.
        for (idle, load1) in [(100, 24.0), (10, 2.0)] {
            let s = linux_window(idle, 0, load1);
            let caption = load_caption(load1, 8, s.host_cpu);
            assert_eq!(caption, "threads running or waiting, across 8 cores");
        }
        assert_eq!(
            load_caption(24.0, 8, None),
            "threads running or waiting, across 8 cores"
        );
    }

    #[test]
    fn darwin_falls_back_to_the_process_sum() {
        let mut s = System::new();
        let stat = Arc::new(ProcStat::default());
        stat.set("0 0 0 0 0 0 0 0");
        s.watch_host_cpu(HostKind::Darwin, stat.clone());
        s.land(load_of(24.0, 8), 5.0, 250.0);
        stat.set("100 0 100 800 0 0 0 0");
        s.land(load_of(24.0, 8), 10.0, 250.0);
        assert_eq!(s.host_cpu, None);
        assert_eq!(s.cpu_history.back().and_then(|p| p.cpu), Some(250.0));
        let (value, note) = cpu_in_use(s.host_cpu, Some(250.0), 8).unwrap();
        assert_eq!(value, "250%");
        assert!(note.contains("summed over processes"), "{note}");
        assert!(!load_caption(24.0, 8, s.host_cpu).contains("starved"));
    }
}
