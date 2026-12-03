//! `spectra power` and `spectra power log` (`cmd/spectra/power.go`, `power_log.go`): battery,
//! thermal pressure and sleep assertions with the processes behind them, from a layered set of
//! backends:
//!
//! - baseline: `pmset` and `top -o power` through `ctx.runner` on macOS, `/sys/class/power_supply`
//!   through `ctx.fs` on Linux (no privilege);
//! - `--top N`: `proc_pid_rusage` energy deltas through `ctx.rusage` over the processes of
//!   [`spectra_host::process`];
//! - `--joules`: the SoC energy sampler of `ctx.soc` (Apple Silicon);
//! - `--deep`: `powermetrics` tasks through the privileged helper, `ctx.helper`.
//!
//! The mode is chosen at flag-parse time and fixed across a `--watch` loop so consumers never see
//! interleaved schemas.

use std::fmt;
use std::io::Write;
use std::time::Duration;

use spectra_base::gojson::{Encoder, GoDuration};
use spectra_host::gosort;
use spectra_host::helperclient::HelperError;
use spectra_host::powerlog;
use spectra_host::powerreport::{self, PackageEnergy, ProcessEnergy, ProcessWakeups};
use spectra_host::process::{self, CollectOptions};
use spectra_host::sysinfo::energy_impact::{self, ImpactBreakdown, ImpactWeights, from_rusage};
use spectra_host::sysinfo::ioreport::{SocError, SocPower};
use spectra_host::sysinfo::power::{self as sysinfo_power, EnergyUser, PowerAssertion, PowerState};
use spectra_host::sysinfo::rusage::{EnergyDelta, EnergySampler, SampleError, ranked_energy};
use spectra_host::sysinfo::tasks::{self, PowermetricsTasks};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::{FlagSet, goconv};

pub use spectra_host::powerlog::Report as LogReport;
pub use spectra_host::powerreport::Report;

/// The backend that produced a [`Report`] (Go's `powerMode`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    /// `pmset` and `top -o power`.
    #[default]
    Baseline,
    /// L1: `proc_pid_rusage` deltas.
    Rusage,
    /// L1 and L2: plus the SoC package joules.
    Joules,
    /// L3: `powermetrics` tasks through the helper.
    Deep,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Baseline => "baseline",
            Mode::Rusage => "rusage",
            Mode::Joules => "joules",
            Mode::Deep => "deep",
        }
    }

    /// Go's `selectPowerMode`: `--deep` implies `--joules`, which wins over `--top`.
    pub fn select(top: i64, joules: bool, deep: bool) -> Mode {
        if deep {
            Mode::Deep
        } else if joules {
            Mode::Joules
        } else if top > 0 {
            Mode::Rusage
        } else {
            Mode::Baseline
        }
    }
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What [`crate::power::report`] reads (the flags of `spectra power`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    pub mode: Mode,
    /// The sampling window of `--joules` and `--top`, and the tick of `--watch`.
    pub interval: GoDuration,
    /// Rows of `--top`.
    pub top: i64,
    /// The sample window of `--deep`, in milliseconds.
    pub deep_duration_ms: i64,
}

impl Default for Options {
    fn default() -> Options {
        Options { mode: Mode::Baseline, interval: GoDuration(1_000_000_000), top: 0, deep_duration_ms: 500 }
    }
}

/// Why a mode could not produce a report. [`Error::exit_code`] is the exit code and the display
/// is the line Go prints on stderr.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The process list was empty, so there is nothing to sample.
    NoProcesses,
    /// `proc_pid_rusage` is macOS-only.
    RusageUnsupported,
    /// The rusage sample failed.
    SampleFailed(String),
    /// No IOReport energy counters on this hardware.
    SocUnsupported,
    /// IOReport failed.
    SocFailed(String),
}

impl Error {
    pub fn exit_code(&self) -> i32 {
        match self {
            Error::RusageUnsupported | Error::SocUnsupported => 3,
            _ => 1,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NoProcesses => f.write_str("no processes to sample"),
            Error::RusageUnsupported => f.write_str("per-pid energy unavailable: requires macOS"),
            Error::SampleFailed(e) | Error::SocFailed(e) => write!(f, "sample failed: {e}"),
            Error::SocUnsupported => {
                f.write_str("SoC power sampling is unavailable on this hardware (requires Apple Silicon on macOS 12+).")
            }
        }
    }
}

impl std::error::Error for Error {}

/// A collected report and the lines Go printed on stderr while collecting it (`--deep` falls
/// back instead of failing).
#[derive(Clone, Debug, PartialEq)]
pub struct Collected {
    pub report: Report,
    pub diagnostics: Vec<String>,
}

/// The std duration of a positive flag value.
fn std_duration(d: GoDuration) -> Duration {
    Duration::from_nanos(u64::try_from(d.0).unwrap_or(0))
}

/// Go's `deps.collect`: the battery and thermal facts for `ctx.os`.
fn collect_state(ctx: &Ctx) -> PowerState {
    sysinfo_power::collect_power(ctx.os, ctx.runner.as_ref(), ctx.fs.as_ref())
}

/// Go's `deps.procs`: every running process.
fn list_processes(ctx: &Ctx) -> Vec<process::Info> {
    process::collect_all(&ctx.process_seams(ctx.os.resolve()), &CollectOptions::default())
}

/// The report of `opts.mode`, with the stderr lines Go printed while collecting it (Go's
/// `collectPower`).
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<Collected, Error> {
    let state = collect_state(ctx);
    let mut report = Report {
        interval_ms: opts.interval.0 / 1_000_000,
        mode: opts.mode.as_str().to_string(),
        sampled_at: process::in_zone(&ctx.tz, ctx.clock.now()),
        ..Report::default()
    };
    powerreport::fill_state(&mut report, &state);
    let mut diagnostics = Vec::new();
    match opts.mode {
        Mode::Baseline => report.processes = powerreport::processes_from_energy_top_users(&state.energy_top_users),
        Mode::Rusage => {
            let deltas = sample_rusage(ctx, opts.interval)?;
            report.processes = processes_from_rusage(ctx, &deltas, &state.assertions, opts.top);
            report.skipped = count_skipped(ctx, deltas.len());
        }
        Mode::Joules => report.package = Some(package_from_soc(&collect_soc(ctx, opts.interval)?)),
        Mode::Deep => collect_deep(ctx, opts, &mut report, &mut diagnostics),
    }
    Ok(Collected { report, diagnostics })
}

/// Go's `mode == modeDeep` arm: joules are implied and omitted when unavailable (the reason
/// still goes to stderr), and the helper's tasks replace the process list or the report says
/// why it fell back.
fn collect_deep(ctx: &Ctx, opts: &Options, report: &mut Report, diagnostics: &mut Vec<String>) {
    match collect_soc(ctx, opts.interval) {
        Ok(soc) => report.package = Some(package_from_soc(&soc)),
        Err(e) => diagnostics.push(e.to_string()),
    }
    let (tasks, note) = collect_deep_tasks(ctx, normalize_deep_duration(opts.deep_duration_ms), diagnostics);
    if let Some(note) = note {
        report.notes.push(note);
    }
    if let Some(tasks) = tasks {
        report.processes = processes_from_tasks(&tasks);
    }
}

/// Go's `collectRusageDeltas`: per-pid energy deltas over the processes of `ctx`, each with its
/// command name.
pub fn sample_rusage(ctx: &Ctx, interval: GoDuration) -> Result<Vec<EnergyDelta>, Error> {
    let procs = list_processes(ctx);
    if procs.is_empty() {
        return Err(Error::NoProcesses);
    }
    let mut pids: Vec<i64> = procs.iter().map(|p| p.pid).filter(|&p| p > 0).collect();
    pids.sort_unstable();
    let sampler =
        EnergySampler { interval: std_duration(interval), reader: ctx.rusage.as_ref(), sleeper: ctx.sleeper.as_ref(), cancel: None };
    let mut deltas = sampler.sample(&pids).map_err(|e| match e {
        SampleError::Unsupported => Error::RusageUnsupported,
        e @ SampleError::Canceled => Error::SampleFailed(e.to_string()),
    })?;
    let cmds: std::collections::BTreeMap<i64, &str> = procs.iter().map(|p| (p.pid, p.command.as_str())).collect();
    for d in &mut deltas {
        if d.command.is_empty() {
            d.command = cmds.get(&d.pid).copied().unwrap_or_default().to_string();
        }
    }
    Ok(deltas)
}

/// Go's `countSkipped`: positive pids now running, less the pids that were sampled. It lists the
/// processes again, as Go does, so a pid started or gone since the sample counts.
fn count_skipped(ctx: &Ctx, sampled: usize) -> i64 {
    let running = list_processes(ctx).iter().filter(|p| p.pid > 0).count();
    running as i64 - sampled as i64
}

/// The weights `SPECTRA_IMPACT_WEIGHTS` sets; the defaults when it does not parse (Go ignores
/// the error and gets the base weights back).
pub fn weights(ctx: &Ctx) -> ImpactWeights {
    energy_impact::load_weights(|k| ctx.env.var(k).unwrap_or_default()).unwrap_or(energy_impact::DEFAULT_WEIGHTS)
}

/// Go's `processesFromRusage`: the top `top` pids by billed energy, each with its impact score.
fn processes_from_rusage(ctx: &Ctx, deltas: &[EnergyDelta], assertions: &[PowerAssertion], top: i64) -> Vec<ProcessEnergy> {
    if deltas.is_empty() {
        return Vec::new();
    }
    let w = weights(ctx);
    ranked_energy(deltas, usize::try_from(top).unwrap_or(0))
        .iter()
        .map(|d| ProcessEnergy {
            pid: d.pid,
            command: d.command.clone(),
            billed_energy_nj: d.billed_energy_nj,
            wakeups: (d.interrupt_wakeups > 0 || d.pkg_idle_wakeups > 0)
                .then_some(ProcessWakeups { interrupt: d.interrupt_wakeups, pkg_idle: d.pkg_idle_wakeups }),
            impact: Some(energy_impact::compute_impact(&from_rusage(d), assertions, &w)),
            source: "rusage".to_string(),
            ..ProcessEnergy::default()
        })
        .collect()
}

/// Go's `processesFromTasks`: every sampled task, highest energy impact first.
fn processes_from_tasks(p: &PowermetricsTasks) -> Vec<ProcessEnergy> {
    let mut sorted = p.tasks.clone();
    gosort::slice(&mut sorted, |a, b| a.energy_impact > b.energy_impact);
    sorted
        .iter()
        .map(|t| ProcessEnergy {
            pid: t.pid,
            command: t.command.clone(),
            gpu_time_ns: t.gpu_ns,
            impact: Some(ImpactBreakdown { total: t.energy_impact, from_energy: t.energy_impact, ..ImpactBreakdown::default() }),
            source: "powermetrics".to_string(),
            ..ProcessEnergy::default()
        })
        .collect()
}

/// Go's `packageFromSoC`.
fn package_from_soc(p: &SocPower) -> PackageEnergy {
    PackageEnergy {
        joules: p.package_joules,
        cpu_joules: p.cpu_p_joules + p.cpu_e_joules,
        gpu_joules: p.gpu_joules,
        ane_joules: p.ane_joules,
        dram_joules: p.dram_joules,
        interval_ns: p.interval.0,
    }
}

/// Go's `collectSoC`.
fn collect_soc(ctx: &Ctx, interval: GoDuration) -> Result<SocPower, Error> {
    ctx.soc.sample(std_duration(interval)).map_err(|e| match e {
        SocError::UnsupportedHardware => Error::SocUnsupported,
        SocError::Other(m) => Error::SocFailed(m),
    })
}

/// Go's `normalizeDeepDuration`: at least 100 ms; the helper rejects windows over 10 s.
fn normalize_deep_duration(ms: i64) -> i64 {
    ms.max(100)
}

/// Go's `collectDeepTasks`: the parsed tasks, or the note that says why not (with the lines Go
/// printed on stderr).
fn collect_deep_tasks(ctx: &Ctx, duration_ms: i64, diagnostics: &mut Vec<String>) -> (Option<PowermetricsTasks>, Option<String>) {
    let fallback = "Falling back to L1+L2 (no-privilege) energy estimate.";
    let plist = match ctx.helper.powermetrics_tasks(duration_ms) {
        Ok(p) => p,
        Err(HelperError::Unavailable) => {
            diagnostics.push("spectra power: privileged helper not installed.".to_string());
            diagnostics.push("Install with: sudo spectra install-helper".to_string());
            diagnostics.push(fallback.to_string());
            return (None, Some("helper unavailable; degraded to L1+L2".to_string()));
        }
        Err(e) => {
            diagnostics.push(format!("spectra power: --deep failed: {e}"));
            diagnostics.push(fallback.to_string());
            return (None, Some(format!("deep failed: {e}")));
        }
    };
    match tasks::parse_tasks_plist(&plist) {
        Ok(parsed) => (Some(parsed), None),
        Err(e) => {
            diagnostics.push(format!("spectra power: parsing powermetrics plist: {e}"));
            (None, Some(format!("plist parse error: {e}")))
        }
    }
}

// --- the command ------------------------------------------------------------

fn print_usage(w: &mut dyn Write) {
    let _ = w.write_all(
        b"Usage: spectra power [flags]

Backends are layered. Bare `spectra power` is the pmset + top -o power baseline.
Each flag below opts into a richer source; --deep implies --joules.

Flags:
  --top N           Top N pids by rusage energy delta              (no privilege)
  --joules          Per-package joules via IOReport (Apple Silicon) (no privilege)
  --deep            Powermetrics ground truth                       (requires helper)
  --deep-duration   Sample window in ms for --deep (default 500, max 10000)
  --watch           Re-run every --interval; emits NDJSON with --json (inherits)
  --json            Structured output (stable schema across modes)   (inherits)
  --interval D      Sample window or watch tick (default 1s)        (inherits)

Examples:
  spectra power
  spectra power --top 10 --json
  spectra power --joules --watch --interval 2s
  spectra power --deep --json | jq .package.joules
",
    );
}

/// The `power` command.
pub const COMMAND: Command = Command::new("power", 80, "Show current battery and thermal state", run);

/// Go's `runPower`: `log` is the one subcommand, everything else is flags.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    if args.first().is_some_and(|a| a == "log") {
        return run_log(cli, &args[1..]);
    }
    run_power(cli, args)
}

/// Go's `runPowerWithIO`.
fn run_power(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra power");
    fs.set_usage(Box::new(|_, out| print_usage(out)));
    let as_json = fs.bool("json", false, "Emit structured output (NDJSON when combined with --watch)");
    let joules = fs.bool("joules", false, "Sample SoC-wide energy via IOReport (Apple Silicon)");
    let top =
        fs.int("top", 0, "Rank top-N pids by \u{394}billedEnergy over --interval (per-pid kernel-billed nanojoules via proc_pid_rusage)");
    let interval = fs.duration("interval", GoDuration(1_000_000_000), "Sampling window for --joules / --top, and tick for --watch");
    let deep = fs.bool("deep", false, "Ground-truth per-pid energy via powermetrics (requires privileged helper)");
    let deep_duration = fs.int("deep-duration", 500, "Sample window in ms for --deep (100-10000)");
    let watch = fs.bool("watch", false, "Re-run the chosen mode every --interval until SIGINT (NDJSON with --json)");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if interval.get().0 <= 0 {
        let _ = writeln!(cli.stderr, "spectra power: --interval must be positive");
        return 2;
    }
    let opts = Options {
        mode: Mode::select(top.get(), joules.get(), deep.get()),
        interval: interval.get(),
        top: top.get(),
        deep_duration_ms: deep_duration.get(),
    };
    if watch.get() {
        return run_watch(cli, &opts, as_json.get());
    }
    run_once(cli, &opts, as_json.get())
}

/// Collects once, printing what Go printed on stderr; the exit code on failure.
fn collect_printing(cli: &mut Cli<'_>, opts: &Options) -> Result<Report, i32> {
    match collect(cli.ctx, opts) {
        Ok(c) => {
            for line in &c.diagnostics {
                let _ = writeln!(cli.stderr, "{line}");
            }
            Ok(c.report)
        }
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            Err(e.exit_code())
        }
    }
}

/// Go's `runPowerOnce`: human output keeps the per-mode tables; JSON goes through the unified
/// envelope.
fn run_once(cli: &mut Cli<'_>, opts: &Options, as_json: bool) -> i32 {
    let report = match collect_printing(cli, opts) {
        Ok(r) => r,
        Err(code) => return code,
    };
    if as_json {
        write_json(cli.stdout, &report, false);
        return 0;
    }
    write_human(cli, opts, &report);
    0
}

/// Go's `runPowerWatch`: until Ctrl-C, one NDJSON object per tick with `--json`, else the screen
/// cleared with VT100 codes (no curses, so `tee` still works), then a final line. Ticks follow
/// Go's `time.Ticker`: a fixed schedule from the start, and a tick missed while collecting is not
/// made up.
fn run_watch(cli: &mut Cli<'_>, opts: &Options, as_json: bool) -> i32 {
    let (clock, sleeper, interrupt) = (cli.ctx.clock.clone(), cli.ctx.sleeper.clone(), cli.ctx.interrupt.clone());
    interrupt.catch();
    let period = i128::from(opts.interval.0);
    let mut next = clock.now().as_nanosecond() + period;
    loop {
        let rc = emit(cli, opts, as_json);
        if rc != 0 {
            return rc;
        }
        if interrupt.raised() {
            break;
        }
        let now = clock.now().as_nanosecond();
        if now < next {
            sleeper.sleep(Duration::from_nanos(u64::try_from(next - now).unwrap_or(u64::MAX)));
            next += period;
        } else {
            next += period * ((now - next) / period + 1);
        }
        if interrupt.raised() {
            break;
        }
    }
    if as_json {
        let _ = Encoder::default().encode(&mut *cli.stdout, &WatchStopped { watch_stopped: true });
    } else {
        let _ = writeln!(cli.stdout, "--- watch stopped ---");
    }
    0
}

/// The last NDJSON line of a watch.
#[derive(serde::Serialize)]
struct WatchStopped {
    watch_stopped: bool,
}

/// One tick of a watch: 0, or the exit code of a failed collection.
fn emit(cli: &mut Cli<'_>, opts: &Options, as_json: bool) -> i32 {
    let report = match collect_printing(cli, opts) {
        Ok(r) => r,
        Err(code) => return code,
    };
    if as_json {
        write_json(cli.stdout, &report, true);
    } else {
        let _ = write!(cli.stdout, "\x1b[H\x1b[2J");
        let _ = writeln!(cli.stdout, "=== Power state ({}, watch {}) ===", opts.mode, goconv::format_duration(opts.interval));
        write_human(cli, opts, &report);
    }
    0
}

/// Go's `writePowerJSON`: indented, or compact for NDJSON; the error is ignored.
fn write_json(w: &mut dyn Write, r: &Report, ndjson: bool) {
    let _ = Encoder { indent: !ndjson, escape_html: true }.encode(w, r);
}

/// Go's `printPowerHuman`: the per-mode human tables, so existing pipes keep working.
fn write_human(cli: &mut Cli<'_>, opts: &Options, r: &Report) {
    let state = power_state_from_report(r, || collect_state(cli.ctx));
    let out = &mut *cli.stdout;
    match opts.mode {
        Mode::Baseline => write_power_state(out, &state),
        Mode::Rusage => write_energy_top(out, r, opts.interval),
        Mode::Joules => {
            if let Some(p) = &r.package {
                write_soc_power(out, &soc_from_package(p));
            }
        }
        Mode::Deep => {
            write_power_state(out, &state);
            if let Some(p) = &r.package {
                let _ = writeln!(out);
                write_soc_power(out, &soc_from_package(p));
            }
            if !r.processes.is_empty() {
                write_deep_processes(out, &r.processes, 10);
            }
        }
    }
}

/// Go's `powerStateFromReport`: the legacy state rebuilt from the envelope (battery, thermal,
/// assertions and the process rows as top users) so the old renderer works without
/// re-collecting. The per-sample series is not in the envelope, so `fallback` supplies it, only
/// when throttled.
fn power_state_from_report(r: &Report, fallback: impl FnOnce() -> PowerState) -> PowerState {
    let mut s = PowerState { assertions: r.assertions.clone(), ..PowerState::default() };
    if let Some(b) = &r.battery {
        s.on_battery = b.on_battery;
        s.battery_pct = b.pct;
        s.has_battery = b.present;
    }
    if let Some(t) = &r.thermal {
        s.thermal_pressure = t.pressure.clone();
        s.thermal_throttled = t.throttled;
        s.cpu_speed_limit_pct = t.cpu_speed_limit_pct;
        s.lowest_cpu_speed_limit_pct = t.lowest_cpu_speed_limit_pct;
        s.average_cpu_speed_limit_pct = t.average_cpu_speed_limit_pct;
        s.percent_thermal_throttled = t.percent_thermal_throttled;
        if t.throttled {
            s.cpu_speed_limit_samples = fallback().cpu_speed_limit_samples;
        }
    }
    s.energy_top_users = r
        .processes
        .iter()
        .map(|p| EnergyUser { pid: p.pid, energy_impact: p.impact.map_or(0.0, |i| i.total), command: p.command.clone() })
        .collect();
    s
}

/// Go's `socFromPackage`.
fn soc_from_package(p: &PackageEnergy) -> SocPower {
    SocPower {
        interval: GoDuration(p.interval_ns),
        cpu_p_joules: p.cpu_joules,
        gpu_joules: p.gpu_joules,
        ane_joules: p.ane_joules,
        dram_joules: p.dram_joules,
        package_joules: p.joules,
        ..SocPower::default()
    }
}

/// Go's `printEnergyTop`: built from the envelope as Go's `energyTopFromReport` does, so the CPU
/// column (which the envelope does not carry) is 0.
fn write_energy_top(w: &mut dyn Write, r: &Report, interval: GoDuration) {
    let _ = writeln!(w, "=== Energy top users (\u{394} over {}) ===", goconv::format_duration(interval));
    if r.skipped > 0 {
        let _ = writeln!(w, "skipped: {} pid(s) (EPERM or vanished)", r.skipped);
    }
    let _ = writeln!(w, "{:<7}  {:<13}  {:<9}  {:<8}  COMMAND", "PID", "BILLED(nJ)", "WAKEUPS", "CPU(ms)");
    let _ = writeln!(w, "{}", "-".repeat(64));
    for p in &r.processes {
        let wakeups = p.wakeups.map_or(0, |w| w.interrupt);
        let _ = writeln!(w, "{:<7}  {:<13}  {:<9}  {:<8}  {}", p.pid, p.billed_energy_nj, wakeups, 0, p.command);
    }
}

/// Go's `printSoCPower`.
fn write_soc_power(w: &mut dyn Write, p: &SocPower) {
    let _ = writeln!(w, "=== SoC power (IOReport) ===");
    let _ = writeln!(w, "Package:   {:.2} J over {}  ({:.2} W)", p.package_joules, goconv::format_duration(p.interval), p.watts());
    let _ = writeln!(w, "  CPU P:   {:.2} J", p.cpu_p_joules);
    let _ = writeln!(w, "  CPU E:   {:.2} J", p.cpu_e_joules);
    let _ = writeln!(w, "  GPU:     {:.2} J", p.gpu_joules);
    let _ = writeln!(w, "  ANE:     {:.2} J", p.ane_joules);
    let _ = writeln!(w, "  DRAM:    {:.2} J", p.dram_joules);
}

/// Go's `printPowerState`.
fn write_power_state(w: &mut dyn Write, s: &PowerState) {
    let _ = writeln!(w, "=== Power state ===");
    if s.has_battery == Some(false) {
        let _ = writeln!(w, "source:    AC power (no battery)");
    } else if s.on_battery {
        let _ = writeln!(w, "source:    battery ({}%)", s.battery_pct);
    } else {
        let _ = writeln!(w, "source:    AC power");
        if s.battery_pct > 0 {
            let _ = writeln!(w, "battery:   {}% (charging)", s.battery_pct);
        }
    }
    if !s.thermal_pressure.is_empty() {
        let _ = writeln!(w, "thermal:   {}", s.thermal_pressure);
    }
    if s.cpu_speed_limit_pct > 0 {
        let _ = writeln!(w, "cpu limit: {}%", s.cpu_speed_limit_pct);
    }
    if s.thermal_throttled {
        let _ = write!(w, "throttled: yes");
        if s.cpu_speed_limit_samples.len() > 1 {
            let _ = write!(
                w,
                " (lowest {}%, average {}%, {}% of samples)",
                s.lowest_cpu_speed_limit_pct, s.average_cpu_speed_limit_pct, s.percent_thermal_throttled
            );
        }
        let _ = writeln!(w);
    }
    write_assertions(w, &s.assertions);
    if !s.energy_top_users.is_empty() {
        let _ = writeln!(w);
        let _ = writeln!(w, "energy top users:");
        let _ = writeln!(w, "  {:<7}  {:<8}  COMMAND", "PID", "IMPACT");
        let _ = writeln!(w, "  {}", "-".repeat(40));
        for u in &s.energy_top_users {
            let _ = writeln!(w, "  {:<7}  {:<8.1}  {}", u.pid, u.energy_impact, u.command);
        }
    }
}

fn write_assertions(w: &mut dyn Write, assertions: &[PowerAssertion]) {
    if assertions.is_empty() {
        return;
    }
    let _ = writeln!(w);
    let _ = writeln!(w, "assertions ({}):", assertions.len());
    for a in assertions {
        let name = if a.name.is_empty() { String::new() } else { format!(" {}", goconv::quote(&a.name)) };
        let _ = writeln!(w, "  pid {:<7}  {:<30}{name}", a.pid, a.kind);
    }
}

/// Go's `printDeepProcesses`.
fn write_deep_processes(w: &mut dyn Write, procs: &[ProcessEnergy], top_n: usize) {
    let _ = writeln!(w);
    let _ = writeln!(w, "=== Deep (powermetrics --samplers tasks) ===");
    if procs.is_empty() {
        let _ = writeln!(w, "no per-pid task samples returned");
        return;
    }
    let _ = writeln!(w, "  {:<7}  {:<8}  {:<10}  COMMAND", "PID", "IMPACT", "GPU(ms)");
    let _ = writeln!(w, "  {}", "-".repeat(56));
    for p in procs.iter().take(top_n) {
        let impact = p.impact.map_or(0.0, |i| i.total);
        let _ = writeln!(w, "  {:<7}  {:<8.1}  {:<10.2}  {}", p.pid, impact, p.gpu_time_ns as f64 / 1e6, p.command);
    }
}

// --- power log --------------------------------------------------------------

/// Go's `powerlog.Collect` through `ctx.runner`.
pub fn collect_log(ctx: &Ctx) -> Result<LogReport, String> {
    powerlog::collect(ctx.runner.as_ref())
}

/// Go's `runPowerLog`.
fn run_log(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("power log");
    let as_json = fs.bool("json", false, "output JSON");
    let limit = fs.int("n", 20, "show at most N most-recent sleep/wake events");
    fs.set_usage(Box::new(|_, out| {
        let _ = writeln!(out, "usage: spectra power log [--json] [-n N]");
        let _ = writeln!(out, "Show recent sleep/wake history and what is currently keeping this Mac awake.");
    }));
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let report = match collect_log(cli.ctx) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    if as_json.get() {
        if let Err(e) = (Encoder { indent: true, escape_html: true }).encode(&mut *cli.stdout, &report) {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
        return 0;
    }
    write_power_log(cli.stdout, &report, limit.get());
    0
}

/// Go's `renderPowerLog`: the last `limit` events (all when `limit` is not positive), then what
/// blocks sleep.
pub fn write_power_log(w: &mut dyn Write, r: &LogReport, limit: i64) {
    let mut events = r.events.as_slice();
    if let Ok(n) = usize::try_from(limit)
        && n > 0
        && events.len() > n
    {
        events = &events[events.len() - n..];
    }
    let _ = writeln!(w, "Sleep/Wake events (showing {} of {}):", events.len(), r.events.len());
    for e in events {
        let _ = writeln!(w, "  {}  {:<9} {}", e.raw_time, e.kind, e.detail);
    }
    let _ = writeln!(w);
    if r.sleep_blockers.is_empty() {
        let _ = writeln!(w, "Nothing is currently blocking sleep.");
        return;
    }
    let _ = writeln!(w, "Currently blocking sleep:");
    for b in &r.sleep_blockers {
        let _ = writeln!(w, "  {} (pid {}) {}, held {} \u{2014} {}", b.process, b.pid, b.kind, b.held, goconv::quote(&b.reason));
    }
}

/// What `spectra power` reports: battery, thermal and sleep assertions with the processes behind
/// them, from the backend `opts.mode` picks (Go's `collectPower`).
pub fn report(ctx: &Ctx, opts: Options) -> Result<Report, Error> {
    collect(ctx, &opts).map(|c| c.report)
}

#[cfg(test)]
mod tests;
