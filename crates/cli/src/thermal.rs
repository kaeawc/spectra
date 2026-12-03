//! `spectra thermal` (`cmd/spectra/thermal.go`): whether the host is thermally throttled, once or
//! over a `--watch` window. The reading comes from [`spectra_host::thermal`] for `ctx.os`:
//! `pmset -g therm` through `ctx.runner` on macOS, the `/sys` tree through `ctx.fs` on Linux. The
//! exit code is the verdict: 0 nominal, 3 warm, 4 throttled.

use std::io::{self, Write};

use spectra_base::gojson::{Encoder, GoDuration};
use spectra_host::thermal::{Collector, DEFAULT_WATCH_INTERVAL, Error, Verdict, WatchReport};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::FlagSet;

/// What [`crate::api::thermal`] returns: the report of the worst sample.
pub type Report = WatchReport;

/// What [`crate::api::thermal`] reads (the flags of `spectra thermal`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    /// How long to sample; zero takes one reading.
    pub watch: GoDuration,
    /// The sampling period of a watch.
    pub interval: GoDuration,
}

impl Default for Options {
    fn default() -> Options {
        Options { watch: GoDuration(0), interval: DEFAULT_WATCH_INTERVAL }
    }
}

/// One reading for `ctx.os`, or the worst of the samples over `opts.watch`. A watch runs until
/// that long has passed on `ctx.clock` or Ctrl-C arrives.
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<Report, Error> {
    let cancelled = || ctx.interrupt.raised();
    let c = Collector {
        os: ctx.os,
        runner: ctx.runner.as_ref(),
        fs: ctx.fs.as_ref(),
        clock: ctx.clock.as_ref(),
        sleeper: ctx.sleeper.as_ref(),
        cancelled: &cancelled,
    };
    if opts.watch.0 > 0 {
        ctx.interrupt.catch();
        return c.watch(opts.watch, opts.interval);
    }
    Ok(WatchReport { report: c.collect()?, samples: 1, counter_increases: Vec::new() })
}

const USAGE_HEAD: &str = "Usage: spectra thermal [--json] [--watch <duration> [--interval <duration>]]

Reports whether the host is thermally throttled (macOS: pmset -g therm;
Linux: /sys thermal zones, cooling devices, cpufreq, thermal_throttle).

Exit codes: 0 nominal, 3 warm, 4 throttled, 1 error, 2 usage.

";

/// The `thermal` command.
pub const COMMAND: Command =
    Command::new("thermal", 90, "Detect thermal throttling and CPU speed limits (exit 0 nominal, 3 warm, 4 throttled)", run);

/// Go's `runThermalWithIO`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra thermal");
    fs.set_usage(Box::new(|fs, out| {
        let _ = out.write_all(USAGE_HEAD.as_bytes());
        fs.print_defaults(out);
    }));
    let as_json = fs.bool("json", false, "Emit JSON instead of a human summary");
    let watch = fs.duration("watch", GoDuration(0), "Sample for this long and report the worst verdict and any throttle-counter increase");
    let interval = fs.duration("interval", DEFAULT_WATCH_INTERVAL, "Sampling interval for --watch");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() > 0 || watch.get().0 < 0 || interval.get().0 <= 0 {
        let _ = writeln!(cli.stderr, "spectra thermal: invalid arguments (see --help)");
        return 2;
    }
    let rep = match crate::api::thermal(cli.ctx, Options { watch: watch.get(), interval: interval.get() }) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(cli.stderr, "spectra thermal: {e}");
            return 1;
        }
    };
    if as_json.get() {
        // Go's json.NewEncoder(stdout) with SetIndent("", "  ").
        if let Err(e) = (Encoder { indent: true, escape_html: true }).encode(&mut *cli.stdout, &rep) {
            let _ = writeln!(cli.stderr, "spectra thermal: {e}");
            return 1;
        }
    } else if let Err(e) = write_thermal(cli.stdout, &rep, watch.get().0 > 0) {
        let _ = writeln!(cli.stderr, "thermal: write output: {e}");
        return 1;
    }
    thermal_exit(rep.report.verdict)
}

/// Go's `thermalExit`.
pub fn thermal_exit(v: Verdict) -> i32 {
    v.exit_code()
}

/// Go's `printThermal`; the first write error stops it.
pub fn write_thermal(out: &mut dyn Write, r: &WatchReport, watched: bool) -> io::Result<()> {
    let rep = &r.report;
    writeln!(out, "thermal: {} — {}", rep.verdict, rep.evidence)?;
    if watched {
        writeln!(out, "  worst of {} samples", r.samples)?;
        for inc in &r.counter_increases {
            writeln!(out, "  throttle counter {}: {} -> {}", inc.path, inc.from, inc.to)?;
        }
    }
    for f in &rep.findings {
        if f.evidence != rep.evidence {
            writeln!(out, "  also [{}] {}", f.verdict, f.evidence)?;
        }
    }
    for n in &rep.notes {
        writeln!(out, "  note: {n}")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
