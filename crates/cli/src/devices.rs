//! `spectra devices` (`cmd/spectra/devices.go`): the Android devices and emulators adb reaches,
//! booted iOS simulators, and emulator and simulator processes by `--root`. The JSON
//! (`spectra.devices`) is what `spectra load` consumers and agents read.

use std::cell::RefCell;
use std::io::Write;
use std::path::Path;
use std::rc::Rc;

use spectra_base::fs::FileType;
use spectra_base::gojson::Encoder;
use spectra_host::devices::{self, Deps, STATUS_OK, SimulatorReport};
use spectra_host::hostload::{Host, resolve, resolve_roots};
use spectra_host::process::{self, CollectOptions, NoDetails};

use crate::api::{Cli, Ctx};
use crate::command::{Command, Interface};
use crate::flags::{FlagSet, Value};

pub use spectra_host::devices::{Options, Report};

const USAGE: &str = "usage: spectra devices [--json] [--root <dir>]... [--start-adb] [--all-simulators]

Lists the mobile devices work on this host may be using: Android devices and
emulators adb can reach (local, USB, or remote via adb connect), with each
emulator's AVD name, booted iOS simulators (macOS, xcrun simctl; every
simulator in any state with --all-simulators), and emulator and simulator
processes on this host, attributed to the --root they run under. adb is asked
only when an adb server is already running, unless --start-adb is given,
because asking starts a server that keeps running afterwards.
";

/// Go's `devices.Collect` over `ctx`'s seams (Go's `withDefaults`).
pub fn collect(ctx: &Ctx, opts: &Options) -> Report {
    let os = ctx.os.resolve();
    let source = NoDetails(ctx.processes.as_ref());
    let seams = process::Seams { source: &source, ..ctx.process_seams(os) };
    let procs = || process::collect_all(&seams, &CollectOptions::default());
    let host = Host { os, runner: ctx.runner.as_ref(), fs: ctx.fs.as_ref(), cpus: 1, cgroup_pid: 0 };
    let cwds = |pids: &[i64]| host.cwds(pids);
    let look_path = |name: &str| devices::look_path(ctx.fs.as_ref(), ctx.env.as_ref(), name);
    let getenv = |k: &str| ctx.env.var(k).unwrap_or_default();
    let is_file = |p: &str| ctx.fs.metadata(Path::new(p)).is_ok_and(|m| m.file_type != FileType::Dir);
    let deps = Deps {
        os,
        runner: ctx.runner.as_ref(),
        procs: &procs,
        cwds: &cwds,
        look_path: &look_path,
        getenv: &getenv,
        is_file: &is_file,
        now: process::in_zone(&ctx.tz, ctx.clock.now()),
        schema_version: crate::capabilities::result_schema_version("spectra.devices").unwrap_or_default(),
    };
    devices::collect(&deps, opts)
}

/// Go's `stringList`: a repeatable string flag.
struct StringList(Rc<RefCell<Vec<String>>>);

impl Value for StringList {
    fn set(&mut self, s: &str) -> Result<(), String> {
        self.0.borrow_mut().push(s.to_string());
        Ok(())
    }

    fn string(&self) -> String {
        self.0.borrow().join(",")
    }
}

/// The `devices` command.
pub const COMMAND: Command =
    Command::new("devices", 110, "List Android devices/emulators (adb), booted iOS simulators, and emulator processes by worktree", run)
        .interfaces(&[Interface::json(
            160,
            "devices",
            "spectra.devices",
            1,
            &["devices", "--json", "[--root <dir>]...", "[--start-adb]", "[--all-simulators]"],
        )]);

/// Go's `runDevices`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let ctx = cli.ctx;
    run_with(cli, args, &|opts| crate::api::devices(ctx, opts))
}

/// Go's `runDevicesWithIO`: `collect` gathers the report the flags ask for.
pub fn run_with(cli: &mut Cli<'_>, args: &[String], collect: &dyn Fn(Options) -> Report) -> i32 {
    let mut fs = FlagSet::new("spectra devices");
    fs.set_usage(Box::new(|_, out| {
        let _ = out.write_all(USAGE.as_bytes());
    }));
    let as_json = fs.bool("json", false, "Emit JSON");
    let start_adb = fs.bool("start-adb", false, "Ask adb even when no adb server runs (starts one)");
    let all_sims = fs.bool("all-simulators", false, "Also list iOS simulators that are not booted");
    let roots = Rc::new(RefCell::new(Vec::new()));
    fs.var("root", "Directory whose emulators and simulators to count (repeatable)", Box::new(StringList(Rc::clone(&roots))));
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() > 0 {
        let _ = cli.stderr.write_all(USAGE.as_bytes());
        return 2;
    }
    let ctx = cli.ctx;
    let abs = |p: &str| resolve::abs(p, ctx.load.cwd().as_deref());
    let eval = |p: &str| resolve::eval_symlinks(ctx.fs.as_ref(), p).ok();
    let opts = Options {
        roots: resolve_roots(&roots.borrow(), Some(&abs), Some(&eval)),
        start_adb: start_adb.get(),
        all_simulators: all_sims.get(),
    };
    let rep = collect(opts);
    if as_json.get() {
        let _ = (Encoder { indent: true, escape_html: true }).encode(&mut *cli.stdout, &rep);
        return 0;
    }
    print_devices(cli.stdout, &rep);
    0
}

/// Go's `printDevices`.
pub fn print_devices(w: &mut dyn Write, r: &Report) {
    let a = &r.android;
    if a.status == STATUS_OK {
        let _ = writeln!(w, "android     {} via {}", a.devices.len(), a.adb);
        for d in &a.devices {
            let kind = if d.emulator {
                "emulator"
            } else if d.remote {
                "remote"
            } else {
                "usb"
            };
            let mut line = format!("  {:<28} {:<12} {:<8} {}", d.serial, d.state, kind, d.model);
            if !d.avd.is_empty() {
                line += &format!("  avd:{}", d.avd);
            }
            let _ = writeln!(w, "{line}");
        }
    } else {
        let _ = writeln!(w, "android     {}: {}", a.status, a.message);
    }
    print_simulators(w, &r.ios_simulators);
    crate::load::write_devices(w, &r.processes);
}

fn print_simulators(w: &mut dyn Write, s: &SimulatorReport) {
    if s.status != STATUS_OK {
        let _ = writeln!(w, "simulators  {}: {}", s.status, s.message);
        return;
    }
    match &s.all {
        None => {
            let _ = writeln!(w, "simulators  {} booted", s.booted.len());
            for sim in &s.booted {
                let _ = writeln!(w, "  {:<38} {:<12} {}", sim.udid, sim.runtime, sim.name);
            }
        }
        Some(all) => {
            let _ = writeln!(w, "simulators  {} booted of {}", s.booted.len(), all.len());
            for sim in all {
                let _ = writeln!(w, "  {:<38} {:<12} {:<10} {}", sim.udid, sim.runtime, sim.state, sim.name);
            }
        }
    }
}

#[cfg(test)]
mod tests;
