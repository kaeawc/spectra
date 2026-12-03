//! Spectra's command layer: the `spectra` binary's dispatch, Go `flag`-compatible parsing, help
//! text and the macOS-only gate (`cmd/spectra` in the Go build). The binary is a thin `main`
//! over [`run`]; the desktop and tests call [`run`] or the [`api`] functions with their own
//! [`Ctx`].

pub mod alerts;
pub mod api;
pub mod capabilities;
pub mod db;
pub mod devices;
pub mod dispatch;
pub mod du;
pub mod flags;
pub mod fswatch;
pub mod help;
pub mod idle;
pub mod impact;
pub mod inspect;
pub mod jsonerror;
pub mod lineage;
pub mod load;
pub mod logs;
pub mod memory;
pub mod memtrace;
pub mod network;
pub mod orphans;
pub mod owner;
pub mod power;
pub mod pressure;
pub mod procdiag;
pub mod process;
pub mod reports;
pub mod services;
pub mod spawns;
pub mod startup;
pub mod storage;
pub mod system;
pub mod tabwriter;
pub mod thermal;
pub mod timemachine;
pub mod toolchain;
pub mod units;
pub mod unsupported;
pub mod updates;
pub mod web;
pub mod whois;
pub mod xattr;
// w5.4: uninstall planning and apply, and launchd snapshot scheduling.
pub mod schedule;
pub mod uninstall;
// w6.1: JVM discovery and thread dumps, and runtime identification.
pub mod jvm;
pub mod runtime;
// w6.3: crash reports and readiness, core files, symbolication.
pub mod core;
pub mod crash;
pub mod symbolicate;
// w6.5: vmmap, vmregions, Mach ports and malloc history.
pub mod lsmp;
pub mod malloc_history;
pub mod vmmap;
pub mod vmregions;
// w6.4: native sampling, flamegraphs, hang classification and spindump.
pub mod native;
// w8.1: the per-user daemon.
pub mod daemon;
// w7.1: the local store, blob cache and snapshots.
pub mod cache;
pub mod snapshot;
// w7.3: the history views over stored snapshots and metrics.
pub mod anomalies;
pub mod baseline;
pub mod bisect;
pub mod diff;
pub mod timeline;
// w8.3: the privileged helper's install, uninstall and status.
pub mod install_helper;
// w7.4: cross-host rollups and the toolchain reconcile plan.
pub mod fleet;
pub mod issues;
pub mod playbook;
pub mod reconcile;
pub mod rules;
pub mod whatswrong;

use std::io::Write;

pub use api::Ctx;

/// Runs `spectra <args>` (without the program name) against `ctx`, writing to `stdout` and
/// `stderr`, and returns the exit code (Go's `dispatch`).
pub fn run(args: &[String], ctx: &Ctx, stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32 {
    let (args, verbose) = dispatch::strip_verbose_flags(args, ctx.env.as_ref());
    let (args, no_daemon) = dispatch::strip_no_daemon_flag(&args);
    let (mut out, mut err) = (jsonerror::Tracked::new(stdout), jsonerror::Teed::new(stderr));
    let mut cli = api::Cli::new(ctx, verbose, &mut out, &mut err);
    cli.no_daemon = no_daemon;
    let code = dispatch::dispatch(&mut cli, &args);
    let json_command = cli.json_command;
    cli.flush_logs();
    if let Some(command) = json_command
        && code != 0
        && code != dispatch::EXIT_NOT_PORTED
        && !out.wrote
    {
        jsonerror::Report::new(command, code, &err.copy).write(out.inner());
    }
    code
}
