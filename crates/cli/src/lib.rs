//! Spectra's command layer: the `spectra` binary's dispatch, Go `flag`-compatible parsing, help
//! text and the macOS-only gate (`cmd/spectra` in the Go build). The binary is a thin `main`
//! over [`run`]; the desktop and tests call [`run`] or the [`api`] functions with their own
//! [`Ctx`].

pub mod alerts;
pub mod anomalies;
pub mod api;
pub mod baseline;
#[cfg(feature = "rules")]
pub mod bisect;
pub mod cache;
pub mod capabilities;
pub mod command;
pub mod core;
pub mod crash;
pub mod daemon;
pub mod db;
pub mod devices;
pub mod diff;
pub mod dispatch;
pub mod du;
pub mod flags;
#[cfg(feature = "rules")]
pub mod fleet;
pub mod fswatch;
pub mod help;
pub mod idle;
pub mod impact;
pub mod inspect;
pub mod install_helper;
#[cfg(feature = "rules")]
pub mod issues;
pub mod jsonerror;
pub mod jvm;
pub mod lineage;
pub mod load;
pub mod logs;
pub mod lsmp;
pub mod malloc_history;
pub mod memory;
pub mod memtrace;
pub mod native;
pub mod network;
pub mod orphans;
pub mod owner;
pub mod playbook;
pub mod power;
pub mod pressure;
pub mod procdiag;
pub mod process;
#[cfg(feature = "rules")]
pub mod reconcile;
pub mod reports;
#[cfg(feature = "rules")]
pub mod rules;
pub mod runtime;
pub mod schedule;
#[cfg(test)]
mod schema_docs;
pub mod services;
pub mod snapshot;
pub mod spawns;
pub mod startup;
pub mod storage;
pub mod storeutil;
pub mod symbolicate;
pub mod system;
pub mod tabwriter;
pub mod thermal;
pub mod timeline;
pub mod timemachine;
pub mod toolchain;
pub mod uninstall;
pub use spectra_base::units;
pub mod unsupported;
pub mod updates;
pub mod vmmap;
pub mod vmregions;
pub mod web;
pub mod whatswrong;
pub mod whois;
pub mod xattr;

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
