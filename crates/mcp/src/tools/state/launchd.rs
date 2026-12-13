//! `services` (launchd jobs and plist schedules; systemd services on Linux) and `timemachine` (Time Machine status,
//! destinations and local snapshots): Go's `toolServices` and `toolTimeMachine`.

use serde_json::value::RawValue;
use spectra_base::hostos::Kind;
use spectra_base::plist::prefs;
use spectra_base::proc::Cmd;
use spectra_macos::gostrings::go_to_lower;
use spectra_macos::timemachine::Error;

use crate::args::{Arg, decode_args};
use crate::ctx::CallCtx;
use crate::registry::Registry;
use crate::result::{ToolResult, tool_error};
use crate::tools::Deps;

const NO_ARGS: &[Arg] = &[];

const TMUTIL: &str = "/usr/bin/tmutil";
const BACKUPD_SERVICE: &str = "system/com.apple.backupd-auto";

pub fn register(reg: &mut Registry, deps: &Deps) {
    let d = deps.clone();
    let _ = reg.register("services", move |ctx: &CallCtx, raw: Option<&RawValue>| services(&d.bind(ctx), ctx, raw));
    let d = deps.clone();
    let _ = reg.register("timemachine", move |ctx: &CallCtx, raw: Option<&RawValue>| timemachine(&d.bind(ctx), ctx, raw));
}

/// Go's `toolServices`: `services.List` with the default options (the system domain, no filter);
/// systemd's system services on Linux.
fn services(d: &Deps, _ctx: &CallCtx, raw: Option<&RawValue>) -> ToolResult {
    if let Err(e) = decode_args(raw, NO_ARGS) {
        return tool_error(e);
    }
    if let Some(res) = d.command_gate(&spectra_cli::services::COMMAND) {
        return res;
    }
    let inv = spectra_cli::services::collect(&d.cli, &spectra_cli::services::Options::default());
    let summary = if d.os() == Kind::Linux { "collected systemd services" } else { "collected launchd jobs and plist schedules" };
    d.envelope(summary, Some(&inv))
}

/// Go's `toolTimeMachine`.
fn timemachine(d: &Deps, _ctx: &CallCtx, raw: Option<&RawValue>) -> ToolResult {
    if let Err(e) = decode_args(raw, NO_ARGS) {
        return tool_error(e);
    }
    if let Some(res) = d.command_gate(&spectra_cli::timemachine::COMMAND) {
        return res;
    }
    match spectra_cli::timemachine::collect(&d.cli) {
        Ok(state) => d.envelope("collected Time Machine status, destinations, and local snapshots", Some(&state)),
        Err(Error::Other(e)) => tool_error(e),
        Err(Error::NeedsFullDiskAccess) => tool_error(denied_step(d)),
    }
}

/// The text of Go's denial error, which names the read macOS refused (`tmutil status: needs full
/// disk access`). The collector reports only that a read was denied, so the reads run again in
/// Go's order until the one that was refused is found.
fn denied_step(d: &Deps) -> String {
    let denied = |text: &str| format!("{text}: needs full disk access");
    let (out, failed) = combined(d, &["destinationinfo", "-X"]);
    if failed && !is_empty_output(&out) && is_permission_output(&out) {
        return denied("tmutil destinationinfo");
    }
    let (out, failed) = combined(d, &["status", "-X"]);
    if failed && is_permission_output(&out) {
        return denied("tmutil status");
    }
    let (out, failed) = combined(d, &["listlocalsnapshots", "/", "-X"]);
    if failed && !is_empty_output(&out) && is_permission_output(&out) {
        return denied("tmutil listlocalsnapshots");
    }
    let (out, failed) = launchctl_print(d);
    if failed && is_permission_output(&out) {
        return denied(&format!("launchctl print {BACKUPD_SERVICE}"));
    }
    match prefs::read_time_machine_prefs(d.cli.fs.as_ref()) {
        Err(e) => e.to_string(),
        Ok(_) => "needs full disk access".to_string(),
    }
}

/// Go's `CombinedOutput` of `tmutil <args>`: stdout then stderr, and whether the command failed.
fn combined(d: &Deps, args: &[&str]) -> (String, bool) {
    run_combined(d, &Cmd::new(TMUTIL, args.iter().copied()))
}

fn launchctl_print(d: &Deps) -> (String, bool) {
    run_combined(d, &Cmd::new("/bin/launchctl", ["print", BACKUPD_SERVICE]))
}

fn run_combined(d: &Deps, cmd: &Cmd) -> (String, bool) {
    match d.cli.runner.run(cmd) {
        Ok(o) => {
            let mut out = o.stdout;
            out.extend_from_slice(&o.stderr);
            (go_to_lower(&String::from_utf8_lossy(&out)), o.exit_code != 0)
        }
        Err(_) => (String::new(), true),
    }
}

fn is_empty_output(lower: &str) -> bool {
    lower.trim().is_empty() || lower.contains("no destinations configured") || lower.contains("no local snapshots")
}

fn is_permission_output(lower: &str) -> bool {
    lower.contains("operation not permitted") || lower.contains("full disk access") || lower.contains("permission denied")
}
