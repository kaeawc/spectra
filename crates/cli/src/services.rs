//! `spectra services` (`cmd/spectra/services.go`): launchd jobs from the job plists under the
//! launchd directories (through `ctx.fs`) merged with `launchctl list` (through `ctx.runner`),
//! filtered by label, running and on-demand. macOS only; the dispatch gate answers elsewhere.

use std::io::{self, Write};

use spectra_base::gojson::Encoder;
use spectra_macos::services::{self, Deps, Filter, LaunchInventory};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::FlagSet;
use crate::process::truncate;

/// What [`crate::api::services`] reads (the flags of `spectra services`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// `system` (the default, also for anything unknown), `user` or `all`.
    pub domain: String,
    pub filter: Filter,
}

/// Lists the jobs of `opts.domain` and keeps those `opts.filter` matches (Go's
/// `services.Report`). The user's LaunchAgents directory is under `$HOME`.
pub fn collect(ctx: &Ctx, opts: &Options) -> LaunchInventory {
    let deps = Deps { fs: ctx.fs.as_ref(), runner: ctx.runner.as_ref(), tz: &ctx.tz, now: ctx.clock.now() };
    let home = ctx.env.var("HOME").unwrap_or_default();
    services::report(&deps, &services::Options { domain: opts.domain.clone(), home, plist_dirs: Vec::new() }, &opts.filter)
}

/// The `services` command.
pub const COMMAND: Command = Command::new("services", 170, "Show launchd jobs and plist schedules", run)
    .macos_only(spectra_macos::services::FEATURE, spectra_macos::services::OFF_DARWIN_HINT);

/// Go's `runServicesWithIO`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra services");
    let domain = fs.string("domain", "system", "Domain: system, user, or all");
    let label = fs.string("label", "", "Filter labels by substring");
    let running = fs.bool("running", false, "Only show running jobs");
    let on_demand = fs.bool("on-demand", false, "Only show on-demand jobs");
    let as_json = fs.bool("json", false, "Emit JSON");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let opts = Options { domain: domain.get(), filter: Filter { label: label.get(), running: running.get(), on_demand: on_demand.get() } };
    let inv = crate::api::services(cli.ctx, opts);
    if as_json.get() {
        let _ = (Encoder { indent: true, escape_html: true }).encode(&mut *cli.stdout, &inv);
        return 0;
    }
    let _ = write_services(cli.stdout, &inv);
    0
}

/// Go's `printServices`.
pub fn write_services(w: &mut dyn Write, inv: &LaunchInventory) -> io::Result<()> {
    writeln!(w, "=== Services ===")?;
    writeln!(w, "jobs: {}", inv.jobs().len())?;
    writeln!(w, "  {:<48}  {:<8}  {:>7}  PLIST", "LABEL", "DOMAIN", "PID")?;
    writeln!(w, "  {}", "-".repeat(88))?;
    for job in inv.jobs() {
        let pid = if job.pid > 0 { job.pid.to_string() } else { "-".to_string() };
        writeln!(w, "  {:<48}  {:<8}  {pid:>7}  {}", truncate(&job.label, 48), job.domain, job.plist_path)?;
    }
    Ok(())
}
