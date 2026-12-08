//! `spectra reconcile` (`cmd/spectra/reconcile.go`): an advisory, print-only plan to make one
//! stored host's toolchain match another's, from each host's latest snapshot in
//! `~/.spectra/spectra.db` (through `ctx.local`). Nothing is executed.

use std::io::{self, Write};

use serde::Serialize;
use spectra_host::goerr::quote;
use spectra_host::toolchain::Toolchains;
use spectra_rules::fleet::{self, ReconcileStep};
use spectra_store::store::{Db, HostRow};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::FlagSet;
use crate::fleet::encode_json;
use crate::storeutil::{decode_snapshot, open_store};

/// What to reconcile.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// The host to change; empty is this machine (`ctx.snapshot_host`'s hostname).
    pub from: String,
    /// The host to match.
    pub target: String,
}

/// The plan (Go's anonymous `{from, to, steps}`); `steps: None` is Go's nil slice.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    pub from: String,
    pub to: String,
    pub steps: Option<Vec<ReconcileStep>>,
}

/// Go's `defaultReconcileLoader` and `fleet.Reconcile`. `Err` is the line Go prints.
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<Report, String> {
    let db = open_store(ctx)?;
    let rows = db.list_hosts().map_err(|e| format!("list hosts: {e}"))?;
    let mut from = opts.from.clone();
    if from.is_empty()
        && let Ok(h) = ctx.snapshot_host.hostname()
    {
        from = h;
    }
    let from_hr = resolve_host(&rows, &from).map_err(|e| format!("source host: {e}"))?;
    let to_hr = resolve_host(&rows, &opts.target).map_err(|e| format!("target host: {e}"))?;
    let from_tc = host_toolchains(&db, from_hr)?;
    let to_tc = host_toolchains(&db, to_hr)?;
    let steps = fleet::reconcile(&from_tc, &to_tc);
    Ok(Report { from: from_hr.hostname.clone(), to: to_hr.hostname.clone(), steps: (!steps.is_empty()).then_some(steps) })
}

/// Go's `resolveBisectHost`.
pub(crate) fn resolve_host<'a>(rows: &'a [HostRow], hostname: &str) -> Result<&'a HostRow, String> {
    if rows.is_empty() {
        return Err("no hosts in the store \u{2014} run `spectra snapshot` first".into());
    }
    if !hostname.is_empty() {
        return rows.iter().find(|r| r.hostname == hostname).ok_or_else(|| format!("no stored host named {}", quote(hostname)));
    }
    match rows {
        [only] => Ok(only),
        _ => Err("multiple hosts stored \u{2014} specify --host <hostname>".into()),
    }
}

/// Go's `loadHostToolchains`.
fn host_toolchains(db: &Db, hr: &HostRow) -> Result<Toolchains, String> {
    let snaps = db.list_snapshots(&hr.machine_uuid).map_err(|e| format!("list snapshots for {}: {e}", hr.hostname))?;
    let Some(first) = snaps.first() else {
        return Err(format!("no snapshots stored for {}", hr.hostname));
    };
    let raw = db.get_snapshot_json(&first.id).map_err(|e| format!("load snapshot for {}: {e}", hr.hostname))?.unwrap_or_default();
    decode_snapshot(&raw).map(|s| s.toolchains).map_err(|e| format!("parse snapshot for {}: {e}", hr.hostname))
}

/// The `reconcile` command.
pub const COMMAND: Command = Command::new("reconcile", 330, "Print an advisory plan to make one host's toolchain match another's", run);

/// Go's `runReconcileWithIO`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("reconcile");
    let as_json = fs.bool("json", false, "output JSON");
    let from = fs.string("from", "", "source host to change (defaults to this machine)");
    fs.set_usage(Box::new(|_, out| {
        let _ = writeln!(out, "usage: spectra reconcile [--json] [--from <host>] <target-host>");
        let _ = writeln!(out, "Print an advisory plan to make one host's toolchain match another's. Nothing is executed.");
    }));
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 1 {
        fs.usage(cli.stderr);
        return 2;
    }
    let report = match collect(cli.ctx, &Options { from: from.get(), target: fs.arg(0).to_string() }) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    if as_json.get() {
        return encode_json(cli, &report);
    }
    let _ = write_plan(cli.stdout, &report);
    0
}

/// Go's `renderReconcile`.
pub fn write_plan(w: &mut dyn Write, r: &Report) -> io::Result<()> {
    let steps = r.steps.as_deref().unwrap_or_default();
    if steps.is_empty() {
        return writeln!(w, "{}'s toolchain already matches {}.", r.from, r.to);
    }
    writeln!(w, "DRY RUN \u{2014} advisory plan to make {} match {}.", r.from, r.to)?;
    writeln!(w, "Nothing here runs automatically; these are descriptions, not commands \u{2014} verify each before acting.")?;
    for (i, s) in steps.iter().enumerate() {
        writeln!(w, "{}) [{}/{}] {}", i + 1, s.category, s.action, s.detail)?;
    }
    Ok(())
}
