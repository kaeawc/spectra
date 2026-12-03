//! `spectra storage cache-triage` (`runStorageCacheTriage` in `cmd/spectra/storage.go`): each
//! subdirectory of a cache root (default `~/Library/Caches`) classified as safe, regenerable or
//! risky to delete.

use std::io::Write;

use spectra_host::cachetriage::{self, Deps, Report};
use spectra_host::pressure::gopath;

use super::encode;
use crate::api::{Cli, Ctx};
use crate::flags::FlagSet;
use crate::process::truncate;
use crate::units::iec as human_size;

/// Triages `root` through `ctx.fs`; an empty `root` is `~/Library/Caches` under `$HOME`. `Err` is
/// the text Go prints after `cache-triage: `.
pub fn collect(ctx: &Ctx, root: &str) -> Result<Report, String> {
    let root = if root.is_empty() {
        let home = ctx.env.var("HOME").filter(|h| !h.is_empty()).ok_or_else(|| "resolve home: $HOME is not defined".to_string())?;
        gopath::join(&[&home, "Library", "Caches"])
    } else {
        root.to_string()
    };
    cachetriage::triage(&root, &Deps::for_fs(ctx.fs.as_ref()))
}

/// Go's `runStorageCacheTriage`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra storage cache-triage");
    let as_json = fs.bool("json", false, "Emit JSON instead of a human summary");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() > 1 {
        let _ = writeln!(cli.stderr, "usage: spectra storage cache-triage [--json] [<root>]");
        return 2;
    }
    let report = match crate::api::storage_cache_triage(cli.ctx, fs.arg(0)) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(cli.stderr, "cache-triage: {e}");
            return 1;
        }
    };
    if as_json.get() {
        encode(cli.stdout, &report);
        return 0;
    }
    let _ = write_report(cli.stdout, &report);
    0
}

/// Go's `printCacheTriage`.
pub fn write_report(out: &mut dyn Write, report: &Report) -> std::io::Result<()> {
    writeln!(out, "=== Cache triage: {} ===", report.root)?;
    writeln!(
        out,
        "total {} | reclaimable {} (safe+regenerable) | risky {} held back",
        human_size(report.total_bytes),
        human_size(report.reclaimable_bytes),
        human_size(report.risky_bytes)
    )?;
    for e in report.entries.iter().flatten() {
        writeln!(out, "  {:<11} {:>10}  {}", e.class.as_str(), human_size(e.size_bytes), truncate(&e.name, 44))?;
        if !e.reason.is_empty() {
            writeln!(out, "                {}", truncate(&e.reason, 72))?;
        }
    }
    Ok(())
}
