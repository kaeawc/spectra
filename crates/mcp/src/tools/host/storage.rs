//! `storage`: disk volumes and the `~/Library` footprint (Go's `toolStorage`).
//!
//! Go reads the footprint through a serve-stale on-disk cache; this always measures it.

use serde_json::value::RawValue;
use spectra_base::hostos::Kind;
use spectra_host::storagestate::{self, Options, Seams};

use crate::args::{Arg, Ty};
use crate::result::ToolResult;
use crate::tools::Deps;
use crate::tools::host::decode;

const ARGS: &[Arg] = &[Arg::new("paths", "Paths", Ty::Strs), Arg::new("limit", "LargestAppsN", Ty::Int)];

pub(super) fn storage(deps: &Deps, raw: Option<&RawValue>) -> ToolResult {
    let a = match decode(raw, ARGS) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let n = a.int("limit");
    let n = if n <= 0 { 10 } else { n };
    let cli = &deps.cli;
    let seams = Seams {
        os: cli.os,
        runner: cli.runner.as_ref(),
        fs: cli.fs.as_ref(),
        env: cli.env.as_ref(),
        clock: cli.clock.as_ref(),
        tz: &cli.tz,
        mounts: cli.mounts.as_ref(),
        kernel: cli.kernel.as_ref(),
    };
    let opts = Options { app_paths: a.strings("paths"), largest_apps_n: usize::try_from(n).unwrap_or(usize::MAX), ..Options::default() };
    let state = storagestate::collect(&seams, &opts);
    let summary =
        if deps.os() == Kind::Darwin { "collected disk volume and ~/Library storage footprint" } else { "collected disk volumes" };
    deps.envelope(summary, Some(&state))
}
