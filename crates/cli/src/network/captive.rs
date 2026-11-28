//! `spectra network captive` (`cmd/spectra/network_captive.go`): Apple's captive-portal probe
//! through `ctx.captive`. Exit 1 when a portal is detected or the probe failed, 0 for a clear or
//! merely proxied link.

use std::io::Write;
use std::time::Duration;

use spectra_host::captiveportal::{self, ProbeResult};

use crate::api::{Cli, Ctx};
use crate::flags::FlagSet;

/// How long the probe may take (Go's `captiveTimeout`).
pub const TIMEOUT: Duration = Duration::from_secs(5);

/// What [`crate::api::network_captive`] reports: the probe's verdict.
pub fn collect(ctx: &Ctx) -> ProbeResult {
    captiveportal::probe(ctx.captive.as_ref(), TIMEOUT, ctx.clock.as_ref())
}

/// Go's `runNetworkCaptiveWithIO`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra network captive");
    let as_json = fs.bool("json", false, "Emit JSON instead of a human summary");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 0 {
        let _ = writeln!(cli.stderr, "usage: spectra network captive [--json]");
        return 2;
    }
    let result = crate::api::network_captive(cli.ctx);
    if as_json.get() {
        super::encode(cli.stdout, &result);
    } else {
        let _ = write_result(cli.stdout, &result);
    }
    exit_code(&result)
}

/// Go's `printCaptiveResult`.
pub fn write_result(w: &mut dyn Write, r: &ProbeResult) -> std::io::Result<()> {
    let verdict = if r.portal {
        "CAPTIVE PORTAL"
    } else if r.proxied {
        "PROXIED"
    } else {
        "CLEAR"
    };
    writeln!(w, "captive-portal probe: {verdict}")?;
    writeln!(w, "  url:     {}", r.url)?;
    if r.error.is_empty() {
        writeln!(w, "  status:  {} ({}ms)", r.status_code, r.elapsed_ms)?;
    } else {
        writeln!(w, "  error:   {}", r.error)?;
    }
    if !r.location.is_empty() {
        writeln!(w, "  location: {}", r.location)?;
    }
    if !r.via.is_empty() {
        writeln!(w, "  via:     {}", r.via)?;
    }
    if !r.server.is_empty() {
        writeln!(w, "  server:  {}", r.server)?;
    }
    writeln!(w, "  {}", r.reason)
}

/// Go's `captiveExitCode`.
pub fn exit_code(r: &ProbeResult) -> i32 {
    i32::from(r.portal || !r.error.is_empty())
}
