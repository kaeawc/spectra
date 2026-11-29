//! What the daemon's crash and symbolicate methods collect (Go's `daemoncrash` defaults): the
//! CLI's own sweeps, decoder and `atos` over a clone of the command context with its commands tied
//! to the call's cancel token. The default reports directory and the macOS-only gates are answered
//! here, as the CLI answers them.

use std::sync::Arc;

use serde::Serialize;
use spectra_base::hostos::{Kind, Unsupported};
use spectra_daemon::daemoncrash::{Collectors, InspectFn, SweepFn, SweepRequest, SymbolicateFn};
use spectra_daemon::jsonrpc::to_raw;
use spectra_daemon::server::{HandlerError, HandlerResult};
use spectra_macos::{crashquery, symbolicate};

use super::collectors::bound;
use crate::api::Ctx;
use crate::crash::SweepOptions;

/// How an RPC caller answers a crash sweep off macOS.
const DIR_HINT: &str = "pass dir with an absolute directory of .ips reports";

fn encode<T: Serialize>(v: &T) -> HandlerResult {
    to_raw(v).map_err(|e| HandlerError::internal(format!("json: {e}")))
}

/// What a macOS-only part answers elsewhere: the CLI's message (with the hint after a `; `),
/// carrying the `spectra <cmd> --json` unsupported object as data (Go's `unsupported`).
fn unsupported(cmd: &str, feature: &str, os: Kind, hint: &str) -> HandlerError {
    let err = Unsupported::new(feature, os);
    let message = if hint.is_empty() { err.to_string() } else { format!("{err}; {hint}") };
    HandlerError::internal(message).with_data(&err.command_report(cmd, hint))
}

/// The reports directory a sweep reads: `dir`, or the user's DiagnosticReports on macOS.
fn sweep_dir(ctx: &Ctx, cmd: &str, dir: &str) -> Result<String, HandlerError> {
    if !dir.is_empty() {
        return Ok(dir.to_string());
    }
    let os = ctx.os.resolve();
    if os != Kind::Darwin {
        return Err(unsupported(cmd, crashquery::REPORTS_FEATURE, os, DIR_HINT));
    }
    let dir = crate::crash::default_dir(ctx, os);
    if dir.is_empty() {
        return Err(HandlerError::internal(format!("{cmd}: cannot resolve the home directory; pass dir")));
    }
    Ok(dir)
}

fn sweep(ctx: &Ctx, cmd: &'static str, run: fn(&Ctx, &SweepOptions) -> HandlerResult) -> SweepFn {
    let c = ctx.clone();
    Arc::new(move |req: &SweepRequest, token| {
        let ctx = bound(&c, token);
        let dir = sweep_dir(&ctx, cmd, &req.dir)?;
        run(&ctx, &SweepOptions { dir, limit: req.limit })
    })
}

pub fn crash_collectors(ctx: &Ctx) -> Collectors {
    let list = sweep(ctx, "crash list", |c, o| {
        let r = crate::api::crash_list(c, o.clone()).map_err(HandlerError::internal)?;
        encode(&r.summaries)
    });
    let signatures = sweep(ctx, "crash signatures", |c, o| {
        let r = crate::api::crash_signatures(c, o.clone()).map_err(HandlerError::internal)?;
        encode(&r.signatures)
    });
    let oom = sweep(ctx, "crash oom", |c, o| {
        let r = crate::api::crash_oom(c, o.clone()).map_err(HandlerError::internal)?;
        // The CLI prints Go's nil slice, `null`, when there are no kills.
        encode(&crate::crash::Kills(&r.kills))
    });
    let c = ctx.clone();
    let inspect: InspectFn = Arc::new(move |path, source_lines, token| {
        let ctx = bound(&c, token);
        let report = crate::api::crash_inspect(&ctx, crate::crash::InspectOptions { path: path.to_string(), source_lines })?;
        to_raw(&report).map_err(|e| format!("json: {e}"))
    });
    let c = ctx.clone();
    let symbolicate: SymbolicateFn = Arc::new(move |req, token| {
        let ctx = bound(&c, token);
        let os = ctx.os.resolve();
        if os != Kind::Darwin {
            return Err(unsupported("symbolicate", symbolicate::FEATURE, os, ""));
        }
        let request = symbolicate::Request {
            binary: req.binary.clone(),
            load_address: req.load_address.clone(),
            arch: req.arch.clone(),
            addresses: req.addresses.clone(),
            full_path: false,
        };
        encode(&crate::api::symbolicate(&ctx, request).map_err(HandlerError::internal)?)
    });
    Collectors { list: Some(list), signatures: Some(signatures), oom: Some(oom), inspect: Some(inspect), symbolicate: Some(symbolicate) }
}
