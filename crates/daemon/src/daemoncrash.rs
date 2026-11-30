//! Crash-report reads and `atos` symbolication served from the daemon (Go's
//! `internal/daemoncrash`), so clients skip a CLI spawn per read. Each method returns exactly the
//! JSON the matching `spectra crash list|signatures|oom|inspect --json` or `spectra symbolicate
//! --json` prints, built by the function the CLI calls. Nothing is cached: each call reads under
//! its own deadline and stops when the client goes away.
//!
//! The collectors are the CLI's own, handed in as [`Collectors`]; they also answer what depends on
//! the host: the default reports directory and the macOS-only gates.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use spectra_base::proc::CancelToken;
use spectra_host::goerr::quote;

use crate::bounded::bounded;
use crate::rpc::{Kind, Scalar, Spec, decode_scalars};
use crate::server::{HandlerError, HandlerResult, Request, Server};

/// `spectra crash list --json`.
pub const METHOD_LIST: &str = "crash.list";
/// `spectra crash signatures --json`.
pub const METHOD_SIGNATURES: &str = "crash.signatures";
/// `spectra crash oom --json`.
pub const METHOD_OOM: &str = "crash.oom";
/// `spectra crash inspect --json`.
pub const METHOD_INSPECT: &str = "crash.inspect";
/// `spectra symbolicate --json`.
pub const METHOD_SYMBOLICATE: &str = "symbolicate.addresses";

pub const DEFAULT_SWEEP_TIMEOUT: Duration = Duration::from_secs(2 * 60);
pub const DEFAULT_INSPECT_TIMEOUT: Duration = Duration::from_secs(3 * 60);
pub const DEFAULT_SYMBOLICATE_TIMEOUT: Duration = Duration::from_secs(60);

/// Bounds one `symbolicate.addresses` call, keeping atos's argument list well under the OS limit.
pub const MAX_ADDRESSES: usize = 4096;

/// The CLI's `--limit` default for `crash list`, `signatures` and `oom` (Go's
/// `crashquery.DefaultLimit`).
pub const DEFAULT_LIMIT: i64 = 25;

/// What a crash sweep asks: `dir` is an absolute directory of `.ips` reports, or empty for the
/// user's DiagnosticReports on macOS; `limit` is how many rows to keep (all when zero).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SweepRequest {
    pub dir: String,
    pub limit: i64,
}

/// What a symbolication asks (Go's `SymbolicateParams`, validated).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymbolicateRequest {
    pub binary: String,
    pub load_address: String,
    pub arch: String,
    pub addresses: Vec<String>,
}

/// Sweeps a reports directory; it resolves the default directory and answers off macOS itself.
pub type SweepFn = Arc<dyn Fn(&SweepRequest, &CancelToken) -> HandlerResult + Send + Sync>;
/// Decodes one report; `source_lines` resolves frames to `file:line`. `Err` is the CLI's message.
pub type InspectFn = Arc<dyn Fn(&str, bool, &CancelToken) -> Result<Box<serde_json::value::RawValue>, String> + Send + Sync>;
/// Symbolicates addresses; it answers off macOS itself.
pub type SymbolicateFn = Arc<dyn Fn(&SymbolicateRequest, &CancelToken) -> HandlerResult + Send + Sync>;

/// What the methods collect. A method without a collector is not registered.
#[derive(Clone, Default)]
pub struct Collectors {
    pub list: Option<SweepFn>,
    pub signatures: Option<SweepFn>,
    pub oom: Option<SweepFn>,
    pub inspect: Option<InspectFn>,
    pub symbolicate: Option<SymbolicateFn>,
}

/// How a [`Service`] runs. Zero timeouts select the defaults.
#[derive(Clone, Default)]
pub struct Options {
    pub collectors: Collectors,
    pub sweep_timeout: Duration,
    pub inspect_timeout: Duration,
    pub symbolicate_timeout: Duration,
}

/// Serves the crash methods.
pub struct Service {
    collectors: Collectors,
    sweep_timeout: Duration,
    inspect_timeout: Duration,
    symbolicate_timeout: Duration,
}

impl Service {
    pub fn new(opts: Options) -> Arc<Service> {
        let or = |v: Duration, d: Duration| if v.is_zero() { d } else { v };
        Arc::new(Service {
            collectors: opts.collectors,
            sweep_timeout: or(opts.sweep_timeout, DEFAULT_SWEEP_TIMEOUT),
            inspect_timeout: or(opts.inspect_timeout, DEFAULT_INSPECT_TIMEOUT),
            symbolicate_timeout: or(opts.symbolicate_timeout, DEFAULT_SYMBOLICATE_TIMEOUT),
        })
    }

    /// Registers every method that has a collector.
    pub fn register(self: &Arc<Self>, server: &Server) {
        macro_rules! sweep {
            ($field:ident, $method:expr) => {
                if let Some(f) = self.collectors.$field.clone() {
                    let svc = Arc::clone(self);
                    server.register($method, Arc::new(move |req| Box::pin(Arc::clone(&svc).sweep_rpc(req, $method, f.clone()))));
                }
            };
        }
        sweep!(list, METHOD_LIST);
        sweep!(signatures, METHOD_SIGNATURES);
        sweep!(oom, METHOD_OOM);
        if self.collectors.inspect.is_some() {
            let svc = Arc::clone(self);
            server.register(METHOD_INSPECT, Arc::new(move |req| Box::pin(Arc::clone(&svc).inspect_rpc(req))));
        }
        if self.collectors.symbolicate.is_some() {
            let svc = Arc::clone(self);
            server.register(METHOD_SYMBOLICATE, Arc::new(move |req| Box::pin(Arc::clone(&svc).symbolicate_rpc(req))));
        }
    }

    async fn sweep_rpc(self: Arc<Self>, req: Request, method: &'static str, sweep: SweepFn) -> HandlerResult {
        const SPEC: Spec = Spec { go_type: "daemoncrash.SweepParams", fields: &[("dir", Kind::Str), ("limit", Kind::Int)] };
        let p = decode_scalars(&req, &SPEC)?;
        let limit = match p.get("limit") {
            Some(Scalar::Int(n)) if *n < 0 => return Err(HandlerError::invalid_params("limit must not be negative")),
            Some(Scalar::Int(n)) => *n,
            _ => DEFAULT_LIMIT,
        };
        let dir = Scalar::text(&p, "dir");
        if !dir.is_empty() && !Path::new(&dir).is_absolute() {
            return Err(HandlerError::invalid_params(format!("dir {} must be absolute", quote(&dir))));
        }
        let request = SweepRequest { dir, limit };
        bounded(&req.done, method, self.sweep_timeout, move |t| sweep(&request, t)).await
    }

    async fn inspect_rpc(self: Arc<Self>, req: Request) -> HandlerResult {
        const SPEC: Spec = Spec {
            go_type: "daemoncrash.InspectParams",
            fields: &[("path", Kind::Str), ("all", Kind::Bool), ("source_lines", Kind::Bool)],
        };
        let p = decode_scalars(&req, &SPEC)?;
        let path = Scalar::text(&p, "path");
        if path.is_empty() {
            return Err(HandlerError::invalid_params("path is required"));
        }
        if !Path::new(&path).is_absolute() {
            return Err(HandlerError::invalid_params(format!("path {} must be absolute", quote(&path))));
        }
        let source_lines = Scalar::flag(&p, "source_lines");
        let Some(inspect) = self.collectors.inspect.clone() else { return Err(HandlerError::invalid_params("method not found")) };
        bounded(&req.done, METHOD_INSPECT, self.inspect_timeout, move |t| inspect(&path, source_lines, t).map_err(HandlerError::internal))
            .await
    }

    async fn symbolicate_rpc(self: Arc<Self>, req: Request) -> HandlerResult {
        const SPEC: Spec = Spec {
            go_type: "daemoncrash.SymbolicateParams",
            fields: &[("binary", Kind::Str), ("load_address", Kind::Str), ("arch", Kind::Str), ("addresses", Kind::Strs)],
        };
        let p = decode_scalars(&req, &SPEC)?;
        let request = SymbolicateRequest {
            binary: Scalar::text(&p, "binary"),
            load_address: Scalar::text(&p, "load_address"),
            arch: Scalar::text(&p, "arch"),
            addresses: Scalar::strs(&p, "addresses"),
        };
        validate_symbolicate(&request)?;
        let Some(symbolicate) = self.collectors.symbolicate.clone() else { return Err(HandlerError::invalid_params("method not found")) };
        bounded(&req.done, METHOD_SYMBOLICATE, self.symbolicate_timeout, move |t| symbolicate(&request, t)).await
    }
}

/// Whether `s` is a hex address, with or without `0x`, that fits 64 bits (Go's
/// `symbolicate.IsHexAddress`).
pub fn is_hex_address(s: &str) -> bool {
    let s = s.trim();
    let s = s.strip_prefix("0x").unwrap_or(s);
    let s = s.strip_prefix("0X").unwrap_or(s);
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit()) && u64::from_str_radix(s, 16).is_ok()
}

/// An `atos -arch` value: `arm64`, `x86_64`, `arm64e`.
fn is_arch(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Rejects what the CLI would reject, plus anything `atos` could read as a flag rather than a
/// path, arch or address (Go's `validateSymbolicate`).
fn validate_symbolicate(p: &SymbolicateRequest) -> Result<(), HandlerError> {
    let bad = |m: String| Err(HandlerError::invalid_params(m));
    if p.binary.is_empty() {
        return bad("binary is required".into());
    }
    if !Path::new(&p.binary).is_absolute() {
        return bad(format!("binary {} must be absolute", quote(&p.binary)));
    }
    if p.load_address.is_empty() {
        return bad("load_address is required".into());
    }
    if !is_hex_address(&p.load_address) {
        return bad(format!("invalid load_address {} (want a hex value like 0x10a400000)", quote(&p.load_address)));
    }
    if !p.arch.is_empty() && !is_arch(&p.arch) {
        return bad(format!("invalid arch {}", quote(&p.arch)));
    }
    if p.addresses.is_empty() {
        return bad("addresses are required".into());
    }
    if p.addresses.len() > MAX_ADDRESSES {
        return bad(format!("at most {MAX_ADDRESSES} addresses per call"));
    }
    if let Some(a) = p.addresses.iter().find(|a| !is_hex_address(a)) {
        return bad(format!("invalid address {} (want a hex value like 0x10a4f1234)", quote(a)));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
