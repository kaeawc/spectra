//! The `power`, `memory`, `system`, `storage`, `cache`, `core`, `toolchain` and `playbook` tool
//! handlers (Go's `toolPower`, `toolMemory`, `toolSystem`, `toolStorage`, `toolCache`, `toolCore`
//! and `toolPlaybook` in `host_tools.go` and `toolToolchain` in `tools.go`).
//!
//! Each handler wraps the collector's own value in a `toolEnvelope` (`summary`, `raw`,
//! `timestamp`), not the CLI's document: the raw value is what Go's `Collectors` seam returns
//! (`sysinfo.PowerState`, `memstate.MemoryState`, `syslimits.SystemLimits`, ...), so a handler
//! calls the same collector function the command layer is built on, over `Deps::cli`'s seams.
//!
//! Known gaps against the Go build, each a follow-up:
//!
//! - `storage`: Go serves the `~/Library` footprint through a serve-stale cache on disk
//!   (`snapshot.FootprintCache`); the Rust collector always measures it.
//! - `power impact` and `system top`: Go's collector-level `context.WithTimeout` has no
//!   equivalent; the call's own deadline and cancellation end their commands and sleeps.
//! - `toolchain drift`: Go lists "multiple JDK N installs" in map order (random when several
//!   majors repeat); this lists them by ascending major.

use serde_json::value::RawValue;
use spectra_base::hostos::UnsupportedReport;

use crate::args::{Arg, Args, decode_args};
use crate::ctx::CallCtx;
use crate::registry::Registry;
use crate::result::{ToolResult, tool_error, tool_text_error};
use crate::tools::Deps;

mod cache;
mod corefile;
mod memory;
mod playbook;
mod power;
mod storage;
mod system;
mod toolchain;

#[cfg(test)]
mod tests;

/// Registers this module's tools.
pub fn register(reg: &mut Registry, deps: &Deps) {
    let d = deps.clone();
    let _ = reg.register("power", move |ctx: &CallCtx, raw| power::power(&d.bind(ctx), ctx, raw));
    let d = deps.clone();
    let _ = reg.register("memory", move |c: &CallCtx, raw| memory::memory(&d.bind(c), raw));
    let d = deps.clone();
    let _ = reg.register("system", move |c: &CallCtx, raw| system::system(&d.bind(c), raw));
    let d = deps.clone();
    let _ = reg.register("storage", move |c: &CallCtx, raw| storage::storage(&d.bind(c), raw));
    let d = deps.clone();
    let _ = reg.register("cache", move |c: &CallCtx, raw| cache::cache(&d.bind(c), raw));
    let d = deps.clone();
    let _ = reg.register("core", move |c: &CallCtx, raw| corefile::core(&d.bind(c), raw));
    let d = deps.clone();
    let _ = reg.register("toolchain", move |c: &CallCtx, raw| toolchain::toolchain(&d.bind(c), raw));
    let d = deps.clone();
    let _ = reg.register("playbook", move |c: &CallCtx, raw| playbook::playbook(&d.bind(c), raw));
}

/// Go's `decodeArgs` as a tool result: `Err` is the `invalid params` error to return.
fn decode(raw: Option<&RawValue>, args: &[Arg]) -> Result<Args, ToolResult> {
    decode_args(raw, args).map_err(tool_error)
}

/// Go's `toolErrorFrom` for a sentinel "not on this OS" error (`sysinfo.ErrRusageUnsupported`,
/// `memstate.ErrNotSupported`): no feature, the host OS, and the error's text as the message.
fn unsupported_sentinel(deps: &Deps, message: &str) -> ToolResult {
    tool_text_error(&UnsupportedReport {
        error: "unsupported_platform",
        feature: String::new(),
        os: deps.os().to_string(),
        message: message.to_string(),
        hint: String::new(),
    })
}
