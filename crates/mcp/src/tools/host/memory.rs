//! `memory`: memory pressure and swap (Go's `toolMemory` and `memorySummary`).

use serde_json::value::RawValue;
use spectra_cli::api;
use spectra_cli::memory::{Options, Report};
use spectra_host::memstate::Error;

use crate::result::{ToolResult, tool_error};
use crate::tools::Deps;
use crate::tools::host::{decode, unsupported_sentinel};

pub(super) fn memory(deps: &Deps, raw: Option<&RawValue>) -> ToolResult {
    if let Err(e) = decode(raw, &[]) {
        return e;
    }
    match api::memory(&deps.cli, Options::default()) {
        Ok(state) => deps.envelope(summary(&state), Some(&state)),
        Err(e @ Error::NotSupported) => unsupported_sentinel(deps, &e.to_string()),
        Err(e) => tool_error(e.to_string()),
    }
}

/// Go's `memorySummary`.
pub(super) fn summary(m: &Report) -> String {
    let mut s = format!("memory pressure {}", m.pressure_level);
    if !m.pressure_reason.is_empty() {
        s.push_str(&format!(" ({})", m.pressure_reason));
    }
    const GIB: f64 = (1u64 << 30) as f64;
    s.push_str(&format!("; swap used {:.1} of {:.1} GiB", m.swap.used_bytes as f64 / GIB, m.swap.total_bytes as f64 / GIB));
    s
}
