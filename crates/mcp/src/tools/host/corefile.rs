//! `core`: a crashed-process core file (Go's `toolCore`).
//!
//! Go's MCP handler runs `corefile.Inspector{}` with no analyzers, unlike `spectra core inspect`,
//! which adds the JVM one; so the reply carries the artifact only.

use serde_json::value::RawValue;
use spectra_macos::corefile::Inspector;

use crate::args::{Arg, Ty};
use crate::result::{ToolResult, tool_error};
use crate::tools::Deps;
use crate::tools::host::decode;

const ARGS: &[Arg] = &[Arg::new("path", "Path", Ty::Str), Arg::new("executable", "Executable", Ty::Str)];

pub(super) fn core(deps: &Deps, raw: Option<&RawValue>) -> ToolResult {
    let a = match decode(raw, ARGS) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let path = a.string("path");
    if path.is_empty() {
        return tool_error("core inspect requires path");
    }
    match (Inspector { analyzers: Vec::new(), fs: deps.cli.fs.as_ref() }).inspect(&path, &a.string("executable")) {
        Ok(report) => deps.envelope(format!("inspected core file {path}"), Some(&report)),
        Err(e) => tool_error(e),
    }
}
