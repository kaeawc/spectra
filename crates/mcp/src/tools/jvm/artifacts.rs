//! `jvm` operations that write or read sensitive artifacts: `heap_dump`, `heap_leak_suspects`
//! and `flamegraph`.

use std::path::Path;

use super::{Params, check_flamegraph_args};
use crate::ctx::CallCtx;
use crate::registry::not_ported;
use crate::result::{ToolResult, tool_error};
use crate::tools::Deps;

/// Go's `toolJVMHeapDump`.
pub(super) fn heap_dump(_deps: &Deps, p: &Params) -> ToolResult {
    if !p.confirm_sensitive {
        return tool_error("jvm heap_dump requires confirm_sensitive=true");
    }
    if p.pid == 0 {
        return tool_error("jvm heap_dump requires pid");
    }
    not_ported("jvm")
}

/// Go's `validateHPROFPath`: an absolute path to an existing regular file (not a symlink) with an
/// `.hprof` extension, so the tool cannot be pointed at arbitrary files, directories, devices or
/// symlink targets.
pub(super) fn validate_hprof_path(deps: &Deps, path: &str) -> Result<(), String> {
    if !path.starts_with('/') {
        return Err("heap dump path must be absolute".to_string());
    }
    if !super::file_ext(path).eq_ignore_ascii_case(".hprof") {
        return Err("heap dump path must have a .hprof extension".to_string());
    }
    let Ok(info) = deps.cli.fs.symlink_metadata(Path::new(path)) else {
        return Err("heap dump path does not exist or is not readable".to_string());
    };
    if info.file_type != spectra_base::fs::FileType::File {
        return Err("heap dump path must be a regular file".to_string());
    }
    Ok(())
}

/// Go's `toolJVMHeapLeakSuspects`.
pub(super) fn heap_leak_suspects(deps: &Deps, p: &Params) -> ToolResult {
    if !p.confirm_sensitive {
        return tool_error("jvm heap_leak_suspects requires confirm_sensitive=true");
    }
    if p.dest.is_empty() {
        return tool_error("jvm heap_leak_suspects requires dest (path to an .hprof heap dump)");
    }
    if let Err(e) = validate_hprof_path(deps, &p.dest) {
        return tool_error(e);
    }
    not_ported("jvm")
}

/// Go's `toolJVMFlamegraph`.
pub(super) fn flamegraph(_deps: &Deps, _ctx: &CallCtx, p: &Params) -> ToolResult {
    if let Err(e) = check_flamegraph_args(p) {
        return tool_error(e);
    }
    not_ported("jvm")
}
