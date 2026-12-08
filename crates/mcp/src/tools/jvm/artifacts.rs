//! `jvm` operations that write or read sensitive artifacts: `heap_dump`, `heap_leak_suspects`
//! and `flamegraph`. Each needs `confirm_sensitive=true`; the results link what they wrote
//! through the artifact store ([`crate::artifacts`]) as `resource_link` items.

use std::io::Read;
use std::path::Path;
use std::time::Duration;

use serde::Serialize;
use spectra_base::fs::FileType;
use spectra_base::gojson::GoDuration;
use spectra_base::proc::CancelToken;
use spectra_jvm::goio;
use spectra_jvm::heap::{LeakOptions, Limits, ObjectGraph, compute_retained, leak_suspects, parse_object_graph};
use spectra_jvm::jvm::jcmd;
use spectra_jvm::jvm::profiler::{self, FlamegraphOptions};

use super::{Params, check_flamegraph_args, envelope};
use crate::artifacts::{self, KIND_FLAMEGRAPH, file_ext, flamegraph_ext};
use crate::ctx::CallCtx;
use crate::result::{ToolResult, tool_error};
use crate::tools::Deps;
use crate::wire::go_duration;

/// The raw value of `heap_dump` and `flamegraph`: a Go map, so its keys come out sorted.
#[derive(Serialize)]
struct DestRaw<'a> {
    dest: &'a str,
    pid: i64,
}

/// Go's `toolJVMHeapDump`: `jcmd GC.heap_dump` to `dest` (default `/tmp/spectra-heap-<pid>.hprof`),
/// linked through a sidecar that holds the dump's path (the dump itself is never served).
pub(super) fn heap_dump(deps: &Deps, p: &Params) -> ToolResult {
    if !p.confirm_sensitive {
        return tool_error("jvm heap_dump requires confirm_sensitive=true");
    }
    if p.pid == 0 {
        return tool_error("jvm heap_dump requires pid");
    }
    let dest = if p.dest.is_empty() { format!("/tmp/spectra-heap-{}.hprof", p.pid) } else { p.dest.clone() };
    if let Err(e) = jcmd::heap_dump(p.pid, &dest, deps.cli.runner.as_ref()) {
        return tool_error(e);
    }
    let res = envelope(
        deps,
        format!("wrote heap dump for pid {}", p.pid),
        Vec::new(),
        vec![format!("jvm heap_leak_suspects with dest={dest} and confirm_sensitive=true")],
        Some(DestRaw { dest: &dest, pid: p.pid }),
    );
    artifacts::with_links(res, deps.artifacts.register_heap_dump(p.pid, &dest))
}

/// Go's `validateHPROFPath`: an absolute path to an existing regular file (not a symlink) with an
/// `.hprof` extension, so the tool cannot be pointed at arbitrary files, directories, devices or
/// symlink targets.
pub(super) fn validate_hprof_path(deps: &Deps, path: &str) -> Result<(), String> {
    if !path.starts_with('/') {
        return Err("heap dump path must be absolute".to_string());
    }
    if !file_ext(path).eq_ignore_ascii_case(".hprof") {
        return Err("heap dump path must have a .hprof extension".to_string());
    }
    let Ok(info) = deps.cli.fs.symlink_metadata(Path::new(path)) else {
        return Err("heap dump path does not exist or is not readable".to_string());
    };
    if info.file_type != FileType::File {
        return Err("heap dump path must be a regular file".to_string());
    }
    Ok(())
}

/// Go's `toolJVMHeapLeakSuspects`: the retained-size leak suspects of a saved `.hprof`, with
/// their accumulation points and shortest paths from GC roots.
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
    let graph = match parse_heap(deps, &p.dest) {
        Ok(g) => g,
        Err(e) => return tool_error(format!("parse heap dump: {e}")),
    };
    if cancelled(deps) {
        return tool_error("parse heap dump: context canceled");
    }
    let rep = leak_suspects(&compute_retained(graph), LeakOptions { threshold_percent: 0.0, max_suspects: p.limit });
    let evidence: Vec<String> = rep.suspects.iter().map(|s| s.description.clone()).collect();
    let next_actions =
        if rep.suspects.is_empty() { Vec::new() } else { vec![format!("spectra jvm heap-hprof --leak-suspects --file-issues {}", p.dest)] };
    let summary = format!("{} leak suspect(s) in {} (reachable heap {} bytes)", rep.suspects.len(), p.dest, rep.reachable_bytes);
    envelope(deps, summary, evidence, next_actions, Some(&rep))
}

/// Go's `ParseObjectGraphFile`, stopping at its next read once the call is cancelled.
fn parse_heap(deps: &Deps, path: &str) -> Result<ObjectGraph, String> {
    let f = goio::open(deps.cli.fs.as_ref(), path).map_err(|e| format!("open heap dump: {e}"))?;
    match &deps.cli.cancel {
        Some(token) => parse_object_graph(CancelRead { inner: f, token }, Limits::default()),
        None => parse_object_graph(f, Limits::default()),
    }
}

fn cancelled(deps: &Deps) -> bool {
    deps.cli.cancel.as_ref().is_some_and(CancelToken::is_cancelled)
}

/// A reader that fails once its token is cancelled, so a long parse ends with the call.
pub(super) struct CancelRead<'a, R> {
    pub(super) inner: R,
    pub(super) token: &'a CancelToken,
}

impl<R: Read> Read for CancelRead<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.token.is_cancelled() {
            return Err(std::io::Error::other("context canceled"));
        }
        self.inner.read(buf)
    }
}

/// Go's `Duration.Round(100 * time.Millisecond)` of a non-negative elapsed time, in nanoseconds.
fn round_100ms(d: Duration) -> i64 {
    const M: i64 = 100_000_000;
    let e = GoDuration::from_std(d).0;
    let r = e % M;
    if r + r < M { e - r } else { e.saturating_add(M - r) }
}

/// Go's `toolJVMFlamegraph`: captures into a fresh file it creates in the artifacts staging
/// directory, in the format `dest`'s extension names, and links only that file once it is
/// published into the flamegraph directory; `dest`, when given, gets a copy. The capture never
/// reads back a file it did not create, so `dest` cannot make the server serve an arbitrary
/// file, and a capture is out of the retention sweep's reach until it is published.
pub(super) fn flamegraph(deps: &Deps, call: &CallCtx, p: &Params) -> ToolResult {
    if let Err(e) = check_flamegraph_args(p) {
        return tool_error(e);
    }
    let staged = deps.artifacts.new_staged(&format!("flamegraph-{}", p.pid), &flamegraph_ext(&p.dest)).ok();
    let out = match &staged {
        Some(s) => s.path.to_string_lossy().into_owned(),
        // No safe artifacts directory: capture straight to dest, unlinked.
        None if p.dest.is_empty() => format!("/tmp/spectra-flamegraph-{}.html", p.pid),
        None => p.dest.clone(),
    };
    let total = Duration::from_secs(u64::try_from(p.duration_seconds).unwrap_or(0));
    let pid = p.pid;
    let tick = call.progress.as_ref().map(|prog| {
        prog.elapsed(
            &call.cancel,
            total,
            Box::new(move |e, t| {
                format!("profiling pid {pid}: {} of {}", go_duration(round_100ms(e)), go_duration(GoDuration::from_std(t).0))
            }),
        )
    });
    let opts = FlamegraphOptions {
        asprof_path: p.asprof_path.clone(),
        event: p.event.clone(),
        duration_seconds: p.duration_seconds,
        output_path: out.clone(),
    };
    let captured = profiler::capture_flamegraph(p.pid, &opts, deps.cli.runner.as_ref());
    drop(tick);
    let remove_out = || {
        let _ = deps.artifacts.fs().remove(Path::new(&out));
    };
    if let Err(e) = captured {
        if staged.is_some() {
            remove_out();
        }
        return tool_error(e);
    }
    let Some(staged) = staged else {
        return envelope(
            deps,
            format!("wrote flamegraph for pid {}", p.pid),
            Vec::new(),
            Vec::new(),
            Some(DestRaw { dest: &out, pid: p.pid }),
        );
    };
    let Some(size) = deps.artifacts.staged_size(&staged.staging, &staged.id) else {
        return tool_error(format!("flamegraph capture for pid {} produced no output", p.pid));
    };
    if !p.dest.is_empty()
        && let Err(e) = deps.artifacts.copy_to(&staged.staging, &staged.id, Path::new(&p.dest))
    {
        remove_out();
        return tool_error(format!("copy flamegraph to dest: {e}"));
    }
    let description = format!("Flamegraph of pid {}", p.pid);
    let Some(link) = deps.artifacts.publish_staged(KIND_FLAMEGRAPH, &staged.staging, &staged.id, &description, size) else {
        remove_out();
        return tool_error(format!("flamegraph capture for pid {} could not be published", p.pid));
    };
    let dest = if p.dest.is_empty() {
        let root = deps.artifacts.root().map(|(r, _)| r).unwrap_or_default();
        root.join(KIND_FLAMEGRAPH).join(&staged.id).to_string_lossy().into_owned()
    } else {
        p.dest.clone()
    };
    let res =
        envelope(deps, format!("wrote flamegraph for pid {}", p.pid), Vec::new(), Vec::new(), Some(DestRaw { dest: &dest, pid: p.pid }));
    artifacts::with_links(res, [link])
}
