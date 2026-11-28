//! `spectra jvm heap-dump` and `spectra jvm flamegraph` (`cmd/spectra/jvm.go`), and what every
//! artifact-creating JVM command shares: the default `~/.spectra/<name>` destination and the
//! record it files in the sensitive-artifact manifest (Go's `recordArtifactCLI`). Directory and
//! manifest writes go through `ctx.artifacts`; the dump itself is the JVM's (or async-profiler's)
//! own write.

use spectra_host::artifact::{self, JsonStore, Manager, Reads, Record, Recorder};
use spectra_host::goerr;
use spectra_host::pressure::gopath;
use spectra_jvm::jvm::jcmd;
use spectra_jvm::jvm::profiler::{self, FlamegraphOptions as CaptureOptions};

use super::parse_pid;
use crate::api::{Cli, Ctx};
use crate::flags::FlagSet;

/// A destination an artifact command wrote, and an artifact-manifest failure Go prints as
/// `artifact manifest: <error>` on stderr.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Written {
    pub dest: String,
    pub manifest_error: Option<String>,
}

/// Go's default artifact path: `$HOME/.spectra/<name(ts)>`, `ts` the UTC time as
/// `20060102T150405Z`, its directory made (0700) through `ctx.artifacts`. `Err` is Go's text.
pub fn default_artifact_path(ctx: &Ctx, name: impl FnOnce(&str) -> String) -> Result<String, String> {
    let home = ctx.env.var("HOME").filter(|h| !h.is_empty()).ok_or_else(|| "$HOME is not defined".to_string())?;
    let ts = ctx.clock.now().strftime("%Y%m%dT%H%M%SZ").to_string();
    let dest = gopath::join(&[&home, ".spectra", &name(&ts)]);
    let dir = gopath::dir(&dest);
    ctx.artifacts.mkdir_all(&dir, 0o700).map_err(|e| goerr::path_error("mkdir", &dir, &e))?;
    Ok(dest)
}

/// Go's `recordArtifactCLI`: `rec` appended to `$HOME/.spectra/artifacts.json` (no manifest
/// without `$HOME`, as Go's recorder is never made then). The error is what follows
/// `artifact manifest: `.
pub fn record_artifact(ctx: &Ctx, rec: Record) -> Option<String> {
    let path = artifact::default_manifest_path(ctx.env.as_ref()).ok()?;
    let store = JsonStore::new(path, Reads::Fs(ctx.fs.as_ref()), ctx.artifacts.as_ref());
    let manager = Manager { store: &store, clock: ctx.clock.as_ref(), fs: ctx.fs.as_ref() };
    manager.record(rec).err()
}

/// What [`crate::api::jvm_heap_dump`] does.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeapDumpOptions {
    pub pid: i64,
    /// The `.hprof` destination; empty means `~/.spectra/<pid>-<ts>.hprof`.
    pub out: String,
}

/// The destination [`heap_dump`] will write, its directory made for the default.
pub fn heap_dump_dest(ctx: &Ctx, opts: &HeapDumpOptions) -> Result<String, String> {
    if !opts.out.is_empty() {
        return Ok(opts.out.clone());
    }
    let pid = opts.pid;
    default_artifact_path(ctx, |ts| format!("{pid}-{ts}.hprof"))
}

/// Go's `runJVMHeapDump` without its output: `jcmd <pid> GC.heap_dump <dest>`, confirmed, then
/// filed in the manifest.
pub fn heap_dump(ctx: &Ctx, opts: &HeapDumpOptions) -> Result<Written, String> {
    let dest = heap_dump_dest(ctx, opts)?;
    dump_to(ctx, opts.pid, dest)
}

fn dump_to(ctx: &Ctx, pid: i64, dest: String) -> Result<Written, String> {
    jcmd::heap_dump(pid, &dest, ctx.runner.as_ref()).map_err(|e| format!("heap-dump failed for PID {pid}: {e}"))?;
    let manifest_error = record_artifact(
        ctx,
        Record {
            kind: artifact::KIND_HEAP_DUMP.into(),
            sensitivity: artifact::SENSITIVITY_VERY_HIGH.into(),
            source: "cli".into(),
            command: "spectra jvm heap-dump".into(),
            path: dest.clone(),
            cache_kind: "hprof".into(),
            pid,
            ..Record::default()
        },
    );
    Ok(Written { dest, manifest_error })
}

/// Go's `runJVMHeapDump`.
pub fn run_heap_dump(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra jvm heap-dump");
    let out = fs.string("out", "", "Output .hprof path (default: ~/.spectra/<pid>-<ts>.hprof)");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 1 {
        let _ = writeln!(cli.stderr, "usage: spectra jvm heap-dump [--out <path>] <pid>");
        return 2;
    }
    let Some(pid) = parse_pid(cli, fs.arg(0)) else { return 2 };
    let dest = match heap_dump_dest(cli.ctx, &HeapDumpOptions { pid, out: out.get() }) {
        Ok(d) => d,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    let _ = writeln!(cli.stderr, "writing heap dump to {dest} ...");
    let written = match dump_to(cli.ctx, pid, dest) {
        Ok(w) => w,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    finish(cli, &written)
}

/// The manifest failure on stderr, then the destination on stdout.
fn finish(cli: &mut Cli<'_>, w: &Written) -> i32 {
    if let Some(e) = &w.manifest_error {
        let _ = writeln!(cli.stderr, "artifact manifest: {e}");
    }
    let _ = writeln!(cli.stdout, "{}", w.dest);
    0
}

/// What [`crate::api::jvm_flamegraph`] does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlamegraphOptions {
    pub pid: i64,
    /// async-profiler's event: `cpu`, `wall`, `alloc`, `lock`.
    pub event: String,
    /// Seconds to capture.
    pub duration: i64,
    /// The flamegraph destination; empty means `~/.spectra/<pid>-<ts>-<event>.html`.
    pub out: String,
    /// The async-profiler CLI.
    pub asprof: String,
}

impl Default for FlamegraphOptions {
    fn default() -> Self {
        FlamegraphOptions { pid: 0, event: "cpu".into(), duration: 30, out: String::new(), asprof: "asprof".into() }
    }
}

/// Go's `runJVMFlamegraph` without its output: the capture, then the manifest record.
pub fn flamegraph(ctx: &Ctx, opts: &FlamegraphOptions) -> Result<Written, String> {
    let pid = opts.pid;
    let dest =
        if opts.out.is_empty() { default_artifact_path(ctx, |ts| format!("{pid}-{ts}-{}.html", opts.event))? } else { opts.out.clone() };
    let capture = CaptureOptions {
        asprof_path: opts.asprof.clone(),
        event: opts.event.clone(),
        duration_seconds: opts.duration,
        output_path: dest.clone(),
    };
    profiler::capture_flamegraph(pid, &capture, ctx.runner.as_ref()).map_err(|e| format!("flamegraph failed for PID {pid}: {e}"))?;
    let manifest_error = record_artifact(
        ctx,
        Record {
            kind: artifact::KIND_FLAMEGRAPH.into(),
            sensitivity: artifact::SENSITIVITY_MEDIUM_HIGH.into(),
            source: "cli".into(),
            command: "spectra jvm flamegraph".into(),
            path: dest.clone(),
            pid,
            metadata: [("event".to_string(), opts.event.clone())].into_iter().collect(),
            ..Record::default()
        },
    );
    Ok(Written { dest, manifest_error })
}

/// Go's `runJVMFlamegraph`.
pub fn run_flamegraph(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra jvm flamegraph");
    let event = fs.string("event", "cpu", "async-profiler event: cpu, wall, alloc, lock");
    let duration = fs.int("duration", 30, "Capture duration in seconds");
    let out = fs.string("out", "", "Output flamegraph path (default: ~/.spectra/<pid>-<ts>-<event>.html)");
    let asprof = fs.string("asprof", "asprof", "async-profiler CLI path");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 1 {
        let _ = writeln!(cli.stderr, "usage: spectra jvm flamegraph [--event cpu] [--duration 30] [--out <path>] [--asprof asprof] <pid>");
        return 2;
    }
    if duration.get() <= 0 {
        let _ = writeln!(cli.stderr, "--duration must be greater than zero");
        return 2;
    }
    let Some(pid) = parse_pid(cli, fs.arg(0)) else { return 2 };
    let opts = FlamegraphOptions { pid, event: event.get(), duration: duration.get(), out: out.get(), asprof: asprof.get() };
    match crate::api::jvm_flamegraph(cli.ctx, opts) {
        Ok(w) => finish(cli, &w),
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            1
        }
    }
}
