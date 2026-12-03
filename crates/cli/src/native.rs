//! `spectra sample`, `flamegraph`, `hang` and `spindump` (`cmd/spectra/sample.go`,
//! `flamegraph.go`, `hang.go` and `spindump.go`): native CPU sampling with `sample(1)` and
//! `spindump`, and the self-time stacks, SVG flamegraph and main-thread verdict drawn from a
//! capture or an existing report ([`spectra_macos::nativeprofile`]). macOS only; the dispatch
//! gate answers elsewhere.
//!
//! The tools run through `ctx.runner`; `sample(1)`'s report file and the files these commands
//! write go through `ctx.native`, and `spectra sample` files each capture in the
//! sensitive-artifact manifest through `ctx.artifacts`. Go's `spectra sample` also stores the
//! report in the on-disk blob cache unless `--no-cache` is given; the cache lands with the store
//! (wave 7), so here that default takes the not-yet-ported path and `--no-cache` runs.

use std::collections::BTreeMap;
use std::io::{self, Write};

use spectra_base::gojson::Encoder;
use spectra_host::artifact::{self, JsonStore, Manager, Reads, Record, Recorder};
use spectra_host::goerr;
use spectra_host::process::SampleOptions as CaptureOptions;
use spectra_macos::hangcapture::{self, Analysis};
use spectra_macos::nativeprofile::{self as np, FlamegraphOptions, FlamegraphReport, SampleReport, SampleResult, Seams, SpindumpOptions};
use spectra_macos::spindump::Report as SpindumpReport;

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::dispatch::not_yet_ported;
use crate::flags::{FlagSet, goconv};
use crate::process::truncate;

/// Go's `nativeprofile.OffDarwinHint`.
const LINUX_STUCK_PROCESS_HINT: &str = "on Linux, `spectra procdiag <pid>` diagnoses a stuck or slow process from /proc";

/// The seams of a capture on `ctx`.
fn seams(ctx: &Ctx) -> Seams<'_> {
    Seams { os: ctx.os.resolve(), runner: ctx.runner.as_ref(), clock: ctx.clock.as_ref(), files: ctx.native.as_ref() }
}

/// Go's `strconv.Atoi` of a pid argument, refused (with Go's message) unless positive.
fn parse_pid(cli: &mut Cli<'_>, raw: &str) -> Option<i64> {
    match goerr::parse_int(raw) {
        Ok(pid) if pid > 0 => Some(pid),
        _ => {
            let _ = writeln!(cli.stderr, "invalid PID {}", goconv::quote(raw));
            None
        }
    }
}

/// Go's `json.NewEncoder(stdout)` with `SetIndent("", "  ")`.
fn encode<T: serde::Serialize>(w: &mut dyn Write, v: &T) {
    let _ = (Encoder { indent: true, escape_html: true }).encode(w, v);
}

// ---- sample ---------------------------------------------------------------------------------

/// What [`crate::api::sample`] captures: Go's `--duration` (seconds) and `--interval` (ms) as
/// given; zero or less is one second and 10 ms, as Go's sampler takes them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SampleOptions {
    pub pid: i64,
    pub duration_sec: i64,
    pub interval_ms: i64,
}

/// One capture: the raw report, the `--json` value, and why filing it in the artifact manifest
/// failed (Go's `artifact manifest: ...` line), if it did.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Sample {
    pub result: SampleResult,
    pub report: SampleReport,
    pub manifest_error: Option<String>,
}

/// Go's `nativeprofile.Sample` and `recordArtifactCLI` (without the blob cache).
pub fn sample(ctx: &Ctx, opts: SampleOptions) -> Result<Sample, String> {
    let capture = CaptureOptions {
        pid: opts.pid,
        duration: np::seconds(opts.duration_sec),
        interval_ms: opts.interval_ms,
        ..CaptureOptions::default()
    };
    let (result, report) = np::sample(&seams(ctx), capture)?;
    let manifest_error = record_sample(ctx, &result, opts).err();
    Ok(Sample { result, report, manifest_error })
}

/// Files the capture in `~/.spectra/artifacts.json` as Go's `recordArtifactCLI` does; no home
/// means no manifest, and nothing is filed.
fn record_sample(ctx: &Ctx, result: &SampleResult, opts: SampleOptions) -> Result<(), String> {
    let Ok(path) = artifact::default_manifest_path(ctx.env.as_ref()) else {
        return Ok(());
    };
    let store = JsonStore::new(path, Reads::Fs(ctx.fs.as_ref()), ctx.artifacts.as_ref());
    let manager = Manager { store: &store, clock: ctx.clock.as_ref(), fs: ctx.fs.as_ref() };
    let rec = Record {
        kind: artifact::KIND_PROCESS_SAMPLE.into(),
        sensitivity: artifact::SENSITIVITY_MEDIUM.into(),
        source: "cli".into(),
        command: "spectra sample".into(),
        cache_kind: "samples".into(),
        pid: opts.pid,
        size_bytes: i64::try_from(result.output.len()).unwrap_or(i64::MAX),
        metadata: BTreeMap::from([("duration".into(), opts.duration_sec.to_string()), ("interval".into(), opts.interval_ms.to_string())]),
        ..Record::default()
    };
    manager.record(rec).map(|_| ()).map_err(|e| format!("artifact manifest: {e}"))
}

/// The `sample` command.
pub const SAMPLE: Command = Command::new("sample", 390, "Collect a user-space CPU sample of a running process", run_sample)
    .macos_only("process sampling (sample(1))", LINUX_STUCK_PROCESS_HINT);

/// Go's `runSampleWithIO`.
pub fn run_sample(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra sample");
    let duration = fs.int("duration", np::DEFAULT_SAMPLE_DURATION_SECS, "Sample duration in seconds");
    let interval = fs.int("interval", np::DEFAULT_SAMPLE_INTERVAL_MS, "Sampling interval in milliseconds");
    let no_cache = fs.bool("no-cache", false, "Do not store the sample in the blob cache");
    let as_json = fs.bool("json", false, "Emit structured JSON (top self-time stacks, main-thread verdict) instead of the raw report");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 1 {
        let _ = writeln!(cli.stderr, "usage: spectra sample [--duration <s>] [--interval <ms>] [--json] <pid>");
        return 2;
    }
    let raw = fs.arg(0).to_string();
    let Some(pid) = parse_pid(cli, &raw) else {
        return 2;
    };
    if !no_cache.get() {
        return not_yet_ported(cli, "sample without --no-cache (the blob cache)");
    }
    let opts = SampleOptions { pid, duration_sec: duration.get(), interval_ms: interval.get() };
    let s = match crate::api::sample(cli.ctx, opts) {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    if let Some(e) = &s.manifest_error {
        let _ = writeln!(cli.stderr, "{e}");
    }
    if as_json.get() {
        encode(cli.stdout, &s.report);
        return 0;
    }
    let _ = cli.stdout.write_all(&s.result.output);
    0
}

// ---- flamegraph -----------------------------------------------------------------------------

/// Go's `nativeprofile.Flamegraph` with `HostSampleCapture`.
pub fn flamegraph(ctx: &Ctx, opts: &FlamegraphOptions) -> Result<FlamegraphReport, String> {
    let s = seams(ctx);
    let capture = |pid: i64, secs: i64| np::host_sample_capture(&s, pid, secs);
    np::flamegraph(ctx.fs.as_ref(), ctx.native.as_ref(), &capture, opts)
}

/// The `flamegraph` command.
pub const FLAMEGRAPH: Command =
    Command::new("flamegraph", 500, "Render a native CPU flamegraph (SVG) from a process sample", run_flamegraph)
        .macos_only("native flamegraphs (sample(1))", LINUX_STUCK_PROCESS_HINT);

/// Go's `runFlamegraphWithIO`.
pub fn run_flamegraph(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra flamegraph");
    let input = fs.string("input", "", "Fold an existing sample report file instead of capturing");
    let duration = fs.int("duration", np::DEFAULT_FLAMEGRAPH_DURATION_SECS, "Capture duration in seconds");
    let out = fs.string("out", "", "Write the SVG here (default <pid>.flamegraph.svg)");
    let as_json = fs.bool("json", false, "After writing the SVG, print its folded stacks (with frame image details) as JSON");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let mut opts = FlamegraphOptions { input: input.get(), duration_sec: duration.get(), out: out.get(), ..FlamegraphOptions::default() };
    if !opts.input.is_empty() {
        if fs.narg() != 0 {
            let _ = writeln!(cli.stderr, "flamegraph: pass either --input or a pid, not both");
            return 2;
        }
    } else {
        if fs.narg() != 1 {
            let _ = writeln!(cli.stderr, "usage: spectra flamegraph [--duration <s>] [--out <file>] [--json] <pid>   (or --input <file>)");
            return 2;
        }
        let raw = fs.arg(0).to_string();
        let Some(pid) = parse_pid(cli, &raw) else {
            return 2;
        };
        opts.pid = pid;
    }
    let rep = match crate::api::flamegraph(cli.ctx, opts) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    if as_json.get() {
        encode(cli.stdout, &rep);
        return 0;
    }
    let _ = writeln!(cli.stdout, "wrote {} ({} folded stacks)", rep.svg, rep.stack_count);
    0
}

// ---- hang -----------------------------------------------------------------------------------

/// What [`crate::api::hang`] analyzes: an existing sample report (`input`), or a capture of
/// `pid` over `duration_sec` seconds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HangOptions {
    pub input: String,
    pub pid: i64,
    pub duration_sec: i64,
}

/// The report `opts` names, read or captured, analyzed (Go's `runHangWithIO` up to
/// `hangcapture.Analyze`). The error is Go's text.
pub fn hang(ctx: &Ctx, opts: &HangOptions) -> Result<Analysis, String> {
    let report = if opts.input.is_empty() {
        np::host_sample_capture(&seams(ctx), opts.pid, opts.duration_sec)
            .map_err(|e| format!("hang: capture failed for PID {}: {e}", opts.pid))?
    } else {
        crate::web::read_file(ctx, &opts.input).map_err(|e| format!("hang: read {}: {e}", opts.input))?
    };
    Ok(hangcapture::analyze(&np::go_lossy(&report)))
}

/// The `hang` command.
pub const HANG: Command = Command::new("hang", 510, "Classify why a process's main thread is hung (lock/I-O/spin/idle)", run_hang)
    .macos_only("main-thread hang classification (sample(1))", LINUX_STUCK_PROCESS_HINT);

/// Go's `runHangWithIO`: exits 3 when the main thread is genuinely hung, so a script can gate on
/// it; idle and unknown exit 0.
pub fn run_hang(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra hang");
    let input = fs.string("input", "", "Analyze an existing sample report file instead of capturing");
    let duration = fs.int("duration", 2, "Capture duration in seconds");
    let as_json = fs.bool("json", false, "Emit JSON instead of a human summary");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let mut opts = HangOptions { input: input.get(), duration_sec: duration.get(), ..HangOptions::default() };
    if !opts.input.is_empty() {
        if fs.narg() != 0 {
            let _ = writeln!(cli.stderr, "hang: pass either --input or a pid, not both");
            return 2;
        }
    } else {
        if fs.narg() != 1 {
            let _ = writeln!(cli.stderr, "usage: spectra hang [--duration <s>] [--json] <pid>   (or --input <file>)");
            return 2;
        }
        let raw = fs.arg(0).to_string();
        let Some(pid) = parse_pid(cli, &raw) else {
            return 2;
        };
        opts.pid = pid;
    }
    let analysis = match crate::api::hang(cli.ctx, opts) {
        Ok(a) => a,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    if as_json.get() {
        encode(cli.stdout, &analysis);
    } else {
        let _ = write_hang(cli.stdout, &analysis);
    }
    if analysis.main_thread.verdict.is_hung() { 3 } else { 0 }
}

/// Go's `printHang`.
pub fn write_hang(w: &mut dyn Write, a: &Analysis) -> io::Result<()> {
    let mt = &a.main_thread;
    writeln!(w, "=== hang analysis ===")?;
    writeln!(w, "  main thread: {}", mt.verdict.as_str())?;
    writeln!(w, "  {}", mt.reason)?;
    if !mt.top_frames.is_empty() {
        writeln!(w, "  stack (leaf last):")?;
        for f in &mt.top_frames {
            writeln!(w, "    {}", truncate(f, 76))?;
        }
    }
    Ok(())
}

// ---- spindump -------------------------------------------------------------------------------

/// What [`crate::api::spindump`] returns: the raw report and its summary.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Spindump {
    pub raw: Vec<u8>,
    pub report: SpindumpReport,
}

/// Go's `nativeprofile.Spindump` with `HostRunner`.
pub fn spindump(ctx: &Ctx, opts: &SpindumpOptions) -> Result<Spindump, String> {
    let (raw, report) = np::spindump(ctx.fs.as_ref(), ctx.runner.as_ref(), opts)?;
    Ok(Spindump { raw, report })
}

/// The `spindump` command.
pub const SPINDUMP: Command =
    Command::new("spindump", 410, "Capture and summarize a per-thread stack report (heaviest stacks)", run_spindump)
        .macos_only("spindump stack reports", LINUX_STUCK_PROCESS_HINT);

/// Go's `runSpindumpWithIO`.
pub fn run_spindump(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra spindump");
    let input = fs.string("input", "", "Parse an existing spindump report file instead of capturing");
    let duration = fs.int("duration", np::DEFAULT_SPINDUMP_DURATION_SECS, "Capture duration in seconds");
    let sudo = fs.bool("sudo", false, "Prepend sudo (spindump requires root to sample a live process)");
    let out = fs.string("out", "", "Also write the raw report to this file");
    let as_json = fs.bool("json", false, "Emit JSON instead of a human summary");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let mut opts = SpindumpOptions { input: input.get(), duration_sec: duration.get(), sudo: sudo.get(), ..SpindumpOptions::default() };
    let out = out.get();
    if !opts.input.is_empty() {
        if fs.narg() != 0 {
            let _ = writeln!(cli.stderr, "spindump: pass either --input or a pid, not both");
            return 2;
        }
        if !out.is_empty() {
            let _ = writeln!(cli.stderr, "spindump: --out has no effect with --input (the report already exists)");
            return 2;
        }
    } else {
        if fs.narg() != 1 {
            let _ = writeln!(cli.stderr, "usage: spectra spindump [--duration <s>] [--sudo] [--out <file>] <pid>   (or --input <file>)");
            return 2;
        }
        let raw = fs.arg(0).to_string();
        let Some(pid) = parse_pid(cli, &raw) else {
            return 2;
        };
        opts.pid = pid;
    }
    let s = match crate::api::spindump(cli.ctx, opts) {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    if !out.is_empty()
        && let Err(e) = cli.ctx.native.write_file(&out, &s.raw, 0o600)
    {
        let _ = writeln!(cli.stderr, "spindump: write {out}: {e}");
        return 1;
    }
    if as_json.get() {
        encode(cli.stdout, &s.report);
        return 0;
    }
    let _ = write_spindump(cli.stdout, &s.report);
    0
}

/// Go's `printSpindump`.
pub fn write_spindump(w: &mut dyn Write, r: &SpindumpReport) -> io::Result<()> {
    writeln!(w, "=== spindump summary ===")?;
    if !r.duration.is_empty() {
        writeln!(w, "duration: {}", r.duration)?;
    }
    let processes = r.processes.as_deref().unwrap_or_default();
    if processes.is_empty() {
        writeln!(w, "  (no processes parsed)")?;
        return Ok(());
    }
    for p in processes {
        writeln!(w, "  {} [{}]", p.name, p.pid)?;
        for f in &p.heaviest {
            writeln!(w, "    {:6}  {}", f.samples, truncate(&f.symbol, 72))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
